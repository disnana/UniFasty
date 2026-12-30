use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use hyper::{Method, StatusCode};
use serde_json::Value;

use crate::{observe::Observe, policy};

const IP_BUCKET_LIMIT: usize = 4096;
const ROUTE_BUCKET_LIMIT: usize = 129;
const IDLE_TTL: Duration = Duration::from_secs(120);
const PRUNE_INTERVAL: Duration = Duration::from_secs(30);
const TOKEN: u128 = 1_000_000_000;
const STRICT: Rate = Rate {
    per_second: 10,
    burst: 20,
};
const UNCLASSIFIED: usize = 0;

pub struct Rules {
    routes: HashMap<String, usize>,
    waf: Vec<Rule>,
    rates: Option<Mutex<Limits>>,
}

struct Rule {
    id: String,
    route: usize,
    methods: Vec<Method>,
    deny: bool,
}

#[derive(Clone, Copy)]
struct Rate {
    per_second: u128,
    burst: u128,
}

struct Limits {
    global: Option<Buckets<()>>,
    ip: Option<Buckets<IpAddr>>,
    route: Option<Buckets<usize>>,
    pair: Option<Buckets<(IpAddr, usize)>>,
}

impl Rules {
    // スキーマ検証と経路の一意性確認を通過した設定を受け取る。
    pub fn new(config: &Value) -> Result<Self, &'static str> {
        let routes = config["routes"]
            .as_array()
            .ok_or("invalid_route")?
            .iter()
            .enumerate()
            .map(|(index, route)| {
                let id = route["id"].as_str().ok_or("invalid_route")?;
                Ok((id.to_owned(), index + 1))
            })
            .collect::<Result<HashMap<_, _>, &'static str>>()?;

        let mut waf = Vec::new();
        let mut ids = HashSet::new();
        for item in config["rules"].as_array().ok_or("invalid_rule")? {
            let id = item["id"].as_str().ok_or("invalid_rule")?;
            let route = item["route"].as_str().ok_or("invalid_rule")?;
            let route = *routes.get(route).ok_or("unknown_rule_route")?;
            if !ids.insert(id) {
                return Err("duplicate_rule_id");
            }
            let mut methods = Vec::new();
            for method in item["methods"].as_array().ok_or("invalid_rule")? {
                let method = method.as_str().ok_or("invalid_rule")?;
                let method = Method::from_bytes(method.as_bytes()).map_err(|_| "invalid_rule")?;
                if methods.contains(&method) {
                    return Err("duplicate_rule_method");
                }
                methods.push(method);
            }
            let deny = match item["action"].as_str() {
                Some("deny") => true,
                Some("log") => false,
                _ => return Err("invalid_rule_action"),
            };
            waf.push(Rule {
                id: id.to_owned(),
                route,
                methods,
                deny,
            });
        }
        waf.sort_unstable_by(|left, right| left.id.cmp(&right.id));

        let rates = config["rates"].as_array().ok_or("invalid_rate")?;
        let mut limits = Limits {
            global: None,
            ip: None,
            route: None,
            pair: None,
        };
        for item in rates {
            let keys = item["keys"].as_array().ok_or("invalid_rate_keys")?;
            let rate = Rate {
                per_second: rate_value(&item["per_second"])? as u128,
                burst: rate_value(&item["burst"])? as u128,
            };
            let unique = match keys.as_slice() {
                [global] if global == "global" => {
                    set_once(&mut limits.global, Buckets::new(rate, 1))
                }
                [ip] if ip == "ip" => set_once(&mut limits.ip, Buckets::new(rate, IP_BUCKET_LIMIT)),
                [route] if route == "route" => {
                    set_once(&mut limits.route, Buckets::new(rate, ROUTE_BUCKET_LIMIT))
                }
                [first, second]
                    if (first == "ip" && second == "route")
                        || (first == "route" && second == "ip") =>
                {
                    set_once(&mut limits.pair, Buckets::new(rate, IP_BUCKET_LIMIT))
                }
                _ => return Err("invalid_rate_keys"),
            };
            if !unique {
                return Err("duplicate_rate_keys");
            }
        }
        Ok(Self {
            routes,
            waf,
            rates: (!rates.is_empty()).then(|| Mutex::new(limits)),
        })
    }

    pub fn check(
        &self,
        peer: IpAddr,
        method: &Method,
        path: &str,
        config: &Value,
        observe: &Observe,
    ) -> Result<(), StatusCode> {
        if self.waf.is_empty() && self.rates.is_none() {
            return Ok(());
        }
        let route = self.route_index(path, config)?;
        let mut log = false;
        let mut deny = false;
        for rule in &self.waf {
            if rule.route == route && rule.methods.contains(method) {
                deny |= rule.deny;
                log |= !rule.deny;
            }
        }
        if log {
            observe.event("waf_rule_matched", 0);
        }
        if deny {
            return Err(StatusCode::FORBIDDEN);
        }
        if let Some(rates) = &self.rates {
            rates
                .lock()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
                .check(peer_group(peer), route, Instant::now())?;
        }
        Ok(())
    }

    fn route_index(&self, path: &str, config: &Value) -> Result<usize, StatusCode> {
        // ASGI の path と同じくパーセント表現を一度だけ復号する。転送先 URI は別途 raw のまま保つ。
        let decoded;
        let path = if path.as_bytes().contains(&b'%') {
            decoded = decode_path(path).ok_or(StatusCode::BAD_REQUEST)?;
            &decoded
        } else {
            path
        };
        Ok(policy::route(path, config)
            .and_then(|route| self.routes.get(route["id"].as_str()?))
            .copied()
            .unwrap_or(UNCLASSIFIED))
    }
}

fn decode_path(path: &str) -> Option<String> {
    let mut decoded = Vec::with_capacity(path.len());
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)?;
            let low = char::from(bytes.next()?).to_digit(16)?;
            decoded.push((16 * high + low) as u8);
        } else {
            decoded.push(byte);
        }
    }
    String::from_utf8(decoded).ok()
}

fn rate_value(value: &Value) -> Result<u64, &'static str> {
    value
        .as_u64()
        .filter(|value| (1..=1_048_576).contains(value))
        .ok_or("invalid_rate")
}

fn set_once<T>(slot: &mut Option<T>, value: T) -> bool {
    slot.replace(value).is_none()
}

fn peer_group(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from(ip.to_bits() & (u128::MAX << 64))),
        ip => ip,
    }
}

impl Limits {
    fn check(&mut self, peer: IpAddr, route: usize, now: Instant) -> Result<(), StatusCode> {
        // すべての枠が許可した時だけ消費する。枯渇した IP が全体の枠を使い切れないようにする。
        let global = prepare_optional(&mut self.global, (), now)?;
        let ip = prepare_optional(&mut self.ip, peer, now)?;
        let group = prepare_optional(&mut self.route, route, now)?;
        let pair = prepare_optional(&mut self.pair, (peer, route), now)?;
        for bucket in [global, ip, group, pair].into_iter().flatten() {
            bucket.tokens -= TOKEN;
        }
        Ok(())
    }
}

struct Bucket {
    tokens: u128,
    updated_at: Instant,
}

impl Bucket {
    fn new(rate: Rate, now: Instant) -> Self {
        Self {
            tokens: rate.burst * TOKEN,
            updated_at: now,
        }
    }

    fn available(&self, rate: Rate, now: Instant) -> u128 {
        let elapsed = now.saturating_duration_since(self.updated_at).as_nanos();
        (self.tokens + elapsed * rate.per_second).min(rate.burst * TOKEN)
    }
}

struct Buckets<K> {
    entries: HashMap<K, Bucket>,
    capacity: usize,
    rate: Rate,
    overflow: Option<Bucket>,
    next_prune: Option<Instant>,
}

impl<K: Copy + Eq + Hash> Buckets<K> {
    fn new(rate: Rate, capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
            rate,
            overflow: None,
            next_prune: None,
        }
    }

    fn prepare(&mut self, key: K, now: Instant) -> Result<&mut Bucket, StatusCode> {
        if self.capacity == IP_BUCKET_LIMIT && self.next_prune.is_none_or(|next| now >= next) {
            self.entries.retain(|_, bucket| {
                now.saturating_duration_since(bucket.updated_at) < IDLE_TTL
                    || bucket.available(self.rate, now) < self.rate.burst * TOKEN
            });
            self.next_prune = Some(now + PRUNE_INTERVAL);
        }
        let rate = self.rate;
        let space = self.entries.len() < self.capacity;
        let (bucket, rate) = match self.entries.entry(key) {
            std::collections::hash_map::Entry::Occupied(entry) => (entry.into_mut(), rate),
            std::collections::hash_map::Entry::Vacant(entry) if space => {
                (entry.insert(Bucket::new(rate, now)), rate)
            }
            std::collections::hash_map::Entry::Vacant(_) => {
                let strict = Rate {
                    per_second: rate.per_second.min(STRICT.per_second),
                    burst: rate.burst.min(STRICT.burst),
                };
                (
                    self.overflow
                        .get_or_insert_with(|| Bucket::new(strict, now)),
                    strict,
                )
            }
        };
        bucket.tokens = bucket.available(rate, now);
        bucket.updated_at = now;
        if bucket.tokens < TOKEN {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        Ok(bucket)
    }
}

fn prepare_optional<K: Copy + Eq + Hash>(
    buckets: &mut Option<Buckets<K>>,
    key: K,
    now: Instant,
) -> Result<Option<&mut Bucket>, StatusCode> {
    buckets
        .as_mut()
        .map(|buckets| buckets.prepare(key, now))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config(rates: Value, rules: Value) -> Value {
        json!({"routes": [
            {"id": "events", "prefix": "/events"},
            {"id": "child", "prefix": "/events/child"}
        ], "rates": rates, "rules": rules})
    }

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn matches_route_and_method_with_asgi_path_and_prefers_deny() {
        let config = config(
            json!([]),
            json!([
                {"id": "log", "route": "events", "methods": ["POST"], "action": "log"},
                {"id": "deny", "route": "events", "methods": ["POST"], "action": "deny"},
                {"id": "child-log", "route": "child", "methods": ["POST"], "action": "log"}
            ]),
        );
        let rules = Rules::new(&config).unwrap();
        let observe = Observe::new();
        let check = |method, path| rules.check(ip("127.0.0.1"), method, path, &config, &observe);
        for path in ["/events", "/events/value", "/%65vents"] {
            assert_eq!(check(&Method::POST, path), Err(StatusCode::FORBIDDEN));
        }
        for path in ["/events2", "/events/child", "/events/%63hild"] {
            assert_eq!(check(&Method::POST, path), Ok(()));
        }
        assert_eq!(check(&Method::GET, "/events"), Ok(()));
    }

    #[test]
    fn rejects_unknown_routes_and_duplicate_or_invalid_keys() {
        let cfg = config(
            json!([]),
            json!([
                {"id": "deny", "route": "missing", "methods": ["POST"], "action": "deny"}
            ]),
        );
        assert_eq!(Rules::new(&cfg).err(), Some("unknown_rule_route"));
        let cfg = config(
            json!([
                {"keys": ["ip", "route"], "per_second": 1, "burst": 1},
                {"keys": ["route", "ip"], "per_second": 1, "burst": 1}
            ]),
            json!([]),
        );
        assert_eq!(Rules::new(&cfg).err(), Some("duplicate_rate_keys"));
        for keys in [json!(["global", "ip"]), json!(["ip", "ip"])] {
            let cfg = config(
                json!([{ "keys": keys, "per_second": 1, "burst": 1 }]),
                json!([]),
            );
            assert_eq!(Rules::new(&cfg).err(), Some("invalid_rate_keys"));
        }
    }

    #[test]
    fn independent_scopes_refill_without_consuming_unrelated_buckets_on_denial() {
        let cfg = config(
            json!([
                {"keys": ["global"], "per_second": 1, "burst": 3},
                {"keys": ["ip"], "per_second": 1, "burst": 2},
                {"keys": ["route"], "per_second": 1, "burst": 2},
                {"keys": ["ip", "route"], "per_second": 1, "burst": 1}
            ]),
            json!([]),
        );
        let mut limits = Rules::new(&cfg)
            .unwrap()
            .rates
            .unwrap()
            .into_inner()
            .unwrap();
        let start = Instant::now();
        let first = ip("127.0.0.1");
        let second = ip("127.0.0.2");
        let third = ip("127.0.0.3");
        let limited = Err(StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(limits.check(first, 1, start), Ok(()));
        assert_eq!(limits.check(first, 1, start), limited);
        assert_eq!(limits.check(first, 2, start), Ok(()));
        assert_eq!(limits.check(first, 3, start), limited);
        assert_eq!(limits.check(second, 1, start), Ok(()));
        assert_eq!(limits.check(third, 2, start), limited);
        assert_eq!(
            limits.check(first, 1, start + Duration::from_millis(999)),
            limited
        );
        assert_eq!(
            limits.check(first, 1, start + Duration::from_secs(1)),
            Ok(())
        );
    }

    #[test]
    fn full_ip_table_uses_one_capped_bucket_and_reclaims_idle_keys() {
        let rate = Rate {
            per_second: 1,
            burst: 1,
        };
        let mut buckets = Buckets::new(rate, IP_BUCKET_LIMIT);
        let start = Instant::now();
        for key in 0..IP_BUCKET_LIMIT {
            buckets.prepare(key, start).unwrap().tokens -= TOKEN;
        }
        let overflow = IP_BUCKET_LIMIT;
        buckets.prepare(overflow, start).unwrap().tokens -= TOKEN;
        assert_eq!(
            buckets.prepare(overflow + 1, start).err(),
            Some(StatusCode::TOO_MANY_REQUESTS)
        );
        assert_eq!(buckets.entries.len(), IP_BUCKET_LIMIT);
        assert_eq!(
            buckets.prepare(0, start).err(),
            Some(StatusCode::TOO_MANY_REQUESTS)
        );
        let later = start + IDLE_TTL;
        assert!(buckets.prepare(overflow + 1, later).is_ok());
        assert_eq!(buckets.entries.len(), 1);
    }

    #[test]
    fn aggregates_ipv6_prefixes_and_mapped_ipv4() {
        assert_eq!(peer_group(ip("2001:db8::1")), peer_group(ip("2001:db8::2")));
        assert_ne!(
            peer_group(ip("2001:db8::1")),
            peer_group(ip("2001:db8:0:1::"))
        );
        assert_eq!(peer_group(ip("::ffff:127.0.0.1")), ip("127.0.0.1"));
    }
}
