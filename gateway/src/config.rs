use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, Cursor, Read};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::{self, ServerConfig};
use unifasty_edge_contracts::{Contract, parse_json};

const INPUT_LIMIT: usize = 1024 * 1024;
const SLOT_LIMIT: usize = 1024;
const STREAM_MEMORY_LIMIT: usize = 128 * 1024 * 1024;

pub struct Config {
    pub value: Value,
    pub address: SocketAddr,
    pub socket: PathBuf,
    pub pool_root: Option<PathBuf>,
    pub rollout_root: Option<PathBuf>,
    pub worker_count: usize,
    pub tls: Option<TlsAcceptor>,
    pub normal: usize,
    pub long_lived: usize,
    pub queue: usize,
    pub queue_timeout: Duration,
    pub body_limit: u64,
    pub stream_buffer: usize,
}

impl Config {
    pub fn load() -> Result<Self, &'static str> {
        let mut args = std::env::args_os().skip(1);
        let mut rollout_root = None;
        let (mut pool_root, mut public_key, mut signature) = (None, None, None);
        let (mut config, mut socket, mut certificate, mut key) = (None, None, None, None);
        while let Some(flag) = args.next() {
            let destination = match flag.to_str() {
                Some("--config") => &mut config,
                Some("--uds") => &mut socket,
                Some("--pool-root") => &mut pool_root,
                Some("--rollout-root") => &mut rollout_root,
                Some("--public-key") => &mut public_key,
                Some("--signature") => &mut signature,
                Some("--cert") => &mut certificate,
                Some("--key") => &mut key,
                _ => return Err("invalid_arguments"),
            };
            if destination.is_some() {
                return Err("invalid_arguments");
            }
            *destination = Some(PathBuf::from(args.next().ok_or("invalid_arguments")?));
        }
        let source = config.ok_or("invalid_arguments")?;
        if rollout_root.is_some() {
            if pool_root.is_some() {
                return Err("ambiguous_pool");
            }
            pool_root.clone_from(&rollout_root);
        }
        let managed = pool_root.is_some();
        if managed == socket.is_some() {
            return Err("choose_socket_or_pool");
        }
        let socket = socket
            .or_else(|| pool_root.clone())
            .ok_or("invalid_arguments")?;
        if !socket.is_absolute() {
            return Err("absolute_uds_path_required");
        }

        let schema = include_str!("../../contracts/config.schema.json");
        let schema = parse_json(schema.as_bytes()).map_err(|_| "invalid_contract")?;
        let contract = Contract::compile(&schema).map_err(|_| "invalid_contract")?;
        let bytes = read_limited(&source).ok_or("config_read_failed")?;
        match (managed, public_key, signature) {
            (true, Some(key), Some(sig)) => crate::signed::verify(&bytes, &key, &sig)?,
            (false, None, None) => {}
            _ => return Err("invalid_signature_arguments"),
        }
        let value = parse_json(&bytes).map_err(|_| "invalid_config_json")?;
        if !contract.is_valid(&value) {
            return Err("config_contract_failed");
        }

        let address: SocketAddr = value["listen"]
            .as_str()
            .unwrap()
            .parse()
            .map_err(|_| "invalid_listen_address")?;
        if !address.ip().is_loopback() {
            return Err("loopback_required");
        }
        let worker_count = value["workers"].as_u64().unwrap() as usize;
        if worker_count > 16
            || (!managed
                && (worker_count != 1
                    || ["rates", "rules"]
                        .iter()
                        .any(|key| !value[key].as_array().unwrap().is_empty())))
            || !managed
                && value["databases"]
                    .as_object()
                    .is_some_and(|db| !db.is_empty())
            || value["audit"]["required"].as_bool() == Some(true)
            || value["audit"].get("fasty_safety_baseline").is_some()
        {
            return Err("unsupported_config");
        }

        let tls_enabled = value.get("tls").is_some();
        let mut capabilities = HashSet::new();
        for capability in value["required_capabilities"].as_array().unwrap() {
            let capability = capability.as_str().unwrap();
            if !capabilities.insert(capability) {
                return Err("duplicate_capability");
            }
            match capability {
                "http1" | "sse" | "websocket" => {}
                "tls" if tls_enabled => {}
                "managed_postgresql" | "managed_sqlite" | "managed_scylladb" if managed => {}
                "basic_waf" | "ip_rate_limit" | "route_rate_limit" | "systemd_workers"
                    if managed => {}
                _ => return Err("unsupported_capability"),
            }
        }
        let mut hosts = HashSet::new();
        for host in value["hosts"].as_array().unwrap() {
            let host = host.as_str().unwrap();
            if !hosts.insert(host.to_ascii_lowercase())
                || !host.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label.as_bytes()[0].is_ascii_alphanumeric()
                        && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                        && label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                })
            {
                return Err("invalid_host");
            }
        }
        let (mut ids, mut prefixes) = (HashSet::new(), HashSet::new());
        for route in value["routes"].as_array().unwrap() {
            let id = route["id"].as_str().unwrap();
            let prefix = route["prefix"].as_str().unwrap();
            if !ids.insert(id) || !prefixes.insert(prefix) || !valid_prefix(prefix) {
                return Err("invalid_route");
            }
        }

        let limits = &value["limits"];
        let normal = limits["in_flight_per_worker"].as_u64().unwrap() as usize;
        let long_lived = limits["long_lived_per_worker"].as_u64().unwrap() as usize;
        let queue = limits["queue_per_worker"].as_u64().unwrap() as usize;
        let queue_timeout = Duration::from_millis(limits["queue_timeout_ms"].as_u64().unwrap());
        let body_limit = limits["body_bytes"].as_u64().unwrap();
        let stream_buffer = limits["stream_buffer_bytes"].as_u64().unwrap() as usize;
        let total_workers = worker_count * if rollout_root.is_some() { 2 } else { 1 };
        if stream_buffer < 1024
            || total_workers * (normal + long_lived + queue) > SLOT_LIMIT
            || 2_u64 * total_workers as u64 * (normal + long_lived) as u64 * stream_buffer as u64
                > STREAM_MEMORY_LIMIT as u64
        {
            return Err("resource_budget_exceeded");
        }

        let tls = match (tls_enabled, certificate, key) {
            (false, None, None) => None,
            (true, Some(certificate), Some(key)) => Some(load_tls(&certificate, &key)?),
            _ => return Err("tls_arguments_mismatch"),
        };
        Ok(Self {
            rollout_root,
            pool_root,
            worker_count,
            value,
            address,
            socket,
            tls,
            normal,
            long_lived,
            queue,
            queue_timeout,
            body_limit,
            stream_buffer,
        })
    }
}

fn valid_prefix(prefix: &str) -> bool {
    const PUNCTUATION: &[u8] = b"/-._~!$&'()*+,;=:@";
    prefix
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || PUNCTUATION.contains(&byte))
        && !prefix.contains("//")
        && !prefix
            .split('/')
            .any(|segment| matches!(segment, "." | ".."))
        && prefix.split('/').nth(1) != Some("__unifasty")
}

fn read_limited(path: &Path) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut reader = BufReader::new(file).take(INPUT_LIMIT as u64 + 1);
    let mut buffer = Vec::new();
    reader.read_to_end(&mut buffer).ok()?;
    (buffer.len() <= INPUT_LIMIT).then_some(buffer)
}

fn load_tls(certificate: &Path, key: &Path) -> Result<TlsAcceptor, &'static str> {
    let cert = read_limited(certificate).ok_or("certificate_read_failed")?;
    let certs = rustls_pemfile::certs(&mut Cursor::new(cert))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "certificate_parse_failed")?;
    let key = read_limited(key).ok_or("key_read_failed")?;
    let key = rustls_pemfile::private_key(&mut Cursor::new(key))
        .map_err(|_| "key_parse_failed")?
        .ok_or("key_parse_failed")?;

    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| "tls_protocol_failed")?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|_| "tls_identity_failed")?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}
