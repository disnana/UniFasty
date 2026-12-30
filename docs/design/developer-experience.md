# 利用者向けインターフェース案

以下は実装予定の API と CLI。現時点ではインストールも実行もできない。最小構成は既存の main.py にある app をそのまま指定する。

```sh
unifasty dev main:app
```

dev はループバック限定、単一ワーカー、配備権限なし。本番では管理者が事前に unit、信頼鍵、許可スロット、秘密参照、資源上限を用意する。Python パッケージだけでホストの権限設定を変更しない。

## 本番向けの宣言

```python
# unifasty_config.py
from unifasty import Runtime, TLS, Limits, Route, Rule, Rate, Audit

config = Runtime(
    app="main:app",
    workers=4,
    listen="0.0.0.0:8443",
    hosts=("api.example.org",),
    tls=TLS(certificate_ref="api-cert", key_ref="api-key"),
    limits=Limits(body_bytes=8 * 1024 * 1024, in_flight_per_worker=64),
    routes=(
        Route(id="events", prefix="/events", mode="sse", idle_seconds=60),
        Route(id="chat", prefix="/chat", mode="websocket"),
    ),
    rates=(Rate(keys=("ip", "route"), per_second=20, burst=40),),
    rules=(
        Rule(id="events-read", route="events", methods=("POST", "PUT"),
             action="deny"),
    ),
    audit=Audit(fasty_safety_baseline="reviewed.json", required=True),
)
```

例の規則は 2 メソッドの拒否のみ。許可メソッドや本人の権限はアプリでも確認する。経路群は配送と予算の単位で、prefix はパス境界で比較、最長一致、同順位の競合は禁止。未指定は通常 HTTP の既定枠。WS は明示経路のみ許可。既存の認証依存を維持し、ユーザー別制限を選ぶ場合だけ本人確認後の連携を追加する。

公開型は不変 dataclass、Literal、tuple と py.typed を提供。型検査に加え実行時にも値域を検査する。主要設定は Python。任意コードを実行できるため隔離された非特権ジョブで評価し、有限サイズの宣言データだけを出力する。ホストの強制ポリシーは緩和できない。秘密参照はローカルで解決し、設定出力にも秘密の値を載せない。

## 標準 DB の指定

次の databases を Runtime の同名引数に渡す。利用するものだけ指定する。

```python
from unifasty.db import PostgreSQL, SQLite, ScyllaDB

databases = (
    PostgreSQL(name="orders", upstream_ref="orders-pg", env="DATABASE_URL"),
    SQLite(name="cache", path="/var/lib/example/cache.db"),
    ScyllaDB(name="events", contact_points=("db1", "db2", "db3"),
             local_dc="dc1", keyspace="events", credentials_ref="events-cql"),
)
```

orders は既存アプリの DATABASE_URL に管理中継の接続先を渡す。SQLite は db.sqlite("cache").connect を接続 factory に、ScyllaDB は db.scylla("events").session を既存の Session 利用箇所に渡す想定。db は worker の lifespan で初期化される。既存の独自接続を自動的に置き換えない。status では接続名、管理方式、健全性、待機数、最終観測時刻を表示する。

## 操作の流れ

```sh
unifasty check unifasty_config:config --json
unifasty plan ./release.json
unifasty deploy ./release.json --expect-revision 41
unifasty status --watch
unifasty rollback --to previous --expect-revision 45
```

check は CI で構文、型、重複、経路参照、機能の組合せを検査。別の承認工程で成果物と設定を署名する。plan は署名、差分、容量、復帰先、互換性を読み取り専用で確認する。deploy は同じ検査を再実行し操作 ID を返す。status で現在の revision と進捗を参照する。例の版番号は仮値。rollback は適格な直前版を指定する新しい操作。CLI の切断は操作のキャンセルを意味しない。

- 本番の平文公開、無制限キュー、秘密の直書き用フィールド、未対応の必須機能、本文全量検査と無制限 SSE の衝突を拒否。エラーには該当フィールドと修正案を含める。
- 例として routes[1].idle_seconds が負なら設定エラー。機能を外すときは enabled=False を明示して影響を plan に表示。最低防御は外せない。安全に省略可能な追加モジュールはロードしない。
- コマンド終了値は 0 が成功または非同期受付、2 が入力、3 がポリシー拒否、4 が状態競合、5 が運用失敗。CI は status --wait と操作 ID で最終結果を確認する。

## 運用者が見るもの

|手段|内容|
|---|---|
|JSON ログ|時刻、component、release、generation、worker、revision、request_id、route_id、status、duration_ms、reason。更新には operation_id と actor|
|Prometheus 形式|要求数、所要時間 histogram、待ち時間、上流接続失敗、予約数、ASGI 残数、WS/SSE 数、拒否理由、ready 数、再起動数、監査鮮度、観測破棄数|
|OpenTelemetry|入口から ASGI へ trace context を引き継ぎ、必要時だけ DB span を追加。外部の sampling 指示を強制採用しない|
|通知|健全容量不足、繰返し再起動、退役保留、復帰失敗、防御低下、依存評価の期限切れを操作手順とともに通知|

公開リクエスト ID は入口で生成。生 URL、query、Cookie、Authorization、本文、DB 文、IP、JA4 の記録は既定で行わない。Uvicorn の標準 access log も重複・漏えい防止のため切り、アプリ側のログは別途点検する。ラベルは列挙値と有限の経路群に限定し、世代ごとの集計は退役時に整理。監視 endpoint は管理ネットワークに限定。観測先が停止しても要求は同期送信を待たない。
