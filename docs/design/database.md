# DB 接続と障害時の責務

## 初期の境界

**PostgreSQL、SQLite、ScyllaDB はすべて初期版の標準対応とし、3 系統の合格を公開条件にする。** 標準配布物に設定型・アダプター・診断を含める。選択した DB だけ初期化し、未指定の DB への接続、サーバー起動、データファイル作成は行わない。同じアプリで複数の名前付き接続を使える。

```mermaid
flowchart LR
  A[FastAPI] --> O[既存 ORM / PG driver]
  O --> P[UniFasty 管理の PgBouncer]
  P --> PG[(PostgreSQL)]
  A --> Q[SQLite 接続アダプター]
  Q --> F[(ローカル DB ファイル)]
  A --> S[Scylla セッションアダプター]
  S --> C[scylla-driver]
  C --> N[(各ノードと shard)]
  M[OTP] -.->|起動と監視| P
  M -.->|予算と状態| Q
  M -.->|予算と状態| S
```

PostgreSQL では UniFasty 管理下の中継が実際に通信経路に入る。SQLite と ScyllaDB では Python 内の接続生成・貸出・返却に介在する。共通契約は接続名、種別、設定版、状態、負荷、退役可否。SQL や CQL の実行 API を統一しない。各 worker のアダプターは状態を集約して probe で返し、クエリごとの制御 RPC は発生させない。アプリが独自に作った接続は観測対象外と表示する。

## PostgreSQL の標準中継

1. pg 設定を選ぶと、OTP が固定 unit で専用 UID の PgBouncer を worker より先に起動し、検証済み設定と秘密参照を渡す。アプリ世代から独立した寿命を持たせる。版・配布元を固定し依存監視対象にする。バイナリ欠落は事前エラー。直接接続は明示した場合だけ許可する。
2. アプリには既存の環境変数名でローカル中継の DSN を提供する。標準は権限を絞った UDS。必要なら専用 loopback と認証を併用。バックエンド TLS は verify-full と信頼 CA、DB ロール別認証を使用。管理コンソールをアプリに許可しない。中継必須時は worker から実 DB への直接通信を制限する。
3. 既定は session pooling。データ経路の低頻度 probe と管理用 SHOW POOLS / SHOW STATS で待機・接続数・エラーを分ける。ソケットが開くだけでは ready にしない。接続予算不足は公開拒否。中継停止なら当該経路を縮退し、制限付きで再起動。直結へ自動退避しない。
4. 計画変更は新しい接続名または別の中継 unit で検証し、新 worker に新 DSN を渡す。旧クライアントとサーバー接続の双方が解放されるまで旧中継を残す。RELOAD だけで全接続が切り替わったと判断しない。単一中継の異常終了では進行中の処理が失われ得る。[PgBouncer 設定](https://www.pgbouncer.org/config.html)・[管理コマンド](https://www.pgbouncer.org/usage.html)

|構成|用途|確認事項|
|---|---|---|
|SQLAlchemy + psycopg/asyncpg 直結|明示した互換・比較用|同期・非同期、接続取得期限、TLS ホスト検証、キャンセル時の返却、接続失効|
|管理下の PgBouncer session|接続中継と上限の集中管理|セッション継続、二重プール待ち、クライアントと DB 側の別予算|
|PgBouncer transaction|短い transaction で共有率を上げる任意構成|SET、LISTEN、一時表、セッションロック、prepared statement の成立条件を個別に確認|
|他 DB・独自ドライバー|既存設定の透過利用|自動選択や復旧能力は未認定。専用の互換試験後に追加|

[PgBouncer 機能表](https://www.pgbouncer.org/features.html) では protocol-level prepared plans と SQL PREPARE で扱いが異なる。前者も設定と版に依存する。ドライバーのキャッシュを含め実測し、非互換なら session または直結に戻す。

## SQLite の標準接続管理

- 標準の [sqlite3](https://docs.python.org/3/library/sqlite3.html) 接続 factory と SQLAlchemy の接続生成フックを提供する。既定は既存ファイルを mode=rw で開く。リリース領域の外の許可されたローカル永続パスを要求し、新旧世代が同じファイルを指すことを確認。意図しない空 DB 作成を避ける。複数 worker で共有する :memory: は不許可。
- 同期処理は有限の実行枠へ移し、接続を生成したスレッド内で使用・終了する。要求間の transaction 共有は禁止。busy timeout を残り期限内に設定し、書込み待ちと SQLITE_BUSY を計測。複数プロセス間の排他は SQLite が担当し、worker 内の制限だけで全体を直列化できるとはしない。
- [同時書込みは一つ](https://www.sqlite.org/whentouse.html)。[WAL](https://www.sqlite.org/wal.html) は明示選択で同一ホストに限定し、既存の journal_mode を自動変更しない。空き領域、WAL 増加、長い reader、ロック待ちを監視し、競合増加時は書込み受付を抑制。切替前に旧版の長い書込みを確認する。
- 読取専用化、ロック継続、ディスク不足は対象機能の縮退と通知。別ファイルへの自動切替や起動時の復元は禁止。バックアップ連携には [Online Backup API](https://www.sqlite.org/backup.html) を候補とし、稼働ファイルの単純コピーに依存しない。複数ホストを使う Rust 更新で別々の SQLite ファイルに書き込ませない。

## ScyllaDB の標準セッション管理

- [scylla-driver](https://python-driver.docs.scylladb.com/stable/scylla-specific.html) のネイティブな Cluster / Session を返す。worker 起動後に接続設定ごとに生成し、要求単位で作らず共有し、退役後に shutdown。[プロセス間共有を避ける](https://python-driver.docs.scylladb.com/stable/faq.html)。既存の同名 Python 名前空間を提供するドライバーとの混在を環境構築時に検査する。
- 複数の [contact points](https://python-driver.docs.scylladb.com/stable/api/cassandra/cluster.html) は初期探索用。local DC と token-aware policy を明示し、各ノードへの到達性、TLS 証明書検証、認証を確認する。shard-aware 接続と prepared statement の経路選択を維持するため、単一 TCP プロキシに集約しない。プロセス・世代ごとのノード数、shard 別接続、制御接続と再接続時の最大値を実測して FD 予算に入れる。
- 非同期実行の完了通知をイベントループに安全に戻し、未完了件数を制限する。アプリ側 timeout 後も DB 処理の取消しを仮定しない。ノード別接続数、使用可能なローカルノード数、timeout、unavailable、再接続、要求待ちを集約する。ノード離脱時の選択はドライバーが行う。単一ノードの応答で全 keyspace の可用性を断定しない。
- [整合性レベル](https://docs.scylladb.com/manual/stable/cql/consistency.html) と LWT の serial consistency をアプリの指定から下げない。通常書込み、counter、LWT の結果不明を区別。管理プロファイルは自動再試行・投機実行を既定で抑止し、明示した冪等操作だけ別途検証する。DDL 後の schema agreement と新旧の prepared statement を確認してから昇格。CQL batch を SQL transaction として扱わない。

## 容量とライフサイクル

プロセス・イベントループの起動後にプール生成、lifespan 終了で close/dispose。別ループ・別世代の connection を共有しない。PostgreSQL の直接接続時は DB ごとに次を満たす。

```text
Σ(全ホスト・全常駐世代・各プールの worker 数 × (pool_size + max_overflow))
+ バッチ + 監視 + 移行用 + 管理予約 ≤ DB 接続上限
```

例として DB 上限 100、非アプリ予約 20、A/B が各 4 worker なら一つのプールの上限は各 10。A を 10 で運用中に B を 15 にすると合計 120 となり開始不可。無制限または未申告なら自動配備を止める。外部プーラー利用時はクライアント上限と DB ごと・ユーザーごとのサーバープール合計を別々に検査する。

アプリが申告する取得期限、statement 期限、要求残時間の関係を検査し、返却と rollback の余裕を取る。入口の timeout だけでは DB 処理は停止しない。待ち時間、使用中数、接続失敗、transaction 時間をプールのフックから任意収集。秘密、SQL 本文、値は収集しない。未連携なら unknown とする。

## PostgreSQL の切替と結果不明

1. 接続失敗率・取得待ち・専用の低頻度 probe を照合する。全 worker の同時異常なら共有障害として新規 DB 依存経路を抑制。無関係な経路は継続し、再起動連鎖を避ける。
2. 外部 HA 管理者が旧 primary の書込停止、昇格完了、複製条件を確認する。新接続先の証明書、DB 名、権限、役割を確認。[libpq の target_session_attrs=read-write](https://www.postgresql.org/docs/current/libpq-connect.html) は対応クライアントの新規接続選択に限る。二重 primary 防止には使えない。
3. 対応ドライバーでは新規接続を新宛先に向け、旧 idle を破棄。既存アプリへの汎用手順は新 DSN 参照を持つ世代を起動する。貸出中は旧宛先で終了を待つ。旧接続が切れた transaction は失敗または結果不明としてアプリへ返す。
4. COMMIT の応答消失では反映済みの可能性がある。透過再送禁止。業務側の冪等キー、結果台帳、照会で確定する。新規接続の再試行のみ期限とジッターを付ける。[SQLAlchemy の pre-ping](https://docs.sqlalchemy.org/en/20/core/pooling.html) でも途中切断は救えない。

## スキーマ変更

列追加など旧版が読める拡張 → 両版で読み書き可能なコード → 検証付き backfill → 読取切替 → 旧世代・復帰期間・非同期消費者の終了確認 → 削除を別配備にする。各段階で A が B の書込みを読めることも試す。非互換な変更は保守手順へ回し、アプリの rollback から DB の復元や逆 migration を起動しない。

## P3 実装の範囲

Python の DB registry は選択した接続のライフサイクルと予算を扱い、PostgreSQL の PgBouncer、SQLite、ScyllaDB を個別に実装する。更新 plan は新旧の宣言、現行 DB revision と二世代の予算を照合する。[ADR-008](../adr/008-p3-local-rollout.md) の構成は上図の OTP から DB への統合を完了したことを意味しない。各 DB の実環境での受入条件は [実装計画](implementation-plan.md) に残る。
