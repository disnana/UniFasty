# P0-A HTTP/1.1 の解釈と ASGI scope

[P0-A](../../docs/design/implementation-plan.md) の比較用 PoC。隔離したループバック TCP 上で同じ合成リクエストを Hyper 直結、Uvicorn/h11 直結、Hyper から Uvicorn/h11 への転送の三経路に流す。比較側と転送側の Python リスナーを分け、ASGI の接続元と接続先ポートを復元する処理は転送側だけで有効にする。Uvicorn の proxy headers 自動処理は両側とも無効にする。

Hyper に渡す前に httparse でヘッダーを観察する。最初のヘッダーは 16 KiB・64 項目まで、本文と上流応答の収集は各 4 KiB まで。受理後の chunked 本文は Hyper で復号し、この PoC では小さい本文を収集して一つの Content-Length で上流へ送る。入力と応答のリソース上限を揃えた適合性確認用の構成。

## 実行

ローカルの Python 環境に固定した依存を用意し、リポジトリのルートで実行する。Cargo は Cargo.lock を使って Rust 側を構築する。依存のキャッシュがある環境では `--offline` を指定できる。

```powershell
python -m pip install -r poc/http/requirements.txt
python poc/http/run.py
```

## Windows の実行結果

Windows x64 ビルド 26300、CPython 3.11.9、FastAPI 0.136.1、Starlette 0.47.3、Uvicorn 0.47.0、h11 0.16.0、rustc と Cargo 1.100.1、Hyper 1.13.0、httparse 1.10.1。

|合成入力|Hyper 直結|Uvicorn 直結|転送経路で確認した条件|
|---|---:|---:|---|
|origin-form|200|200|200、scope 一致|
|パーセント符号化したパスとクエリ、反復可能な合成ヘッダー、ヘッダーの分割送信|200|200|200、raw_path・query bytes・ヘッダー値の順序を保持|
|単一 Content-Length|200|200|200、同じ長さと本文の一致|
|単一 chunked|200|200|200、上流は単一 Content-Length、本文の一致|
|Connection が指定する合成 hop-by-hop ヘッダー|200|200|200、指定したヘッダーを除去|
|許可リスト外の Host|200|200|400、応答の Connection: close、TCP EOF、ASGI 呼出し 0|
|Expect: 100-continue|200|200|417、応答の Connection: close、TCP EOF、ASGI 呼出し 0|

受理ケースでは method、HTTP 版、scheme、path、raw_path、query、root_path、エンドツーエンドのヘッダー、本文の一致を確認した。client と server はそれぞれの経路の実ソケットのアドレスとポートに照合した。記録に本文と認証情報は含めていない。

実行コマンドは `python poc/http/run.py --offline`。初回の Cargo 実行はシステム側の Cargo キャッシュへの展開時に Windows が書き込みを拒否した。必要なインデックスとキャッシュ済みの crate を書き込み可能な `poc/http/target/cargo-home` に置き、実行時だけ `CARGO_HOME` に指定した。初回コンパイルで Rust のエラー型変換が失敗し、初回 Clippy 検査は条件式の入れ子で失敗した。修正後は 7 件すべて合格し終了コード 0。以下の書式検査と静的検査も終了コード 0。

```powershell
cargo fmt --manifest-path poc/http/Cargo.toml -- --check
cargo clippy --manifest-path poc/http/Cargo.toml --offline --locked -- -D warnings
```

## 未検証

この結果の範囲は掲載した適合性入力とポリシー拒否に限る。構文や framing の不正入力全般に対する両パーサーの判断、正規化前の情報が失われるケース、TLS、Linux UDS、パスの制限規則、keep-alive での二要求目以降、ストリーミング、SSE・WS、mount を含む root_path、リダイレクト、応答の重複ヘッダーは引き続き検証が必要。転送は接続ごとに一要求を処理する比較用実装で、性能と運用上の保証は評価対象外。

入力の基準は [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html) と [RFC 9110 §10.1.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.1.1)。scope と本文は [ASGI HTTP 仕様](https://asgi.readthedocs.io/en/stable/specs/www.html) と [h11 0.16.0 API](https://h11.readthedocs.io/en/v0.16.0/api.html) に照らした。Rust の公開インターフェースは固定版のローカル crate ソースを確認した。
