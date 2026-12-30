# UniFasty

FastAPI アプリの実行、監視、世代交代を管理するランタイムを開発しています。現在は隔離した Linux で検証する開発版です。公開サーバーには使用しないでください。

## ローカルでの試験

Ubuntu 24.04、CPython 3.12、Rust 1.100.1、Elixir 1.19.1、OTP 28.1.1、OpenSSL と nginx の実行ファイルを前提にします。ソースツリーのルートで、非特権ユーザーとして実行します。

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --only-binary=:all: -r poc/requirements-linux.lock
bash scripts/verify-linux.sh
```

systemd の unit を扱う [UDS と ACL の試験](poc/uds/README.md) は権限が異なるため別に実行します。計測は初期比較用です。

## 最小アプリを起動する

上の環境で次を実行します。設定モジュールは Python コードとして実行されるため、信頼済みの例だけを使ってください。

```bash
export PYTHONPATH="$PWD/python:$PWD/examples/minimal"
cargo build --locked --release --manifest-path gateway/Cargo.toml
run_dir=$(mktemp -d)
python -m unifasty check settings:config --json > "$run_dir/config.json"
python -m unifasty.worker --config "$run_dir/config.json" --uds "$run_dir/app.sock" &
worker=$!
trap 'kill -TERM "$worker" 2>/dev/null || true; wait "$worker" || true' EXIT
"${CARGO_TARGET_DIR:-gateway/target}/release/unifasty-gateway" --config "$run_dir/config.json" --uds "$run_dir/app.sock"
```

別の端末から `curl http://127.0.0.1:8443/` で確認します。例はループバックの平文 HTTP です。入口を終了したら同じシェルで `exit` すると上記の終了処理が worker に SIGTERM を送ります。

[設計](docs/design/architecture.md)・[受入条件](docs/design/implementation-plan.md)・[P0 の結果](docs/validation/p0.md)
