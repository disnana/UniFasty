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

## 複数ワーカーの隔離試験

専用の非特権 Linux ユーザーで systemd のユーザーセッションを起動した環境を使います。上記のビルド後、次のコマンドで一時的な 2 つの worker を起動し、異常終了と復旧を試験できます。対象の一時 unit に SIGKILL を送るため、稼働中の環境では実行しないでください。

```bash
python tests/p2/run.py "${CARGO_TARGET_DIR:-$PWD/gateway/target}/release/unifasty-gateway"
```

制御は `bash control/scripts/manage ROOT COUNT unifasty-PREFIX` から起動します。専用ディレクトリの所有者と権限を確認して排他ロックを取得するため、直接 mix で管理スクリプトを起動しないでください。現段階の運用対象は試験用セッションのみです。

[設計](docs/design/architecture.md)・[受入条件](docs/design/implementation-plan.md)・[P0 の結果](docs/validation/p0.md)・[P1 と P2 の結果](docs/validation/p1-p2.md)・[P3 の結果](docs/validation/p3.md)

## P3 の開発状況

単一ホストの A/B 経路、更新台帳、3 種の DB アダプター、依存監査の CI 向け部品を追加しました。署名済みの二世代を用意し、同じホストの測定プロセスから `python -m unifasty deploy` に完了要求の測定値を渡します。利用条件は [ADR-008](docs/adr/008-p3-local-rollout.md)、試験方法は [更新試験](tests/p3/rollout/README.md) を参照してください。現段階は隔離された試験環境が対象です。
