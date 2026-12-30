#!/usr/bin/env bash
# Isolated, unprivileged validation. The systemd ACL test is a separate root-only procedure.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $(uname -s) != Linux || $EUID == 0 ]]; then
  echo "Run as a non-root user on Linux." >&2
  exit 2
fi
export PYTHONPATH="$PWD/python:$PWD/examples/minimal"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/gateway/target}"
python scripts/check_contracts.py
cargo test --locked --manifest-path edge/Cargo.toml
(cd control && mix test)
python -m unittest discover -s python/tests
python poc/http/run.py
python poc/drain/run.py
python -m unifasty check settings:config --json >/dev/null
cargo test --locked --manifest-path gateway/Cargo.toml
cargo build --release --locked --manifest-path gateway/Cargo.toml
gateway="$CARGO_TARGET_DIR/release/unifasty-gateway"
python tests/p1/run.py --gateway "$gateway"
python bench/p1/run.py --gateway "$gateway" --nginx "$(command -v nginx)"
