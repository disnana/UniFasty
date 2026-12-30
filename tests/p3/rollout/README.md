# P3 世代交代の再現

Linux x86_64、CPython 3.12、OpenSSL 3、非特権 UID を使う。リポジトリのルートで、試験用 Python に `poc/requirements-linux.lock` を導入しておく。ローカルの非公開一時領域に合成鍵・SQLite・独立した二つの venv を作る。実データや運用中の鍵を渡さない。

`UF_WHEELS` は上記 lock 全件と idna 3.21 の対象環境用 wheel が各一つ入ったディレクトリ、`PIP_WHEEL` は pip 24.0 の wheel ファイルへの絶対パス。インストール時には外部インデックスを使わない。fixture は試験用のハッシュと承認を生成するため、配布元の審査や実際の OSV 承認を代行しない。

```bash
export PYTHONPATH="$PWD/python" PYTHONDONTWRITEBYTECODE=1
cargo build --release --locked --manifest-path gateway/Cargo.toml
gw="${CARGO_TARGET_DIR:-$PWD/gateway/target}/release/unifasty-gateway"
python -u tests/p3/rollout/run.py "$gw" code
python -u tests/p3/rollout/run.py "$gw" dependency --faults
python -u tests/p3/rollout/run.py "$gw" code --full
python -u tests/p3/rollout/run.py "$gw" dependency --full
```

- 短縮試験は重みを直接変更する。時間・件数の合格根拠には使わない。
- 障害試験は CLI に実パイプを接続し、EOF、短期の代替許可の消滅、ACK 後の制御停止、入口の強制停止と再起動、同じ版の再照合、失効を試す。単一入口停止中の可用性は試験対象外。
- 通常の全時間試験は 24 件同時で HTTP 応答番号と世代を照合し、失敗時に試験を中断する。5 分の旧版基準、各 5 分以上の 3 段階、15 分以上の観察を経る。同じ WebSocket を保持し、SQLite の記録を A→B→A で照合する。アプリコードだけを変える場合と、anyio の推移依存 idna だけを変える場合を独立に実行する。

## 制御 CLI

試験コードの build と exercise が配置例。所有者専用 0700 の ROOT に a、b の両ディレクトリと policy.json を置く。各世代の release に署名済み宣言、成果物、venv を置き、起動 ID 別のソケットは release の外に置く。公開鍵は運用側が固定する。ROOT 内のポリシーは管理者が原子的に交換し、revoked に失効 release ID、revisions に観測済み DB 版、budgets に二世代合計上限を接続名別に記録する。別名で同じ DB に接続する場合の総量は事前に配分する。

```bash
python -m unifasty plan --root "$ROOT" --public-key "$PUB"
python -m unifasty inspect --root "$ROOT"
python -m unifasty deploy --root "$ROOT" --public-key "$PUB" --generation b --expect-revision 0 < "$MEASUREMENTS_FIFO"
python -m unifasty recover --root "$ROOT" --public-key "$PUB"
python -m unifasty rollback --root "$ROOT" --public-key "$PUB" --generation a --expect-revision 3
```

版は初回に三段階すべて成功した場合の例。実際は inspect で照合する。plan を候補の起動前にも実行し、配信時には両世代が起動済みであること。deploy の FIFO は [測定形式](../../../python/unifasty/measurements.py) に従い同一ホストの測定側が開き続ける。判定を再開できない場合は現在の経路と台帳の照合を優先する。rollback は DB を復元しない。退役不明時はワーカー・環境を維持する。

deploy が昇格・自動復帰を決定したとき、標準出力の phase は 0 から順に 5%、25%、100%、観察を示す。gate に判定理由と最大 2 個の完了窓の集計を返す。欠測は件数 0、上限超過による破棄は null。測定値の不足を成功に数えない。制御上の不一致等で判定前に停止した場合は、測定に基づく判定結果を使わない。
