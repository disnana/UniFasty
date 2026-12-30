# P1 の初回 U/N/R 計測

非特権ユーザーの隔離 Linux で実行する。P0 の固定 Python 環境、ビルド済みの UniFasty gateway、nginx の実行可能ファイルを使用する。

```sh
python bench/p1/run.py --gateway /absolute/path/to/unifasty-gateway \
  --nginx /absolute/path/to/nginx > p1-measurement.json
```

各構成で同じ FastAPI アプリを単一 Uvicorn worker で起動する。U は TCP 直結、N は nginx から UDS 転送、R は UniFasty gateway から UDS 転送。N は送受信のプロキシバッファリングと上流再送を無効にする。R は通常の P1 上限と必須 HTTP 構文保護を使う。待受は構成ごとに新規取得した IPv4 ループバックポートに限定する。nginx の PID、作業ディレクトリ、UDS は試行専用の一時ディレクトリに置く。

HTTP/1.1 平文の別接続で GET を送り、HTTP 200 と固定 1 KiB JSON の完全一致を成功とする。既定値は同時クライアント 8、予熱 300 件、計測 3,000 件。完了までの p50/p95/p99 を成功分と全試行分で出し、失敗理由別件数も記録する。要求失敗、予熱失敗、資源取得失敗、プロセスの予期しない終了があれば、結果を書き出した上で終了コード 1 を返す。

CPU は Linux の `/proc/<pid>/stat` の計測窓での差分を使う。RSS は `/proc/<pid>/status` を計測の前後と約 100 ms 間隔で採り、構成内のサーバープロセスの同一サンプルでの合計最大値とプロセス別最大値を記録する。RSS の合計は共有ページを含む。負荷生成プロセスの CPU と RSS も併記する。

この固定順・単回の閉ループ試行は P1 の初回参考値。p99 の既定サンプル数は性能計画の 1 万件に届かない。別ホストの開ループ負荷、CPU・メモリの同一強制上限、TLS、複数回試行、長時間接続は [P4 の評価計画](../../docs/design/benchmark.md) の対象。
