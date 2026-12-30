# P0 B の UDS と権限の検証

隔離した Ubuntu 24.04 の systemd ホストで、[実装計画の P0 B](../../docs/design/implementation-plan.md) と [ADR-002](../../docs/adr/002-runtime.md) の起動方式を検証する。合成 ASGI アプリは起動の識別情報を返す。

## 実行

PID 1 の systemd、cgroup v2、ルート権限、`acl` の `setfacl` と `getfacl`、`util-linux` の `setpriv`、`/usr/bin/python3` が必要。Uvicorn 0.47.0 が入った venv を用意する。venv の実行ファイルと `setfacl` には worker の `nobody` で到達・実行できる絶対パスを使う。隔離環境の既存 UID `nobody`、`daemon`、`bin`、`sys` を各役割に割り当てる。

```bash
bash -n poc/uds/run.sh
sudo bash poc/uds/run.sh /absolute/path/to/venv/bin/python
```

`/run` に試行専用のディレクトリと固定内容の service ファイルを作り、この unit の開始と停止、systemd の設定再読込みを行う。正常終了と捕捉可能な中断時には unit を停止して試行ファイルを削除する。停止状態を照合できなければ、確認に必要なパスを stderr に出力して残す。実行環境に unit の journal が残る。

## 受入条件

1. worker は非特権 UID で、実効 capability は空、`NoNewPrivileges` は有効とする。ランチャーは起動専用のディレクトリに AF_UNIX ソケットを bind し、待受 FD を `--fd` で Uvicorn に渡す。
2. 入口役と監視役から HTTP/1.1 の probe が成功し、二者が同じ待受を確認する。probe の PID、UID、GID、ホストの boot ID、試行の起動 ID、systemd の invocation ID を期待値と照合する。第三者にはディレクトリ検索とソケット接続を拒否する。試験中だけ第三者に検索権を与え、ソケットの ACL 単体でも接続が拒否されることを確認する。
3. `SIGKILL` の終了状態を照合する。残ったパスへの接続が拒否され、unit の PID がゼロで cgroup にプロセスがいないことを確認してからそのパスを回収する。接続試行で unit が再起動しないことを確認する。
4. 同じ固定 unit を明示的に起動し、同じホストの boot ID の下で別の起動 ID、invocation ID、ソケットパスが使われることを確認する。旧パスは `ENOENT` を返す。停止と試行ファイルの削除後に最終行 `PASS P0 B` を出力する。

この試験の再起動対象は worker unit。boot ID はその間のホスト識別子として使う。OS の再起動、制御 UID からの限定 unit 操作、本番の UID 構成は別の実機検証対象とする。[Uvicorn 0.47.0 の FD 受領処理](https://github.com/Kludex/uvicorn/blob/0.47.0/uvicorn/server.py)・[systemd 255 の実行設定](https://www.freedesktop.org/software/systemd/man/255/systemd.exec.html)・[Linux の AF_UNIX パス権限](https://man7.org/linux/man-pages/man7/unix.7.html)
