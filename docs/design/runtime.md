# 実行基盤とプロセス境界

## ワーカーの所有権

一つのスロットに一つの systemd service と専用の Unix stream socket を割り当てる。管理者が事前に有限個の unit を用意する。制御用 UID は許可リスト内の start/stop と状態参照のみ。任意の transient unit やコマンド文字列を受け付けない。固定ランチャーが検証済みスロット記述から絶対パスの Python を exec する。アプリは非特権 UID。

初期案では制御側が起動 ID ごとに専用ディレクトリを作り、アプリ UID が bind 可能、入口と監視 UID が通過可能、他は通過不可とする。固定ランチャーがその中に AF_UNIX の待受を作り、Uvicorn の --fd に渡す。接続権を ACL で絞り、別の FD は継承させない。アプリが自分の socket を変更できるため、その応答を管理権限の根拠にしない。ローカル Uvicorn 0.47.0 の Server.startup では socket.fromfd に AF_UNIX と SOCK_STREAM を指定している。Linux の ACL、起動 ID、PID と unit の照合、停止後の回収は実機試験が必要。systemd の socket activation は probe が停止中の service を起こし得るため worker には使わない。

Uvicorn は単一プロセス、reload なし、ASGI3、HTTP は h11 に固定して開始。WS バックエンドも固定し、圧縮は初期無効。組み込み多重管理と外部再起動を重ねない。ワーカー unit の Restart は no、制御が復旧を所有する。入口と制御自身は systemd が再起動する。制御停止中の容量低下を通知する。[systemd の socket](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html) と [D-Bus API](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.systemd1.html) では起動ジョブの受付と完了は別であり、どちらもアプリの準備完了を意味しない。[Uvicorn 設定](https://uvicorn.dev/settings/)

OTP は one_for_one の下に台帳所有者、照合処理、入口接続、観測を分ける。対象別の監視は DynamicSupervisor 配下。台帳所有者が利用不可なら変更を停止。監視キューには最新値だけを残し、遅い購読者を切る。終了イベントと定期走査を併用し、PID 単独で識別しない。[Supervisor](https://hexdocs.pm/elixir/Supervisor.html)

|信号|判断と処置（暫定値）|
|---|---|
|起動|各ループで lifespan.startup.complete、専用 probe で release と起動 ID を確認。60 秒で失敗。lifespan 非対応は明示プロファイルで別途検証|
|readiness|入口から各 UDS へ 2 秒ごと、期限 500 ms。連続 3 成功で参加、3 失敗で除外。別枠の小さい probe 予算。接続不能・終了は即時除外|
|liveness|unit 終了またはローカルのイベントループ応答停止を制御が再確認。DB 不通や過負荷だけで再起動しない。共有障害なら最後の健全な容量を同時に落とさない|
|再起動|1、2、4 秒から最大 30 秒までジッター付き。スロットごとに 60 秒で 5 回失敗なら隔離・通知。全体同時起動数も制限し、安定後に履歴を解除|

probe は薄い外側の ASGI アダプターが予約パスで応答する。外部からの予約パスと内部ヘッダーを入口で拒否し、制御値を業務上の権限判定には使わない。アプリ固有の軽量 readiness は任意。lifespan と要求を同じループで処理し、起動時の定期ジョブの重複には別の所有権管理を要求する。[ASGI lifespan](https://asgi.readthedocs.io/en/stable/specs/lifespan.html)

## 一要求の経路

```mermaid
sequenceDiagram
  participant C as Client
  participant E as Rust
  participant U as Uvicorn
  participant A as ASGI
  C->>E: headers
  E->>E: validate, reserve, pin generation
  E->>U: rebuilt headers and bounded stream
  U->>A: scope and receive
  loop demand
    A-->>U: send
    U-->>E: body
    E-->>C: flush
  end
  E->>E: release transport slot
  A-->>U: return after background work
```

- 要求ヘッダー受理時に snapshot を固定し、対象世代内の健全な二候補から上限に対する使用率の低い方を選ぶ。HTTP と長時間接続を別枠にし、総量にも上限。プールキーは世代・スロット・起動 ID。上流 H1 は同時に一要求、パイプライン送信なし。未読本文、異常終了、接続先変更なら再利用しない。
- keep-alive の次要求は再選択。旧 snapshot からの予約と退役開始を同じ同期区間で直列化し、未送信の予約も稼働数に含める。検査途中で退役済みなら新しい規則で再評価。自動再送は行わない。
- 初期試験値は worker あたり通常 64、長時間 16、待ち 16 件かつ 50 ms。満杯は 503、制限超過は 429。ヘッダー段階で枠を取り、本文各方向の中継キューを 64 KiB までとし、書けなければ反対側の読み取りを止める。カーネル、TLS、ライブラリ内部、アプリの確保は別計上。Uvicorn の flow control と concurrency 上限は二次防御。アイドル接続と probe の分も確保する。[サーバー動作](https://uvicorn.dev/server-behavior/)
- SSE は全量を待たず圧縮・集約を無効化し、heartbeat とアイドル期限を合わせる。WS は検証した handshake のみ専用に再構築し、101 後は双方向転送。フレーム解釈、メッセージ上限、ping は固定版の Uvicorn 側。入口はバイト・接続・滞留時間を制限する。切断時は上流を閉じ、disconnect または send 失敗を想定する。応答開始後の異常はストリーム打切りとして記録する。
- ASGI scope の scheme、client、server、root_path は信頼済み入口の情報で補う。プロキシヘッダーの二重適用を避け、Uvicorn の自動解釈を切る。専用アダプターで内部メタデータを除去し、WS の ws/wss も復元する。raw_path、query bytes、重複 Set-Cookie、mount、末尾スラッシュの redirect を直結時と照合する。UDS で失われる client port は入口で取得できた場合だけ渡す。[ASGI HTTP/WS](https://asgi.readthedocs.io/en/stable/specs/www.html)・[FastAPI proxy](https://fastapi.tiangolo.com/advanced/behind-a-proxy/)

### 応答後も残る負荷

アダプターは業務用 ASGI 呼出しの開始前に worker 内の実行枠を取り、正常終了・例外・キャンセルのいずれも finally で返す。枠がなければアプリに渡す前に HTTP 503、WS は accept 前の拒否とする。入口には probe で残数を通知し、空き容量の推定に使う。probe の遅延や欠測があっても worker 自身の上限は維持する。長時間の同期処理やアプリが切り離したタスクには別途ジョブ管理が必要。

## IPC の選択

|方式|コストと障害境界|判断|
|---|---|---|
|HTTP/1.1 over UDS|両端で HTTP 処理、カーネル経由の転送あり。Python を別プロセス化|初期。本文を JSON/base64 化しない|
|loopback TCP|同じ再解釈に IP スタックとポート管理が加わる。ツールが豊富|比較対象。ホスト越しは別途相互認証が必要|
|Erlang Port|外部プロセスとのバイト列、所有者とキュー管理が必要|短い補助処理向け。ワーカー寿命を制御 VM から独立させたい|
|Rust NIF|呼出し境界は短いが変換・スケジューラ占有があり、異常で VM ごと停止し得る|公開通信・重い検査には使わない|
|共有メモリと通知 FD|大きなコピーを減らせる余地。回収、世代跨ぎ、破損時の隔離、Python 側対応が必要|コピー支配が計測されるまで保留|
|FD 移譲|接続ごとに所有権を移せる。TLS や HTTP の内部状態は移らない|待受のみ候補|

[Port](https://www.erlang.org/doc/system/ports.html)・[NIF](https://www.erlang.org/doc/apps/erts/erl_nif.html)。制御は専用 UDS、4 byte big-endian 長 + UTF-8 JSON、最大 1 MiB、期限 2 秒、同時変更 1 件。型、深さ、重複キー、版を検証し、外部文字列から atom を生成しない。再接続時は全状態を照会する。

## ASGI サーバーの選択と終了

現行 Uvicorn を公開設定と薄いアダプターで利用。fork は内部の drain 通知を増やせるが upstream 修正の追従が必要。独自サーバーは HTTP 再解釈を除ける可能性と引き換えに、Python 非同期実行、切断競合、WS、拡張の保守を負う。Granian は同じ試験を通せる代替候補。初期は ASGI の全拡張や trailers、HTTP/2 を広告しない。

全停止時は readiness を外し、外部 LB の反映を待ち、受付を止めて [世代退役](hot-upgrade.md) と同じ順に終了する。入口の稼働数ゼロに続き、アダプターが finally で減らす ASGI 呼出し数もゼロを確認。probe と lifespan は数えない。SIGTERM 後に lifespan.shutdown と unit 終了を確認する。[Uvicorn の終了処理](https://github.com/Kludex/uvicorn/blob/master/uvicorn/server.py) は既存接続の shutdown を開始するため、長時間接続の保護をシグナルだけに委ねない。

### 小規模 PoC の観察

Windows Python 3.11 系のローカル環境で FastAPI 0.136.1、Starlette 0.47.3 を直接 ASGI 呼出しした。下記の一回の観察順は body.end → task.start → task.end → app.return。[Starlette の説明](https://www.starlette.io/background/) と整合する。Uvicorn 0.47.0 は版を表示しただけで、互換セットの認定、実ソケットでの終了や強制停止の検証はしていない。

```python
import asyncio, fastapi, starlette, uvicorn
from fastapi import FastAPI, BackgroundTasks
app = FastAPI()
events = []
async def work():
    events.append("task.start")
    await asyncio.sleep(0.01)
    events.append("task.end")
@app.get("/")
async def root(background_tasks: BackgroundTasks):
    background_tasks.add_task(work)
    return {"ok": True}
async def send(message):
    if message["type"] == "http.response.body" and not message.get("more_body", False):
        events.append("body.end")
async def receive():
    await asyncio.Event().wait()
asyncio.run(app(dict(type="http", asgi={"version":"3.0"}, http_version="1.1",
    method="GET", scheme="http", path="/", query_string=b"", headers=[]), receive, send))
events.append("app.return")
print(fastapi.__version__, starlette.__version__, uvicorn.__version__, events)
```
