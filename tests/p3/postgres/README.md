# P3 F PostgreSQL 受入

隔離した Docker Desktop Linux（amd64）上で、PostgreSQL 16.15、PgBouncer 1.25.2、CPython 3.14.11、psycopg 3.3.2、asyncpg 0.31.0 を実行した。試験コンテナは外部ネットワークと公開ポートなし。DB、TLS 鍵、認証情報は合成データで、すべてコンテナ内の tmpfs に置く。

リポジトリのルートから PowerShell で実行する。

```powershell
$pgFixtureImage = "unifasty-p3-pg-$([Guid]::NewGuid().ToString('N'))"
$pgFixtureRoot = (Get-Location).Path
docker build --pull=false -t $pgFixtureImage -f tests/p3/postgres/Dockerfile tests/p3/postgres
if ($LASTEXITCODE -ne 0) { throw "P3 PostgreSQL image build failed" }
try {
    docker run --pull=never --rm --network none `
        --tmpfs /lab:rw,nosuid,nodev,size=128m `
        --mount "type=bind,source=$pgFixtureRoot,target=/src,readonly" `
        --env PYTHONPATH=/src/python --entrypoint /opt/pg-lab/bin/python `
        $pgFixtureImage /src/tests/p3/postgres/acceptance.py
    if ($LASTEXITCODE -ne 0) { throw "P3 PostgreSQL acceptance failed" }
} finally {
    docker image rm $pgFixtureImage
}
```

|受入条件|実測|
|---|---|
|PG ドライバーとセッション|psycopg と asyncpg の一時表が transaction をまたいで保持された。asyncpg の prepared statement が成功した。誤った認証情報は拒否され、中継から PostgreSQL の TLS を `pg_stat_ssl` で確認した。|
|接続上限|ワーカーで上限に達した psycopg の追加貸出を拒否した。PgBouncer のサーバー接続 1 枠を占有すると、両ドライバーで追加クライアントが待機後に切断された。中継の待機設定は 1,000 ms、実測は psycopg 1,252 ms、asyncpg 1,263 ms。asyncpg では中継の `SHOW POOLS` で待機クライアントも確認した。|
|計画切替|両ドライバーで、新しい DSN を使い別中継から同じ PostgreSQL サーバーに新規接続した。旧セッションは中継への停止通知後も一時表から読み取れた。旧クライアントの切断後、旧中継が正常終了し、PostgreSQL 側の旧接続も消えた。|
|COMMIT の結果不明|各ドライバーで、COMMIT が DB に届いた後で中継を停止した。観測接続で書込み完了と未応答を確認してから中継を切断し、クライアントは接続断を受け取った。合計試行数と行数は各 2、再送 0。停止した中継の DSN は失敗した。|

試験の初回は不足していた `jsonschema` の追加で復旧した。認証拒否は PgBouncer が返した SASL エラーを確認した。COMMIT の確認は psycopg の `COMMIT` と asyncpg の `COMMIT;` に対応し、アプリがドライバー例外を処理した後にデータ経路 probe で状態を採取した。

asyncpg の枯渇試験を追加した初回は、中継のエラー文を期待して失敗した。ドライバーが受け取った切断例外と中継側の待機を確認するように修正し、再実行を終了コード 0 で完了した。

計画切替は同じ DB への別中継への切替。プライマリー昇格、Linux/systemd と OTP からの自動起動、実ワーカーの上流への通信制限、最終配布版の性能はこの試験の対象外。同期 psycopg の接続確立は libpq の 2 秒の最小値に従う。
