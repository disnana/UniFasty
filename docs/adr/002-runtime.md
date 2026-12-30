# ADR-002 ASGI と IPC

状態は提案。初期設計の採用案であり、実機での受入前。

## 背景

既存アプリの意味を保ち、ワーカーを単独で退役させる。

## 決定

固定版 Uvicorn と起動別 HTTP/1.1 UDS。制御は別 UDS の版付き JSON。

## 代替案を見送る理由

fork は追従費、独自 ASGI は互換性維持費が大きい。共有メモリは回収競合と Python 側の変更を伴う。TCP は比較用に残す。

## 影響と再検討条件

HTTP 再解析が残る。実測で支配的なら Granian などと再比較。必要な終了通知が取れなければアダプター境界を見直す。

[詳細と根拠](../design/runtime.md)・[検証段階](../design/implementation-plan.md)
