# 依存関係と脆弱性管理

実行中の環境は読み取り専用。検出・候補作成・承認・配備の四つの権限を分ける。警報を受けたプロセスが自分自身に pip install する経路を作らない。

## 棚卸しと検出

1. 対象 OS、CPU、Python 実装・ABI、extras、環境マーカーごとに pyproject の直接要求と完全 lock を記録。各配布物の名前、版、配布元、ハッシュ、依存辺、導入理由を保存する。実環境の [pip inspect](https://pip.pypa.io/en/stable/cli/pip_inspect/) と照合し、欠落・余剰・不明な由来を明示する。実行用・ビルド用を分け、CI ツールによる混入を避ける。
2. Rust は Cargo.lock と実際の target/features、Elixir は mix.lock と release 内のアプリ、Python 本体・ERTS・ネイティブ共有ライブラリ・OS は配布元の台帳も採取。SBOM と release digest を対応させ、退役待ちと復帰候補も監視する。対応情報がない ecosystem は未評価として上流通知と OS ベンダー情報を併用する。
3. CI ごと、毎日、配備直前に ecosystem・正規化名・実版を [OSV querybatch](https://google.github.io/osv.dev/post-v1-querybatch/) に問い合わせる。順序、ページ、再試行を管理し ID と modified で詳細を取得・再取得。CVE、GHSA、OSV の alias をまとめ、withdrawn と判定根拠を保持する。非公開の依存名は外部送信せず組織内ミラーか承認済みデータを使う。
4. [OSV schema](https://ossf.github.io/osv-schema/) の affected、versions、ranges、introduced、fixed、last_affected を ecosystem に従って評価。fixed の欠落は修正済みを意味しない。複数の影響区間と再導入を考慮する。Git 由来や独自 backport は証跡がなければ要確認とする。

監視不能時は最終成功日時と未評価件数を通知。配備時の必須評価は 24 時間以内を初期値とし、期限超過なら保留する。既存の処理を一律停止しない。優先度は深刻度、公開経路への露出、利用機能、緩和状況で決める。例外には責任者、対象 digest、期限、理由、再審査条件が必要。

## 候補から配備まで

|段階|必要な証拠・停止条件|
|---|---|
|候補抽出|許可された index の公開版を列挙し、影響範囲外、Requires-Python、wheel の互換タグ、撤回版・プレリリースの除外を照合|
|解決|既存制約内、変更されるパッケージ数が少ない順、次に版差の小さい順で resolver を実行。推移依存の親制約まで確認。全 lock 差分を再評価。制約の自動緩和は禁止|
|構築|隔離したジョブで承認済み配布元から wheel を取得。完全固定・ハッシュ照合、ネットワークと本番秘密のない別環境で導入。sdist、VCS、不明な配布元は別の審査へ|
|機能検証|pip check、実一覧照合、再監査、import、lifespan、API 契約、認可、DB 互換、ストリーム、性能の順に実施。実データや外部への副作用を伴う試験を禁止|
|承認|テスト結果、SBOM、lock、アプリ、対象環境、期限、復帰可否を署名に結び付ける。対象バイト列が変われば再検証|
|適用|[更新状態機械](hot-upgrade.md) に新 release を渡す。同じ監視と復帰条件を利用し、依存用の別の切替処理を設けない|

導入例は python -m pip install --no-index --find-links wheelhouse --only-binary=:all: --require-hashes -r requirements.lock。[pip の安全な導入](https://pip.pypa.io/en/stable/topics/secure-installs/) に従い推移依存も固定する。ハッシュは承認後の同一性を検証する。パッケージ自体の信頼性は別途審査する。

[venv は一般に移動できない](https://docs.python.org/3/library/venv.html)。初期案は対象ホストの最終パスに新規 venv を隔離構築し、書込みを封じてから対象環境を検査する。CI とホストの差分があれば公開停止。移動可能な配布単位が必要になれば同じ絶対パスを含む不変イメージを検証する。

## 運用判断

初期は自動検出と候補レポート、人の承認後に自動切替。将来は許可パッケージ、制約内、全必須試験合格、新しい権限・配布元・ビルド手順なし、適格な復帰先ありの場合だけ事前承認ポリシーを適用する。版番号の patch 区分だけで互換性を推定しない。

修正版なし、制約衝突、評価不能、試験失敗では対象世代、直接の親、影響、阻害条件、修正候補、次の再確認時刻を管理者へ通知。機能停止、対象経路の制限、露出の縮小、上流修正待ちを記録し再走査する。旧版への復帰が重大な問題を再導入する場合は適格性を失わせ、対象経路の隔離や前進修正を選ぶ。

## P3 実装の範囲

Python の CI 向け部品は lock と pip inspect の棚卸し照合、OSV の評価、候補評価、任意の fasty-safety 評価と証跡生成を扱う。release の検証は署名、成果物 digest と有効期限内の承認済み監査証跡を照合する。これは依存の自動更新・承認や CI ジョブ全体の構築を意味しない。承認済み基準は自動更新しない。[ADR-008](../adr/008-p3-local-rollout.md)
