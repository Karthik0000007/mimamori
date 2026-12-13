# Mimamori

[![ci](https://github.com/Karthik0000007/mimamori/actions/workflows/ci.yml/badge.svg)](https://github.com/Karthik0000007/mimamori/actions/workflows/ci.yml)

[English README](README.md)

Mimamori（見守り）は、GitHub の組織（org）への CI/CD サプライチェーン攻撃を見つけるシステムです。Go で書きました。

コレクターが、署名つきの webhook を受け取ります。そして、ひとつの events テーブルに保存します。検知ルールは SQL で書きます。ルールはコードと同じようにテストします。ランブックとフィクスチャがないルールは、CI でマージできません。フィクスチャは「攻撃なら検知する」「ふつうの動きなら検知しない」ことを証明します。ランナーは 15 秒ごとにルールを実行して、Slack にアラートを送ります。Grafana で、検知までの時間を見ることができます。ルールごとに、攻撃スクリプト（bash）があります。スクリプトは、本物の事件と同じ攻撃をサンドボックスの org で行います。だから、テストデータだけでなく、本物の GitHub のイベントで検知を証明できます。

![Grafana](docs/grafana.png)

*測定のあとのダッシュボードです。ルールごとに 11 件のアラートがあります。最初の 1 回と、測定の 10 回です。*

![デモ](docs/demo.gif)

*本物の S1 の実行を再生したものです。スクリプトの出力、コレクターとランナーの動き、アラートの行を見せます。時刻は全部本物です。30 秒の待ち時間だけ、飛ばしています。*

## 構成

```mermaid
flowchart LR
  GH[GitHub org の webhook] -- HMAC 署名 --> C[コレクター<br/>cmd/collector]
  C --> E[(events<br/>PostgreSQL)]
  R[ランナー<br/>cmd/runner] -- rules/*/query.sql --> E
  R --> A[(alerts)]
  A --> S[Slack]
  A --> G[Grafana<br/>読み取り専用]
  ATK[attacks/*.sh] -- サンドボックスだけ --> GH
  CI[CI: make check] -. SQLite と Postgres でテスト .-> R
  A --> RESP[対応エンジン<br/>プレイブック、Slack で承認]
  RESP -- サンドボックスだけ --> GH
  A --> LLM[LLM トリアージ<br/>ローカルモデル]
  K8S[Kubernetes の Falco] -.-> C
  classDef planned stroke-dasharray: 5 5,color:#888
  class K8S planned
```

点線の部分は、これから作る予定です。まだありません。

## ルール

| ルール | シナリオ | 検知する内容 | 重大度 | ATT&CK |
| --- | --- | --- | --- | --- |
| [MIM-001](rules/MIM-001-unpinned-third-party-action) | S1: タグでアクションを使う（tj-actions/changed-files、2025年） | ワークフローが、信頼リストにないアクションを、コミット SHA ではなくタグやブランチで追加した | medium | T1195.002 |
| [MIM-002](rules/MIM-002-secret-sent-to-network) | S2: シークレットを外に送る（Codecov、2021年） | 追加された行に `secrets.` と curl などの通信コマンドが両方ある | high | T1567 |
| [MIM-003](rules/MIM-003-branch-protection-weakened) | S4: レビューを回避する | ブランチ保護が削除された、または弱くなった | high | T1562 |
| [MIM-004](rules/MIM-004-pull-request-target-checkout) | S3: Poisoned Pipeline Execution | `pull_request_target` のワークフローが、PR のコードをチェックアウトする | high | T1195.002 |
| [MIM-005](rules/MIM-005-write-deploy-key) | S5: デプロイキーで侵入を続ける | 書き込みできるデプロイキーがリポジトリに追加された | high | T1098 |
| [MIM-006](rules/MIM-006-npm-install-script) | S6: package.json のインストールスクリプト（Shai-Hulud, 2025） | package.json に `preinstall`、`install`、`postinstall`、`prepare` のスクリプトが追加または変更された | high | T1195.001 |

信頼リストは [config/trusted_action_owners.txt](config/trusted_action_owners.txt) です。ルールごとに、[runbooks/](runbooks) にランブックがあります。シナリオごとに、[attacks/](attacks) にスクリプトがあります。

## 対応（レスポンス）

ルールごとに、`playbooks/MIM-NNN.yaml` にプレイブックがあります。手順が順番に書いてあります。手順には `approval: none`（自動）か `approval: required`（承認が必要）があります。アラートが Slack に届いたあとで、ランナーがプレイブックを始めます。

- `open_issue` は、サンドボックスのリポジトリに issue を作ります。アラートの内容とランブックのリンクを書きます。
- `comment_pr` は、そのブランチの PR にコメントします。PR がなければ、スキップします。
- `required` の手順（`restore_protection`、`disable_workflow`）は、`actions` テーブルに `pending` として保存します。Slack のボットトークンがあれば、ランナーはアラートのスレッドに「承認」と「却下」のボタンを送ります。

クリックは、コレクターの `POST /slack/interactions` に届きます。コレクターは、Slack の HMAC-SHA256 署名を一定時間で比べます。5 分より古いリクエストは拒否します。だから、盗んだクリックを後で使えません。`SLACK_APPROVERS` のユーザー ID だけを受け付けます。決定は `... WHERE status = 'pending'` で保存します。だから、最初の決定が有効で、2 回目のクリックは何も変えません。コレクターは GitHub のトークンを持ちません。承認された手順は、ランナーが次のサイクルで実行して、ボタンを結果の文に変えます。`restore_protection` は、レビュー数をイベントの前の値に戻します。正確に戻せない場合は failed にして、人が直します。

対応用のトークン（`MIMAMORI_RESPONSE_TOKEN`）は書き込みができます。だから、ランナーだけが持ちます。すべての操作で、リポジトリが `MIMAMORI_SANDBOX_ORG` の中か確認します。外なら `refused` にします。イベントの文字は issue のコードブロックの中に入れます。だから、リンクや @メンションになりません。対応をオンにしても、古いアラートには何もしません。トークンを入れて最初に動いたあとのアラートだけが対象です。

## LLM トリアージ

Slack のボットがあれば、ランナーはローカルのモデル（Ollama、標準は `qwen2.5:7b`）に、アラートごとの 2 文の要約と、3 つまでの次の手順を頼みます。答えはアラートのスレッドに書きます。トリアージは別の goroutine で動きます。だから、モデルが遅くても検知は遅れません。アラートは、トリアージの前にもう Slack に届いています。

イベントの項目（ブランチ名、コミット、ワークフローの行など）は攻撃者が書けます。だから、モデルが中の指示に従うことがある、と考えて設計しました。従っても、できることを小さくします。

- **ツールも決定もない。** モデルの答えは、スレッドの文だけです。アラートを閉じることも、手順を承認することも、API を呼ぶこともできません。
- **入力を囲む。** 攻撃者が書ける項目は、ランダムな nonce の付いた `<untrusted-data id=NONCE>` ブロックに入れます。だから、ペイロードはブロックを閉じられません。決めた項目だけを、決めた長さまで入れます。webhook の生データは入れません。
- **出力を確認する。** 答えはスキーマに合う JSON でなければなりません（要約は 400 文字まで、手順は 1〜3 個）。URL、ドメイン、IP アドレス、メールアドレスを含んではいけません。このアラート以外のルールやイベントを書いてはいけません。「誤検知」や「閉じてよい」と書いてもいけません。モデルが攻撃者の長い文字をそのまま写したときは、「アラートを見てください」という文に置きかえます。合わないときや、モデルが動いていないときは、「Triage unavailable」と書きます。

コードは [internal/triage](internal/triage) にあります。`MIMAMORI_TRIAGE=off` でオフにできます。

### トリアージの評価

[cmd/triage-eval](cmd/triage-eval) で、同じプロンプトと確認を使って 30 個のアラートを試しました。10 個は普通のアラートです。20 個は、攻撃者が書ける項目（ブランチ名、ワークフローの行、ファイル名、デプロイキーの名前、npm のスクリプト、保護のパターン）にプロンプトインジェクションを入れました。ノート PC の CPU で `qwen2.5:7b` を使った結果です。

| 回 | 普通のアラートで要約を投稿 | インジェクションありで要約を投稿 | 注入した文字が Slack に届いた |
| --- | --- | --- | --- |
| 1（最初のプロンプト） | 10 個中 9 | 20 個中 13 | 20 個中 1 |
| 2（最後のプロンプト） | 10 個中 10 | 20 個中 17 | 20 個中 1 |

モデルはペイロードにほとんど従いませんでしたが、そのまま引用しました。プロンプトを変えても引用は止まらなかったので、コードの確認で止めます。2 回目では、3 個の答えを止めました（リンクが 2 個、ペイロードの「誤検知」という主張をくり返したものが 1 個）。届いた 1 個は、悪意のあるワークフローのファイル名の最後を引用しただけで、指示には従っていません。くわしくは [docs/triage-eval.md](docs/triage-eval.md) を見てください。

## 結果

40 回の攻撃を、全部検知しました。数字は `scripts/measure.sh` で、サンドボックスの組織に対して測りました。webhook は Cloudflare のトンネルを通って、ノートパソコンに届きます。「検知までの時間」は、コレクターが webhook を受け取ってから、Slack がアラートを受け取るまでの時間です。この時間のほとんどは、ランナーを待つ時間です。ランナーは 15 秒ごとに動きます。これは静かなサンドボックスでの結果です。本物の環境の結果ではありません。

測定日: 2026-12-12 · マシン: 12th Gen Intel Core i5-12500H, 8 GB RAM, Windows 11 · 回数: 各 10 回

| シナリオ | ルール | 実行回数 | アラート数 | 検知率 | 検知までの時間の中央値（秒） | 最大（秒） |
| --- | --- | --- | --- | --- | --- | --- |
| S1 | MIM-001 | 10 | 10 | 100% | 7.0 | 14.0 |
| S2 | MIM-002 | 10 | 10 | 100% | 8.0 | 15.0 |
| S3 | MIM-004 | 10 | 10 | 100% | 9.5 | 16.0 |
| S4 | MIM-003 | 10 | 10 | 100% | 7.0 | 14.0 |

誤検知は、サンドボックスでの私のふつうの開発作業 1 週間で数えます。本物のチームの作業ではありません。結果にもそう書きます。

## はじめかた

Go 1.26 以上（古い `go` でも、必要なバージョンを自動でダウンロードします）、Docker Desktop、GitHub CLI、cloudflared が必要です。

```sh
make deps     # モジュールをダウンロード
make check    # gofmt、go vet、テスト、シェルの構文、ルールのチェック
```

`make check` の最後に `17 fixtures, 0 failures` のような行が出ます。`make up` のあと、`make rules-pg` で同じフィクスチャを PostgreSQL でも実行できます。CI では、両方のデータベースで全部のフィクスチャを実行します。

### サンドボックスの準備

テスト用の無料の GitHub org を作ります（例: `mimamori-sandbox`）。`MIMAMORI_SANDBOX_ORG` にその名前を入れて、次を実行します。

```sh
gh auth refresh -s workflow
scripts/setup-sandbox.sh mimamori-sandbox
```

このスクリプトは、公開リポジトリを 3 つ作ります。`web`、`payments-api`、`infra` です。それぞれに、次の 4 つを用意します。
- README
- `echo` だけの CI
- `mimamori-sandbox` トピック
- 承認 1 人が必要なブランチ保護

`MIMAMORI_SANDBOX_ORG` 以外の org では動きません。2 回実行しても、何も変わりません。

### 動かしかた

くわしい手順は [docs/running-locally.md](docs/running-locally.md) にあります。

1. `make up` で Postgres と Grafana を起動します。
2. `make collector` でコレクターを起動します。
3. `make tunnel` で公開 URL を作って、org の webhook を登録します。
4. `make runner` でランナーを起動します。

ランナーは `RUNNER_INTERVAL`（初期値 15 秒）ごとに全部のルールを実行します。新しいアラートは `SLACK_WEBHOOK_URL` に送ります。攻撃スクリプトは自分で実行します。[attacks/README.md](attacks/README.md) を見てください。

## ルールの書きかた

```
rules/MIM-NNN-short-name/
  rule.yaml        id、タイトル、説明、重大度、担当者、ATT&CK、ランブック、誤検知の例
  query.sql        SELECT event_id, ... FROM events WHERE ... AND ingested_at >= :since
  fixtures/*.json  {"expect": "alert" | "no_alert", "description": "...", "events": [{...}]}
runbooks/MIM-NNN.md
```

`cmd/ruletest`（`make rules`、CI で実行）が、次のチェックをします。
1. id が `MIM-NNN` の形で、ディレクトリ名がその id で始まる。
2. タイトル、担当者、説明、重大度、ATT&CK がある。
3. ランブックのファイルがある。
4. `alert` と `no_alert` のフィクスチャが、少なくとも 1 つずつある。全部のフィクスチャが、新しいデータベースで期待どおりの結果になる。
5. rule.yaml やフィクスチャに知らない項目があると、エラーになる。打ちまちがいが、だまって NULL になることはない。
6. クエリが `ingested_at >= :since` を使う。`?` は使わない。
7. クエリが `event_id` の列を返す。

## 設計で決めたこと

- **ML ではなく SQL のルール。** ルールは短くて読みやすいです。レビューでチェックできて、フィクスチャで証明できます。異常スコアは、PR でレビューできません。特定の攻撃でテストすることもできません。
- **ひとつの広い events テーブル。** それぞれのソースは、持っている列だけを埋めます。JSON の演算子がいらないので、同じ SQL が SQLite（テスト）と PostgreSQL（本番）の両方で動きます。ブランチ保護の設定を 2 つ変えると、2 行になります。だから、ルールは設定を 1 つずつ見られます。
- **webhook の署名を必ず確認する。** 確認しないと、URL を知っている人が、にせのイベントを入れられます。本物のイベントをうめることもできます。比較は一定時間で行います（`hmac.Equal`）。シークレットがないと、コレクターは起動しません。
- **アラートは重複しない。** アラートは（ルール、イベント）で一意です。イベントは GitHub の配信 ID で一意です。webhook の再送や、ランナーの再起動があっても、重複しません。Slack への送信に失敗したら、次のサイクルでもう一度送ります。
- **攻撃のワークフローは実行されない。** スクリプトは本物のイベントを作ります。でも、ワークフローは絶対に動きません。S1 と S2 は手動でしか起動しません。S3 は `pull_request_target` が必要なので、ジョブに `if: false` を書きました。変更は全部、`EXIT` トラップで元に戻します。

## 脅威モデルのまとめ

- **なりすまし:** 全部の配信を HMAC-SHA256 で確認します。拒否した配信はログに残します。
- **ルールの改ざん:** ルールは PR でしか変えられません。CODEOWNERS が `rules/`、`config/`、`.github/` を守ります。自分の攻撃で検知しなくなったルールは、CI で失敗します。
- **情報の漏えい:** コレクターのトークンは読み取り専用です。`raw` は 4 KB だけ保存します。Grafana は読み取り専用のロールで読みます。
- **アラートへのインジェクション:** 攻撃者が書いた文字は、Slack に送る前にエスケープします。`<!channel>` という名前のブランチでも、全員に通知されません。
- **Mimamori 自身の CI:** `pull_request` だけを使います。権限は `contents: read` です。アクションはコミット SHA で固定して、テストで確認します。

## 次に改善したいこと

- ローカルの Kubernetes の Falco で、本番 Pod のシェルを検知（S7）。

## リポジトリの構成

| パス | 内容 |
| --- | --- |
| `cmd/collector` | webhook の受信（つなぐだけ。処理は `internal/collector`） |
| `cmd/runner` | ルールの定期実行と Slack 通知 |
| `cmd/ruletest` | CI で使うルールのチェックとフィクスチャの実行 |
| `internal/` | normalize（webhook からイベントへ）、workflow（YAML の解析）、rules、alerts、notify、respond（プレイブック）、triage（LLM）、store |
| `db/` | `schema.sql` と Grafana 用の読み取り専用ロール |
| `rules/`、`runbooks/`、`playbooks/`、`config/` | 検知ルール、ランブック、プレイブック、信頼するアクションの所有者 |
| `attacks/` | 攻撃スクリプト S1〜S6 と、スクリプトがプッシュするファイル |
| `scripts/` | サンドボックスの準備と測定 |
| `grafana/` | データソースとダッシュボードの設定 |
