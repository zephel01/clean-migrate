<div align="center">

# clean-migrate

**WordPressサイトを別のサーバーへ移す前に、中身を持っていって大丈夫かを手元で確かめる道具**

[![test](https://github.com/zephel01/clean-migrate/actions/workflows/test.yml/badge.svg)](https://github.com/zephel01/clean-migrate/actions/workflows/test.yml)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-zero-22d3ee)
![Telemetry](https://img.shields.io/badge/telemetry-none-lightgrey)

日本語 | [English](README.en.md)

</div>

---

| 確かめること | 使うもの | 見るもの |
|---|---|---|
| 1. データを拾えるか | `scan/fetch.sh` | SSHで取り出し、移転元と全ファイルのハッシュを突き合わせる |
| 2. 汚染されていないか | `scan` | 本体・プラグイン・テーマを公式配布物と照合。画像置き場のPHP、DBへの埋め込み、配布停止のプラグインも見る |
| 3. 不正アクセスの跡がないか | `logs` | アクセスログを読み、2で見つけたファイルが開かれていたか、ログインの突破や見覚えのない操作がないかを見る |

> [!IMPORTANT]
> **見つからないことは、安全であることの保証ではありません。** 調べられなかったことは、必ず「未検査」として書き出します。侵入経路や情報漏えいの有無は断定しません。

## まず試す

Python 3.10以上だけで動きます。手元に取ったバックアップに対して実行してください。原本は変更せず、PHPも実行しません。

```bash
git clone https://github.com/zephel01/clean-migrate && cd clean-migrate

# 汚染を見る(--sql は省略可。省略するとDBは「未検査」になる)
python3 tool/cleanmig.py scan ./backup/public_html --sql ./backup/db.sql.gz --out ./reports/scan

# 侵入の跡を見る(アクセスログのフォルダ。.gz も可)
python3 tool/cleanmig.py logs ./backup/logs --scan ./reports/scan/report.json --out ./reports/logs

# 1枚にまとめる
python3 tool/cleanmig.py summary --scan ./reports/scan/report.json --logs ./reports/logs/report.json --out ./reports
```

感染が疑われるバックアップは、普段使いの端末ではなく、[隔離した環境](docs/migration-guide.ja.md) で調べてください。

**誤検知や動かない例を、ぜひ [Issue](https://github.com/zephel01/clean-migrate/issues) で教えてください。** 貼るのは `share.txt` だけで十分です。件数と種類だけの要約で、ファイル名・URL・IPアドレスは入りません。`report.md` には入っているので、貼らないでください。

## 続き: 汚染を持ち込まずに出し直す

**1人で、自分のPCとCloudflareだけに移すなら、[はじめての移行](docs/getting-started.ja.md) を上から順に進めてください。** DNSの切り替え、証明書をどこで作るか、メールをどうするかも扱います。

調べたあとは、本体・テーマ・プラグインを公式から入れ直し、検査した画像とDBだけを持ち込み、公開側を静的ファイルにするところまで、同じ道具でできます。ここから先は使わなくてもかまいません。

### 移行前と移行後の構成

![移行前は、訪問者・管理者・攻撃者が同じレンタルサーバーのWordPressに直接届く。移行後は、前段にCloudflareのWAFとAccessを置き、訪問者には静的サイトだけを見せ、WordPressは公開ポートのないDockerの中でTunnelを通して使う](docs/images/architecture.ja.png)

| | 移行前 | 移行後 | 使うもの |
|---|---|---|---|
| 見せる場所 | WordPressがその場でページを作る | 完成済みの静的ファイルだけ | `export` / `gate` / `deploy` |
| 入口 | サーバーに直接届く | Cloudflare WAFを通る | [`infra/cloudflare/`](infra/cloudflare) |
| 管理画面 | 誰でもログイン画面まで届く | Accessで許可した人だけが届く | [`infra/cloudflare/`](infra/cloudflare) |
| WordPressとDB | 公開サーバーの中 | 公開ポートのないDockerの中。Tunnelでつなぐ | [`cms/`](cms) |

記事を直したら、静的化と公開をやり直すと反映されます。

**侵入を完全に防げるとは考えていません。** WordPressにもプラグインにも、いずれ穴は見つかります。そこで、破られる前提で次のように組んでいます。

- **届く範囲を狭める**: 公開側に動くプログラムを置かない。管理画面は、許可した人にしか見せない
- **設定ミスで素通しにならない**: Accessの設定を誤って消しても、Tunnel側の検証で止まる。Accessで守れない名前は、作る前にエラーにする
- **作り直せるようにしておく**: 公開した版の控えを残し、WordPressは公式から入れ直す

## このツールがすること・しないこと

| コマンド | 読むもの | 書くもの | 通信先 |
|---|---|---|---|
| `scan` | 指定したフォルダとDBダンプ(`--clamav` を付けると手元のClamAVも読む) | `--out` のレポート、プラグインの入れ直し一覧、テーマの検査票だけ | api.wordpress.org、downloads.wordpress.org(版の番号と、プラグイン・テーマのフォルダ名だけを送る。照合と配布停止の確認に使う)。`--offline` で通信なし |
| `logs` | 指定したアクセスログと、`scan` の結果 | `--out` のレポートだけ | なし |
| `summary` | `scan` と `logs` の結果 | `--out` のまとめだけ | なし |
| `dns` | 指定したドメインの、外から見えるDNS(`--zone-file` を付けると、Cloudflareから書き出したファイルも) | `--out` のレポートと、今のDNSの控え | cloudflare-dns.com(調べる名前だけを送る)。`--ct` を付けるとcrt.sh(ドメイン名を送る) |
| `cert` | 指定したホストの証明書と、トップページの応答の見出し | `--out` のレポートだけ | 指定したホストだけ |
| `check` / `share` | 上の `scan` と `logs` と同じ。`share` は `report.json` だけ | `--out` の中だけ | `scan` と同じ。`share` は接続しない |
| `carry` | 指定したフォルダとDBダンプ | `--out` に、取り込み用の記事、選んだ画像、内訳 | api.wordpress.org(プラグインの配布状況の確認)。`--offline` で通信なし |
| `preview` | `carry` と同じ | `--out` と、手元のDocker(127.0.0.1だけで開くWordPress) | `carry` に加えて、Docker Hub、WordPress.org。`--apply` を付けたときだけCloudflare |
| `export` | 指定したWordPressのページ | `--out` の空フォルダ | `--origin` に指定した1か所だけ |
| `gate` | 公開予定のフォルダ | `--out` のレポートだけ | なし |
| `deploy` | 公開予定のフォルダ | `--work` に版の控え | 予行: npm(cf CLIの取得)。`--apply`: Cloudflare または AWS |

- 診断対象のPHPは実行しません。シンボリックリンクはたどりません。
- 原本を変更・削除しません。出力先が原本の中なら止まります。
- 独自に作ったプラグインやテーマのフォルダ名も、照合のために問い合わせます。名前を外に出したくない場合は `--offline` を使ってください。
- `logs` のレポートには、怪しい動きをした接続元と、管理画面を使った接続元のIPアドレスが載ります。URLの `?` 以降は載せません。
- 利用状況の送信はありません。`deploy` が呼び出すCloudflareのCLIは既定で匿名の利用状況を送るため、止める設定(`DO_NOT_TRACK=1`)を付けて実行します。`scan` は接続したURLをレポートに全件記録します。
- Python標準ライブラリだけで動き、中身は `tool/cleanmig.py` の1ファイルです。

## 急いで移すとき: 暫定の公開まで1回で

侵入されたかを調べる前に、まず安全な場所へ移したい人向けです。**怪しいかどうかを1つずつ判断する代わりに、持っていってよいものだけを機械が選びます。**

```bash
python3 tool/cleanmig.py preview ./backup/public_html --sql ./backup/db.sql.gz \
  --name my-site --out ./work/preview
```

| 持っていく | 新しく入れ直す | 置いていく |
|---|---|---|
| 記事、固定ページ、カテゴリー、メニュー、承認済みコメント、中身を確かめた画像と文書 | WordPress本体、テーマ(公式にあるものだけ) | PHP、設定ファイル、管理者、パスワード、プラグインとその設定、画像に見せかけたファイル |

- 本文の中のスクリプト、知らない外部ページの埋め込み、見えないリンク、フォームは取り除きます。スパムらしい言葉と外部リンクが両方ある記事は、消さずに下書きにします。内訳は `carry/carry.md` に全部残ります
- 手元のDockerにWordPressを作り、静的ファイルにして、公開前の検査までします。**`--apply` を付けるまで、外には出しません**
- `workers.dev` の住所は、知っていれば誰でも開けます。検索には載せない設定を付けます
- 必要なもの: Python 3.10以上、Docker、Node.js(公開するとき)。Cloudflareには、先に `npx cf@1.4.0 auth login` で入っておきます

![自分のPCで書く場合の構成。訪問者と攻撃者に見えるのは、Cloudflareの静的サイトだけ。WordPressは自分のPCのDockerの中にあり、管理はそのPCのブラウザから行う。外出先やスマホからは、Tailscaleを通して開く](docs/images/architecture-local.ja.png)

**管理は、WordPressを入れたPCのブラウザから行います**(`http://localhost:8080/wp-admin/`)。Access、Tunnel、管理用のドメインは要りません。外出先やスマホから書くときは、[Tailscale](docs/away.ja.md)で自分の端末だけに開きます。記事を直したら、`export` と `deploy` をもう一度行うと反映されます。PCが壊れると元の記事も失うので、DBと画像の控えを別の場所にも置いてください。

**本番にするとき**は、DNSの設定が要ります。仮公開(`workers.dev`)では触りません。DNSをCloudflareに移すのと、Webの行を切り替えるのを2回に分けます。手順は[1人向けの手順書の6章](docs/getting-started.ja.md)、できあがりのDNSの形とConoHaなどの違いは[DNSと証明書をどうするか](docs/dns-and-certificates.ja.md)にあります。

**向かないサイト**: ネットショップ、会員サイト、予約サイト。注文や会員のデータは移しません。独自のテーマは入らないので、標準のテーマで表示されます。

**これは侵入の検査ではありません。** 元のコピーとアクセスログは消さずに残し、落ち着いてから `check` で調べてください。WordPressを別の場所に作る人は、`carry` だけを使い、できた `wordpress.xml` を取り込み、`uploads/` を `wp-content/uploads/` に置けます。

## 使い方

Cloudflareへの公開にはNode.js、AWSへの公開にはAWS CLIも使います。

取り出しと検査は、隔離した環境で行う `scan/` の一式(取り出しスクリプトとコンテナ)を使うのが安全です。

```bash
# 1. 診断(サーバー上ではなく、手元に取ったコピーに対して)
python3 tool/cleanmig.py scan ./original/public_html --sql ./original/db.sql.gz --out ./reports/scan

# 2. 再構築したWordPressを静的ファイルにする
python3 tool/cleanmig.py export --origin http://127.0.0.1:8080 --host cms.example.com \
  --public https://www.example.com --out ./dist

# 3. 公開前の検査
python3 tool/cleanmig.py gate ./dist --own-host www.example.com --forbid cms.example.com --out ./reports/gate

# 4. 公開。--apply を付けるまでは予行
python3 tool/cleanmig.py deploy ./dist --target cloudflare --name my-site \
  --domain www.example.com --forbid cms.example.com --work ./work \
  --account-id <CloudflareのアカウントID>
```

`gate` でHIGHが残っていると `deploy` は公開しません。心当たりのある外部スクリプトは `--allow-host` で1つずつ許可します。

## ほかの人に見てもらう

検査から、見てもらうためのファイル作りまでを1回で行えます。**このコマンドは、結果をどこにも送りません。**

```bash
python3 tool/cleanmig.py check ./backup/public_html --sql ./backup/db.sql.gz --logs ./backup/logs --own-host example.com --out ./reports
```

`reports/share/` に3つできます。

| ファイル | 使い方 |
|---|---|
| `send-preview.md` | **先に目を通す。** 渡す内容が全部載っている |
| `send.json` | 相手に渡す |
| `keep-local.md` | **渡さない。** 番号と元の場所の対応表 |

サイト名、メールアドレス、電話番号、IPアドレス、管理者名、独自テーマの名前、パスワードや鍵、日本語の本文は伏せます。ファイルの場所、プラグイン名、怪しい部分の抜き書き、ほかのサイトの名前、ファイルの指紋(SHA-256)は残ります。自動の置き換えなので、**漏れがないかは人が確かめてください。** 残っていたら `--hide 言葉` を付けて作り直します。

相手が誰でも、サーバーやWordPressのパスワード、バックアップそのものは渡さないでください。公開のIssueに貼るのは、`send.json` ではなく `share.txt` です。

## 終了コード

`scan` / `logs` / `dns` / `cert` / `gate` の終了コード: 0=検出なし、1=HIGHかMEDIUMあり、2=検出なしだが未検査あり。

詳しい手順は [移行手順書](docs/migration-guide.ja.md) にあります。お名前.comとConoHaの契約の移し忘れを防ぐ表と、ドメインを移管する順番は [契約の棚卸し](docs/service-inventory.ja.md) にまとめました。

## フォルダ

| 場所 | 内容 |
|---|---|
| `tool/` | 本体 `cleanmig.py` と自動テスト |
| `scan/` | 取り出しスクリプトと、隔離した検査用コンテナ |
| `cms/` | 書く場所のWordPress。自分のPCだけで使う `local.yaml` と、Accessの奥で動かす `compose.yaml` |
| `infra/cloudflare/` | WAF、Access、TunnelのTerraform |
| `infra/aws/` | 非公開S3とCloudFrontのCloudFormation |
| `docs/` | はじめての移行、移行手順書 |

## 確認の状況

| 部分 | 状態 |
|---|---|
| 診断、静的化、公開前検査 | 擬似環境で確認 |
| アクセスログの調査 | WordPress 7.2とApacheで実際に作ったログ、擬似ログ100万行で確認。**レンタルサーバーの実物のログでは未確認** |
| 切り替え前のDNSの確認(`dns`) | 実在するドメインの読み取りと、架空の設定での判定を確認。**実際の切り替えには未使用** |
| 証明書の確認(`cert`) | 実在するサイトと、期限切れなどの試験用サイトで確認 |
| 名前や連絡先を伏せる(`share`) | 架空のデータで確認。**実際のサイトでは未確認** |
| 自分のPCだけで使うWordPress(`cms/local.yaml`) | Docker(Linux)で、旧DBの取り込みから静的化、公開前検査まで確認。MacとWindowsは未確認 |
| 隔離コンテナでの検査 | 実機(Ubuntu)で確認 |
| Cloudflareへの公開、Access、Tunnelの奥のWordPress | 実環境で確認 |
| WAFのカスタムルールとレート制限 | 実環境(Freeプラン)で確認 |
| WAFのマネージドルール(Pro以上)、AWSへの公開 | **設定の検証だけ。実環境では未確認** |

## 分かっている限界

- **このツールの強みは公式配布物との照合で、コードの見分けではありません。** 自作の無害な目印で測った結果は次のとおりです。

  | 条件 | 検出 |
  |---|---|
  | 公式と照合できるテーマ・本体・uploadsに置いた目印 | 14 / 14 |
  | 同じ目印のうちテーマ内のものを、照合できない独自テーマに置いた場合(自動判定) | 6 / 14 |
  | 独自テーマの検査票に載るか。初めて見る目印(許可リスト方式の時点) | 7 / 12 |

  この目印は、照合を強化する前の版では4 / 14でした。結果を見てから設計を変えたので、14 / 14は初見の成績ではありません。
  実際のマルウェアでの検出率は測っていません。
- **照合できないコードは、検出がなくても持ち込まないでください。** 有償・独自のプラグインやテーマは「照合できないコード」として必ず表示します。開発元の原本から入れ直してください。テーマを使い続ける場合は、検査票の全行を人が読んでください。検査票にも漏れはあります。
- アクセスログの調査には、次の限界があります。
  - ログは保存期間が短く、設定しないと残らないサーバーもあります。侵入した人が消していることもあります。
  - 送信の中身は残らないため、ログインの成功は応答の番号からの推定です。二段階認証やログイン画面を変えるプラグインがあると、外れることがあります。
  - 連打は接続元ごとに数えます。多数のIPに分けた攻撃や、盗んだパスワードでの1回のログインは、連打としては見つかりません。管理画面を使った接続元の一覧を、本人に確かめてください。
  - CDNやプロキシのIPだけが残っているログでは、接続元の判定は当てになりません(その場合はレポートに書きます)。
  - 読めるのは、ApacheとNginxで一般的な形式(common / combined、先頭にホスト名が付く形)です。
- ランサムウェアの痕跡(暗号化されたように見えるファイル、脅迫文)は、人工のファイルでだけ確認しています。
- `scan/` のコンテナは、Ubuntu 26.04とDockerで動作を確認しています。ほかの環境では未確認です。
- 正常なWordPress 7.2(日本語版)に人気プラグイン10個とテーマを加えた22,000以上のファイルで、HIGHとMEDIUMの誤検知は0件でした。
- 画像ファイルそのものを悪用する攻撃は検査しません。
- `dns` は外から見えるレコードだけを調べます。名前を知らないレコードは見つけられないので、今の管理会社の画面と見比べてください。メールの中身や転送設定は調べません。
- 静的化すると、検索・コメント・会員機能・カートは動きません。フォームは別の受け口が必要です。
- DBダンプはMySQL / MariaDB形式だけに対応し、全体をメモリに読みます。

## ライセンス

MIT
