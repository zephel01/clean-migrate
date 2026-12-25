# Changelog

[Semantic Versioning](https://semver.org/) に従います。0.x の間は、コマンドや設定が変わることがあります。

## [0.2.0] - 未公開

最初の公開版。

- `scan`: 公式配布物との照合、偽装ファイル、ランサムウェアの痕跡、DB、配布停止プラグインの検査。ClamAVとの連携
- `logs`: アクセスログから侵入の跡を探す。`scan` で見つけたファイルが開かれていたかの突き合わせ
- `summary`: 「拾えたか・汚染・侵入の跡」を1枚にまとめる
- `carry`: 新しいWordPressへ持っていける記事と画像だけを、自動で取り出す
- `preview`: `carry`、手元のDockerのWordPress、静的化、検査、`workers.dev` への暫定公開を続けて行う
- `cms/away.php`: 自分のPCのWordPressを、Tailscaleを通して自分の別の端末から開くための部品
- `check`: `scan` から、見てもらうためのファイル作りまでを続けて行う
- `share`: 名前、連絡先、パスワードなどを伏せた結果を作る。送信はしない
- 検出したファイルの指紋(SHA-256)を `report.json` に入れる
- `dns`: DNSを切り替える前に、メールが止まる形、写し漏れ、メール用の名前のプロキシ、二重のサブドメインを知らせる
- `cert`: 今の証明書の発行元、期限、入っている名前、https必須の設定を調べる
- Accessで守るホスト名が二重のサブドメインのときは、`terraform plan` で止める
- `cms/local.yaml`: 自分のPCだけで使うWordPress
- `docs/getting-started.ja.md`: 1人向けの手順書
- `docs/commands.ja.md`: MacとWindowsの、そのまま貼れるコマンド集
- `docs/images/work-1〜5.ja.png`: 抜くところから、仮公開、DNSの切り替え、WAFまでの作業を描いた図
- `docs/dns-and-certificates.ja.md`: 自分のPCで書く場合のDNSの完成形、WAF、会社ごとの証明書の注意
- `docs/service-inventory.ja.md`: お名前.comとConoHaの契約の棚卸し表と、ドメインを移管する順番
- 仮公開(`--workers-dev`)は検索に載せない
- `share.txt`: Issueに貼るための、場所や名前を含まない要約
- プラグインの入れ直し一覧と、照合できないテーマの検査票
- `export` / `gate` / `deploy`: 静的化(「○分前」のような表示は日付に置き換え)、公開前の検査、CloudflareとAWSへの公開
- `scan/`: 取り出しスクリプトと、通信を切った検査用コンテナ
- `infra/`: Cloudflare(WAF、Access、Tunnel)とAWS(S3、CloudFront)の定義
- `cms/`: 管理用WordPressの構成(WP-CLIつき)
