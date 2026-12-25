# Changelog

[Semantic Versioning](https://semver.org/) に従います。0.x の間は、コマンドや設定が変わることがあります。

## [0.2.0] - 未公開

最初の公開版。

- `scan`: 公式配布物との照合、偽装ファイル、ランサムウェアの痕跡、DB、配布停止プラグインの検査。ClamAVとの連携
- `logs`: アクセスログから侵入の跡を探す。`scan` で見つけたファイルが開かれていたかの突き合わせ
- `summary`: 「拾えたか・汚染・侵入の跡」を1枚にまとめる
- `share.txt`: Issueに貼るための、場所や名前を含まない要約
- プラグインの入れ直し一覧と、照合できないテーマの検査票
- `export` / `gate` / `deploy`: 静的化(「○分前」のような表示は日付に置き換え)、公開前の検査、CloudflareとAWSへの公開
- `scan/`: 取り出しスクリプトと、通信を切った検査用コンテナ
- `infra/`: Cloudflare(WAF、Access、Tunnel)とAWS(S3、CloudFront)の定義
- `cms/`: 管理用WordPressの構成(WP-CLIつき)
