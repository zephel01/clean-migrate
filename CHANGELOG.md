# Changelog

[Semantic Versioning](https://semver.org/) に従います。0.x の間は、コマンドや設定が変わることがあります。

## [0.2.0] - 未公開

最初の公開版。

- `scan`: 公式配布物との照合、偽装ファイル、ランサムウェアの痕跡、DB、配布停止プラグインの検査。ClamAVとの連携
- プラグインの入れ直し一覧と、照合できないテーマの検査票
- `export` / `gate` / `deploy`: 静的化(「○分前」のような表示は日付に置き換え)、公開前の検査、CloudflareとAWSへの公開
- `scan/`: 取り出しスクリプトと、通信を切った検査用コンテナ
- `infra/`: Cloudflare(WAF、Access、Tunnel)とAWS(S3、CloudFront)の定義
- `cms/`: 管理用WordPressの構成(WP-CLIつき)
