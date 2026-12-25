# clean-migrate

WordPressサイトを、古いサーバーの中身を丸ごと写さずに移すための道具一式です。
本体・テーマ・プラグインは公式の配布元から入れ直し、検査した画像とDBだけを持ち込み、公開側は静的ファイルにします。

**検出がないことは、安全であることの保証ではありません。** 侵入経路の特定(フォレンジック)はしません。

## 構成

```
訪問者 ─→ Cloudflare WAF ─→ 静的サイト(Workers または S3 + CloudFront)
管理者 ─→ Cloudflare Access ─→ Tunnel ─→ WordPress(公開ポートなし)
```

## このツールがすること・しないこと

| コマンド | 読むもの | 書くもの | 通信先 |
|---|---|---|---|
| `scan` | 指定したフォルダとDBダンプ(`--clamav` を付けると手元のClamAVも読む) | `--out` のレポート、プラグインの入れ直し一覧、テーマの検査票だけ | api.wordpress.org、downloads.wordpress.org(版の番号と、プラグイン・テーマのフォルダ名だけを送る。照合と配布停止の確認に使う)。`--offline` で通信なし |
| `export` | 指定したWordPressのページ | `--out` の空フォルダ | `--origin` に指定した1か所だけ |
| `gate` | 公開予定のフォルダ | `--out` のレポートだけ | なし |
| `deploy` | 公開予定のフォルダ | `--work` に版の控え | 予行: npm(cf CLIの取得)。`--apply`: Cloudflare または AWS |

- 診断対象のPHPは実行しません。シンボリックリンクはたどりません。
- 原本を変更・削除しません。出力先が原本の中なら止まります。
- 独自に作ったプラグインやテーマのフォルダ名も、照合のために問い合わせます。名前を外に出したくない場合は `--offline` を使ってください。
- 利用状況の送信はありません。`deploy` が呼び出すCloudflareのCLIは既定で匿名の利用状況を送るため、止める設定(`DO_NOT_TRACK=1`)を付けて実行します。`scan` は接続したURLをレポートに全件記録します。
- Python標準ライブラリだけで動き、中身は `tool/cleanmig.py` の1ファイルです。

## 使い方

Python 3.10以上が必要です。Cloudflareへの公開にはNode.js、AWSへの公開にはAWS CLIも使います。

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

`scan` と `gate` の終了コード: 0=検出なし、1=HIGHかMEDIUMあり、2=検出なしだが未検査あり。

詳しい手順は [移行手順書](docs/migration-guide.ja.md) にあります。

## フォルダ

| 場所 | 内容 |
|---|---|
| `tool/` | 本体 `cleanmig.py` と自動テスト |
| `scan/` | 取り出しスクリプトと、隔離した検査用コンテナ |
| `cms/` | Accessの奥で動かす管理用WordPress |
| `infra/cloudflare/` | WAF、Access、TunnelのTerraform |
| `infra/aws/` | 非公開S3とCloudFrontのCloudFormation |
| `docs/` | 移行手順書 |

## 確認の状況

| 部分 | 状態 |
|---|---|
| 診断、静的化、公開前検査 | 擬似環境で確認 |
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
- ランサムウェアの痕跡(暗号化されたように見えるファイル、脅迫文)は、人工のファイルでだけ確認しています。
- `scan/` のコンテナは、Ubuntu 26.04とDockerで動作を確認しています。ほかの環境では未確認です。
- 正常なWordPress 7.2(日本語版)に人気プラグイン10個とテーマを加えた22,000以上のファイルで、HIGHとMEDIUMの誤検知は0件でした。
- 画像ファイルそのものを悪用する攻撃は検査しません。
- 静的化すると、検索・コメント・会員機能・カートは動きません。フォームは別の受け口が必要です。
- DBダンプはMySQL / MariaDB形式だけに対応し、全体をメモリに読みます。

## ライセンス

MIT
