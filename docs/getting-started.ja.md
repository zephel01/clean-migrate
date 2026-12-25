# はじめての移行(自分のPCで書いて、静的サイトとして出す)

レンタルサーバーのWordPressを、1人で、自分のPCとCloudflareだけに移すための手順です。**5までは今のサイトに影響しません。いつでもやめられます。**

```
自分のPC: Docker(WordPress) ─→ 静的化 ─→ 検査 ─→ Cloudflare(見せる場所)
```

| 段 | やること | 今のサイトへの影響 |
|---|---|---|
| 1 | 拾う(ログ、ファイル、DB) | なし |
| 2 | 調べる | なし |
| 3 | 手元のDockerに組み直す | なし |
| 4 | Cloudflareのアカウントを作る | なし |
| 5 | 仮の場所に出して確かめる | なし |
| 6 | DNSを切り替える | **あり。ここが一番難しい** |
| 7 | メールをどうするか決める | あり |

向いているのは、ブログ、会社案内、お店の紹介など、見せるだけのサイトです。検索・コメント・会員機能・カートは動かなくなります。通販サイトには向きません。

**必要なもの**: Python 3.10以上、Docker(WindowsとMacはDocker Desktop)、Node.jsの最新のLTS、サイトとサーバーの契約者としての権限。Windowsでは、WSL2の中で実行してください。
**費用**: 手元のDockerは無料で動きます。Cloudflareは無料プランで始められます。ドメイン代とメール代は別です。

コマンドは、すべてこのリポジトリのフォルダで実行します。`www.example.com` は自分のサイトに置き換えてください。

## 図で見る(急ぐ人向け)

記事と画像だけを持っていく `preview` を使うときの作業です。画面は、押す場所と入れる値だけを描いた模式図です。

**MacとWindowsの両方の、そのまま貼れるコマンドは[コマンド集](commands.ja.md)にあります。**

| 作業 | 図 |
|---|---|
| 1. サイトを丸ごと抜く | [図](images/work-1.ja.png) |
| 2. PCに作り直して、仮の住所に出す | [図](images/work-2.ja.png) |
| 3. DNSをCloudflareに移す(値は変えない) | [図](images/work-3.ja.png) |
| 4. Webの行だけを切り替える | [図](images/work-4.ja.png) |
| 5. 転送とWAFを入れる | [図](images/work-5.ja.png) |

## 1. 拾う

消えるものから先に取ります。

- [ ] **アクセスログ** → `work/logs/`
- [ ] **公開フォルダ** → `work/public_html/`(SFTPか、SSHが使えるなら `scan/fetch.sh`)
- [ ] **DB** → `work/db.sql.gz`(phpMyAdminの「エクスポート」。形式はSQL、圧縮はgzip)
- [ ] 使っているプラグインと、有料プラグインの購入先のメモ

### SFTPやphpMyAdminが使えないとき

WordPressの管理画面に入れるなら、BackWPup(無料のプラグイン)で、ファイルとDBを1つの `.tar` にまとめて保存できます。展開したフォルダをそのまま `preview` に渡せます(DBはフォルダの中の `.sql`)。お名前.com 共用サーバーSDには、phpMyAdminが最初から付いていません。

**管理画面の検索欄からは入れません。** 似た名前の別物や、書き換えられた管理画面を避けるため、公式の配布元から版を決めて取り、照合してから入れます。

```bash
curl -fLO https://downloads.wordpress.org/plugin/backwpup.5.7.10.zip
echo "64d69ad388329b70ff17f59a583e0a50a340ef6a9e0bbf02cb42999db55c9b72  backwpup.5.7.10.zip" | shasum -a 256 -c
```

- [ ] `backwpup.5.7.10.zip: OK` と出た。**出なければ入れない**
- [ ] 管理画面の「プラグイン」→「プラグインを追加」→「プラグインのアップロード」で、このzipを入れた
- [ ] `.tar` を保存したら、サーバーに残った控えとプラグインをその日のうちに消した(控えにはDBのパスワードが入っている)

照合の値は、2026-12-25に取ったファイルのものです。中の4,697ファイルが、[公式の一覧](https://downloads.wordpress.org/plugin-checksums/backwpup/5.7.10.json)と一致しました。5.7.8以前には、公表済みの脆弱性(CVE-2026-119633など)があります。使う前に、もっと新しい版が出ていないかも見てください。

**違ったら**: ファイルが取れないときは、サーバー会社の自動バックアップを使います。その場合も2は省きません。

## 2. 調べる

```bash
python3 tool/cleanmig.py scan work/public_html --sql work/db.sql.gz --out work/reports/scan
python3 tool/cleanmig.py logs work/logs --scan work/reports/scan/report.json --out work/reports/logs
python3 tool/cleanmig.py summary --scan work/reports/scan/report.json --logs work/reports/logs/report.json --out work/reports
```

- [ ] HIGHがない。管理者の一覧に、知らない人がいない

**違ったら**: ここで止めます。原本とログは消さず、[移行手順書](migration-guide.ja.md)の2に進むか、詳しい人に相談してください。

持っていく画像を選び、もう一度調べます。拡張子だけで選ぶと、プログラムを仕込んだ偽の画像が混ざるためです。

```bash
rsync -rt --no-links --prune-empty-dirs --include='*/' \
  --include='*.jpg' --include='*.jpeg' --include='*.png' --include='*.gif' \
  --include='*.webp' --include='*.avif' --include='*.pdf' --include='*.mp4' \
  --exclude='*' work/public_html/wp-content/uploads/ work/uploads/
python3 tool/cleanmig.py scan work/uploads --static --out work/reports/uploads
```

HIGHが出たファイルは捨てます。

## 3. 手元に組み直す

長いコマンドを短く呼べるようにしてから、起動します。ターミナルを開き直したら、2行目をもう一度実行してください。

```bash
python3 -c "import secrets; print('DB_PASSWORD=' + secrets.token_hex(16))" > cms/local.env
dc() { docker compose --env-file cms/local.env -f cms/local.yaml "$@"; }
dc up -d --wait db
```

`cms/local.env` は1回だけ作ります。作り直すと、DBに入れなくなります。旧サイトのテーブル名が `wp_` で始まらないときは、起動する前に `TABLE_PREFIX=旧サイトの接頭辞` の行を足してください。

DBを入れ、WordPressを起動します。

```bash
gunzip -c work/db.sql.gz | dc exec -T db sh -c 'mariadb -uwordpress -p"$MARIADB_PASSWORD" wordpress'
dc up -d
```

古い設定を消し、URLを手元用に変えます。

```bash
dc run --rm cli wp option update active_plugins '[]' --format=json
dc run --rm cli wp option delete cron
dc run --rm cli wp core update-db
dc run --rm cli wp search-replace 'https://www.example.com' 'http://localhost:8080' --all-tables-with-prefix --skip-columns=guid
dc run --rm cli wp language core install ja --activate
dc run --rm cli wp user list --role=administrator
```

管理者を確かめ、**残す人のパスワードを変えます**。知らない人がいたら消します。表示名がログイン名のままだと公開側に載るので、一緒に変えます。

```bash
dc run --rm cli wp user update <ログイン名> --prompt=user_pass
dc run --rm cli wp user update <ログイン名> --display_name='編集部' --user_nicename=editor
```

プラグインとテーマは、**旧サーバーからコピーせず、公式から入れ直します**。名前は `work/reports/scan/reinstall-plugins.md` にあります。

```bash
dc run --rm cli wp plugin install <名前> --activate
dc run --rm cli wp theme install <名前> --activate
```

最後に画像を入れます。

```bash
dc cp work/uploads/. wordpress:/var/www/html/wp-content/uploads/
dc exec wordpress chown -R www-data:www-data /var/www/html/wp-content/uploads
dc run --rm cli wp rewrite flush
```

- [ ] `http://localhost:8080/` に、記事と画像が出る
- [ ] `http://localhost:8080/wp-admin/` に、新しいパスワードで入れる

**違ったら**: 画面が真っ白なら、使っていたテーマが入っていません。公式テーマを有効にして確かめます。`Error establishing a database connection` なら、`cms/local.env` を作り直していないか確かめます。

静的サイトではコメントを受け付けられません。管理画面の「設定」→「ディスカッション」で新しい記事のコメントを止め、既存の記事も一括編集で止めてください。

## 4. Cloudflareのアカウントを作る

1. `https://dash.cloudflare.com/sign-up` で登録する。**移すドメインのメールアドレスは使わない**(DNSを間違えると、確認メールも届かなくなるため)
2. 2段階認証を有効にし、復旧コードを保管する
3. アカウントIDを控える(32桁の英数字。ダッシュボードのアカウントの概要にある)
4. 手元からログインする

```bash
npx cf@1.4.0 auth login
npx cf@1.4.0 auth whoami
```

- [ ] `whoami` に、いま作ったアカウントが出る

1人で使うなら、**APIトークンは作らなくて済みます**。会社など、ほかのアカウントにも入れる人は、必ず `--account-id` を付けて公開先を固定してください。

## 5. 仮の場所に出して確かめる

まだドメインには触りません。Cloudflareが用意する `workers.dev` の住所に出します。

**この住所は、知っていれば誰でも開けます。** 検索に載らない設定は付けますが、見られて困る内容があるうちは出さないでください。

```bash
python3 tool/cleanmig.py export --origin http://localhost:8080 \
  --public https://my-site-preview.<自分のサブドメイン>.workers.dev --out work/dist-preview
python3 tool/cleanmig.py deploy work/dist-preview --name my-site-preview --workers-dev \
  --forbid localhost:8080 --work work/release --account-id <アカウントID>
```

これは予行です。問題がなければ、最後に `--apply` を付けて公開します。`<自分のサブドメイン>` は、ダッシュボードの「Workers & Pages」で確かめられます。

- [ ] 主なページ、画像、日本語URLが開ける
- [ ] スマホで崩れていない
- [ ] `export` が挙げた「送信フォーム」の代わりを決めた(外部のフォームサービスなど)

確かめたら、仮の公開は消します。

```bash
(cd "$(ls -d work/release/release-* | tail -1)" && npx --no-install cf workers delete my-site-preview)
```

## 6. DNSを切り替える

できあがりのDNSの形、WAF、ConoHaとお名前.comで違うところは、[DNSと証明書をどうするか](dns-and-certificates.ja.md)にまとめています。先に目を通してください。

**2回に分けます。** 一度にやると、不具合が出たときに原因が分かりません。ドメインの移管は要りません。変えるのは「ネームサーバー」だけです。

始める前に、[契約の棚卸し](service-inventory.ja.md)で、転送サービスや古いオプションの移し忘れがないかを確かめてください。あとでドメインを移管するときの順番も、そこにあります。

### 6-1. 今のDNSを調べる

```bash
python3 tool/cleanmig.py dns example.com --ct --out work/reports/dns
```

`--ct` は、証明書の公開記録(crt.sh)から、使われていたサブドメインも探します。混んでいて読めないことがあるので、そのときは時間をおいて試します。ほかに知っている名前があれば `--name shop --name a.b` のように足します。

`www` は付けません。`dns-before.txt` に、外から見えた今の設定が残ります。戻すときの控えになります。

- [ ] HIGHがない
- [ ] どの行も、何のためのものか説明できる。**説明できない行は、写す前に調べる**(侵入した人が足したものかもしれない)
- [ ] 今の管理会社の画面にあるレコード一覧と、`dns-before.txt` を1行ずつ見比べた。**ツールは、名前を知らないレコードを見つけられない**

| 出たもの | すること |
|---|---|
| 「MXがドメイン自身を指している」 | Webの向き先を変えると、メールも止まる。今の会社で `mail` などの名前を作り、MXをそこへ向けて、メールが届くことを先に確かめる |
| 「DNSSEC」 | 今の管理会社で無効にする。消えるまで1日ほど待ち、もう一度 `dns` で確かめる |
| 「SPF」の `a` や `mx` | メールを送っているサーバーのIPを `ip4:` で書く形に直す |

### 6-2. 証明書を調べる

`https` で開くための証明書は、**引っ越し先ごとに新しく作ります。古いものは持っていきません。** 旧サーバーの秘密鍵は、漏れている前提で扱います。

```bash
python3 tool/cleanmig.py cert example.com www.example.com mail.example.com:993 --out work/reports/cert
```

メールの名前と番号は、メールソフトの設定に書いてあるものを使います。

**どこで、誰が作るか**

| 使う場所 | 作る人 | すること |
|---|---|---|
| この手順の静的サイト | Cloudflareが自動で作り、更新もする | **なし** |
| Access・Tunnelの管理画面 | Cloudflareが自動(ドメイン本体と1段目まで) | なし。名前を1段にする |
| 「DNSのみ」で、今のサーバーのまま使う名前 | 今のサーバー会社 | そのまま。下の「更新」に注意 |
| プロキシを通して、今のサーバーを使う名前 | 手前はCloudflare、奥は今のサーバー会社 | 両方要る。暗号化モードは「フル(厳密)」にする |
| メール | メールサービスの会社 | メールソフトのサーバー名を、サービスの案内どおりに変える |
| CloudFront(AWS) | AWSのACM(us-east-1) | 確認用のCNAMEをDNSに足し、消さずに残す |

- [ ] HIGHがない。今の証明書に、知らない名前や、忘れていた名前が入っていない

| 出たもの | すること |
|---|---|
| `dns` の「CAA」がMEDIUM | 今のDNSが、証明書を作ってよい会社を絞っている。`letsencrypt.org`、`pki.goog`、`ssl.com` を足す。足さないと、新しい証明書を作れないことがある |
| 「https必須(HSTS)」 | 証明書ができる前に切り替えると、一度来た人は開けなくなる。先に証明書ができているのを確かめる |
| 「期限が近い」 | 切り替えの前に、今の会社で更新を済ませる |
| 会社名の入った証明書、期限の長い証明書 | 会社名の表示が必要かを確かめる。無料プランとProでは、買った証明書をCloudflareに入れられない |

**更新で止まりやすいところ**: 今のサーバーの証明書が「DNSに書き込んで確認する方式」で自動更新されていると、ネームサーバーを変えたあと、更新だけが静かに失敗します。切り替えてから1か月後と、期限の前に、もう一度 `cert` を実行してください。

### 6-3. Cloudflareにドメインを足す

1. ダッシュボードでドメインを追加し、無料プランを選ぶ。既存のレコードが自動で取り込まれるが、**よくある名前を当てているだけ**なので、全部は入らない
2. 下の表と `dns-before.txt` を見て、足りないレコードを手で足す
3. **すべてのレコードを「DNSのみ」(灰色の雲)にする。** 追加した直後は「プロキシ済み」(オレンジの雲)が標準になっている。メール用の名前がオレンジのままだと、メールが止まる
4. 「DNS」→「レコード」→「インポートとエクスポート」から書き出し、突き合わせる

| 自動で入りやすい | 入らないことが多い |
|---|---|
| ドメイン本体のA、`www`、MX、`mail`、`webmail` | 自分で付けた名前のサブドメイン |
| よくある名前のもの | **二重のサブドメイン**(`a.b.example.com`) |
| `default._domainkey` のような、よくあるDKIM | メール会社ごとに名前が違うDKIM |

```bash
python3 tool/cleanmig.py dns example.com --zone-file ~/Downloads/example.com.txt --out work/reports/dns-check
```

- [ ] 「写し漏れ」「プロキシ」「二重のサブドメイン」のHIGHがない

**二重のサブドメインは、写したあとも注意が要ります。** Cloudflareの無料の証明書は `example.com` と1段目(`shop.example.com`)までで、`a.b.example.com` や `www.shop.example.com` には効きません。プロキシ(オレンジの雲)、Access、Tunnelを通すと、`ERR_SSL_VERSION_OR_CIPHER_MISMATCH` と出て開けなくなります。

- **まず、その名前がまだ要るかを考える。** 昔の設定が残っているだけなら、写さずに終わりにする。`www.shop.example.com` は `shop.example.com` があれば足りることが多い。使われているかは、アクセスログと担当者に確かめる
- 今のサーバーのまま使う名前: 「DNSのみ」にしておけば、今までどおり開ける
- 新しく決める名前: `cms-shop.example.com` のように、1段にする
- どうしても二重のまま使う(部署や顧客ごとに名前を分ける決まりがある、など): 有料の証明書(Advanced Certificate Manager)を足す
- 例外: この手順の `deploy` で静的サイトとして公開する名前は、専用の証明書が自動で作られるため、二重でも使える

DKIMを使っているのに見つからないと出たら、メール会社の画面でセレクタ名を調べ、`--selector <名前>` を付けてもう一度実行します。

### 6-4. ネームサーバーだけ変える(1回目)

ドメインを買った会社の画面で、ネームサーバーをCloudflareに指定された2つに変えます。**サイトもメールも、中身は今のままです。**

- [ ] 翌日になっても、今のサイトが見える
- [ ] メールの送信と受信ができる(外のアドレスとの間で、両方向)

**違ったら**: ドメインを買った会社の画面で、元のネームサーバーに戻します。`dns-before.txt` のNSの行にあります。

数日、このまま様子を見ます。

### 6-5. Webだけ向け替える(2回目)

先に、Cloudflareの証明書ができているのを確かめます。ダッシュボードの「SSL/TLS」→「エッジ証明書」が「アクティブ」なら大丈夫です。ネームサーバーを変えてから、15分から24時間ほどかかります。

本番の住所で書き出し、公開します。`example.com` と `www.example.com` のうち、今まで使っていたほうを `--public` に書きます。

```bash
python3 tool/cleanmig.py export --origin http://localhost:8080 --public https://www.example.com --out work/dist
python3 tool/cleanmig.py deploy work/dist --name my-site --domain www.example.com \
  --forbid localhost:8080 --work work/release --account-id <アカウントID>
```

予行が通ったら、CloudflareのDNSで、**Webに使っている行(`www` やドメイン本体のA・AAAA・CNAME)だけ**を控えてから消し、すぐに `--apply` を付けて公開します。**`mail`、MX、TXTには触りません。**

- [ ] サイトが新しいほうになった(シークレットウィンドウと、スマホの回線で確かめる)
- [ ] もう一度 `cert` を実行し、HIGHがない。発行元が新しくなった
- [ ] メールの送信と受信ができる
- [ ] もう一方の住所(`www` あり / なし)から来た人も開ける。そのままでは開けないので、[もう一方からの転送](dns-and-certificates.ja.md#www-あり・なしの両方を用意する)を作る

**違ったら**: 控えたWebの行を元に戻します。ただし、2でHIGHが出ていたサーバーには戻しません。

## 7. メールをどうするか

**サイトとメールは、別々に考えます。同じ日に両方変えません。**

### 先に、やられていないか確かめる

メールを読まれると、ほかのサービスの「パスワードを忘れた」も使われます。**移すかどうかに関係なく、最初に見ます。** このツールは、メールの中身や設定を調べません。サーバー会社やメールサービスの画面で確かめてください。

- [ ] 知らない**転送先**がない(1件ずつ、全アドレス)
- [ ] 知らない**自動振り分け**がない(特定のメールを消す、別のフォルダへ移す設定)
- [ ] 知らないメールアドレス、メーリングリスト、管理者がない
- [ ] 送信済みと、大量の宛先不明の返信に、身に覚えのないものがない
- [ ] ログイン履歴が見られるなら、知らない国や時間がない

**違ったら**: 画面を保存してから、転送と振り分けを消し、パスワードを変えます。次に、そのアドレスで登録しているサービス(ドメイン、銀行、決済、SNS、Cloudflare)を先に守ります。取引先には「メールだけで振込先の変更をお願いすることはない」と伝えます。

**侵入の疑いがあるなら、サイトより先にメールを移します。** そのとき、転送と振り分けの設定は引き継がず、必要な分だけ作り直します。過去のメールの添付ファイルは、検査するまで開きません。

見つからなくても、読まれていないとは言い切れません。事業者から不正アクセスの連絡が来ているなら、読まれた前提で動いてください。

### どこに置くか

| 選び方 | 向いている人 | 注意 |
|---|---|---|
| 今のサーバーに残す | まずサイトだけ移したい人 | 旧サーバーを解約するとメールも止まる。不正アクセスのあったサーバーなら、長くは残さない |
| **Google Workspaceへ移す** | 仕事で使う人、複数人で使う人 | 有料。過去のメールも移せる |
| Cloudflare Email Routingで転送する | 個人や、問い合わせを受けるだけの人 | 受け取って、Gmailなどへ転送するだけ。メールの置き場はなく、過去のメールも移せない |

- すでにGoogle Workspaceを使っているなら、メールは移りません。MX・SPF・DKIM・DMARCを6-3でそのまま写すだけです。
- 自宅やDockerに、自前のメールサーバーを立てるのはすすめません。迷惑メールとして扱われやすく、止まったときの影響も大きいためです。
- **レンタルサーバーのメールを、パソコンのGmailに取り込んで(POPで)読んでいる人へ**: Gmailのこの機能は、2027年1月に終わります。転送に変えるか、上の表から選び直してください。

### Google Workspaceへ移すとき

1. 契約し、ドメインの所有を確認する(TXTを1行足すだけ。今のメールは止まらない)
2. 今あるアドレスと同じユーザーを**全部**作る。メーリングリストや転送専用のアドレスも忘れない
3. 過去のメールをコピーする
4. MXをGoogleのものに変える。古いMXは消す
5. SPFを1行にまとめ直し、DKIMを有効にし、DMARCを足す
6. **全員の2段階認証を必須にする。** サービスが安全でも、パスワードを盗まれれば入られる。連携アプリも、知らないものがないか見る
7. 旧サーバーのメールは、2週間ほど残して取りこぼしを確かめてから止める

- [ ] 外のアドレスとの間で送受信でき、相手側で迷惑メールに入らない

### Cloudflare Email Routingを使うとき

- ほかのメールサービスのMXとは**一緒に使えません**。有効にする前に、今のMXを消します。
- 消してから有効にするまでの間は、メールの行き先がなくなります。転送先の確認は先に済ませます。
- **転送ルールは、有効にしたらすぐ作ります。** ルールのないアドレス宛てのメールは「宛先不明」で送り返され、あとから届くことはありません。
- 転送されたメールに返信すると、差出人はGmailのアドレスになります。独自ドメインのアドレスで返信するには、送信用のサーバーが別に要ります。
- 送信用にSPFをすでに書いている場合は、2行にせず、1行にまとめます。

## 8. 記事を書くとき

```bash
dc up -d            # 起動して、http://localhost:8080/wp-admin/ で書く
# 書き終えたら、6-5の export と deploy をもう一度(書き出し先は新しい空のフォルダにする)
dc stop             # 使わないときは止める
```

**原本は自分のPCにしかありません。** 書いたら控えを取り、別の場所にも置きます。

```bash
dc exec -T db sh -c 'mariadb-dump --single-transaction -uwordpress -p"$MARIADB_PASSWORD" wordpress' | gzip > backup-db.sql.gz
dc cp wordpress:/var/www/html/wp-content/uploads backup-uploads
```

## 9. 外からも書けるようにする(Cloudflare Tunnel)

ほかのPCから書きたい、2人以上で書きたいときは、手元のDockerをTunnelでつなぎ、Accessで許可した人だけを通します。ポートは開けません。

- 使うのは `cms/local.yaml` ではなく、`cms/compose.yaml` です。データは別の入れ物になるので、8の控えを3と同じ手順で入れ直します(`search-replace` では、`http://localhost:8080` を管理用の `https://cms.example.com` に変えます)。
- 管理用のホスト名は `cms.example.com` のように**1段にします**。`cms.shop.example.com` のような二重の名前は、無料の証明書では開けないため、設定の時点でエラーになって止まります。
- 設定の手順は、[移行手順書](migration-guide.ja.md)の6にあります。**PCの電源が切れている間は書けませんが、公開しているサイトには影響しません。**

こちらはTerraformで設定するため、APIトークンが要ります。権限は次のとおりです。**対象は「すべてのアカウント」「すべてのゾーン」にせず、使う1つに絞ります。**

| 対象 | 権限 | 使う場面 |
|---|---|---|
| アカウント | Workers スクリプト: 編集 | 静的サイトの公開 |
| アカウント | Cloudflare Tunnel: 編集 | Tunnel |
| アカウント | アクセス: アプリおよびポリシー: 編集 | Access |
| ゾーン | ゾーン: 読み取り | 共通 |
| ゾーン | Workers ルート: 編集 | 静的サイトの公開 |
| ゾーン | DNS: 編集 | TunnelのDNS |
| ゾーン | ゾーン WAF: 編集 | `manage_waf = true` のときだけ |

この組み合わせで動くことを確認しています。`terraform plan` に `403 Forbidden` の警告が出たら、どれかが足りないか、最後の保存まで進んでいません。

## この手順書で扱わないこと

本番用のDockerを別の場所(VPSやクラウド)に置いて常に動かす構成、止まったときの切り替え、監視、メールの移行作業の代行は扱いません。
Cloudflare Containersにそのまま置くことはできません。止まるとディスクの中身が消えるため、記事とDBを別に保存する作り込みが要ります。

## 確認の状況

| 部分 | 状態 |
|---|---|
| 3の取り込みから、書き出し、公開前検査まで | Docker(Linux)で確認。プラグインの新規取得は、この試験では通信の制限で未確認 |
| `dns` | 実在するドメインの読み取りと、架空の設定での判定を確認。**実際の切り替えには、まだ使っていない** |
| `cert` | 実在するサイトと、期限切れなどの試験用サイトで確認 |
| 9の構成 | 実環境で確認 |
| 4のログイン、5の仮公開、7のメール | 公式の説明にもとづく。**通しでは未確認** |

## 出典(2026-12-25確認)

- ドメインの追加とネームサーバーの変更: https://developers.cloudflare.com/dns/zone-setups/full-setup/setup/
- プロキシの標準設定: https://developers.cloudflare.com/dns/proxy-status/
- メールが止まるとき: https://developers.cloudflare.com/dns/troubleshooting/email-issues/
- DNSの書き出し: https://developers.cloudflare.com/dns/manage-dns-records/how-to/import-and-export/
- 自動取り込みで見つかるもの: https://developers.cloudflare.com/dns/zone-setups/reference/dns-quick-scan/
- 無料の証明書の範囲: https://developers.cloudflare.com/ssl/edge-certificates/universal-ssl/limitations/
- 静的サイトの証明書: https://developers.cloudflare.com/workers/configuration/routing/custom-domains/
- 証明書ができるまでの時間: https://developers.cloudflare.com/ssl/edge-certificates/universal-ssl/enable-universal-ssl/
- 証明書の発行元: https://developers.cloudflare.com/ssl/reference/certificate-authorities/
- 発行元の制限(CAA): https://developers.cloudflare.com/ssl/edge-certificates/caa-records/
- 買った証明書を入れられるプラン: https://developers.cloudflare.com/ssl/edge-certificates/custom-certificates/
- 暗号化モード: https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/
- Email Routingの条件: https://developers.cloudflare.com/email-service/configuration/domains/
- cf CLIのログイン: https://developers.cloudflare.com/cf/get-started/
- GmailのPOP取り込みの終了: https://support.google.com/mail/answer/17101213?hl=en
- Containersのディスク: https://developers.cloudflare.com/containers/faq/
