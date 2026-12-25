# DNSと証明書をどうするか(自分のPCで書く場合)

**DNSはCloudflareの1か所に置きます。自分のPCはDNSに書きません。** 公開側はCloudflareの中だけで完結し、PCは管理のときにしか使わないからです。

## 1. 完成形

`www.example.com` を本番の住所にする場合です。`example.com` を本番にするなら、上の2行を入れ替えます。

| 名前 | 種類 | 値 | 雲 | 誰が作る |
|---|---|---|---|---|
| `www` | (Worker) | 新しいサイト | オレンジ | `deploy --domain` が自動で作る。証明書も自動 |
| `@`(ドメイン本体) | A | `192.0.2.0`(転送用の決まった値) | オレンジ | 手で作り、下の「転送」を足す |
| `@` | MX | **今と同じ** | - | 写す |
| `mail` など、メールの名前 | A / CNAME | **今と同じ** | **灰色** | 写す |
| `@`、`_dmarc`、`〇〇._domainkey` | TXT / CNAME | **今と同じ**(SPF、DMARC、DKIM) | 灰色 | 写す |
| 所有確認(GoogleやMicrosoftなど) | TXT / CNAME | **今と同じ** | 灰色 | 写す |

**書かないもの**

- 自宅や会社のIPアドレス。**自分のPCへ向く行は作らない**
- Tailscaleの `100.` で始まるIPと、`my-mac` のような端末の名前。Tailscaleが自分の網の中だけで解決するので、要らない
- `cms` や `admin` のような管理用の名前。使うのは、AccessとTunnelを足すときだけ

### `www` あり・なしの両方を用意する

割り当てた名前と1文字でも違うと、サイトには届きません。もう一方は転送します。

1. 上の表の2行目(`@` のAレコード、`192.0.2.0`、オレンジ)を作る
2. ダッシュボードの「Rules」→「Overview」→「Create rule」→「Redirect Rule」で、ひな形「Redirect from root to WWW」を選び、次のように直す

| 項目 | 値 |
|---|---|
| Request URL | `http*://example.com/*` |
| Target URL | `https://www.example.com/${2}` |
| Status code | 301 |
| Preserve query string | 有効 |

ひな形のままだと、`https://` で来た人しか転送されません。`http*` にしたときは、`${1}` ではなく `${2}` です。

- [ ] `http://example.com/` と `https://example.com/` のどちらを開いても、`https://www.example.com/` になる

![転送とWAFの作業](images/work-5.ja.png)

## 2. WAF

**自分で作ったルールが効くのは、Cloudflareに置いた自分のドメインで、オレンジの雲を通る名前だけです。** 仮公開の `workers.dev` には掛けられません。本番に切り替えたあとに入れます。

無料プランで作れるルールは5つまでです。静的サイトなら、次の2つで足ります。「セキュリティ」のセキュリティルール(カスタムルール)で作り、どちらもアクションは「ブロック」にします。

存在しないPHPや管理画面を探すアクセスを止める:

```
(http.host in {"www.example.com" "example.com"} and (lower(http.request.uri.path) contains ".php" or starts_with(lower(http.request.uri.path), "/wp-admin") or starts_with(lower(http.request.uri.path), "/wp-json")))
```

読み取り以外を止める(問い合わせフォームのAPIを同じ名前に置くなら入れない):

```
(http.host in {"www.example.com" "example.com"} and not http.request.method in {"GET" "HEAD" "OPTIONS"})
```

公開側にPHPもDBもないので、WAFがなくても破られる先はありません。無駄なアクセスを減らし、記録を見やすくするためのものです。WordPressのログイン画面は外に出ていないので、そのためのルールは要りません。

## 3. WorkersとPagesのどちらに置くか

この道具はWorkersに置きます。DNSで困る差は1つです。

| | Workers | Pages |
|---|---|---|
| `www` など | DNSをCloudflareに置く必要がある | 今のDNSのまま、CNAMEだけでもつながる |
| ドメイン本体(`example.com`) | DNSをCloudflareに置く必要がある | 同じ |
| 自分のWAFのルール | 効く | DNSをCloudflareに置いた場合だけ効く |

「DNSを移さず、`www` だけ向けたい」ならPagesでもできます。ただし、WAFが使えず、ドメイン本体は古いサーバーに残ります。**WAFまで使うなら、どちらでもDNSの移動が要ります。**

## 4. 今の会社ごとに違うところ

DNSを先に移し、Webはあとで切り替えます([手順書の6章](getting-started.ja.md#6-dnsを切り替える))。**その間は、古いサーバーの証明書を使い続けます。** ここで更新が止まりやすくなります。

### ConoHa WING

| 見るもの | すること |
|---|---|
| ネームサーバー | ドメインの画面で「ネームサーバー設定」を「カスタム」にし、Cloudflareの2つを入れる。行き渡るまで24〜72時間ほど |
| 無料独自ドメイン | ネームサーバーは変えられる。**移管は、WINGパックが削除されるまでできない** |
| SPFとDKIM | 「メール管理」→「メール設定」→ アドレスの詳細の「DNS情報」に出る。`dig` では見つけにくいDKIMも、ここで分かる |
| 証明書(無料独自SSL、アルファSSL) | **DNSを外へ出したら、もう更新できない前提で動く**(下) |

ConoHaの証明書は、更新のたびに「最初に発行したときに使ったネームサーバー」で確かめ直します。ConoHaのネームサーバーで発行したものは、DNSを外へ出すと、Aレコードが正しくても更新に失敗することがあります。無料独自SSLの有効期間は90日です。

- [ ] ネームサーバーを変える**前**に、`cert` で期限を調べた
- [ ] **期限より前に、Webの切り替え(2回目)まで終える日を決めた。** 残りが2週間を切っているなら、ネームサーバーを変える前に、ConoHaでの更新が済むのを待つ
- [ ] それまでの間、`www` あり・なしの**両方**のAレコードを写し、両方とも**灰色の雲**(DNSのみ)にした

間に合わずに切れたときは、ConoHaの画面で無料独自SSLをOFFにし、もう一度ONにすると発行し直せます。両方のAレコードがConoHaを向いていることが条件です。その間、サイトは開けなくなることがあります。

Webを切り替えたあとは、新しいサイトの証明書をCloudflareが管理します。ConoHaから更新失敗のメールが来ても、対応は要りません。

### お名前.com

| 見るもの | すること |
|---|---|
| ネームサーバー | Naviの「ネームサーバー設定」で、他社のネームサーバーとしてCloudflareの2つを入れる |
| 無料のDNS(`01〜04.dnsv.jp`) | **ドメインを移管すると消える。** 移管の前に、必ずネームサーバーを変える |
| 転送Plus | ネームサーバーを変えると動かなくなる前提で、先に代わりを作る |
| メール(SD、お名前メール) | MX、SPF、DKIMを今と同じ値で写す。設定値は、サーバーのコントロールパネルで確かめる |

### どの会社でも

- **証明書は持っていきません。** 新しいサイトの分は、Cloudflareが自動で作り、更新もします
- 買った証明書をCloudflareに持ち込めるのは、BusinessとEnterpriseだけです。更新も自分で行うことになります
- CAAレコードがあれば、`letsencrypt.org`、`pki.goog`、`ssl.com` を許可します。ないと、新しい証明書を作れないことがあります
- サーバーを解約すると、同じ契約のメールも止まります。メールを移し終えるまで解約しません

## 出典(2026-12-25確認)

- Workers カスタムドメイン: https://developers.cloudflare.com/workers/configuration/routing/custom-domains/
- 転送のルール: https://developers.cloudflare.com/rules/url-forwarding/examples/redirect-root-to-www/
- Pages カスタムドメイン: https://developers.cloudflare.com/pages/configuration/custom-domains/
- WAF カスタムルール: https://developers.cloudflare.com/waf/custom-rules/
- カスタム証明書: https://developers.cloudflare.com/ssl/edge-certificates/custom-certificates/
- ConoHa WING 無料独自SSLの更新: https://support.conoha.jp/w/letsencrypt-update/
- ConoHa WING アルファSSLの更新: https://support.conoha.jp/w/alphassl-update/
- ConoHa WING SPF/DKIMの確認: https://support.conoha.jp/w/spfdkim/
- ConoHa WING ネームサーバーの設定: https://support.conoha.jp/w/domainnameserver/
