# 外出先やスマホから書く(Tailscale)

自分のPCに置いたWordPressを、自分の別の端末から開く方法です。Accessやドメインの設定は要りません。

- **インターネットには公開しません。** 開けるのは、Tailscaleの自分の網に入っている端末だけです
- PCの電源が入っていて、眠っていない間だけ使えます
- 書くところまでできます。サイトへの反映(`export` と `deploy`)は、今までどおりPCで行います

## 1. Tailscaleを入れる

PCとスマホの両方にTailscaleを入れ、同じアカウントで入ります。**1.104.4以上**にしてください。それより古い版には、`serve` などの脆弱性があります(TS-2026-016、017)。

PCで、名前とIPを確かめます。

```bash
tailscale status      # このPCの名前(例: my-mac)
tailscale ip -4       # このPCのIP(例: 100.101.102.103)
```

Macで `tailscale` が見つからないときは、Tailscaleのアプリの設定からコマンドラインの道具を入れるか、`/Applications/Tailscale.app/Contents/MacOS/Tailscale` を使います。

## 2. 開くときの名前とIPを登録する

`preview` で作ったときの `--out` の中にある `local.env` に、1行足します。

```bash
OUT=~/work/preview; NAME=my-site      # preview に渡した --out と --name
echo "AWAY_HOST=my-mac,100.101.102.103" >> "$OUT/local.env"
dc() { docker compose -p "cleanmig-$NAME" --env-file "$OUT/local.env" -f cms/local.yaml "$@"; }
dc up -d
```

古い版の `preview` で作ったWordPressには、部品も入れます。

```bash
dc exec -T wordpress sh -c 'mkdir -p wp-content/mu-plugins; cat > wp-content/mu-plugins/away.php; chmod 644 wp-content/mu-plugins/away.php' < cms/away.php
```

## 3. ポートをTailscaleに出す

```bash
tailscale serve --bg --tcp=8080 tcp://localhost:8080
tailscale serve status
```

**`serve` の代わりに `funnel` を使わないでください。** `funnel` は、管理画面をインターネット全体に公開します。

スマホのTailscaleを入れて、`http://my-mac:8080/wp-admin/` か `http://100.101.102.103:8080/wp-admin/` を開きます。`http` のままですが、端末の間の通信はTailscaleが暗号化します。

- [ ] ログインして、画像の入った記事を開ける
- [ ] スマホのTailscaleを切ると、開けなくなる

**違ったら**: `localhost` に飛ばされるときは、`AWAY_HOST` の名前と、開いた住所が同じかを見ます。直したら `dc up -d` をもう一度実行します。

## 4. 守ること

- WordPressのパスワードは、長いものにする。Tailscaleに入れても、ログインは要る
- 家族や同僚の端末が同じ網にいるなら、アクセス制御で、このPCの8080番に届く端末を自分のものだけに絞る
- 端末をなくしたら、Tailscaleの管理画面からその端末を外す
- 使わなくなったら `tailscale serve --tcp=8080 off` で止める

複数人で書くなら、WordPressをクラウドのDockerに移し、AccessとTunnelを使う構成([`cms/compose.yaml`](../cms/compose.yaml))のほうが、人ごとに許可を出したり外したりしやすくなります。
