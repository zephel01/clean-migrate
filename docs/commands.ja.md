# コマンド集(Mac / Windows)

[はじめての移行](getting-started.ja.md)の「図で見る」にある作業1〜5のコマンドです。上から順に、そのまま貼れます。変えるのは `NAME=`、`DOMAIN=`、`SITE=` の後ろだけです。

| 使う画面 | Mac | Windows |
|---|---|---|
| 1の「落として照合する」 | ターミナル | PowerShell |
| 2から先 | ターミナル | Ubuntu(WSL2)の画面 |

**確認の状況**: Macでは仮公開まで通しで確認しました。Windowsは、照合をPowerShell 7(Linux上)で、Node.jsの取得と照合をLinuxで確認しただけです。**Windowsの実機では、まだ試していません。**

## 1. 抜くためのプラグインを落として照合する

Mac:

```
cd ~/Downloads
curl -fLO https://downloads.wordpress.org/plugin/backwpup.5.7.10.zip
echo "64d69ad388329b70ff17f59a583e0a50a340ef6a9e0bbf02cb42999db55c9b72  backwpup.5.7.10.zip" | shasum -a 256 -c
```

Windows(PowerShell):

```
cd ~\Downloads
curl.exe -fLO https://downloads.wordpress.org/plugin/backwpup.5.7.10.zip
$h = "64d69ad388329b70ff17f59a583e0a50a340ef6a9e0bbf02cb42999db55c9b72"
if ((Get-FileHash backwpup.5.7.10.zip).Hash -eq $h) { "OK" } else { "NG: 入れずにやめる" }
```

- [ ] `OK` と出た。出なければ入れない

このあと管理画面で入れて、`.tar` を保存します([図](images/work-1.ja.png))。

## 2. 準備する

### Mac(Homebrewがある場合)

```
brew install git python node
brew install --cask docker-desktop
open -a Docker
```

ない場合は、python.org、nodejs.org、docker.com のインストーラーで入れます。Gitは `xcode-select --install` で入ります。

### Windows

1. PowerShellを「管理者として実行」で開き、次を貼る。終わったら再起動する

```
wsl --install
```

2. [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/)を入れて起動する
3. スタートメニューから「Ubuntu」を開いて貼る

```
sudo apt update && sudo apt install -y git python3 curl xz-utils
V=v26.15.1; A=$(uname -m | sed 's/x86_64/x64/;s/aarch64/arm64/')
cd /tmp
curl -fLO https://nodejs.org/dist/$V/node-$V-linux-$A.tar.xz
curl -fLO https://nodejs.org/dist/$V/SHASUMS256.txt
grep "node-$V-linux-$A.tar.xz" SHASUMS256.txt | sha256sum -c && sudo tar -xJf node-$V-linux-$A.tar.xz -C /usr/local --strip-components=1
```

### 確かめる(共通)

```
git --version; python3 --version; node --version; docker version
```

- [ ] 4つとも番号が出た。Dockerだけエラーなら、Docker Desktopの起動と、「Settings」→「Resources」→「WSL Integration」を見る

### Cloudflareのアカウント(共通)

1. https://dash.cloudflare.com/sign-up で登録し、届いたメールでアドレスを確認する。**移すドメインのメールアドレスは使わない**
2. プロフィール →「Authentication」で2段階認証を入れ、バックアップコードを保存する
3. 「Workers & Pages」を一度開き、「Your subdomain」の名前を控える。`preview` の途中で聞かれる

- [ ] `〇〇.workers.dev` の〇〇が分かった

## 3. 仮の公開をする

共通:

```
cd ~
git clone https://github.com/zephel01/clean-migrate
cd clean-migrate
mkdir -p work/siteback
```

`.tar` を展開する。Mac:

```
tar -xf "$(ls -t ~/Downloads/*DBDUMP*.tar | head -1)" -C work/siteback
ls work/siteback/*.sql
```

Windows(Ubuntuの画面):

```
DL="$(wslpath "$(cmd.exe /c 'echo %USERPROFILE%' 2>/dev/null | tr -d '\r')")/Downloads"
tar -xf "$(ls -t "$DL"/*DBDUMP*.tar | head -1)" -C work/siteback
ls work/siteback/*.sql
```

共通。表示されたリンクをブラウザで開いて許可する:

```
npx cf@1.4.0 auth login --no-browser
```

```
NAME=my-site
python3 tool/cleanmig.py preview work/siteback --sql work/siteback/*.sql --name $NAME --out work/preview
```

`http://localhost:8080/` を見て、よければ最後に表示されたコマンドを貼って公開します([図](images/work-2.ja.png))。

## 4. DNSを移す(1回目)

控えを取る(共通):

```
cd ~/clean-migrate
DOMAIN=example.com
python3 tool/cleanmig.py dns $DOMAIN --ct --out work/reports/dns
python3 tool/cleanmig.py cert $DOMAIN www.$DOMAIN --out work/reports/cert
```

ネームサーバーを変えたあと、切り替わったかを見る。`ns.cloudflare.com` で終わる名前が2つ出ればよい([図](images/work-3.ja.png)):

```
nslookup -type=ns example.com 1.1.1.1
```

## 5. Webだけ切り替える(2回目)

予行(共通):

```
cd ~/clean-migrate
SITE=www.example.com; NAME=my-site
python3 tool/cleanmig.py export --origin http://localhost:8080 --public https://$SITE --out work/dist
python3 tool/cleanmig.py deploy work/dist --name $NAME --domain $SITE --forbid localhost:8080 --work work/release
```

HIGHが出なければ、DNSのWebの行だけを消し、すぐに貼る([図](images/work-4.ja.png)):

```
python3 tool/cleanmig.py deploy work/dist --name $NAME --domain $SITE --forbid localhost:8080 --work work/release --apply
```

`--out` のフォルダは、2回目からは別の名前にします(例 `work/dist2`)。埋め込みで止まったら、仮公開のコマンドにあった `--allow-host` の部分を足します。

転送とWAFは、画面だけで設定します([図](images/work-5.ja.png)、[説明](dns-and-certificates.ja.md))。
