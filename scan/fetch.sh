#!/usr/bin/env bash
# 移転元のファイルを自分で取り、ハッシュを残す。移転元では読むだけで、何も書かない。Linuxで実行する。
#   bash fetch.sh -p 22 -i ~/.ssh/key user@host public_html /srv/cases/case-001
set -euo pipefail
umask 077
port=22 key=()
while getopts "p:i:" o; do case $o in p) port=$OPTARG ;; i) key=(-i "$OPTARG") ;; *) exit 2 ;; esac; done
shift $((OPTIND - 1))
[ $# -eq 3 ] || { sed -n '2,3p' "$0"; exit 2; }
target=$1 remote=$2 out=$3
[ ! -e "$out/original.tar" ] || { echo "すでに原本があります: $out/original.tar"; exit 1; }
mkdir -p "$out"/{db,logs,report,report-logs,report-summary,cache} "$(dirname "$0")/clamav-db"
q=$(printf '%q' "$remote")
run() { ssh -p "$port" ${key[@]+"${key[@]}"} "$target" "$1"; }

echo "1/4 移転元でハッシュを計算"
run "cd $q && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum" > "$out/remote.sha256"
echo "2/4 1つのtarのまま受け取る"
run "tar -C $q -cf - ." > "$out/original.tar.part"
mv "$out/original.tar.part" "$out/original.tar"
sha256sum "$out/original.tar" | tee "$out/original.tar.sha256"
date -u +%FT%TZ > "$out/fetched-at.txt"
echo "3/4 検査用に展開(所有者と実行権限は引き継がない)"
mkdir "$out/files"
tar -xf "$out/original.tar" -C "$out/files" --no-same-owner --no-same-permissions
find "$out/files" -type f -exec chmod 0444 {} +
echo "4/4 移転元と突き合わせ"
(cd "$out/files" && LC_ALL=C sha256sum --quiet -c ../remote.sha256) && { echo match > "$out/fetch-result.txt"; echo "一致: 取り漏れなし"; } \
  || { echo mismatch > "$out/fetch-result.txt"; echo "不一致があります。取得中に更新された可能性があるので、差分を確認してください"; exit 1; }
chmod 0444 "$out/original.tar" "$out/remote.sha256"
echo "次: DBの書き出し(.sql か .sql.gz)を $out/db/ に、アクセスログを $out/logs/ に置く"
