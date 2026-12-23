#!/usr/bin/env bash
# Write and sign update.txt, the file FortyCollect reads to find an update.
#   tools/sign-update.sh <folder with the two zips> <version>
# UPDATE_SIGNING_KEY holds the private key (PEM). UPDATE_KEYS is the file with
# the public keys built into the app; signing with any other key stops here
# instead of publishing an update that every PC would refuse.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
dir=$1 version=$2 keys=${UPDATE_KEYS:-$root/src-tauri/update-key.pub}
: "${UPDATE_SIGNING_KEY:?The secret UPDATE_SIGNING_KEY is missing}"

notes=$(awk -v v="$version" '/^## /{on=($2==v);next} on' "$root/CHANGELOG.md" | tr -d '\r' | sed '/./,$!d')
[ -n "${notes//[[:space:]]/}" ] || { echo "CHANGELOG.md has no section for $version" >&2; exit 1; }

package() {
  local f="FortyCollect_${version}_Windows_x64_$1.zip"
  jq -nj --arg name "$f" --argjson size "$(wc -c <"$dir/$f")" --arg sha256 "$(sha256sum <"$dir/$f" | cut -d' ' -f1)" '{$name,$size,$sha256}'
}
installer=$(package Installer)
portable=$(package Portable)

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
umask 077
printf '%s\n' "$UPDATE_SIGNING_KEY" >"$tmp/key.pem"
pub=$(openssl pkey -in "$tmp/key.pem" -pubout -outform DER | tail -c 32 | openssl base64 -A)
tr -d '\r' <"$keys" | grep -qxF -- "$pub" || { echo "The signing key does not belong to $keys" >&2; exit 1; }

jq -nj --arg version "$version" --arg notes "$notes" --argjson installer "$installer" --argjson portable "$portable" \
  '{product:"FortyCollect",$version,$notes,$installer,$portable}' >"$tmp/body"
openssl pkeyutl -sign -rawin -inkey "$tmp/key.pem" -in "$tmp/body" -out "$tmp/sig"
{ openssl base64 -A -in "$tmp/sig"; echo; cat "$tmp/body"; } >"$dir/update.txt"
echo "Signed $version with $pub"
