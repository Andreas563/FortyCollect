#!/usr/bin/env bash
# Write update.json, the file FortyCollect reads to find an update.
#   tools/update-manifest.sh <folder with the two zips> <version>
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
dir=$1 version=$2

notes=$(awk -v v="$version" '/^## /{on=($2==v);next} on' "$root/CHANGELOG.md" | tr -d '\r' | sed '/./,$!d')
[ -n "$notes" ] || { echo "CHANGELOG.md has no section for $version" >&2; exit 1; }

package() {
  local f="FortyCollect_${version}_Windows_x64_$1.zip"
  jq -nj --arg name "$f" --argjson size "$(wc -c <"$dir/$f")" --arg sha256 "$(sha256sum <"$dir/$f" | cut -d' ' -f1)" '{$name,$size,$sha256}'
}
installer=$(package Installer)
portable=$(package Portable)
jq -n --arg version "$version" --arg notes "$notes" --argjson installer "$installer" --argjson portable "$portable" \
  '{product:"FortyCollect",$version,$notes,$installer,$portable}' >"$dir/update.json"
