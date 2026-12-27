#!/usr/bin/env bash
# Only build media. No mounts, replacement, privileged helper or app launch.
set -euo pipefail
channel=updater
if [[ "${1:-}" == "--qa" ]]; then channel=qa-updater; shift; fi
[[ $# = 2 && "$(uname -sm)" = "Darwin arm64" && "$EUID" != 0 ]]
app="$1"
out="$2"
[[ "$app" == /*/Radium.app && -d "$app" && ! -L "$app" && -d "$out" ]]
[[ -z "$(find "$app" -type l -print -quit)" ]]
plist="$app/Contents/Info.plist"
[[ "$(plutil -extract CFBundleIdentifier raw "$plist")" == io.github.beargrandfather.boreallab.rust.network ]]
version="$(plutil -extract CFBundleShortVersionString raw "$plist")"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
codesign --verify --deep --strict "$app"
for bin in MacOS/barium-rust-desktop Helpers/BariumSwap Resources/bin/boreal-{core,network}; do
  file="$app/Contents/$bin"
  [[ -x "$file" && -f "$file" && ! -u "$file" && ! -g "$file" ]]
  codesign --verify --strict "$file"
  lipo "$file" -verify_arch arm64
done
image="$out/Radium-v$version-macos-arm64.dmg"
revision="$(plutil -extract CFBundleVersion raw "$plist")"
check="$(dirname "$0")/radium-release.mjs"
if [[ "$channel" == qa-updater ]]; then
  [[ "$revision" == "$version" ]]
  node "$check" --channel=qa-updater --qa-version="$version"
else
  [[ "$revision" =~ ^[0-9]+$ ]]
  node "$check" --channel=updater --tag="v$version" --asset="$(basename "$image")" --revision="$revision"
fi
[[ ! -e "$image" && ! -L "$image" ]]
stage="$(mktemp -d /private/tmp/barium-media.XXXXXXXX)"
trap 'rm -rf -- "$stage"' EXIT
ditto "$app" "$stage/${app##*/}"
ln -s /Applications "$stage/Applications"
hdiutil create -quiet -fs HFS+ -format UDZO -volname "Radium $version" -srcfolder "$stage" "$image"
hdiutil verify -quiet "$image"
shasum -a 256 "$image"
