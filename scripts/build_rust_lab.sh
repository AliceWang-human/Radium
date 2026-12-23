#!/usr/bin/env bash
# Local ARM64 Lab only. Never invoke the installer, mac_release build or helper.
set -euo pipefail
[[ "$(uname -s)/$(uname -m)" == Darwin/arm64 && "$EUID" != 0 ]] || exit 1
cd "$(dirname "$0")/.."
export MACOSX_DEPLOYMENT_TARGET=13.0
unset BARIUM_RUST_NETWORK TAURI_CONFIG HACBOX_TARGET_OS HACBOX_TARGET_ARCH BOREAL_PHASE11_CORE
case "${1:-}" in
  "") crate=rust-lab; exe=barium-rust-lab; features=(--features desktop); revision=1 ;;
  --desktop) crate=rust-desktop; exe=barium-rust-desktop; features=(); revision=2 ;;
  *) echo "Usage: $0 [--desktop]" >&2; exit 2 ;;
esac
name="$(plutil -extract productName raw "$crate/tauri.conf.json")"
identifier="$(plutil -extract identifier raw "$crate/tauri.conf.json")"
node "$crate/ui/build.mjs"
node desktop/scripts/build-core.mjs
(
  cd "$crate"
  cargo build --release ${features[@]+"${features[@]}"} --locked
)
target="$(cd "$crate" && cargo metadata --format-version 1 --no-deps --locked | node -p 'JSON.parse(require("fs").readFileSync(0)).target_directory')"
mkdir -p "$crate/out"
build="$(mktemp -d "$PWD/$crate/out/build.XXXXXXXX")"
app="$build/$name.app"
resources="$app/Contents/Resources"
mkdir -p "$app/Contents/MacOS" "$resources/bin"
cp "$target/release/$exe" "$app/Contents/MacOS/"
cp desktop/resources/bin/boreal-lab-core "$resources/bin/"
cp -R desktop/resources/rulesets "$resources/"
cp LICENSE NOTICE COPYRIGHT.md THIRD_PARTY_NOTICES.txt "$resources/"
# Generate Lab artwork in the staging area without rewriting the Electron assets.
mkdir -p "$build/desktop/scripts" "$build/lab.iconset"
cp desktop/scripts/generate-icons.mjs "$build/desktop/scripts/"
node "$build/desktop/scripts/generate-icons.mjs" --mac-only
for size in 16 32 128 256 512; do
  for scale in 1 2; do
    suffix=""
    if [[ "$scale" == 2 ]]; then suffix="@2x"; fi
    sips -Z "$((size * scale))" "$build/desktop/build/barium-lab.png" \
      --out "$build/lab.iconset/icon_${size}x${size}${suffix}.png" >/dev/null
  done
done
iconutil -c icns "$build/lab.iconset" -o "$resources/lab.icns"
(
  cd "$crate"
  cargo metadata --format-version 1 ${features[@]+"${features[@]}"} --locked --filter-platform aarch64-apple-darwin |
  node -e 'const {packages} = JSON.parse(require("fs").readFileSync(0))
    for (const p of packages) console.log(p.name, p.version, p.license ?? p.license_file ?? "local", p.repository ?? "")'
) > "$resources/rust-dependencies.txt"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>$name</string>
<key>CFBundleExecutable</key><string>$exe</string>
<key>CFBundleIconFile</key><string>lab.icns</string>
<key>CFBundleIdentifier</key><string>$identifier</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>$revision</string>
<key>CFBundleShortVersionString</key><string>1.0.5</string>
<key>NSHighResolutionCapable</key><true/>
<key>LSMinimumSystemVersion</key><string>13.0</string>
</dict></plist>
PLIST
if [[ "$crate" == rust-desktop ]]; then
  # Let AppKit and WebKit use the guest language instead of English-only defaults.
  plutil -insert CFBundleDevelopmentRegion -string en "$app/Contents/Info.plist"
  plutil -insert CFBundleLocalizations -json '["en","zh-Hans","zh-Hant"]' "$app/Contents/Info.plist"
fi
plutil -lint "$app/Contents/Info.plist"
codesign --force --sign - --options runtime "$resources/bin/boreal-lab-core"
codesign --force --sign - --options runtime "$app"
codesign --verify --deep --strict "$app"
printf '%s\n' "$app"
