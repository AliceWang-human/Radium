#!/usr/bin/env bash
# Build, but never launch, install, authorize or register the network experiment.
set -euo pipefail
[[ "$(uname -s)/$(uname -m)" == Darwin/arm64 && "$EUID" != 0 ]] || exit 1
cd "$(dirname "$0")/.."
export MACOSX_DEPLOYMENT_TARGET=13.0
unset HACBOX_TARGET_OS HACBOX_TARGET_ARCH BOREAL_PHASE11_CORE GOOS GOARCH GOFLAGS
crate=rust-desktop
config="$crate/tauri.network.conf.json"
features=network
version="$(plutil -extract version raw "$config")"
build_number=3
check_flags=(--check)
case "${1:-}" in
  '') [[ "$#" == 0 ]] ;;
  --updater) [[ "$#" == 1 ]]; features=updater; build_number="$(plutil -extract bundle.macOS.bundleVersion raw "$config")" ;;
  --qa-updater)
    [[ "$#" == 2 && "${BARIUM_QA_FEED_SHA256:-}" =~ ^[0-9a-f]{64}(,[0-9a-f]{64})*$ ]]
    features=qa-updater; version="$2"; build_number="$2"; check_flags+=("--qa-version=$2") ;;
  *) exit 1 ;;
esac
node scripts/radium-release.mjs "${check_flags[@]}" --channel="$features"
name="$(plutil -extract productName raw "$config")"
identifier="$(plutil -extract identifier raw "$config")"
[[ "$name" == Radium && "$identifier" == io.github.beargrandfather.boreallab.rust.network ]]
exe=barium-rust-desktop
mkdir -p "$crate/out"
build="$(mktemp -d "$PWD/$crate/out/network.XXXXXXXX")"
app="$build/$name.app"
resources="$app/Contents/Resources"
mkdir -p "$app/Contents/MacOS" "$resources/bin" "$resources/rulesets"
BARIUM_RUST_NETWORK=1 node "$crate/ui/build.mjs"
(
  cd "$crate"
  export TAURI_CONFIG="$(node -e 'const c = require("./tauri.network.conf.json"); c.version=process.argv[1]; console.log(JSON.stringify(c))' "$version")"
  cargo build --release --features "$features" --locked
  target="$(cargo metadata --format-version 1 --no-deps --locked | node -p 'JSON.parse(require("fs").readFileSync(0)).target_directory')"
  cp "$target/release/$exe" "$app/Contents/MacOS/"
  if [[ "$features" != network ]]; then
    mkdir "$app/Contents/Helpers"
    cp "$target/release/barium-swap" "$app/Contents/Helpers/BariumSwap"
    codesign --force --sign - --options runtime "$app/Contents/Helpers/BariumSwap"
  fi
  cargo metadata --format-version 1 --features "$features" --locked --filter-platform aarch64-apple-darwin |
    node -e 'const {packages} = JSON.parse(require("fs").readFileSync(0))
      for (const p of packages) console.log(p.name, p.version, p.license ?? p.license_file ?? "local", p.repository ?? "")'
) > "$resources/rust-dependencies.txt"
(
  cd core-daemon
  export GOENV=off GOWORK=off CGO_ENABLED=0
  helper="$resources/bin/boreal-network"
  core="$resources/bin/boreal-core"
  # A checkout and its source archive must produce the same helper binding.
  identity=mac_release,mac_rust_network
  helper_tags="$identity,mac_network_helper"
  # User-data writers transfer files to the login UID. The helper must
  # retain ownership of its private recovery journal across restarts.
  go list -mod=readonly -deps -tags "$helper_tags" ./cmd/boreal-network > "$build/helper-deps.txt"
  if grep -E '/(core-shared|core-daemon/internal/(store|rpc|model|keychain|engine|parser|userfile)|sing-box)(/|$)' "$build/helper-deps.txt"; then
    echo "Unexpected dependency in the network helper" >&2
    exit 1
  fi
  go build -buildvcs=false -mod=readonly -trimpath -ldflags '-s -w' -tags "$helper_tags" -o "$helper" ./cmd/boreal-network
  codesign --force --sign - --options runtime "$helper"
  digest="$(shasum -a 256 "$helper" | awk '{print $1}')"
  version="$(awk '$1 == "github.com/sagernet/sing-box" {print $2}' go.mod)"
  [[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && "${#digest}" == 64 ]]
  flags="-s -w -X github.com/sagernet/sing-box/constant.Version=${version#v}"
  flags="$flags -X github.com/hacrubin/hacbox/core-daemon/internal/elevate.helperSHA256=$digest"
  tags="$identity,with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,with_openvpn,with_openconnect,with_tailscale"
  go run -mod=readonly ../scripts/with_clash_names.go go build -buildvcs=false -mod=readonly -trimpath \
    -tags "$tags" -ldflags "$flags" -o "$core" ./cmd/hacbox-core
  codesign --force --sign - --options runtime "$core"
)
cp app/src/main/assets/rulesets/*.srs "$resources/rulesets/"
node scripts/macos/dashboard/install.mjs "$resources"
cp licenses/sing-box-dashboard.txt "$resources/"
if [[ "$features" == updater ]]; then
  node scripts/third_party.mjs --bin-dir "$resources/bin" --check
fi
cp LICENSE NOTICE COPYRIGHT.md THIRD_PARTY_NOTICES.txt "$resources/"
cp "$crate/icons/SOURCE.md" "$resources/icon-source.md"
# Distinguish the transparent artwork from the old cached icon resource.
cp "$crate/icons/Radium.icns" "$resources/RadiumRounded.icns"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>$name</string>
<key>CFBundleDisplayName</key><string>$name</string>
<key>CFBundleExecutable</key><string>$exe</string>
<key>CFBundleIconFile</key><string>RadiumRounded.icns</string>
<key>CFBundleIdentifier</key><string>$identifier</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>$build_number</string>
<key>CFBundleShortVersionString</key><string>$version</string>
<key>CFBundleDevelopmentRegion</key><string>en</string>
<key>CFBundleLocalizations</key><array><string>en</string><string>zh-Hans</string><string>zh-Hant</string></array>
<key>NSHighResolutionCapable</key><true/>
<key>LSMinimumSystemVersion</key><string>13.0</string>
</dict></plist>
PLIST
plutil -lint "$app/Contents/Info.plist"
BARIUM_FEATURES="$features" node --input-type=module -e '
  import { macNotice, MAC_NOTICE_REVISION, MAC_NETWORK_NOTICE_REVISION } from "./desktop/src/shared/mac-disclaimer.ts"
  const updates = process.env.BARIUM_FEATURES !== "network"
  const notice = {
    revision: updates ? MAC_NETWORK_NOTICE_REVISION : MAC_NOTICE_REVISION,
    en: macNotice("en", false, true, updates),
    zh: macNotice("zh-CN", false, true, updates),
    tw: macNotice("zh-TW", false, true, updates)
  }
  for (const locale of ["en", "zh", "tw"]) {
    const {title, agree, exit, exitFailed, exitHint, paragraphs} = notice[locale]
    if (!Array.isArray(paragraphs) || !paragraphs.length ||
        ![title, agree, exit, exitFailed, exitHint, ...paragraphs].every(s => typeof s === "string" && s.trim())) {
      throw new Error("Invalid network notice for " + locale)
    }
  }
  console.log(JSON.stringify(notice))
' > "$resources/network-notice.json"
codesign --force --sign - --options runtime "$app"
codesign --verify --deep --strict "$app"
printf '%s\n' "$app"
