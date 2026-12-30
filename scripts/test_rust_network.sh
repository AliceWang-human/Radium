#!/usr/bin/env bash
# Run only isolated fixtures. Never launch the application, helper or a live network.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $# -le 1 && "$(uname -s)/$(uname -m)" == Darwin/arm64 && "$(sw_vers -productVersion)" == 14.* && "$EUID" != 0 ]]
export CARGO_NET_OFFLINE=true MACOSX_DEPLOYMENT_TARGET=13.0
feature=network
if [[ "${BARIUM_TEST_UPDATER:-0}" == 1 ]]; then feature=updater; fi
export TAURI_CONFIG="$(cat rust-desktop/tauri.network.conf.json)"
shasum -a 256 -c rust-desktop/icons/SHA256SUMS
# sips creates a private system temporary file outside TMPDIR. Exercise
# conversion only on our icon in a disposable bundle, never on installed apps.
(
  export RADIUM_ICON_FIXTURE="$PWD/rust-desktop/icons/Radium.icns"
  cd core-daemon
  GOTOOLCHAIN=local GOPROXY=off CGO_ENABLED=0 go test -mod=readonly -trimpath -count=1 \
    -run '^TestMacAppBundleResources$' ./internal/appscan
)
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy BARIUM_DESKTOP_RESOURCES
BARIUM_RUST_NETWORK=1 node rust-desktop/ui/build.mjs
node - <<'NODE'
const assert = require('node:assert/strict')
const fs = require('node:fs')
const cfg = require('./rust-desktop/tauri.network.conf.json')
assert.equal(cfg.productName, 'Radium')
assert.equal(cfg.app.windows[0].title, cfg.productName)
assert.deepEqual(cfg.bundle.icon, ['icons/radium.png'])
const html = fs.readFileSync('rust-desktop/ui/dist/index.html', 'utf8')
assert(html.includes('<title>Radium</title>') && html.includes('正在启动 Radium'))
const icon = fs.readFileSync('desktop/src/renderer/src/assets/radium.png')
const assets = 'rust-desktop/ui/dist/assets/'
assert(fs.readdirSync(assets).some(f => {
  const data = fs.readFileSync(assets + f)
  return data.equals(icon) || (f.endsWith('.js') && data.includes(icon.toString('base64')))
}), 'Renderer is missing the Radium sidebar icon')
NODE
node rust-desktop/ui/test-menu.cjs
node rust-desktop/ui/test-sharing.cjs
node --test desktop/scripts/test-{review,review-105,mac-backup,subscription-ui}.cjs
node rust-desktop/ui/check-qr.cjs
(
  cd rust-desktop
  cargo fmt --check
  cargo test --locked --release --features "$feature"
  cargo clippy --locked --release --features "$feature" --all-targets -- -D warnings
)
if [[ $# == 0 ]]; then exit 0; fi
app="$1"
[[ "$app" = /*/"Radium.app" && -d "$app" && ! -L "$app" ]]
[[ -z "$(find "$app" -type l -print -quit)" ]]
codesign --verify --deep --strict "$app"
plist="$app/Contents/Info.plist"
[[ "$(plutil -extract CFBundleIdentifier raw "$plist")" == io.github.beargrandfather.boreallab.rust.network ]]
[[ "$(plutil -extract CFBundleName raw "$plist")" == "Radium" ]]
[[ "$(plutil -extract CFBundleDisplayName raw "$plist")" == Radium ]]
[[ "$(plutil -extract CFBundleIconFile raw "$plist")" == RadiumRounded.icns ]]
[[ "$(plutil -extract CFBundleExecutable raw "$plist")" == barium-rust-desktop ]]
[[ "$(ls -A "$app/Contents/MacOS")" == barium-rust-desktop ]]
for locale in en zh-Hans zh-Hant; do
  plutil -extract CFBundleLocalizations json -o - "$plist" | grep -Fq "$locale"
done
res="$app/Contents/Resources"
[[ "$(LC_ALL=C ls -A "$res/bin")" == $'boreal-core\nboreal-network' ]]
for executable in "$app/Contents/MacOS/barium-rust-desktop" "$res/bin/boreal-core" "$res/bin/boreal-network"; do
  [[ -f "$executable" && -x "$executable" && ! -u "$executable" && ! -g "$executable" ]]
  codesign --verify --strict "$executable"
  lipo "$executable" -verify_arch arm64
done
# Inspect the embedded binding as data. The helper remains outside the sandbox.
node - "$res" <<'NODE'
const { readFileSync } = require('node:fs')
const { createHash } = require('node:crypto')
const assert = require('node:assert/strict')
const read = file => readFileSync(process.argv[2] + '/' + file)
const digest = createHash('sha256').update(read('bin/boreal-network')).digest('hex')
assert(read('bin/boreal-core').includes(digest), 'helper digest missing from the core')
const notice = JSON.parse(read('network-notice.json'))
assert(Number.isSafeInteger(notice.revision) && notice.revision > 0)
for (const lang of ['en', 'zh', 'tw']) {
  const { title, agree, exit, exitFailed, exitHint, paragraphs } = notice[lang]
  assert(title && agree && exit && exitFailed && exitHint && paragraphs.join(' ').includes('Radium'))
}
NODE
echo 'PASS Radium bundle identity, signatures, arm64, helper binding and notice'
umask 077
stage="$(mktemp -d /private/tmp/barium-network-check.XXXXXXXX)"
trap 'rm -rf -- "$stage"' EXIT
cmp rust-desktop/icons/Radium.icns "$res/RadiumRounded.icns"
iconutil -c iconset "$res/RadiumRounded.icns" -o "$stage/Radium.iconset"
go run scripts/macos/icons/main.go verify "$stage/Radium.iconset"
echo 'PASS all ten app icon sizes'
mkdir -p "$stage/home" "$stage/resources/bin" "$stage/resources/rulesets" "$stage/tmp"
cp "$res/bin/boreal-core" "$stage/resources/bin/"
cp "$res/rulesets/"*.srs "$stage/resources/rulesets/"
[[ "$(ls -A "$stage/resources/bin")" == boreal-core ]]
codesign --verify --strict "$stage/resources/bin/boreal-core"
testbin="$(cd rust-desktop && cargo test --locked --release --features "$feature" --no-run --message-format=json |
  node -e 'for (const line of require("fs").readFileSync(0,"utf8").trim().split("\n")) {
    const msg = JSON.parse(line)
    if (msg.executable && msg.target.name === "barium-rust-desktop" && msg.profile.test) console.log(msg.executable)
  }')"
[[ -x "$testbin" ]]
cp "$testbin" "$stage/tests"
(
  cd "$stage"
  export HOME="$stage/home" CFFIXED_USER_HOME="$stage/home" TMPDIR="$stage/tmp"
  export BARIUM_DESKTOP_RESOURCES="$stage/resources"
  fence='(version 1)
  (allow default)
  (deny file-read* (subpath "/Users") (subpath "/Applications") (subpath "/Volumes")
                   (subpath "/Library/Keychains") (subpath "/Library/PrivilegedHelperTools"))
  (deny file-write* (require-not (require-any (subpath (param "ROOT")) (literal "/dev/null"))))
  (deny process-exec (require-not (require-any (literal (string-append (param "ROOT") "/tests"))
                   (literal (string-append (param "ROOT") "/resources/bin/boreal-core")))))
  (deny network*)'
  /usr/bin/sandbox-exec -D ROOT="$stage" -p "$fence" "$stage/tests" --ignored --test-threads=1 --exact \
     core::tests::bundled_workflows backup::tests::bundled_backup | tee results
  grep -Fq 'test result: ok. 2 passed; 0 failed' results
  if [[ "$feature" == updater ]]; then
    # The real handoff verifier invokes the system lsof for the test core's
    # exact PID and listening socket before trusting the background channel.
    loopback='(allow process-exec (literal "/usr/sbin/lsof"))
      (allow network-bind network-inbound (local ip "localhost:*"))
      (allow network-outbound (remote tcp "localhost:*"))'
    /usr/bin/sandbox-exec -D ROOT="$stage" -p "$fence$loopback" "$stage/tests" --ignored --test-threads=1 --exact \
      core::tests::bundled_update_disconnect | tee session-result
    grep -Fq 'test result: ok. 1 passed; 0 failed' session-result
  fi
)
