#!/usr/bin/env bash
# The Rust desktop pilot is validated on Sonoma. Leave the minimum OS of
# existing products and the previous read-only Lab build unchanged.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ "$(uname -s)/$(uname -m)" == Darwin/arm64 && "$EUID" != 0 ]]
[[ "$(sw_vers -productVersion)" == 14.* ]] || { echo "Phase 2 QA uses macOS 14" >&2; exit 1; }
export CARGO_NET_OFFLINE=true MACOSX_DEPLOYMENT_TARGET=13.0
node rust-desktop/ui/build.mjs
node rust-desktop/ui/test-menu.cjs
(
  cd rust-desktop
  cargo fmt --check
  cargo test --locked --release
  cargo clippy --locked --release --all-targets -- -D warnings
)
if [[ $# == 0 ]]; then exit 0; fi
app="$1"
[[ "$app" = /* && -x "$app/Contents/MacOS/barium-rust-desktop" ]]
codesign --verify --deep --strict "$app"
[[ "$(plutil -extract CFBundleIdentifier raw "$app/Contents/Info.plist")" == io.github.beargrandfather.boreallab.rust.desktop ]]
for locale in en zh-Hans zh-Hant; do
  plutil -extract CFBundleLocalizations json -o - "$app/Contents/Info.plist" | grep -Fq "$locale"
done
resources="$app/Contents/Resources"
[[ "$(ls -A "$resources/bin")" == boreal-lab-core ]]
stage="$(mktemp -d /private/tmp/barium-desktop-check.XXXXXXXX)"
trap 'rm -rf -- "$stage"' EXIT
mkdir "$stage/home" "$stage/resources" "$stage/tmp"
cp -R "$resources/bin" "$resources/rulesets" "$stage/resources/"
testbin="$(cd rust-desktop && cargo test --locked --release --no-run --message-format=json |
  node -e 'for(const line of require("fs").readFileSync(0,"utf8").trim().split("\n")) {
    const msg=JSON.parse(line)
    if (msg.executable && msg.target.name==="barium-rust-desktop") console.log(msg.executable)
  }')"
cp "$testbin" "$stage/tests"
(
  cd "$stage"
  export HOME="$stage/home" CFFIXED_USER_HOME="$stage/home" TMPDIR="$stage/tmp"
  export BARIUM_DESKTOP_RESOURCES="$stage/resources"
  /usr/bin/sandbox-exec -D ROOT="$stage" -p '(version 1)
  (allow default)
  (deny file-read* (subpath "/Users") (subpath "/Applications") (subpath "/Volumes")
                   (subpath "/Library/Keychains") (subpath "/Library/PrivilegedHelperTools"))
  (deny file-write* (require-not (require-any (subpath (param "ROOT")) (literal "/dev/null"))))
  (deny network*)' "$stage/tests" --ignored --test-threads=1
)
python3 -B rust-desktop/smoke.py "$app"
