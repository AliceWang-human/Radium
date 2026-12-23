#!/usr/bin/env bash
# Tests only the Rust prototype. Existing Electron/Go suites remain independent.
set -euo pipefail
[[ "$(uname -s)/$(uname -m)" == Darwin/arm64 && "$EUID" != 0 ]] || exit 1
cd "$(dirname "$0")/.."
export MACOSX_DEPLOYMENT_TARGET=13.0
export CARGO_NET_OFFLINE=true GOPROXY=off GOTOOLCHAIN=local
python3 -B rust-lab/bench/test_gate.py -v
node --test rust-lab/ui/test.mjs
node rust-lab/ui/build.mjs
(
  cd rust-lab
  cargo fmt --check
  cargo test --locked
  cargo clippy --locked --all-targets --features desktop --release -- -D warnings
)
if [[ $# -eq 0 ]]; then exit 0; fi
app="$1"
[[ "$app" = /* && -x "$app/Contents/MacOS/barium-rust-lab" ]]
codesign --verify --deep --strict "$app"
resources="$app/Contents/Resources"
test ! -e "$resources/bin/boreal-network"
test ! -e "$resources/bin/boreal-core"
stage="$(mktemp -d /private/tmp/barium-lab-test.XXXXXXXX)"
trap 'rm -rf -- "$stage"' EXIT
mkdir "$stage/home" "$stage/resources" "$stage/tmp"
cp -R "$resources/bin" "$resources/rulesets" "$stage/resources/"
testbin="$(cd rust-lab && cargo test --locked --test lifecycle --no-run --message-format=json |
  node -e 'for(const line of require("fs").readFileSync(0,"utf8").trim().split("\n")) {
    const msg=JSON.parse(line)
    if (msg.executable && msg.target.name==="lifecycle") console.log(msg.executable)
  }')"
cp "$testbin" "$stage/lifecycle"
(
  cd "$stage"
  export HOME="$stage/home" CFFIXED_USER_HOME="$stage/home" TMPDIR="$stage/tmp"
  export BARIUM_LAB_RESOURCES="$stage/resources"
  # Prove the real handshake succeeds without the user's home, keychain,
  # privileged helper, network access or writable paths outside this fixture.
  /usr/bin/sandbox-exec -D ROOT="$stage" -p '(version 1)
  (allow default)
  (deny file-read* (subpath "/Users") (subpath "/Applications") (subpath "/Volumes")
                   (subpath "/Library/Keychains") (subpath "/Library/PrivilegedHelperTools"))
  (deny file-write* (require-not (require-any (subpath (param "ROOT")) (literal "/dev/null"))))
  (deny network*)' "$stage/lifecycle" --ignored --exact bundled_real_core
)
python3 -B rust-lab/bench/run.py "$app"
python3 -B rust-lab/bench/duplicate.py "$app"
