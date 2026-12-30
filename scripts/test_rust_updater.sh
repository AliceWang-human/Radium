#!/usr/bin/env bash
# Test both channels, including the replacement helper. No production app launches.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $# -le 1 && "$(uname -sm)" == "Darwin arm64" && "$(sw_vers -productVersion)" == 14.* && "$EUID" != 0 ]]
export CARGO_NET_OFFLINE=true MACOSX_DEPLOYMENT_TARGET=13.0
export TAURI_CONFIG="$(cat rust-desktop/tauri.network.conf.json)"
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy BARIUM_DESKTOP_RESOURCES BARIUM_QA_FAIL_BOOT BARIUM_QA_FAIL_SWAP BARIUM_QA_FEED_SHA256
BARIUM_RUST_NETWORK=1 node rust-desktop/ui/build.mjs
node --test rust-desktop/ui/test-menu.cjs desktop/scripts/test-{mac-update-ui,mac-disclaimer,mac-local-port,mac-per-app,release-notes}.cjs
(
  cd rust-desktop
  cargo fmt --check
  for flag in updater qa-updater; do
    cargo test --locked --release --features "$flag"
    cargo clippy --locked --release --features "$flag" --all-targets -- -D warnings
  done
  BARIUM_QA_FAIL_SWAP=1 cargo test --locked --release --features qa-updater \
    --bin barium-swap exchange_failure_requires_explicit_qa_flag
)
if [[ $# == 1 ]]; then
  swap="$1/Contents/Helpers/BariumSwap"
  [[ -x "$swap" && ! -L "$swap" && ! -g "$swap" && ! -u "$swap" ]]
  codesign --verify --strict "$swap"
  lipo "$swap" -verify_arch arm64
  BARIUM_TEST_UPDATER=1 bash scripts/test_rust_network.sh "$1"
fi
