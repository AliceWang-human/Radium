# Build Barium for macOS

> This historical guide covers the Barium Electron package. For Radium v1.0.6 on macOS, see [release packaging](../rust-desktop/UPDATES.md) and [maintenance](../docs/maintenance.md).

[Home](../README.en.md) · [简体中文](README.md) · [Installation guide](../docs/guide.en.md)

The [read-only Rust Lab prototype](../rust-lab/README.md) has separate build and test scripts. The existing Electron build does not require Rust.

The first release was built on a Mac with Apple silicon using Xcode Command Line Tools, Node.js 26, npm, and Go 1.26.10. Use a regular user account. Start in the repository root and run the following sections in the same shell.

## Prepare dependencies

```sh
cd desktop
npm ci
npm run fetch:dashboard
cd ../core-daemon
go mod download
go mod verify
cd ../desktop
npm run build:icons
npm run typecheck
```

The first build needs internet access to fetch dependencies. The dashboard download is pinned to an upstream commit and checked against an archive digest. Bundled rule sets live in [app/src/main/assets/rulesets](../app/src/main/assets/rulesets). Build the desktop app, core, and network helper from the same source revision.

## Run isolated tests and package Barium Lab

Continue in `desktop/` with the dependencies cached.

```sh
npm run test:mac
npm run dist:mac
```

The test script uses a temporary home directory, runs core regression tests in a sandbox, and repeats the desktop tests three times. The default package, Barium Lab, has its own data directory. It listens only on the local port and ships without the privileged network helper.

## Build the release app

Run these commands from `desktop/`.

```sh
npm run dist:mac:release
node scripts/check-public-package.mjs dist/release/mac-arm64/Barium.app
node ../scripts/third_party.mjs --check
stage=$(mktemp -d /private/tmp/barium-check.XXXXXXXX)
ditto dist/release/mac-arm64/Barium.app "$stage/Barium.app"
python3 -B ../scripts/test_mac_release_rules.py "$stage/Barium.app"
```

Before publishing, run three rounds of tests with the packaged rules. Each round starts a fresh core in Global and Rule modes and checks new routes, existing streams and port release on stop. The script uses Python 3, loopback fixtures and an empty temporary profile. You can remove the temporary app copy after testing.

The output goes to `desktop/dist/release/`. The release app uses its network helper for System Proxy and TUN. Building the app does not install the service, change proxy settings, or launch the client. The build checks the helper's digest. Keep [LICENSE](../LICENSE), [NOTICE](../NOTICE), [COPYRIGHT.md](../COPYRIGHT.md), and [third-party notices](../THIRD_PARTY_NOTICES.txt) in the package.

## Publish a stable release

1. Update `version` and `displayVersion` in [desktop/package.json](package.json) and update the [lockfile](package-lock.json). Use a three-part version and a tag such as `v1.0.0`.
2. Confirm that [release-source.json](src/shared/release-source.json) points to this repository. If dependencies changed, regenerate the third-party notices as described in [third_party.mjs](../scripts/third_party.mjs).
3. Test and build the release from the same commit. Verify the version, signature, and package contents, then generate `SHA256SUMS.txt`.
4. Publish a GitHub release under the matching tag with the installer and checksum file. Drafts and prereleases do not trigger stable update notifications.
