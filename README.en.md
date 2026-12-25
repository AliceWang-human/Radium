<div align="center">
  <img src="rust-desktop/icons/radium.png" width="96" alt="Radium">
  <h1>Radium</h1>
  <p><strong>An open-source macOS proxy client with routing by app and website</strong></p>
  <p>
    <a href="docs/en.md"><img src="docs/badges/website.svg" alt="Website · Radium" height="20"></a>
    <a href="https://github.com/AliceWang-human/Radium/releases/latest"><img src="docs/badges/release.svg" alt="Radium · v1.0.2" height="20"></a>
    <a href="#getting-started"><img src="docs/badges/platform.svg" alt="Platform · macOS 14" height="20"></a>
    <a href="https://github.com/SagerNet/sing-box"><img src="docs/badges/core.svg" alt="Core · sing-box" height="20"></a>
    <a href="#cloud-sync"><img src="docs/badges/cloud.svg" alt="Cloud · WebDAV" height="20"></a>
    <a href="LICENSE"><img src="docs/badges/license.svg" alt="License · GPL-3.0-or-later" height="20"></a>
  </p>
  <p><a href="README.md">简体中文</a> &nbsp;|&nbsp; <strong>English</strong> &nbsp;|&nbsp; <a href="docs/en.md">Project website</a></p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.2/Radium-v1.0.2-macos-arm64.dmg"><img src="docs/badges/download-en.svg" width="330" alt="Download Radium for Apple Silicon (DMG)"></a>
  </p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/tag/v1.0.2">v1.0.2 release</a> &nbsp;|&nbsp;
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.2/SHA256SUMS">SHA-256</a> &nbsp;|&nbsp;
    <a href="docs/releases/v1.0.2.md#english">Release notes</a>
  </p>
</div>

> Tested on macOS 14 on Apple Silicon. The app is ad hoc signed and has not been notarized by Apple. Bring your own servers or subscription.

Stream video directly, route Git traffic through a proxy and keep your NAS on the local network. Save those choices as a routing plan and keep using it when you switch servers. Open **Connections** to see which app made a request, where it went and which rule matched.

## What’s new in v1.0.2

- **Keep your own servers and rules.** Manual imports go into local groups. Refreshing a full subscription preserves newly created local policy groups. Track each group’s progress and retry only failed updates.
- **Resume a latency test.** Keep completed results and retry the remaining checks. Review confirmed timeouts before removing servers, with one level of undo.
- **Take custom rules to another Mac.** Encrypted backups can include up to 8 MiB of custom rule files. Review missing files before restoring and compare changes before overwriting a WebDAV backup.
- **Check the Dock at a glance.** A green dot appears on the new blue R icon while the proxy core runs. Software Update shows a gentle glow and a sweep of light across the R, even when disconnected.

[Full release notes](docs/releases/v1.0.2.md#english) · [Upgrading](#upgrading) · [Build instructions](rust-desktop/UPDATES.md)

![A Radium routing plan with ordered rules and selected outbound routes](docs/images/routing.png)

_The screenshots show an earlier release on macOS 14 with fictional servers. The new release uses the blue R icon._

## Getting started

1. Open the DMG, drag **Radium** to Applications and launch `/Applications/Radium.app`. Check that another proxy is not using the same port or managing the system network.
2. Add a subscription under **Profiles** or import a server link under **Proxies**. Run a latency test and choose a server.
3. If needed, grant access under **Tools → Settings → Network permissions**. Choose Rule mode on the dashboard and connect. This enables System Proxy by default. Disconnect turns off both System Proxy and TUN.

### Upgrading

From v1.0.1, open **Tools → Software Update** to check for an update. For a manual upgrade, export an encrypted backup from **Profiles → Full configuration**, disconnect, quit Radium completely and drag the new copy to Applications. Choose **Replace**. If prompted, renew network access in the newly installed app’s settings.

**Still seeing the old white border in the Dock?** Quit Radium and launch it once from the existing Dock icon. You can leave the icon and system caches in place.

If a test build has a higher version number than 1.0.2, keep the original installer and follow the manual upgrade steps. The updater blocks downgrades. Barium and Radium keep separate data and both use port 17891 by default.

## Everyday routing

### System Proxy and TUN

Start with System Proxy. For apps that ignore system proxy settings, enable TUN and choose apps under **Tools → TUN Per-App**. The selected mode and routing rules determine which connections go through a proxy.

Copy the HTTP or SOCKS5 address from the menu bar. For a terminal session, start the core and paste the command from **Tools → Developer Tools** into your shell. Its effect ends when you close that session. The Git, npm, pnpm, pip and Cargo settings on that page apply only to files in Radium’s private directory.

<p align="center">
  <a href="docs/images/home.png"><img src="docs/images/home.png" width="49%" alt="Connection modes on the dashboard"></a>
  <a href="docs/images/dev.png"><img src="docs/images/dev.png" width="49%" alt="Developer tool proxy settings"></a>
</p>

### The page loads but the video stalls

A site can fetch a page and its video from different domains. Search for the process or hostname under **Tools → Connections**. Check the outbound route, matched rule and traffic for each connection. Adjust the route and reload the page to check new connections.

Under **Tools → Routing**, put specific rules for domains, IPs, apps and rule sets before broader matches. A latency test only tells you how the test destination responded.

### Keep downloads running in the background

Switch servers, inspect status and copy addresses from the menu bar. Radium can unload its hidden window while the menu bar and core stay active. In core-only mode, the interface quits after the handoff succeeds. Reopen Radium to manage the running session. The Dock dot reflects core status. Use Connections to check a particular site.

## Sharing and migration

| Goal | Where to start | What you get |
| --- | --- | --- |
| Share one server | Proxies → server menu | A link or QR code |
| Take a selection with you | Proxies → Share | A snapshot as text or individual QR codes |
| Keep another device up to date | Profiles → group menu | The original subscription URL after confirmation |
| Move to a new Mac | Profiles → Full configuration | An encrypted backup to preview before replacing local settings |

QR codes are generated locally. Save them as PNG files or import them from images. Links, text files and QR codes may contain credentials. A subscription URL may grant ongoing access. Share only with authorized recipients.

### Cloud sync

Connect your WebDAV server under **Tools → Cloud Sync**. When Radium first encounters an existing backup or another Mac changes it, compare group, server and rule counts before overwriting. If the server cannot provide a strong version tag, choose a new backup filename.

## Language, updates and privacy

Choose Simplified Chinese, Traditional Chinese, English or the system language. Update dialogs show the release notes in that language. Automatic checks contact GitHub and can be disabled in Settings. Radium verifies the download and asks before installing. If the new app fails to start, the updater attempts to restore the previous app. Keep a separate configuration backup.

Subscription updates, latency tests, exit IP checks and rule downloads contact their respective services. WebDAV sends backups to the server you specify. Remove credentials, subscription URLs and personal network details from bug reports.

## Credits and license

Rust and Tauri manage windows, the menu bar, background operation and updates. The React interface runs in system WebKit. The Go core uses [sing-box](https://github.com/SagerNet/sing-box). [Build and test instructions](rust-desktop/UPDATES.md)

Radium builds on [Barium](https://github.com/AliceWang-human/Barium) and [HacBox](https://github.com/hacrubin/HacBox) and is maintained independently. Thanks to the upstream authors and contributors. The project is licensed under **GPL-3.0-or-later**. See the [icon credits and historical artwork license](rust-desktop/icons/SOURCE.md). Brand rights are reserved. Third-party components retain their own licenses.

[License](LICENSE) · [Notice](NOTICE) · [Copyright](COPYRIGHT.md) · [Third-party notices](THIRD_PARTY_NOTICES.txt)
