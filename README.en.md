<div align="center">
  <img src="rust-desktop/icons/radium.png" width="96" alt="Radium">
  <h1>Radium</h1>
  <p><strong>An open-source macOS proxy client with routing by app and website</strong></p>
  <p>
    <a href="docs/en.md"><img src="docs/badges/website.svg" alt="Website · Radium" height="20"></a>
    <a href="https://github.com/AliceWang-human/Radium/releases/latest"><img src="docs/badges/release.svg" alt="Radium · v1.0.3" height="20"></a>
    <a href="#getting-started"><img src="docs/badges/platform.svg" alt="Platform · macOS 14" height="20"></a>
    <a href="https://github.com/SagerNet/sing-box"><img src="docs/badges/core.svg" alt="Core · sing-box" height="20"></a>
    <a href="#cloud-sync"><img src="docs/badges/cloud.svg" alt="Cloud · WebDAV" height="20"></a>
    <a href="LICENSE"><img src="docs/badges/license.svg" alt="License · GPL-3.0-or-later" height="20"></a>
  </p>
  <p><a href="README.md">简体中文</a> &nbsp;|&nbsp; <strong>English</strong> &nbsp;|&nbsp; <a href="docs/en.md">Project website</a></p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.3/Radium-v1.0.3-macos-arm64.dmg"><img src="docs/badges/download-en.svg" width="330" alt="Download Radium for Apple Silicon (DMG)"></a>
  </p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/tag/v1.0.3">v1.0.3 release</a> &nbsp;|&nbsp;
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.3/SHA256SUMS">SHA-256</a> &nbsp;|&nbsp;
    <a href="docs/releases/v1.0.3.md#english">Release notes</a>
  </p>
</div>

> Tested on macOS 14 on Apple Silicon. The app is ad hoc signed and has not been notarized by Apple. Bring your own servers or subscription.

Stream video directly, route Git traffic through a proxy and keep your NAS on the local network. Save those choices as a routing plan and keep using it when you switch servers. Open **Connections** to see which app made a request, where it went and which rule matched.

## What’s new in v1.0.3

- **Keep the last complete subscription.** If any source fails to download during a refresh, Radium keeps the existing configuration. On the first import of servers only, you can use the servers that loaded successfully.
- **Switch views in Proxies.** Move between Policy groups and Servers without changing your route. Groups with identical names in different subscriptions show their own members.
- **Test a filtered list.** Batch tests and retries follow your current filters. Servers without a result show `--`. Review the visible servers that timed out in the current test before removing them.
- **Choose which traffic records to clear.** Start fresh charts today while keeping per-server totals, reset just the totals or clear both.

[Full release notes](docs/releases/v1.0.3.md#english) · [Upgrading](#upgrading) · [Build instructions](rust-desktop/UPDATES.md)

![Policy groups in Radium v1.0.3 with different servers for work and streaming](docs/images/groups-en.png)

<details>
<summary>Show the same group in the server list</summary>

![Server list with the original selection preserved](docs/images/servers-en.png)

Choose **Servers** at the top left of Proxies to search by name, host or path. Choose **Policy groups** to return. Your route stays the same.

</details>

_These two views use the v1.0.3 interface with fictional servers and sample latencies. Some screenshots below show earlier releases._

## Getting started

**Verify a manual download.** Save the DMG and the `SHA256SUMS` file linked as **SHA-256** in the same folder. In Terminal, run `shasum -a 256 -c SHA256SUMS` from that folder. Look for `OK` next to the DMG. If the check fails, verify the version and source of both files before installing.

1. Open the DMG, drag **Radium** to Applications and launch `/Applications/Radium.app`. Check that another proxy is not using the same port or managing the system network.
2. Add a subscription under **Profiles** or import a server link under **Proxies**. Run a latency test and choose a server.
3. If needed, grant access under **Tools → Settings → Network permissions**. Choose Rule mode on the dashboard and connect. This enables System Proxy by default. Disconnect turns off both System Proxy and TUN.

### Upgrading

Before upgrading from v1.0.2 or v1.0.1, export an encrypted backup under **Profiles → Full configuration** and keep the password somewhere safe.

- **In the app**, open **Tools → Software Update**. After the download is verified, disconnect and choose **Install and restart**.
- **With a DMG**, disconnect and quit Radium completely. Drag the new copy to Applications and choose **Replace**.

Reopen Radium and check your subscriptions, selected server and routing plan. If prompted, renew access under **Tools → Settings → Network permissions**.

**Still seeing the old white border in the Dock?** Quit Radium and launch it once from the existing Dock icon. You can leave the icon and system caches in place.

If a test build has a higher version number than 1.0.3, keep the original installer and follow the manual upgrade steps. The updater blocks downgrades. Barium and Radium keep separate data and both use port 17891 by default.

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

Under [**Tools → Routing**](docs/images/routing.png), put specific rules for domains, IPs, apps and rule sets before broader matches. A latency test only tells you how the test destination responded.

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
