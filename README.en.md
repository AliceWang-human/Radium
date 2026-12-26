<div align="center">
  <img src="rust-desktop/icons/radium.png" width="96" alt="Radium">
  <h1>Radium</h1>
  <p><strong>An open-source macOS proxy client with routing by app and website</strong></p>
  <p>
    <a href="docs/en.md"><img src="docs/badges/website.svg" alt="Website · Radium" height="20"></a>
    <a href="https://github.com/AliceWang-human/Radium/releases/latest"><img src="docs/badges/release.svg" alt="Radium · v1.0.4" height="20"></a>
    <a href="#getting-started"><img src="docs/badges/platform.svg" alt="Platform · macOS 14" height="20"></a>
    <a href="https://github.com/SagerNet/sing-box"><img src="docs/badges/core.svg" alt="Core · sing-box" height="20"></a>
    <a href="#cloud-sync"><img src="docs/badges/cloud.svg" alt="Cloud · WebDAV" height="20"></a>
    <a href="LICENSE"><img src="docs/badges/license.svg" alt="License · GPL-3.0-or-later" height="20"></a>
  </p>
  <p><a href="README.md">简体中文</a> &nbsp;|&nbsp; <strong>English</strong> &nbsp;|&nbsp; <a href="docs/en.md">Project website</a></p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.4/Radium-v1.0.4-macos-arm64.dmg"><img src="docs/badges/download-en.svg" width="330" alt="Download Radium for Apple Silicon (DMG)"></a>
  </p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/tag/v1.0.4">v1.0.4 release</a> &nbsp;|&nbsp;
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.4/SHA256SUMS">SHA-256</a> &nbsp;|&nbsp;
    <a href="docs/releases/v1.0.4.md#english">Release notes</a>
  </p>
</div>

> **I recommend downloading and installing [Radium v1.0.4](https://github.com/AliceWang-human/Radium/releases/tag/v1.0.4) directly.** If you’re using an older version, please read the [upgrade guide](#upgrading) first.
>
> Other commitments will leave me less time for regular updates for a while. I’ll still prioritize critical bugs and release fixes as soon as possible. Thank you for your patience and support!

Tested on macOS 14 on Apple Silicon. The app is ad hoc signed and has not been notarized by Apple. Bring your own servers or subscription.

Keep intranet traffic local while Git uses a proxy. Save those choices as a routing plan and keep them when you switch servers. Open **Connections** to see which app made a request, where it went and which rule matched.

## What’s new in v1.0.4

- **Watch live speeds from the sidebar.** Download and upload rates stay visible while you switch servers or read logs. They match the dashboard and return to zero when you disconnect.
- **Find tools by task.** There are 14 entries in five groups. Open Rule Sets directly and scroll the list and detail panes independently. Network Services now includes an optional read-only MCP service for local clients.
- **Check your address after disconnecting.** The dashboard refreshes your direct IP and organization once when you open Radium disconnected or finish restoring the network. [Control automatic lookups](#language-updates-and-privacy)
- **Stay connected until you confirm an update.** Starting with this version, **Update and Restart** closes Radium’s connections, restores the network, installs the update and reopens the app. Cancelling keeps your connection active.

[Full release notes](docs/releases/v1.0.4.md#english) · [Upgrading from v1.0.3](#upgrading) · [Compiling Radium](rust-desktop/UPDATES.md)

![Radium v1.0.4 with live speeds at the bottom of the sidebar and the Rule Sets pane open](docs/images/tools-en.png)

_This v1.0.4 screenshot uses sample data. All server names, groups and latencies below are examples. Some images show earlier releases._

## Getting started

**Verify a manual download.** Save the DMG and the `SHA256SUMS` file linked as **SHA-256** in the same folder. In Terminal, run `shasum -a 256 -c SHA256SUMS` from that folder. Look for `OK` next to the DMG. If the check fails, verify the version and source of both files before installing.

1. Open the DMG, drag **Radium** to Applications and launch `/Applications/Radium.app`. Check that another proxy is not using the same port or managing the system network.
2. Add a subscription under **Profiles** or import a server link under **Proxies**. Run a latency test and choose a server.
3. If needed, grant access under **Tools → System & Data → Settings → Network permissions**. Choose Rule mode on the dashboard and connect. This enables System Proxy by default. Disconnect turns off both System Proxy and TUN.

### Tools and live speeds

The lower left corner shows the connection state and current download (↓) and upload (↑) speeds. The tools list scrolls independently of the detail pane.

| Group | Tools |
| --- | --- |
| Monitoring | Traffic Statistics, Connections, Logs |
| Routing & Rules | Routing, Rule Sets, Per-App Proxy |
| Network Services | Tailscale, MCP Service, Developer Tools |
| System & Data | Settings, Cloud Sync, Data Directory |
| Versions & Updates | Software Update, Core |

The local MCP service is off by default. Token holders can read status and traffic totals. Quitting Radium stops the service and invalidates the token.

### Upgrading

Before upgrading, export an encrypted backup under **Profiles → Full configuration** and keep the password somewhere safe.

| How you’re updating | Steps |
| --- | --- |
| In the v1.0.3 app | Download v1.0.4 under **Tools → Software Update**. Once verified, disconnect manually and choose **Install and Restart**. |
| From a DMG | Disconnect and quit Radium completely. Drag Radium into Applications, choose **Replace** and open the installed app. |
| From v1.0.4 to a newer version | Go to **Tools → Versions & Updates → Software Update**. Download the update and confirm **Update and Restart**. If the network has not fully recovered, installation pauses and Radium keeps the verified package. |

After restarting, check your subscriptions, selected server and routing plan. If prompted, renew access under **Tools → System & Data → Settings → Network permissions**.

**Still seeing the old white border in the Dock?** Quit Radium and launch it once from the existing Dock icon. You can leave the icon and system caches in place.

If a test version is numbered 1.0.4 or higher, keep the original installer and follow the manual upgrade steps. The updater skips matching and older versions. Barium and Radium keep separate data and both use port 17891 by default.

<details>
<summary>Switch between policy groups and servers</summary>

![Policy groups in Radium](docs/images/groups-en.png)

Choose **Servers** at the top left of Proxies to search by name, host or path. You can return to **Policy groups** without changing the selected route.

![Servers in the current group](docs/images/servers-en.png)

</details>

## Everyday routing

### System Proxy and TUN

Start with System Proxy. For apps that ignore system proxy settings, enable TUN and choose apps under **Tools → Routing & Rules → Per-App Proxy**. The selected mode and routing rules determine which connections go through a proxy.

Copy the HTTP or SOCKS5 address from the menu bar. For a terminal session, start the core and paste the command from **Tools → Network Services → Developer Tools** into your shell. Its effect ends when you close that session. The Git, npm, pnpm, pip and Cargo settings on that page apply only to files in Radium’s private directory.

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

Connect your WebDAV server under **Tools → System & Data → Cloud Sync**. When Radium first encounters an existing backup or another Mac changes it, compare group, server and rule counts before overwriting. If the server cannot provide a strong version tag, choose a new backup filename.

## Language, updates and privacy

Choose Simplified Chinese, Traditional Chinese, English or the system language. Update dialogs show the release notes in that language. Automatic checks contact GitHub and can be disabled in Settings. Radium verifies the download and asks before installing. If the new app fails to start, the updater attempts to restore the previous app. Keep a separate configuration backup.

When Radium starts without an active proxy or finishes disconnecting, it checks the direct IP address and organization once over HTTPS. IPQuery sees your direct IP. To opt out, turn off **Refresh direct IP automatically** in **Tools → System & Data → Settings**. When the window is hidden, the lookup waits until you return.

Subscription updates, latency tests, exit IP checks and rule downloads contact their respective services. WebDAV sends backups to the server you specify. Remove credentials, subscription URLs and personal network details from bug reports.

## Credits and license

Rust and Tauri manage windows, the menu bar, background operation and updates. The React interface runs in system WebKit. The Go core uses [sing-box](https://github.com/SagerNet/sing-box). [Build and test instructions](rust-desktop/UPDATES.md)

Radium builds on [Barium](https://github.com/AliceWang-human/Barium) and [HacBox](https://github.com/hacrubin/HacBox) and is maintained independently. Thanks to the upstream authors and contributors. The project is licensed under **GPL-3.0-or-later**. See the [icon credits and historical artwork license](rust-desktop/icons/SOURCE.md). Brand rights are reserved. Third-party components retain their own licenses.

[License](LICENSE) · [Notice](NOTICE) · [Copyright](COPYRIGHT.md) · [Third-party notices](THIRD_PARTY_NOTICES.txt)
