<div align="center">
  <img src="rust-desktop/icons/radium.png" width="96" alt="Radium">
  <h1>Radium</h1>
  <p><strong>An open-source macOS proxy client with routing by app and website</strong></p>
  <p>
    <a href="docs/en.md"><img src="docs/badges/website.svg" alt="Website · Radium" height="20"></a>
    <a href="https://github.com/AliceWang-human/Radium/releases/latest"><img src="docs/badges/release.svg" alt="Radium · v1.0.7" height="20"></a>
    <a href="#getting-started"><img src="docs/badges/platform.svg" alt="Platform · macOS 14" height="20"></a>
    <a href="https://github.com/SagerNet/sing-box"><img src="docs/badges/core.svg" alt="Core · sing-box" height="20"></a>
    <a href="#cloud-sync"><img src="docs/badges/cloud.svg" alt="Cloud · WebDAV" height="20"></a>
    <a href="LICENSE"><img src="docs/badges/license.svg" alt="License · GPL-3.0-or-later" height="20"></a>
  </p>
  <p><a href="README.md">简体中文</a> &nbsp;|&nbsp; <strong>English</strong> &nbsp;|&nbsp; <a href="docs/en.md">Project website</a></p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.7/Radium-v1.0.7-macos-arm64.dmg"><img src="docs/badges/download-en.svg" width="330" alt="Download Radium for Apple Silicon (DMG)"></a>
  </p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/tag/v1.0.7">v1.0.7 release</a> &nbsp;|&nbsp;
    <a href="docs/releases/v1.0.7.md#english">Release notes</a>
  </p>
</div>

> **We recommend installing v1.0.7.** If you use v1.0.6, you can [update in the app](#upgrading). This release fixes an issue that could prevent Radium from connecting or quitting after a Mac restart.
>
> Other commitments will slow down regular releases for a while. I’ll prioritize serious issues that affect connectivity or saved data and release fixes as soon as possible. Thank you for your patience and support.

Radium runs on Apple Silicon Macs and has been tested on macOS 14. Bring your own servers or subscription. The app is ad hoc signed and has not been notarized by Apple.

![Radium showing the current server, live traffic and expanded exit details](docs/images/dashboard-en.png)

_The dashboard screenshot shows v1.0.6 with sample data. Expand Egress details to see the organization, ASN, region, type, full IP and lookup source. Some screenshots below show earlier versions._

## What’s new in v1.0.7

- **Quit before shutting down.** Choose **Quit and Disconnect** in the menu bar to restore your network settings. When you restart your Mac, Radium can recognize an outdated background session.
- **Check a route.** Hosts mappings and private IP rules now match more consistently. If the core restarts while you edit a rule, choose **Copy draft**, reopen the rule and review your changes before saving.
- **Review a subscription once.** When a preview is required, Radium applies the content you confirmed. Syncing subscriptions alone preserves the servers referenced by local rules. You can undo deleting a server or policy group.
- **Avoid unnecessary switches.** When one website fails to connect, a fallback group checks the current route again. A latency test can reuse the running core if the selected server is already handling the request.

[Full release notes](docs/releases/v1.0.7.md#english) · [Installation](#getting-started) · [Upgrading](#upgrading) · [Sharing and migration](#sharing-and-migration)

## Getting started

1. [Download the Mac installer](https://github.com/AliceWang-human/Radium/releases/download/v1.0.7/Radium-v1.0.7-macos-arm64.dmg), open the DMG and drag **Radium** to Applications. Quit any other proxy apps to avoid conflicts, then open Radium from Applications.
2. Add a subscription under **Profiles** or import a server link under **Proxies**. Run a latency test and choose a server.
3. Choose **Rule** on the dashboard and connect. If prompted, grant access under **Tools → System & Data → Settings → Network permissions**. Connecting enables System Proxy by default. Disconnecting turns off both System Proxy and TUN.

### Tools and live speeds

The sidebar shows the node, active proxy or TUN status, outbound mode and live download (↓) and upload (↑) speeds. For a policy group, it shows the resolved member of the group selected on the dashboard. The tools list scrolls independently of the detail pane.

| Group | Tools |
| --- | --- |
| Monitoring | Traffic Statistics, Connections, Logs |
| Routing & Rules | Routing, Rule Sets, Per-App Proxy |
| Network Services | Tailscale, MCP Service, Developer Tools |
| System & Data | Settings, Cloud Sync, Data Directory |
| Versions & Updates | Software Update, Core |

The local MCP service is off by default. Token holders can read status and traffic totals. Quitting Radium stops the service and invalidates the token.

### Upgrading

**From v1.0.6, you can stay connected during the download.** We recommend exporting an encrypted backup in **Profiles → Full configuration** first. Keep the password somewhere safe.

1. Go to **Tools → Versions & Updates → Software Update**. Choose **Check for Updates**, then **Download Update**. Radium verifies the installer automatically.
2. When you see **Update verified**, choose **Update and Restart** and confirm. Radium checks the new app, disconnects and restores network settings before replacing the old app.
3. The new app opens with the proxy off. Check your subscriptions, selected server and routing plan, then reconnect when ready. Renew the network helper authorization if prompted.

**To update manually**, [download the v1.0.7 DMG](https://github.com/AliceWang-human/Radium/releases/download/v1.0.7/Radium-v1.0.7-macos-arm64.dmg). Choose **Quit and Disconnect** from the menu bar, drag Radium to Applications and choose **Replace**. Keep the existing data directory.

Starting with v1.0.7, you can also quit after a download finishes. The next time you check for updates, Radium verifies the installer again and reuses it if it still matches the release.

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

### Check a rule before connecting

In Rule mode, open **Tools → Routing → Explain route**. For a rule that matches `office.example.org` on ports `1000-1030`, port `1030` is inside the range. Port `1031` falls through to the next rule. Place more specific rules first.

Radium checks the local configuration without sending a request. Open a new connection and compare it with the result in **Connections**. Use **Settings → Intranet exceptions** to preview and save local domains and private networks.

### Keep downloads running in the background

Switch servers, inspect status and copy addresses from the menu bar. Radium can unload its hidden window while the menu bar and core stay active. In core-only mode, the interface quits after the handoff succeeds. Reopen Radium to manage the running session. The Dock dot reflects core status. Use Connections to check a particular site.

## Sharing and migration

| Goal | Where to start | What you get |
| --- | --- | --- |
| Share one server | Proxies → server menu | A link or QR code |
| Take a selection with you | Proxies → Share | A snapshot as text or individual QR codes |
| Keep another device up to date | Profiles → group menu | The original subscription URL after confirmation |
| Move one group | Profiles → Full configuration → Export encrypted backup → Group | Adds a local group on import. Keeps other groups and omits the subscription URL. |
| Move the full configuration | Profiles → Full configuration → Export encrypted backup | Preview the backup before replacing your existing configuration. |

QR codes are generated locally. Save them as PNG files or import them from images. Links, text files and QR codes may contain credentials. A subscription URL may grant ongoing access. Share only with authorized recipients.

### Cloud sync

Select the same scope on both Macs. **Subscriptions only** keeps local routes. Restoring **Subscriptions, routes and dependencies** replaces routes, policies and rule sets. Each scope uses a separate file.

Connect your WebDAV server under **Tools → System & Data → Cloud Sync**. When Radium first encounters an existing backup or another Mac changes it, compare group, server and rule counts before overwriting. If the server cannot provide a strong version tag, choose a new backup filename.

## Language, updates and privacy

Choose Simplified Chinese, Traditional Chinese, English or the system language. Update dialogs show the release notes in that language. Automatic checks contact GitHub and can be disabled in Settings. You choose when to download and install an update. If the new app fails to start, the updater attempts to restore the previous app. Keep a separate configuration backup.

When Radium starts without an active proxy or finishes disconnecting, it checks the direct IP address and organization once over HTTPS. IPQuery sees your direct IP. To opt out, turn off **Refresh direct IP automatically** in **Tools → System & Data → Settings**. When the window is hidden, the lookup waits until you return.

While connected or on a manual refresh, the dashboard checks one exit at a time. Radium queries IPQuery, IPLocate and ipapi.is in parallel over HTTPS. If none returns a valid address, it tries IPWHOIS, IP.SB and IPinfo. These services see the address used for that request. Direct mode checks the local connection.

The IP can appear before the organization. Expand the result to see the organization, ASN and region above the type, full IP with a copy button and source. The source identifies the service that supplied the displayed result. Missing risk information is shown as unknown. When you return to a recently used route, “Previous result” marks cached information while Radium checks again.

Subscription updates, latency tests, exit IP checks and rule downloads contact their respective services. WebDAV sends backups to the server you specify. Remove credentials, subscription URLs and personal network details from bug reports.

## Credits and license

Rust and Tauri manage windows, the menu bar, background operation and updates. The React interface runs in system WebKit. The Go core uses [sing-box](https://github.com/SagerNet/sing-box). [Compiling and testing](rust-desktop/UPDATES.md) · [Maintenance guide (Chinese)](docs/maintenance.md)

Radium builds on [Barium](https://github.com/AliceWang-human/Barium) and [HacBox](https://github.com/hacrubin/HacBox) and is maintained independently. Thanks to the upstream authors and contributors. The project is licensed under **GPL-3.0-or-later**. See the [icon credits and historical artwork license](rust-desktop/icons/SOURCE.md). Brand rights are reserved. Third-party components retain their own licenses.

[License](LICENSE) · [Notice](NOTICE) · [Copyright](COPYRIGHT.md) · [Third-party notices](THIRD_PARTY_NOTICES.txt)
