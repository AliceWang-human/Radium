<div align="center">
  <img src="rust-desktop/icons/radium.png" width="96" alt="Radium">
  <h1>Radium</h1>
  <p><strong>An open-source macOS proxy client with routing by app and website</strong></p>
  <p>
    <a href="docs/en.md"><img src="docs/badges/website.svg" alt="Website · Radium" height="20"></a>
    <a href="https://github.com/AliceWang-human/Radium/releases/latest"><img src="docs/badges/release.svg" alt="Radium · v1.0.5" height="20"></a>
    <a href="#getting-started"><img src="docs/badges/platform.svg" alt="Platform · macOS 14" height="20"></a>
    <a href="https://github.com/SagerNet/sing-box"><img src="docs/badges/core.svg" alt="Core · sing-box" height="20"></a>
    <a href="#cloud-sync"><img src="docs/badges/cloud.svg" alt="Cloud · WebDAV" height="20"></a>
    <a href="LICENSE"><img src="docs/badges/license.svg" alt="License · GPL-3.0-or-later" height="20"></a>
  </p>
  <p><a href="README.md">简体中文</a> &nbsp;|&nbsp; <strong>English</strong> &nbsp;|&nbsp; <a href="docs/en.md">Project website</a></p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.5/Radium-v1.0.5-macos-arm64.dmg"><img src="docs/badges/download-en.svg" width="330" alt="Download Radium for Apple Silicon (DMG)"></a>
  </p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/tag/v1.0.5">v1.0.5 release</a> &nbsp;|&nbsp;
    <a href="docs/releases/v1.0.5.md#english">Release notes</a>
  </p>
</div>

> **We recommend Radium v1.0.5.** For a first installation, all you need is the DMG above. If you use v1.0.4, you can [update in the app](#upgrading).
>
> Other commitments will slow down routine releases for a while. I’ll prioritize serious issues affecting connections or saved data and ship fixes as soon as possible. Thank you for your patience and support.

Radium runs on Apple Silicon Macs and has been tested on macOS 14. The app is ad hoc signed and has not been notarized by Apple. Bring your own servers or subscription.

Keep intranet traffic local while Git uses a proxy. Save those choices as a routing plan and keep them when you switch servers. Open **Connections** to see which app made a request, where it went and which rule matched.

## What’s new in v1.0.5

Want to use just the servers in a subscription and keep your own routing rules? Choose **Nodes Only**. Radium pauses your custom rules and policy groups until you switch back to **Full Configuration**.

- **Change a subscription URL without losing your servers.** Radium keeps the previous servers until the first successful refresh and clears the old quota and expiry date. Renaming a group keeps its usage history.
- **Undo a group change.** After deleting a group, explicitly clearing custom routing or changing a URL, open **Profiles** and choose **Undo group change**. You have five minutes. Editing the configuration again or quitting Radium ends that window.
- **Keep editing as you resize.** Your rule draft survives a switch between wide and narrow layouts. If the same field changed elsewhere, Radium flags the conflict and keeps your draft.
- **See the current exit IP.** Switching policies refreshes the exit information. Late replies cannot overwrite a newer result or bring back a cleared latency test. Merging duplicate servers includes their most recent traffic.
- **Keep updates running in the background.** Subscriptions refresh while the window is hidden. Reopen it to see the results of cloud sync and rule set updates.
- **Avoid duplicate uploads.** If a WebDAV upload succeeded but the local record is missing, Radium checks the remote copy before uploading again.

[Full release notes](docs/releases/v1.0.5.md#english) · [Upgrade instructions](#upgrading) · [Compiling Radium](rust-desktop/UPDATES.md)

![Radium v1.0.5 with live speeds in the sidebar and Rule Sets open](docs/images/tools-en.png)

_The Tools screenshot shows v1.0.5 with sample data. Server names, groups and latency values are examples. Some screenshots below show earlier versions._

## Getting started

1. [Download the Mac installer](https://github.com/AliceWang-human/Radium/releases/download/v1.0.5/Radium-v1.0.5-macos-arm64.dmg), open the DMG and drag **Radium** to Applications. Quit any other proxy apps to avoid conflicts, then open Radium from Applications.
2. Add a subscription under **Profiles** or import a server link under **Proxies**. Run a latency test and choose a server.
3. Choose **Rule** on the dashboard and connect. If prompted, grant access under **Tools → System & Data → Settings → Network permissions**. Connecting enables System Proxy by default. Disconnecting turns off both System Proxy and TUN.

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

**Using v1.0.4?** Open **Tools → Versions & Updates → Software Update**. Click **Check for Updates**, then **Download Update**. Radium verifies the installer automatically. When you see **Update verified**, choose **Update and Restart** and confirm. Radium disconnects, restores network settings, installs the update and reopens.

**Using an earlier version?** [Download the v1.0.5 DMG](https://github.com/AliceWang-human/Radium/releases/download/v1.0.5/Radium-v1.0.5-macos-arm64.dmg). Disconnect and quit Radium with ⌘Q, then drag the new app to Applications and choose **Replace**. If you use the updater in v1.0.3, disconnect manually before choosing **Install and Restart**.

Before upgrading, consider exporting an encrypted backup under **Profiles → Full configuration** and keep the password safe. If prompted, renew network permissions after restarting. If network recovery pauses the update, check the System Proxy, TUN and DNS settings as prompted and retry.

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

Choose Simplified Chinese, Traditional Chinese, English or the system language. Update dialogs show the release notes in that language. Automatic checks contact GitHub and can be disabled in Settings. You choose when to download and install an update. If the new app fails to start, the updater attempts to restore the previous app. Keep a separate configuration backup.

When Radium starts without an active proxy or finishes disconnecting, it checks the direct IP address and organization once over HTTPS. IPQuery sees your direct IP. To opt out, turn off **Refresh direct IP automatically** in **Tools → System & Data → Settings**. When the window is hidden, the lookup waits until you return.

For a connected session or a manual refresh, Radium queries IPQuery, IPLocate and ipapi.is over HTTPS. If no valid address is returned it tries IPWHOIS, IP.SB and IPinfo. These services see the address used for the request. Missing risk information is shown as unknown.

Subscription updates, latency tests, exit IP checks and rule downloads contact their respective services. WebDAV sends backups to the server you specify. Remove credentials, subscription URLs and personal network details from bug reports.

## Credits and license

Rust and Tauri manage windows, the menu bar, background operation and updates. The React interface runs in system WebKit. The Go core uses [sing-box](https://github.com/SagerNet/sing-box). [Compiling and testing](rust-desktop/UPDATES.md) · [Maintenance guide (Chinese)](docs/maintenance.md)

Radium builds on [Barium](https://github.com/AliceWang-human/Barium) and [HacBox](https://github.com/hacrubin/HacBox) and is maintained independently. Thanks to the upstream authors and contributors. The project is licensed under **GPL-3.0-or-later**. See the [icon credits and historical artwork license](rust-desktop/icons/SOURCE.md). Brand rights are reserved. Third-party components retain their own licenses.

[License](LICENSE) · [Notice](NOTICE) · [Copyright](COPYRIGHT.md) · [Third-party notices](THIRD_PARTY_NOTICES.txt)
