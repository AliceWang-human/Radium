<div align="center">
  <img src="rust-desktop/icons/radium.png" width="80" alt="Radium swift">
  <h1>Radium</h1>
  <p><strong>An open-source macOS proxy client with routing by app and website</strong></p>
  <p>
    <a href="docs/en.md"><img src="docs/badges/website.svg" alt="Website · Radium" height="20"></a>
    <a href="https://github.com/AliceWang-human/Radium/releases/latest"><img src="docs/badges/release.svg" alt="release · v1.0.1" height="20"></a>
    <a href="#getting-started"><img src="docs/badges/platform.svg" alt="Platform · macOS 14" height="20"></a>
    <a href="https://github.com/SagerNet/sing-box"><img src="docs/badges/core.svg" alt="Core · sing-box" height="20"></a>
    <a href="#cloud-sync"><img src="docs/badges/cloud.svg" alt="Cloud · WebDAV" height="20"></a>
    <a href="LICENSE"><img src="docs/badges/license.svg" alt="License · GPL-3.0-or-later" height="20"></a>
  </p>
  <p><a href="README.md">简体中文</a> &nbsp;|&nbsp; <strong>English</strong> &nbsp;|&nbsp; <a href="docs/en.md">Project website</a></p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.1/Radium-v1.0.1-macos-arm64.dmg"><img src="docs/badges/download-en.svg" width="330" alt="Download Radium for Apple Silicon (DMG)"></a>
  </p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/tag/v1.0.1">v1.0.1 release</a> · DMG · 34.1 MB &nbsp;|&nbsp;
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.1/SHA256SUMS">SHA-256</a> &nbsp;|&nbsp;
    <a href="docs/releases/v1.0.1.md#english">Release notes</a>
  </p>
</div>

> Tested on macOS 14 on Apple Silicon. The app is ad hoc signed and has not been notarized by Apple. Bring your own servers or subscription.

## Overview

Stream video directly, send Git traffic through a proxy, and keep your NAS on the local network. Save these choices as a routing plan and keep using it as you switch servers. If a page fails to load, open Connections to see where the request went and which rule matched.

![Routing rules in Radium](docs/images/routing.png)

_Screenshots show a macOS 14 guest with fictional servers._

## Getting started

1. Move Radium to Applications. Check for conflicts with existing proxies first. Radium and Barium both default to port 17891 and store their data separately.
2. Add a subscription under Profiles or import a server link. Run a latency test and choose a server.
3. Grant system network access in Settings if needed. Connect from the dashboard to enable System Proxy. Add TUN for apps that ignore system settings. Disconnect turns both off.

If you use the earlier Radium 1.0.8 test version, back up your settings, disconnect, quit and replace the app manually. The updater blocks downgrades. Network access may require renewed authorization.

## Daily use

- **Routing.** Match domains, IPs, apps or rule sets. Search Connections for a process or hostname to inspect the route and traffic. A passing latency test alone cannot tell you whether a particular site works.
- **Developer tools.** Copy the HTTP or SOCKS5 endpoint from the menu bar or configure Git, npm, pnpm, pip and Cargo separately.
- **Background operation.** Let Radium unload the hidden window or hand off to the core. Reopen it to manage the running session.
- **Sharing.** Share one server, a selection or a group snapshot. Display QR codes locally or save a text file. Only share subscription URLs with people who should have ongoing access. Links and QR codes may contain credentials.
- **Migration.** Export an encrypted backup and preview it before replacing the destination configuration.
- **Updates.** Choose English, Simplified Chinese, Traditional Chinese or the system language. Update checks contact GitHub and can be disabled. Approve installation after verification. If the new app fails to start, Radium attempts to restore the previous app.

### Cloud sync

Open **Tools → Cloud Sync** to connect your own WebDAV server and sync settings across Macs.

![English update page](docs/images/en.png)

## Credits and license

Radium is maintained independently of [Barium](https://github.com/AliceWang-human/Barium) and [HacBox](https://github.com/hacrubin/HacBox). Rust and Tauri manage the desktop lifecycle. The React interface uses system WebKit. The Go core uses [sing-box](https://github.com/SagerNet/sing-box).

The project and [swift artwork](rust-desktop/icons/SOURCE.md) are licensed under GPL-3.0-or-later. Brand rights are reserved. Third-party components retain their own licenses.

[Build instructions](rust-desktop/UPDATES.md) · [License](LICENSE) · [Notice](NOTICE) · [Copyright](COPYRIGHT.md) · [Third-party notices](THIRD_PARTY_NOTICES.txt)
