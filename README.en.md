<div align="center">
  <img src="rust-desktop/icons/radium.png" width="108" alt="Radium swift">
  <h1>Radium</h1>
  <p><strong>Choose how each site and app connects on your Mac.</strong></p>
  <p>Apple Silicon · macOS 14 · Rust + WebKit · sing-box</p>
  <p><a href="README.md">简体中文</a> · <a href="rust-desktop/UPDATES.md">Build instructions</a> · <a href="docs/releases/v1.0.1.md#english">Release notes</a></p>
</div>

![Routing rules in Radium](docs/images/routing.png)

Keep video streaming on a direct connection, send Git traffic through a proxy, and reach your NAS over the local network. Radium is an open-source macOS proxy client that lets you save these choices and see which rule matched a connection.

**[Download Radium v1.0.1 for Apple Silicon](https://github.com/AliceWang-human/Radium/releases/download/v1.0.1/Radium-v1.0.1-macos-arm64.dmg)** · [Release and checksums](https://github.com/AliceWang-human/Radium/releases/tag/v1.0.1)

This release is ad hoc signed and has not been notarized by Apple. Bring your own servers or subscription. Screenshots show a macOS 14 guest with fictional servers.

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
- **Migration.** Export an encrypted backup and preview it before replacing the destination configuration. WebDAV sync uses a server you choose.
- **Updates.** Choose English, Simplified Chinese, Traditional Chinese or the system language. Update checks contact GitHub and can be disabled. Approve installation after verification. If the new app fails to start, Radium attempts to restore the previous app.

![English update page](docs/images/en.png)

## Credits and license

Radium is maintained independently of [Barium](https://github.com/AliceWang-human/Barium) and [HacBox](https://github.com/hacrubin/HacBox). Rust and Tauri manage the desktop lifecycle. The React interface uses system WebKit. The Go core uses [sing-box](https://github.com/SagerNet/sing-box).

The project and [swift artwork](rust-desktop/icons/SOURCE.md) are licensed under GPL-3.0-or-later. Brand rights are reserved. Third-party components retain their own licenses.

[License](LICENSE) · [Notice](NOTICE) · [Copyright](COPYRIGHT.md) · [Third-party notices](THIRD_PARTY_NOTICES.txt)
