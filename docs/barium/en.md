> Barium 历史文档 · Archived Barium documentation · [Radium](../../README.md)

<div align="center">
  <img src="../../desktop/src/renderer/src/assets/barium.png" width="80" alt="Barium">
  <h1>Barium for Mac</h1>
  <p><a href="index.md">简体中文</a> &nbsp;|&nbsp; <strong>English</strong></p>
  <p><a href="https://github.com/AliceWang-human/Barium/releases/latest"><strong>Download for Mac</strong></a> · <a href="guide.en.md">User guide</a> · <a href="../../README.en.md">Repository</a></p>
</div>

## About the project

Barium is an independently maintained macOS fork of [HacBox v0.2.9.1](https://github.com/hacrubin/HacBox). It pairs an Electron and React desktop app with the sing-box core. Barium keeps the upstream subscription, node, and routing tools and adapts the menu bar, per-app routing, and system proxy management for Mac.

In the stable release of **Barium v1.0.6**, both switches are off while disconnected. **Connect** starts System Proxy by default. Turning on TUN also enables System Proxy. Turning off TUN leaves System Proxy on. Click **Disconnect** or turn off System Proxy to end the connection, turn off both switches, and close the local port.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/dashboard-en-dark.png">
  <img src="screenshots/dashboard-en-light.png" width="100%" alt="Barium dashboard showing System Proxy, rule-based routing, and the current node">
</picture>

## Three ways to use Barium

### Route TUN traffic by app

Turn on TUN and enable per-app routing in **Tools → TUN Per-App**. For example, choose **Bypass Selected** and select your calling app to send its TUN traffic directly. The list applies only to TUN traffic. Requests sent through System Proxy or a manually configured HTTP or SOCKS5 address follow the outbound mode and routing rules.

### Find the process behind a connection

Some apps delegate downloads to a separate helper. Open **Tools → Connections** to see the destination and the rule that matched. When Barium identifies the process path, you can add that process to the per-app list directly.

### Connect a terminal session or configure a development tool

While connected, copy an HTTP or SOCKS5 address from the menu bar into the tool you’re using. If you need to keep your existing VPN or proxy running and only want a local listener, use the separate Barium Lab build on an available port.

For regular use, open **Tools → Developer Tools** and link Git, npm / pnpm, pip, or Cargo. These links change your user configuration and persist after the app quits. Unlink the tool when you no longer need the proxy.

## Editions and data

- **Barium** supports System Proxy, TUN, and local ports. It checks for stable releases by default. Open **Tools → Barium** to read the [v1.0.6 release notes](releases/v1.0.6.md#english), download updates, and install them when you're ready.
- **Barium Lab** is a separate development build. It has its own data directory, listens on a local port only, and ships without the privileged network helper. See the [build guide](../../desktop/README.en.md).
- **Moving to another Mac?** Export an encrypted backup or sync through your own WebDAV server. Keep configuration files, backups, and sync passwords private.

Barium does not supply proxy nodes or subscriptions. The screenshots use sample data.

[Release history](https://github.com/AliceWang-human/Barium/releases) · [Copyright and changes](../../COPYRIGHT.md) · [License](../../LICENSE)
