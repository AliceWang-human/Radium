> Barium 历史文档 · Archived Barium documentation · [Radium](../../README.md)

# Install and use Barium

[Home](../../README.en.md) · [简体中文](guide.md) · [Website](en.md) · [Download for Mac](https://github.com/AliceWang-human/Barium/releases/latest) · [Build from source](../../desktop/README.en.md)

You'll need a Mac with Apple silicon running macOS 13 or later.

## Installation

On the release page, download the file ending in `macos-arm64.dmg`. Open the disk image, drag Barium into **Applications**, then open it from there.

<details>
<summary>macOS can't verify the developer</summary>

The current build has an ad hoc signature and hasn't been notarized by Apple. macOS may prevent it from opening the first time.

Only consider an exception if you downloaded Barium from this project's release page, understand the risks, and trust this build. After trying to open Barium, go to **System Settings → Privacy & Security**. Under **Security**, look for Barium, click **Open Anyway**, and follow the prompts. Leave system-wide security protections enabled.

If macOS reports that the app is damaged, contains malware, or will damage your computer, stop the installation. Do not override that warning. See [Apple's guide to safely opening apps](https://support.apple.com/en-us/102445).

</details>

## Your first connection

The stable release of **Barium v1.0.6** requires macOS network permissions to connect. The separate Barium Lab build listens on a local port only.

> **Need to keep your current VPN or proxy running?** Avoid clicking **Connect** or turning on either switch in Barium. For a local listener only, use [Barium Lab](../../desktop/README.en.md) and make sure the two clients listen on different ports.

1. Open **Profiles → Add Profile** and paste your subscription URL. For node links, Clash YAML, or sing-box JSON, choose **Paste Text**.
2. Select a node in **Proxies**. Click **Test All** to compare latency across the group.
3. On the **Dashboard**, click **Connect** to start System Proxy. Follow the permission prompt on first use. If the dashboard still shows **Disconnected** after approval, click **Connect** again.

### Network permissions

The first time you use System Proxy or TUN, approve the request from a Mac administrator account. You can review or revoke access under **Tools → Settings → Network permissions**. The grant stays on this Mac across connections and mode changes. An update to the core or helper may require a new approval.

**Authorized** means System Proxy and TUN are available. The helper starts on demand and exits after restoring your settings on disconnect. To migrate from the old background service, disconnect Barium and choose **Reauthorize**. This also removes the old startup job.

## Connect and disconnect

The switches on the dashboard and in the menu bar show the current connection. Both are off while disconnected. Auto-connect is off by default on a fresh install.

| Action | Result |
| --- | --- |
| Click **Connect** or turn on **System Proxy** while disconnected | System Proxy starts with TUN off, even if you used TUN last time. |
| Turn on **TUN Mode** | Both System Proxy and TUN turn on. You can do this even while disconnected. |
| Turn off TUN while both switches are on | System Proxy stays on. |
| Click **Disconnect** or turn off **System Proxy** | Both switches turn off and the local port closes. |

Switching TUN on or off can interrupt downloads and calls. If you see **Proxy recovery pending**, retry stopping or restoring the proxy and wait for the warning to clear before switching clients.

To change the layout, open **Home Style** at the top right of the Dashboard. All layouts use the same connection controls.

### Route TUN traffic by app

Turn on **TUN Mode**, then open **Tools → TUN Per-App**, enable per-app routing, and select your apps. With **Proxy Selected**, unselected apps connect directly and selected apps follow the outbound mode and routing rules. With **Bypass Selected**, selected apps connect directly. An empty list leaves routing unchanged.

**The list applies only to traffic entering through TUN.** Requests sent through System Proxy or a manually configured HTTP or SOCKS5 address follow the usual routing rules. For example, a calling app in **Bypass Selected** can still send requests through System Proxy.

**Rule**, **Global**, and **Direct** control how Barium routes traffic it receives. Global only applies to traffic that reaches Barium. Direct bypasses the per-app list. To see a connection's destination and which rule matched, open **Tools → Connections**.

### Use the local port and developer tools

While connected, choose **Copy HTTP Address** or **Copy SOCKS5 Address** in the menu bar and enter the address in the app. Barium defaults to `127.0.0.1:17891`. For a local listener only, use Barium Lab, which defaults to `127.0.0.1:17890`. Lab has its own data directory and requires no system network permissions. If you changed the port, use the address shown in the menu bar.

In **Tools → Developer Tools**, click **Link** for Git, npm / pnpm, pip, or Cargo. Linking changes the tool's user-wide configuration. The setting persists after the app quits. Click **Unlink** before you stop using the proxy so the tool won't try to reach a closed port.

## Updates and privacy

Barium checks for stable releases by default. Turn this off in **Tools → Settings → Automatic Update Checks**, or check manually under **Tools → Barium**. See the [v1.0.6 release notes](releases/v1.0.6.md#english) for details on this update.

Starting with v1.0.4, choose **Download Update** in the prompt or on the update page. You can keep using your connection or cancel the download. Once verification finishes, disconnect Barium, choose **Install and Restart**, and confirm. Barium stays disconnected on this first restart. Your usual startup preferences apply on subsequent launches.

To install an update in the app, run Barium from Applications with permission to replace it. If you have v1.0.3 or earlier, install the new version manually once.

Update checks request public release information from GitHub without sending your nodes, subscriptions, or local configuration. Checking your exit IP, refreshing subscriptions, and testing connections contact the respective services. Keep credentials out of shared configurations, backups, and logs. Only enable cloud sync with storage you control.

You can review the first-launch disclaimer in Settings. Use configurations you trust and follow local laws and network policies. See the [copyright and license notice](../../COPYRIGHT.md) for terms and limitations.
