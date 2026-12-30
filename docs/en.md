# Radium for Mac

**[Download Radium v1.0.7 for Apple Silicon](https://github.com/AliceWang-human/Radium/releases/download/v1.0.7/Radium-v1.0.7-macos-arm64.dmg)** · [Release notes](releases/v1.0.7.md#english) · [简体中文](index.md)

Choose routes for individual apps and websites. Switch servers from the menu bar or copy a proxy address for your terminal. Open Connections to see which app made a request and which rule matched it.

Radium v1.0.7 improves network recovery after an unexpected exit. It also fixes an issue that could prevent Radium from reconnecting or quitting after a Mac restart. To stop the proxy before shutting down, choose **Quit and Disconnect** in the menu bar.

**First install**　Open the DMG, drag Radium to Applications and open it from there.

**Upgrading from v1.0.6**　Choose **Download Update** under **Tools → Versions & Updates → Software Update**. Radium verifies the installer automatically. When you see **Update verified**, choose **Update and Restart** and confirm. Radium then disconnects, restores network settings and installs the update. Connect again when needed.

[Upgrading](../README.en.md#upgrading) · [Overview](../README.en.md) · [Getting started](../README.en.md#getting-started) · [Compiling Radium](../rust-desktop/UPDATES.md) · [License](../LICENSE)

> Tested on macOS 14. The app is ad hoc signed and has not been notarized by Apple. Bring your own servers or subscription.

![Radium dashboard with expanded exit details](images/dashboard-en.png)

_Radium v1.0.6 with sample data._
