> Barium 历史文档 · Archived Barium documentation · [Radium](../../README.md)

<div align="center">
  <img src="../../desktop/src/renderer/src/assets/barium.png" width="80" alt="Barium">
  <h1>Barium for Mac</h1>
  <p><strong>简体中文</strong> &nbsp;|&nbsp; <a href="en.md">English</a></p>
  <p><a href="https://github.com/AliceWang-human/Barium/releases/latest"><strong>下载稳定版</strong></a> · <a href="guide.md">安装与使用</a> · <a href="../../README.md">项目仓库</a></p>
</div>

## 关于项目

Barium 是 [HacBox v0.2.9.1](https://github.com/hacrubin/HacBox) 的独立 macOS 分支。桌面界面使用 Electron 和 React，代理内核基于 sing-box。项目保留了上游的订阅、节点和路由管理，针对 Mac 重新设计了菜单栏、应用分流和系统代理的接管与恢复流程。

在 **Barium v1.0.6 正式版**中，未连接时两个开关都关闭。点击「连接」默认开启系统代理。打开 TUN 时，系统代理也会开启。关闭 TUN 后可继续使用系统代理。点击「断开」或关闭系统代理，连接结束后两个开关都会关闭，本地端口也会停止监听。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="screenshots/dashboard-dark.png">
  <img src="screenshots/dashboard-light.png" width="100%" alt="Barium 仪表盘，展示系统代理接入、规则分流和当前节点">
</picture>

## 三个经常用到的设置

### 按应用分流 TUN 流量

开启 TUN 后，在「工具 → TUN 分应用」中启用名单。例如，选择「绕过已选」并勾选会议软件，该软件通过 TUN 进入的流量就会直连。名单只作用于 TUN 流量。通过系统代理或手动指定的 HTTP / SOCKS5 端口发送的请求，仍按出站模式和路由规则处理。

### 在活跃连接里找到真正联网的进程

有些应用把下载交给独立的辅助进程。打开「工具 → 活跃连接」，查看目标地址和实际命中的规则。Barium 能识别进程路径时，可以直接把这个进程加入分应用名单。

### 临时给终端用，或长期给开发工具用

连接后可以从菜单栏复制 HTTP 或 SOCKS5 地址，填入当前工具。如需保留现有 VPN 或代理，只测试本地端口，请使用独立的 Barium Lab 并选择空闲端口。

经常使用时，可以在「工具 → 开发工具」关联 Git、npm / pnpm、pip 或 Cargo。关联会写入工具的用户配置，退出后仍保留。停用前请先解除关联。

## 版本与数据

- **Barium** 是面向日常使用的正式版。支持系统代理、TUN 和本地端口。默认检查稳定版更新，你可以在「工具 → Barium」查看 [v1.0.6 更新日志](releases/v1.0.6.md)、下载并安装新版。
- **Barium Lab** 是开发者使用的隔离构建，数据目录独立，仅支持本地端口，不包含特权网络辅助服务。可按[构建说明](../../desktop/README.md)自行编译。
- **备份与迁移**　换机前可以导出加密备份，也可以通过自己的 WebDAV 服务同步。请妥善保管配置文件、备份和同步口令。

Barium 不提供节点或订阅。界面截图使用演示数据。

[版本记录](https://github.com/AliceWang-human/Barium/releases) · [版权与修改声明](../../COPYRIGHT.md) · [开源许可](../../LICENSE)
