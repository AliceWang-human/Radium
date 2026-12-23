<div align="center">
  <img src="rust-desktop/icons/radium.png" width="80" alt="天空蓝雨燕">
  <h1>Radium</h1>
  <p><strong>按应用和网站分流的开源 macOS 代理客户端</strong></p>
  <p>
    <a href="docs/index.md"><img src="docs/badges/website.svg" alt="Website · Radium" height="20"></a>
    <a href="https://github.com/AliceWang-human/Radium/releases/latest"><img src="docs/badges/release.svg" alt="release · v1.0.1" height="20"></a>
    <a href="#开始使用"><img src="docs/badges/platform.svg" alt="Platform · macOS 14" height="20"></a>
    <a href="https://github.com/SagerNet/sing-box"><img src="docs/badges/core.svg" alt="Core · sing-box" height="20"></a>
    <a href="#云端同步"><img src="docs/badges/cloud.svg" alt="Cloud · WebDAV" height="20"></a>
    <a href="LICENSE"><img src="docs/badges/license.svg" alt="License · GPL-3.0-or-later" height="20"></a>
  </p>
  <p><strong>简体中文</strong> &nbsp;|&nbsp; <a href="README.en.md">English</a> &nbsp;|&nbsp; <a href="docs/index.md">项目主页</a></p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.1/Radium-v1.0.1-macos-arm64.dmg"><img src="docs/badges/download-zh.svg" width="278" alt="下载 Radium · Apple 芯片 Mac (DMG)"></a>
  </p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/tag/v1.0.1">v1.0.1 正式版</a> · DMG · 34.1 MB &nbsp;|&nbsp;
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.1/SHA256SUMS">SHA-256</a> &nbsp;|&nbsp;
    <a href="docs/releases/v1.0.1.md#简体中文">更新日志</a>
  </p>
</div>

> 适用于搭载 Apple 芯片的 Mac，已在 macOS 14 验证。安装包采用本地签名，未经 Apple 公证。请自备节点或订阅。

## 项目介绍

在浏览器里看视频时走直连，终端拉取代码时走代理，访达照常访问家里的 NAS。用 Radium 把这些选择存成一套路由方案，切换节点时也能沿用。遇到打不开的网页，可以在「活跃连接」里查看请求走了哪条线路、命中了哪条规则。

![Radium 的路由方案，规则按顺序匹配，可单独开关](docs/images/routing.png)

_截图来自 macOS 14 虚拟机，使用虚构的演示节点。_

## 从连接到分流

### 哪些应用需要代理？

从仪表盘连接，默认开启系统代理。遇到不跟随系统设置的应用，可以再开 TUN，也可以为 TUN 单独选择应用。断开时两项一起关闭。

如果只想让终端使用代理，可以从菜单栏复制 HTTP 或 SOCKS5 地址。**工具 → 开发工具** 还可以分别管理 Git、npm、pnpm、pip 和 Cargo 的设置。

<p align="center">
  <a href="docs/images/home.png"><img src="docs/images/home.png" width="49%" alt="仪表盘，切换规则、全局或直连"></a>
  <a href="docs/images/dev.png"><img src="docs/images/dev.png" width="49%" alt="开发工具按需启用代理"></a>
</p>

### 打得开首页，视频却一直转圈？

一个页面往往从好几个域名取内容。到 **工具 → 活跃连接** 搜索域名或进程，查看实际出站、命中规则和传输量。找出需要调整的连接后，用「分流到…」修改走向，再刷新页面验证。节点测速只说明测速目标的情况。

在 **工具 → 路由** 可以按域名、IP、应用及规则集调整匹配顺序。连接页还能按代理和直连筛选，单独断开一条连接。

### 窗口收起来，下载继续

菜单栏能切换节点、查看状态、复制代理地址。开启自动轻量化后，隐藏窗口一段时间，Radium 可以释放页面，只留菜单栏和核心。选择「仅核心」时，界面会在交接成功后退出。再次打开 Radium 就能接回正在运行的核心。

## 分享几个节点，还是搬走整套配置？

| 想做的事 | 在哪里操作 | 对方会收到什么 |
| --- | --- | --- |
| 给另一台设备用一个节点 | 代理节点 → 节点更多菜单 → 分享节点 | 链接或二维码 |
| 把旅行用的几个节点一起带走 | 代理节点 → 分享 → 选择节点或整个分组 | 当前可导出的节点快照，可保存 TXT 或逐个扫码 |
| 让另一台设备持续更新 | 订阅配置 → 分组更多菜单 → 分享订阅或节点 | 经你确认的原始订阅地址 |
| 换一台 Mac | 订阅配置 → 完整配置 | 密码加密的备份，导入前可预览，确认后替换 |

<p align="center">
  <a href="docs/images/share.png"><img src="docs/images/share.png" width="49%" alt="选择单个节点、整个分组或订阅链接"></a>
  <a href="docs/images/qr.png"><img src="docs/images/qr.png" width="49%" alt="四个虚构节点逐个扫码，当前为第一张"></a>
</p>

二维码在本机生成，可以保存为 PNG 或从图片导入。链接、TXT 和二维码都可能包含明文凭据，请勿公开。订阅地址还可能带来后续访问权限。

### 云端同步

在 **工具 → 云端同步** 中连接自己的 WebDAV 服务，即可在多台 Mac 之间同步配置。

## 开始使用

[使用手册](RADIUM.md) · [从源码构建](rust-desktop/UPDATES.md)

1. 将 Radium 拖入「应用程序」。同一台 Mac 上，请先确认没有其他代理核心占用端口或接管系统网络。
2. 在「订阅配置」添加订阅，或在「代理节点」导入链接，选择节点。可用并发测速缩小选择范围。
3. 在「工具 → 设置」按需授予系统网络权限。回到仪表盘，选择「规则」并连接。用菜单栏或仪表盘断开。

已有 Barium 或 Radium 测试版？请先看[迁移说明](RADIUM.md#从测试版迁移)。Barium 的数据独立保存。测试版的旧版本号更大，需要手动迁移。

<details>
<summary><strong>界面语言、更新与隐私</strong></summary>

支持简体中文、繁體中文和 English，也可跟随系统。更新页与启动提示随界面语言显示一份日志。自动检查默认开启，可在设置关闭。检查会访问 GitHub，下载后验证文件，安装前需要确认。若新版本首次启动失败，更新器会尝试恢复旧应用。回退不替代配置备份。

![Radium 软件更新页](docs/images/zh.png)

订阅更新、测速、出口查询和规则下载会联系相应服务。使用 WebDAV 时，备份会发送到你指定的服务器。提交问题前，请移除节点凭据、订阅地址和个人网络信息。

</details>

## 源码与许可

Rust 和 Tauri 管理窗口、菜单栏、后台交接及更新。React 界面运行在 macOS 自带的 WebKit 中。网络核心使用 Go 和 [sing-box](https://github.com/SagerNet/sing-box)。[构建与测试](rust-desktop/UPDATES.md) · [技术说明](RADIUM.md)

Radium 在 [Barium](https://github.com/AliceWang-human/Barium) 和 [HacBox](https://github.com/hacrubin/HacBox) 的基础上独立维护。感谢上游作者与贡献者。项目和[天空蓝雨燕图稿](rust-desktop/icons/SOURCE.md)采用 **GPL-3.0-or-later**，品牌权利由相应权利人保留。第三方组件适用各自许可。

[许可证](LICENSE) · [上游声明](NOTICE) · [版权与修改记录](COPYRIGHT.md) · [第三方许可](THIRD_PARTY_NOTICES.txt)
