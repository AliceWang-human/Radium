<div align="center">
  <img src="rust-desktop/icons/radium.png" width="96" alt="Radium">
  <h1>Radium</h1>
  <p><strong>按应用和网站分流的开源 macOS 代理客户端</strong></p>
  <p>
    <a href="docs/index.md"><img src="docs/badges/website.svg" alt="Website · Radium" height="20"></a>
    <a href="https://github.com/AliceWang-human/Radium/releases/latest"><img src="docs/badges/release.svg" alt="Radium · v1.0.2" height="20"></a>
    <a href="#开始使用"><img src="docs/badges/platform.svg" alt="Platform · macOS 14" height="20"></a>
    <a href="https://github.com/SagerNet/sing-box"><img src="docs/badges/core.svg" alt="Core · sing-box" height="20"></a>
    <a href="#云端同步"><img src="docs/badges/cloud.svg" alt="Cloud · WebDAV" height="20"></a>
    <a href="LICENSE"><img src="docs/badges/license.svg" alt="License · GPL-3.0-or-later" height="20"></a>
  </p>
  <p><strong>简体中文</strong> &nbsp;|&nbsp; <a href="README.en.md">English</a> &nbsp;|&nbsp; <a href="docs/index.md">项目主页</a></p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.2/Radium-v1.0.2-macos-arm64.dmg"><img src="docs/badges/download-zh.svg" width="278" alt="下载 Radium · Apple 芯片 Mac (DMG)"></a>
  </p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/tag/v1.0.2">v1.0.2 正式版</a> &nbsp;|&nbsp;
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.2/SHA256SUMS">SHA-256</a> &nbsp;|&nbsp;
    <a href="docs/releases/v1.0.2.md#简体中文">更新日志</a>
  </p>
</div>

> 适用于 Apple 芯片 Mac，已在 macOS 14 验证。安装包使用本地临时签名，未经 Apple 公证。请自备节点或订阅。

看视频走直连，Git 拉代码走代理，访达照常访问家里的 NAS。在 Radium 里把这些选择存成一套路由方案，切换节点时仍能沿用。想知道某个请求走了哪条线路，打开「活跃连接」就能看到应用、出站和命中的规则。

## v1.0.2 有哪些变化？

- **刷新订阅时保留自己的设置。** 手动导入的节点存入本地分组。刷新完整订阅时，Radium 会保留你新建的本地策略组。批量更新时能看到每组进度，失败的组可以单独重试。
- **测速中断后接着测。** 已完成的结果会保留，点「重试未完成项」即可继续。清理前可以逐个核对本次明确超时的节点，误删后可撤销一次。
- **换 Mac 时带上自定义规则。** 加密备份可附带最多 8 MiB 的自定义规则文件，恢复前会列出缺失项。WebDAV 同步发现云端有改动时，会先让你比较两边的配置。
- **从程序坞查看连接状态。** 蓝色 R 图标的圆角外侧透明。代理核心运行时，程序坞图标右下角会亮起绿点。软件更新页的高光会沿 R 的笔画扫过，未连接时也能看到。

[完整更新日志](docs/releases/v1.0.2.md#简体中文) · [从旧版升级](#从旧版升级) · [使用手册](RADIUM.md)

![路由方案中的规则顺序、应用匹配与出站选择](docs/images/routing.png)

_截图取自 macOS 14 上的早期版本，使用虚构的演示节点。新版采用蓝色 R 图标。_

## 开始使用

1. 打开 DMG，将 **Radium** 拖到系统的「应用程序」文件夹，从 `/Applications/Radium.app` 启动。先确认其他代理核心没有占用端口或接管系统网络。
2. 在「订阅配置」添加订阅，或在「代理节点」导入链接。测速后选择一个节点。
3. 在「工具 → 设置 → 系统网络权限」按需授权。回到仪表盘，选择「规则」并连接。默认开启系统代理，断开时系统代理和 TUN 会一起关闭。

### 从旧版升级

从 v1.0.1 升级，可在「工具 → 软件更新」检查更新。手动安装时，建议先在「订阅配置 → 完整配置」导出加密备份，断开代理并完全退出，再将新版拖到「应用程序」，选择「替换」。如果提示更新网络权限，从新安装的 Radium 进入设置重新授权。

**程序坞仍有旧白框？** 完全退出后，直接点程序坞原来的 Radium 图标打开一次即可。无需移除图标或清理缓存。

使用版本号高于 1.0.2 的测试版时，请先看[迁移说明](RADIUM.md#从测试版迁移)。Barium 和 Radium 分开保存数据，两者默认都使用端口 17891。

## 让不同应用和网站走不同线路

### 系统代理和 TUN 怎么选？

先试系统代理。遇到不跟随系统设置的应用，可以再开启 TUN，并通过「工具 → TUN 分应用」指定应用。两者同时开启时，仍由出站模式和规则决定每条连接的走向。

终端可以从菜单栏复制 HTTP 或 SOCKS5 地址。也可以在核心启动后，打开「工具 → 开发工具」，把页面中的临时命令粘贴到当前终端，关闭这个终端后即失效。页面里的 Git、npm、pnpm、pip 和 Cargo 关联只写入 Radium 私有目录。

<p align="center">
  <a href="docs/images/home.png"><img src="docs/images/home.png" width="49%" alt="仪表盘上的规则、全局与直连模式"></a>
  <a href="docs/images/dev.png"><img src="docs/images/dev.png" width="49%" alt="开发工具的代理设置"></a>
</p>

### 首页能打开，视频却一直转圈？

一个页面往往从多个域名加载内容。到「工具 → 活跃连接」搜索域名或进程，查看每条连接的实际出站、命中规则和传输量。用「分流到…」调整走向，再刷新页面，用新连接验证。

在「工具 → 路由」可以按域名、IP、应用和规则集排列规则。将更具体的规则放在宽泛规则之前。节点测速只反映测速目标的情况。

### 窗口收起来，下载继续

菜单栏能切换节点、查看状态和复制代理地址。开启自动轻量化后，隐藏窗口一段时间，Radium 可以释放页面，只留菜单栏和核心。选择「仅核心」时，后台接手后界面会退出。再次打开 Radium 就能管理原来的会话。程序坞绿点反映核心运行状态，具体网站是否可达可在「活跃连接」中排查。

## 分享节点与迁移配置

| 想做的事 | 在哪里操作 | 得到什么 |
| --- | --- | --- |
| 分享一个节点 | 代理节点 → 节点更多菜单 → 分享节点 | 链接或二维码 |
| 带走几个节点 | 代理节点 → 分享 → 选择节点或分组 | 当前节点快照，可保存为 TXT 或逐个扫码 |
| 让另一台设备持续更新 | 订阅配置 → 分组更多菜单 → 分享订阅或节点 | 经你确认的原始订阅地址 |
| 换一台 Mac | 订阅配置 → 完整配置 | 密码加密的备份，恢复前可预览，确认后替换 |

<p align="center">
  <a href="docs/images/share.png"><img src="docs/images/share.png" width="49%" alt="选择分享节点、分组或订阅链接"></a>
  <a href="docs/images/qr.png"><img src="docs/images/qr.png" width="49%" alt="逐个展示虚构节点的二维码"></a>
</p>

二维码在本机生成，可保存为 PNG 或从图片导入。链接、TXT 和二维码都可能包含明文凭据。订阅地址还可能授予持续访问权限，请仅分享给获准使用的人。

### 云端同步

在「工具 → 云端同步」连接自己的 WebDAV 服务。首次遇到已有备份，或另一台 Mac 更新了远端文件时，可以先对比分组、节点和规则数量。若服务器无法提供可靠的文件版本标识，Radium 会阻止覆盖。换一个云端文件名即可另存。

## 语言、更新与隐私

支持简体中文、繁體中文和 English，也可跟随系统。更新页与启动提示只显示当前语言的日志。自动检查默认开启，可在设置中关闭。检查会访问 GitHub，安装前会校验文件并请求确认。若新版首次启动失败，更新器会尝试恢复旧应用。请另行备份配置。

订阅更新、测速、出口查询和规则下载会联系相应服务。使用 WebDAV 时，备份会发送到你指定的服务器。提交问题前，请移除节点凭据、订阅地址和个人网络信息。

## 源码与许可

Rust 和 Tauri 管理窗口、菜单栏、后台交接及更新。React 界面运行在 macOS 自带的 WebKit 中。Go 网络核心使用 [sing-box](https://github.com/SagerNet/sing-box)。[构建与测试](rust-desktop/UPDATES.md) · [使用手册](RADIUM.md)

Radium 在 [Barium](https://github.com/AliceWang-human/Barium) 和 [HacBox](https://github.com/hacrubin/HacBox) 的基础上独立维护。感谢上游作者与贡献者。项目采用 **GPL-3.0-or-later**。[图标来源和历史图稿许可](rust-desktop/icons/SOURCE.md)单列，品牌权利由相应权利人保留。第三方组件适用各自许可。

[许可证](LICENSE) · [上游声明](NOTICE) · [版权与修改记录](COPYRIGHT.md) · [第三方许可](THIRD_PARTY_NOTICES.txt)
