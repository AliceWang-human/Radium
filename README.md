<div align="center">
  <img src="rust-desktop/icons/radium.png" width="96" alt="Radium">
  <h1>Radium</h1>
  <p><strong>按应用和网站分流的开源 macOS 代理客户端</strong></p>
  <p>
    <a href="docs/index.md"><img src="docs/badges/website.svg" alt="Website · Radium" height="20"></a>
    <a href="https://github.com/AliceWang-human/Radium/releases/latest"><img src="docs/badges/release.svg" alt="Radium · v1.0.4" height="20"></a>
    <a href="#开始使用"><img src="docs/badges/platform.svg" alt="Platform · macOS 14" height="20"></a>
    <a href="https://github.com/SagerNet/sing-box"><img src="docs/badges/core.svg" alt="Core · sing-box" height="20"></a>
    <a href="#云端同步"><img src="docs/badges/cloud.svg" alt="Cloud · WebDAV" height="20"></a>
    <a href="LICENSE"><img src="docs/badges/license.svg" alt="License · GPL-3.0-or-later" height="20"></a>
  </p>
  <p><strong>简体中文</strong> &nbsp;|&nbsp; <a href="README.en.md">English</a> &nbsp;|&nbsp; <a href="docs/index.md">项目主页</a></p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.4/Radium-v1.0.4-macos-arm64.dmg"><img src="docs/badges/download-zh.svg" width="278" alt="下载 Radium · Apple 芯片 Mac (DMG)"></a>
  </p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/tag/v1.0.4">v1.0.4 正式版</a> &nbsp;|&nbsp;
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.4/SHA256SUMS">SHA-256</a> &nbsp;|&nbsp;
    <a href="docs/releases/v1.0.4.md#简体中文">更新日志</a>
  </p>
</div>

> **建议直接下载安装 [Radium v1.0.4 正式版](https://github.com/AliceWang-human/Radium/releases/tag/v1.0.4)。** 如果你正在使用旧版，请先查看[升级指南](#从旧版升级)。
>
> 近期事务较多，Radium 的常规更新会放缓。遇到严重影响使用的问题，我会优先处理并尽快发布紧急修复版本。感谢大家的理解与支持！

适用于 Apple 芯片 Mac，已在 macOS 14 验证。安装包使用本地临时签名，未经 Apple 公证。请自备节点或订阅。

让浏览器访问内网时直连，让 Git 通过代理拉取代码。把这些选择存为路由方案，换节点时也能沿用。想确认某个请求走了哪条线路，可以在「活跃连接」里查看应用、出站和命中的规则。

## v1.0.4 有哪些变化？

- **在侧边栏看速率。** 切换节点或查看日志时，左下角仍会显示下载和上传速率。两项数值与仪表盘同步，断开后归零。
- **按用途查找工具。** 14 个入口分为 5 组。「规则集」可以直接打开，双栏下列表与详情能分别滚动。「网络服务」新增默认关闭的本机只读 MCP 服务。
- **断开后核对出口。** 未连接时启动，或断开并恢复网络后，仪表盘会刷新一次直连 IP 和所属组织。[如何关闭自动查询](#语言更新与隐私)
- **保持连接直到确认更新。** 从本版起，点「更新并重启」并确认后，Radium 会自动断开连接、恢复网络、安装新版并重新打开。取消确认可以继续使用当前连接。

[完整更新日志](docs/releases/v1.0.4.md#简体中文) · [从 v1.0.3 升级](#从旧版升级) · [使用手册](RADIUM.md)

![Radium v1.0.4 工具页，左下角显示实时速率，右侧管理规则集](docs/images/tools-zh.png)

_上图取自 v1.0.4，使用演示数据。下文的节点、分组与延迟均为示例，部分截图取自早期版本。_

## 开始使用

**手动验包**　将 DMG 和标为「SHA-256」的 `SHA256SUMS` 下载到同一文件夹。在该目录的终端中运行 `shasum -a 256 -c SHA256SUMS`，确认安装包一行显示 `OK`。若校验失败，请先停止安装，核对两份文件的版本和来源。

1. 打开 DMG，将 **Radium** 拖到系统的「应用程序」文件夹，从 `/Applications/Radium.app` 启动。先确认其他代理核心没有占用端口或接管系统网络。
2. 在「订阅配置」添加订阅，或在「代理节点」导入链接。测速后选择一个节点。
3. 在「工具 → 系统与数据 → 设置 → 系统网络权限」按需授权。回到仪表盘，选择「规则」并连接。默认开启系统代理，断开时系统代理和 TUN 会一起关闭。

### 工具与速率

左下角显示连接状态、下载速率（↓）和上传速率（↑）。切到其他页面，展开的侧边栏仍会更新速率。工具列表和右侧详情可以分别滚动。

| 分组 | 入口 |
| --- | --- |
| 运行监控 | 流量统计、活跃连接、日志 |
| 路由与分流 | 路由、规则集、分应用代理 |
| 网络服务 | Tailscale、MCP 服务、开发工具 |
| 系统与数据 | 设置、云同步、打开数据目录 |
| 版本与更新 | 软件更新、内置核心 |

「MCP 服务」默认关闭。开启后，本机客户端可以凭令牌读取运行状态和汇总流量。详细步骤见[使用手册](RADIUM.md#本机-mcp-服务)。

### 从旧版升级

建议先在「订阅配置 → 完整配置」导出加密备份，妥善保管密码。

| 当前操作 | 操作步骤 |
| --- | --- |
| 从 v1.0.3 使用应用内更新 | 在「工具 → 软件更新」下载并校验 v1.0.4。旧版仍需手动断开代理，再点「安装并重启」。 |
| 使用 DMG 覆盖安装 | 断开并完全退出 Radium。把镜像中的 Radium 拖到「应用程序」，选择「替换」，再从「应用程序」打开。 |
| 已安装 v1.0.4，准备更新到更高版本 | 在「工具 → 版本与更新 → 软件更新」下载。校验完成后点「更新并重启」并确认。若网络尚未恢复，安装会暂停，并保留已下载的包。 |

首次打开后，请核对订阅、所选节点和路由方案。若提示网络权限失效，在「工具 → 系统与数据 → 设置 → 系统网络权限」重新授权。

**程序坞仍有旧白框？** 完全退出后，直接点程序坞原来的 Radium 图标打开一次即可。无需移除图标或清理缓存。

使用同版号或更高版号的本地测试版时，请先看[迁移说明](RADIUM.md#从测试版迁移)。Barium 和 Radium 分开保存数据，两者默认都使用端口 17891。

<details>
<summary>查看策略组与节点列表的切换方式</summary>

![策略组中为不同用途选择节点](docs/images/groups-zh.png)

在「代理节点」中切到「节点列表」，按名称、地址或路径搜索。切换这两个视图不改变当前出站。

![当前分组的节点列表](docs/images/servers-zh.png)

</details>

## 让不同应用和网站走不同线路

### 系统代理和 TUN 怎么选？

先试系统代理。遇到不跟随系统设置的应用，可以再开启 TUN，并通过「工具 → 路由与分流 → 分应用代理」指定应用。两者同时开启时，仍由出站模式和规则决定每条连接的走向。

可以从菜单栏复制 HTTP 或 SOCKS5 地址。也可以在核心启动后，打开「工具 → 网络服务 → 开发工具」，把页面中的临时命令粘贴到当前终端，关闭这个终端后即失效。页面里的 Git、npm、pnpm、pip 和 Cargo 关联只写入 Radium 私有目录。

<p align="center">
  <a href="docs/images/home.png"><img src="docs/images/home.png" width="49%" alt="仪表盘上的规则、全局与直连模式"></a>
  <a href="docs/images/dev.png"><img src="docs/images/dev.png" width="49%" alt="开发工具的代理设置"></a>
</p>

### 首页能打开，视频却一直转圈？

一个页面往往从多个域名加载内容。到「工具 → 活跃连接」搜索域名或进程，查看每条连接的实际出站、命中规则和传输量。用「分流到…」调整走向，再刷新页面，用新连接验证。

在「工具 → 路由与分流 → 路由」的[路由方案](docs/images/routing.png)里，可以按域名、IP、应用和规则集排列规则。将更具体的规则放在宽泛规则之前。节点测速只反映测速目标的情况。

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

在「工具 → 系统与数据 → 云同步」连接自己的 WebDAV 服务。首次遇到已有备份，或另一台 Mac 更新了远端文件时，可以先对比分组、节点和规则数量。若服务器无法提供可靠的文件版本标识，Radium 会阻止覆盖。换一个云端文件名即可另存。

## 语言、更新与隐私

支持简体中文、繁體中文和 English，也可跟随系统。更新页与启动提示只显示当前语言的日志。自动检查默认开启，可在设置中关闭。检查会访问 GitHub，安装前会校验文件并请求确认。若新版首次启动失败，更新器会尝试恢复旧应用。请另行备份配置。

启动时若尚未连接，或断开后网络已恢复，Radium 会通过 HTTPS 向 IPQuery 查询一次直连 IP 和所属组织。服务会看到你的直连 IP。如不希望自动查询，可在「工具 → 系统与数据 → 设置」关闭「自动刷新直连 IP」。窗口隐藏时，查询会推迟到回到前台后执行。

订阅更新、测速、出口查询和规则下载会联系相应服务。使用 WebDAV 时，备份会发送到你指定的服务器。提交问题前，请移除节点凭据、订阅地址和个人网络信息。

## 源码与许可

Rust 和 Tauri 管理窗口、菜单栏、后台交接及更新。React 界面运行在 macOS 自带的 WebKit 中。Go 网络核心使用 [sing-box](https://github.com/SagerNet/sing-box)。[构建与测试](rust-desktop/UPDATES.md) · [使用手册](RADIUM.md)

Radium 在 [Barium](https://github.com/AliceWang-human/Barium) 和 [HacBox](https://github.com/hacrubin/HacBox) 的基础上独立维护。感谢上游作者与贡献者。项目采用 **GPL-3.0-or-later**。[图标来源和历史图稿许可](rust-desktop/icons/SOURCE.md)单列，品牌权利由相应权利人保留。第三方组件适用各自许可。

[许可证](LICENSE) · [上游声明](NOTICE) · [版权与修改记录](COPYRIGHT.md) · [第三方许可](THIRD_PARTY_NOTICES.txt)
