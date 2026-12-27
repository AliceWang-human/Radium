<div align="center">
  <img src="rust-desktop/icons/radium.png" width="96" alt="Radium">
  <h1>Radium</h1>
  <p><strong>按应用和网站分流的开源 macOS 代理客户端</strong></p>
  <p>
    <a href="docs/index.md"><img src="docs/badges/website.svg" alt="Website · Radium" height="20"></a>
    <a href="https://github.com/AliceWang-human/Radium/releases/latest"><img src="docs/badges/release.svg" alt="Radium · v1.0.5" height="20"></a>
    <a href="#开始使用"><img src="docs/badges/platform.svg" alt="Platform · macOS 14" height="20"></a>
    <a href="https://github.com/SagerNet/sing-box"><img src="docs/badges/core.svg" alt="Core · sing-box" height="20"></a>
    <a href="#云端同步"><img src="docs/badges/cloud.svg" alt="Cloud · WebDAV" height="20"></a>
    <a href="LICENSE"><img src="docs/badges/license.svg" alt="License · GPL-3.0-or-later" height="20"></a>
  </p>
  <p><strong>简体中文</strong> &nbsp;|&nbsp; <a href="README.en.md">English</a> &nbsp;|&nbsp; <a href="docs/index.md">项目主页</a></p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.5/Radium-v1.0.5-macos-arm64.dmg"><img src="docs/badges/download-zh.svg" width="278" alt="下载 Radium · Apple 芯片 Mac (DMG)"></a>
  </p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/tag/v1.0.5">v1.0.5 正式版</a> &nbsp;|&nbsp;
    <a href="docs/releases/v1.0.5.md#简体中文">更新日志</a>
  </p>
</div>

> **建议直接安装 v1.0.5 正式版。** 首次安装只需下载上方的 DMG。已在使用 v1.0.4 的用户可以[直接在应用内更新](#从旧版升级)。
>
> 近期事务较多，常规更新会放慢。遇到影响连接或数据安全的严重问题，我会优先处理，尽快发布修复。感谢大家的理解与支持！

Radium 适用于 Apple 芯片 Mac，已在 macOS 14 验证。安装包采用本地临时签名，未经 Apple 公证。请自备节点或订阅。

让浏览器直连内网，让 Git 通过代理拉取代码。把这些选择存为路由方案，换节点时也能沿用。想知道某个请求走了哪条线路，可以在「活跃连接」里查看应用、出站和命中的规则。

## v1.0.5 有哪些变化？

如果你只想使用订阅里的节点，又想留下自己写的分流规则，现在可以直接切到「仅节点」。自建规则和策略组会暂停生效，切回「完整配置」即可恢复。

- **改订阅地址时保留原节点。** 新地址首次刷新成功前，分组会显示「等待首次刷新 · 沿用原节点」。旧配额和到期时间会清空。只改分组名称不会影响用量。
- **误删后可以撤销。** 删除分组、明确清除自建分流或更换订阅地址后，可在「订阅配置」点「撤销分组更改」。有效期为 5 分钟，再次修改配置或退出应用会提前结束。
- **缩窄窗口时保留规则草稿。** 再次拉宽可以接着写。如果同一字段已在别处修改，保存时会提示冲突，草稿仍在。
- **切换线路后更新出口信息。** 上一次的查询结果不会覆盖新出口。测速记录清除后，迟到的结果也不会重新出现。合并重复节点会保留最后一段流量。
- **收起窗口后继续更新。** 订阅刷新可在后台完成。重新打开窗口时，也能查看云同步和规则集更新结果。
- **避免重复上传。** WebDAV 上传成功但本机漏记时，再次上传会先核对云端文件。

[完整更新日志](docs/releases/v1.0.5.md#简体中文) · [升级步骤](#从旧版升级) · [订阅、测速与撤销](RADIUM.md#订阅测速与撤销)

![Radium v1.0.5 的工具页，左下角显示实时速率，右侧管理规则集](docs/images/tools-zh.png)

_工具页取自 v1.0.5，使用演示数据。下文的节点、分组与延迟均为示例，部分截图取自早期版本。_

## 开始使用

1. [下载 Mac 安装包](https://github.com/AliceWang-human/Radium/releases/download/v1.0.5/Radium-v1.0.5-macos-arm64.dmg)，打开 DMG，将 **Radium** 拖到「应用程序」，再从那里启动。如果还开着其他代理客户端，先退出，避免端口或网络设置冲突。
2. 在「订阅配置」添加订阅，或在「代理节点」导入链接。测速后选一个节点。
3. 在仪表盘选「规则」，点「连接」。如需授权，按提示前往「工具 → 系统与数据 → 设置 → 系统网络权限」。连接默认开启系统代理，断开时系统代理和 TUN 会一起关闭。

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

**正在用 v1.0.4？** 在「工具 → 版本与更新 → 软件更新」点「检查更新」，找到新版本后点「下载更新」。Radium 会自动校验安装包。看到「更新已验证」后，点「更新并重启」，在弹窗中确认。应用会自动断开连接、恢复网络设置，安装后重新打开。

**使用更早的版本？** 可以[下载 v1.0.5 安装包](https://github.com/AliceWang-human/Radium/releases/download/v1.0.5/Radium-v1.0.5-macos-arm64.dmg)。先断开连接，按 ⌘Q 完全退出旧版，再将新版拖入「应用程序」并选择「替换」。如果使用 v1.0.3 自带的更新器，请先手动断开，再点「安装并重启」。

建议升级前在「订阅配置 → 完整配置」导出加密备份并保管好密码。升级后若提示网络权限失效，请按提示重新授权。[查看升级步骤与常见问题](RADIUM.md#从旧版升级)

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

支持简体中文、繁體中文和 English，也可跟随系统。更新页与启动提示只显示当前语言的日志。自动检查默认开启，可在设置中关闭。检查更新会访问 GitHub。下载和安装都由你确认。如果新版首次启动失败，更新器会尝试恢复旧应用。

启动时若尚未连接，或断开后网络已恢复，Radium 会通过 HTTPS 向 IPQuery 查询一次直连 IP 和所属组织。服务会看到你的直连 IP。如不希望自动查询，可在「工具 → 系统与数据 → 设置」关闭「自动刷新直连 IP」。窗口隐藏时，查询会推迟到回到前台后执行。

联网时若需查询出口，Radium 通过 HTTPS 向 IPQuery、IPLocate 和 ipapi.is 并发查询。首轮无有效地址时，会尝试 IPWHOIS、IP.SB 和 IPinfo。服务会看到该次请求的出口 IP。手动刷新也使用此流程。缺少风险信息时显示未知。

订阅更新、测速、出口查询和规则下载会联系相应服务。使用 WebDAV 时，备份会发送到你指定的服务器。提交问题前，请移除节点凭据、订阅地址和个人网络信息。

## 源码与许可

Rust 和 Tauri 管理窗口、菜单栏、后台交接及更新。React 界面运行在 macOS 自带的 WebKit 中。Go 网络核心使用 [sing-box](https://github.com/SagerNet/sing-box)。[构建与测试](rust-desktop/UPDATES.md) · [模块与维护说明](docs/maintenance.md) · [使用手册](RADIUM.md)

Radium 在 [Barium](https://github.com/AliceWang-human/Barium) 和 [HacBox](https://github.com/hacrubin/HacBox) 的基础上独立维护。感谢上游作者与贡献者。项目采用 **GPL-3.0-or-later**。[图标来源和历史图稿许可](rust-desktop/icons/SOURCE.md)单列，品牌权利由相应权利人保留。第三方组件适用各自许可。

[许可证](LICENSE) · [上游声明](NOTICE) · [版权与修改记录](COPYRIGHT.md) · [第三方许可](THIRD_PARTY_NOTICES.txt)
