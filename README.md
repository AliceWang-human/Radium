<div align="center">
  <img src="rust-desktop/icons/radium.png" width="96" alt="Radium">
  <h1>Radium</h1>
  <p><strong>按应用和网站分流的开源 macOS 代理客户端</strong></p>
  <p>
    <a href="docs/index.md"><img src="docs/badges/website.svg" alt="Website · Radium" height="20"></a>
    <a href="https://github.com/AliceWang-human/Radium/releases/latest"><img src="docs/badges/release.svg" alt="Radium · v1.0.7" height="20"></a>
    <a href="#开始使用"><img src="docs/badges/platform.svg" alt="Platform · macOS 14" height="20"></a>
    <a href="https://github.com/SagerNet/sing-box"><img src="docs/badges/core.svg" alt="Core · sing-box" height="20"></a>
    <a href="#云端同步"><img src="docs/badges/cloud.svg" alt="Cloud · WebDAV" height="20"></a>
    <a href="LICENSE"><img src="docs/badges/license.svg" alt="License · GPL-3.0-or-later" height="20"></a>
  </p>
  <p><strong>简体中文</strong> &nbsp;|&nbsp; <a href="README.en.md">English</a> &nbsp;|&nbsp; <a href="docs/index.md">项目主页</a></p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/download/v1.0.7/Radium-v1.0.7-macos-arm64.dmg"><img src="docs/badges/download-zh.svg" width="278" alt="下载 Radium · Apple 芯片 Mac (DMG)"></a>
  </p>
  <p>
    <a href="https://github.com/AliceWang-human/Radium/releases/tag/v1.0.7">v1.0.7 正式版</a> &nbsp;|&nbsp;
    <a href="docs/releases/v1.0.7.md#简体中文">更新日志</a>
  </p>
</div>

> **建议直接安装 v1.0.7。** 正在使用 v1.0.6 的用户可以[在应用内升级](#从旧版升级)。本版重点解决 Mac 重启后 Radium 有时无法连接或退出的问题。
>
> 近期个人事务较多，常规更新会放慢。影响联网或数据安全的严重问题，我会优先处理，尽快发布修复。感谢大家的理解与支持。

Radium 适用于 Apple 芯片 Mac，已在 macOS 14 验证。请自备节点或订阅。安装包采用本地临时签名，未经 Apple 公证。

![Radium 仪表盘，侧边栏显示当前节点、系统代理、规则模式和上下行速率](docs/images/dashboard-zh.png)

_仪表盘截图取自 v1.0.6，使用演示数据。展开「出口详情」可以查看组织、ASN、地区、类型、完整 IP 和探测员。部分功能示意图沿用早期版本。_

## v1.0.7 有哪些变化？

- **关机前停用代理。** 在菜单栏选择「完全退出并断开代理」。Radium 会先恢复网络设置。下次开机时，旧的后台记录不会再被误认为仍在运行的核心。
- **核对一条分流规则。** 修正了 Hosts 映射的优先级和私网 IP 的匹配。编辑规则时如果核心重启，可先点「复制草稿」，再重新打开规则核对并保存。
- **确认一次订阅变更。** 需要预览时，确认后会应用你看到的那份内容。仅同步订阅时，本地规则仍指向原来的节点。误删单个节点或策略组后，可在「代理节点」撤销。
- **减少不必要的换线。** 故障转移组遇到单个网站连接失败时，先复测当前线路。测试当前节点的延迟时，符合条件的请求会直接使用运行中的核心。

[完整更新日志](docs/releases/v1.0.7.md#简体中文) · [安装与升级](#开始使用) · [订阅与测速](RADIUM.md#订阅测速与撤销) · [备份与同步](RADIUM.md#按需迁移配置)

## 开始使用

1. [下载 Mac 安装包](https://github.com/AliceWang-human/Radium/releases/download/v1.0.7/Radium-v1.0.7-macos-arm64.dmg)，打开 DMG，将 **Radium** 拖到「应用程序」，再从那里启动。如果还开着其他代理客户端，先退出，避免端口或网络设置冲突。
2. 在「订阅配置」添加订阅，或在「代理节点」导入链接。测速后选一个节点。
3. 在仪表盘选「规则」，点「连接」。如需授权，按提示前往「工具 → 系统与数据 → 设置 → 系统网络权限」。连接默认开启系统代理，断开时系统代理和 TUN 会一起关闭。

### 工具与速率

左下角显示节点名、当前接管方式和出站模式（规则、全局或直连）。使用策略组时，显示仪表盘所选组实际指向的节点。切到其他页面，展开的侧边栏仍会更新下载速率（↓）和上传速率（↑）。工具列表和右侧详情可以分别滚动。

| 分组 | 入口 |
| --- | --- |
| 运行监控 | 流量统计、活跃连接、日志 |
| 路由与分流 | 路由、规则集、分应用代理 |
| 网络服务 | Tailscale、MCP 服务、开发工具 |
| 系统与数据 | 设置、云同步、打开数据目录 |
| 版本与更新 | 软件更新、内置核心 |

「MCP 服务」默认关闭。开启后，本机客户端可以凭令牌读取运行状态和汇总流量。详细步骤见[使用手册](RADIUM.md#本机-mcp-服务)。

### 从旧版升级

**从 v1.0.6 升级，可以保持连接下载。** 建议先在「订阅配置 → 完整配置」导出加密备份，妥善保管密码。

1. 打开「工具 → 版本与更新 → 软件更新」，点「检查更新」，再点「下载更新」。应用会自动校验安装包。
2. 看到「更新已验证」后，点「更新并重启」并确认。Radium 会先检查新版应用，再断开连接、恢复系统网络设置。恢复完成后才会安装。
3. 新版会自动打开，首次启动保持断开。确认订阅、所选节点和路由方案仍在，再按需连接。如果提示网络权限已变更，请按提示重新授权。

**手动覆盖安装。** [下载 v1.0.7 安装包](https://github.com/AliceWang-human/Radium/releases/download/v1.0.7/Radium-v1.0.7-macos-arm64.dmg)，在菜单栏选择「完全退出并断开代理」，再把新版拖到「应用程序」，选择「替换」。保留原数据目录，无需先卸载。

v1.0.7 改进了后续更新的断点续传。即使下载完成后先退出，下次检查更新时也能重新验证并使用同一个安装包。[下载中断怎么办](RADIUM.md#下载中断或下载后退出) · [退出和关机后如何检查网络](RADIUM.md#退出关机与网络恢复)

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

### 怎么核对一条规则？

在「工具 → 路由与分流 → 路由」点「路由解释」，以规则模式下的 `office.example.org` 为例。如果一条规则同时限定了域名和端口 `1000-1030`，端口 `1030` 符合该条件，`1031` 会继续匹配后面的规则。把需要优先命中的规则排在前面。

「路由解释」在本机推演，不发起网络请求。要检查真实流量，请新建连接，再到「活跃连接」查看。需要让内网站点和私有网段直接访问时，可在「设置 → 内网直连例外」预览并保存。[查看分流与诊断步骤](RADIUM.md#编辑路由规则)

### 窗口收起来，下载继续

菜单栏能切换节点、查看状态和复制代理地址。开启自动轻量化后，隐藏窗口一段时间，Radium 可以释放页面，只留菜单栏和核心。选择「仅核心」时，后台接手后界面会退出。再次打开 Radium 就能管理原来的会话。程序坞绿点反映核心运行状态，具体网站是否可达可在「活跃连接」中排查。

## 分享节点与迁移配置

| 想做的事 | 在哪里操作 | 得到什么 |
| --- | --- | --- |
| 分享一个节点 | 代理节点 → 节点更多菜单 → 分享节点 | 链接或二维码 |
| 带走几个节点 | 代理节点 → 分享 → 选择节点或分组 | 当前节点快照，可保存为 TXT 或逐个扫码 |
| 让另一台设备持续更新 | 订阅配置 → 分组更多菜单 → 分享订阅或节点 | 经你确认的原始订阅地址 |
| 迁移一个分组 | 订阅配置 → 完整配置 → 导出加密备份 → 单组 | 新增本地分组，保留已有分组，不含订阅地址 |
| 迁移整套配置 | 订阅配置 → 完整配置 → 导出加密备份 | 恢复前可预览，确认后替换原有配置 |

<p align="center">
  <a href="docs/images/share.png"><img src="docs/images/share.png" width="49%" alt="选择分享节点、分组或订阅链接"></a>
  <a href="docs/images/qr.png"><img src="docs/images/qr.png" width="49%" alt="逐个展示虚构节点的二维码"></a>
</p>

二维码在本机生成，可保存为 PNG 或从图片导入。链接、TXT 和二维码都可能包含明文凭据。订阅地址还可能授予持续访问权限，请仅分享给获准使用的人。

### 云端同步

两台 Mac 请选择相同的同步范围。「仅订阅」保留本机路由。选择「订阅、路由与依赖」时，恢复会替换路由、策略和规则集。各范围使用独立文件。[比较同步范围与恢复结果](RADIUM.md#按需迁移配置)

在「工具 → 系统与数据 → 云同步」连接自己的 WebDAV 服务。首次遇到已有备份，或另一台 Mac 更新了远端文件时，可以先对比分组、节点和规则数量。若服务器无法提供可靠的文件版本标识，Radium 会阻止覆盖。换一个云端文件名即可另存。

## 语言、更新与隐私

支持简体中文、繁體中文和 English，也可跟随系统。更新页与启动提示只显示当前语言的日志。自动检查默认开启，可在设置中关闭。检查更新会访问 GitHub。下载和安装都由你确认。如果新版首次启动失败，更新器会尝试恢复旧应用。

启动时若尚未连接，或断开后网络已恢复，Radium 会通过 HTTPS 向 IPQuery 查询一次直连 IP 和所属组织。服务会看到你的直连 IP。如不希望自动查询，可在「工具 → 系统与数据 → 设置」关闭「自动刷新直连 IP」。窗口隐藏时，查询会推迟到回到前台后执行。

连接后及手动刷新时，仪表盘只查询当前出口。Radium 通过 HTTPS 同时向 IPQuery、IPLocate 和 ipapi.is 查询，首轮没有有效地址时才尝试 IPWHOIS、IP.SB 和 IPinfo。各服务能看到此次请求的出口 IP。直连模式下查询的是本机直连出口。

IP 先显示，组织信息可以稍后补齐。展开后，第一行显示组织、ASN 和地区，第二行显示类型、可复制的完整 IP 和探测员。「探测员」是当前显示结果的来源。缺少风险信息时显示未知。切回刚用过的节点时，标有「上次结果」的资料会在新结果返回后更新。

订阅更新、测速、出口查询和规则下载会联系相应服务。使用 WebDAV 时，备份会发送到你指定的服务器。提交问题前，请移除节点凭据、订阅地址和个人网络信息。

## 源码与许可

Rust 和 Tauri 管理窗口、菜单栏、后台交接及更新。React 界面运行在 macOS 自带的 WebKit 中。Go 网络核心使用 [sing-box](https://github.com/SagerNet/sing-box)。[构建与测试](rust-desktop/UPDATES.md) · [模块与维护说明](docs/maintenance.md) · [使用手册](RADIUM.md)

Radium 在 [Barium](https://github.com/AliceWang-human/Barium) 和 [HacBox](https://github.com/hacrubin/HacBox) 的基础上独立维护。感谢上游作者与贡献者。项目采用 **GPL-3.0-or-later**。[图标来源和历史图稿许可](rust-desktop/icons/SOURCE.md)单列，品牌权利由相应权利人保留。第三方组件适用各自许可。

[许可证](LICENSE) · [上游声明](NOTICE) · [版权与修改记录](COPYRIGHT.md) · [第三方许可](THIRD_PARTY_NOTICES.txt)
