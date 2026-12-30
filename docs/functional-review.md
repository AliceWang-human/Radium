# Radium v1.0 功能复核与本地修订

> 本文记录历史功能复核与当时的测试结果，保留原版本语境。当前 Radium v1.0.7 使用 React、WebKit、Rust/Tauri 和 Go 网络核心。请从[构建与更新](../rust-desktop/UPDATES.md)或[维护说明](../docs/maintenance.md)进入。

复核日期为 2026 年 12 月 26 日。以 [Radium v1.0.2](https://github.com/AliceWang-human/Radium/releases/tag/v1.0.2)（`c1eb8bd`）为 1.0 系列基准，同时核对当前工作区的 v1.1.0 原生测试版。两版共用 Go 核心。本文记录复核时的开发状态。1.0 系列的修订已纳入 [v1.0.3](releases/v1.0.3.md)，以下对原生测试版的记录仅供对照。

## 先看 HacBox

[HacBox v0.3.0](https://github.com/hacrubin/HacBox/releases/tag/v0.3.0) 引入 Rune 桌面界面、CLI 和 MCP 控制入口以及按模块同步。[v0.3.1](https://github.com/hacrubin/HacBox/releases/tag/v0.3.1)（`fd77b27`）重点处理 WebDAV、订阅、协议兼容和移动网络切换。本次将发布说明与对应标签下的代码、测试和随附界面截图交叉核对。没有运行 HacBox 的 Windows、Android 或 Linux 客户端。

- [桌面架构](https://github.com/hacrubin/HacBox/blob/v0.3.1/desktop/README.md)采用 Rust 和 Rune，网络服务仍使用 Go 与 sing-box。[发布平台清单](https://github.com/hacrubin/HacBox/blob/v0.3.1/release-notes/v0.3.1.platforms)列出 Android 和 Windows。仓库还包含 Linux 代码。[macOS 平台层](https://github.com/hacrubin/HacBox/blob/v0.3.1/desktop/crates/hacbox-platform/src/macos/mod.rs)预留了接口，登录项等功能尚无可用实现。
- [策略组投影](https://github.com/hacrubin/HacBox/blob/v0.3.1/desktop/apps/desktop/src/pages/core/policy_projection.rs)将界面上的分组、当前选择和测速信息关联，便于查看流量走向。Radium 还需处理同名策略组分属不同订阅的情形。浏览另一份订阅时，只能显示该来源的预览，不能套用运行中同名组的成员。
- [订阅列表](https://github.com/hacrubin/HacBox/blob/v0.3.1/desktop/apps/desktop/src/pages/core/profiles.rs)集中展示到期和用量。服务商没有返回配额或到期字段时，无限流量、长期有效都无法从缺失值推出。Radium 保留「用量未知」「有效期未知」等提示。
- [WebDAV 实现](https://github.com/hacrubin/HacBox/blob/v0.3.1/core-daemon/internal/cloudsync/webdav.go)在创建目录受限时会检查目录是否存在。Radium 借鉴这一点，并保留读取后有条件写入的约束。目录存在与文件可安全覆盖是两件事。

## 逐项核对

表中“保留”表示从源码和现有用例确认入口或行为仍在。实际界面操作、离线功能测试和需联网复核的内容分别列在后文。

| 场景 | HacBox 可参考的做法 | Radium v1.0.2 原有行为及本次处理 |
| --- | --- | --- |
| 窗口与首页 | [四种仪表盘](https://github.com/hacrubin/HacBox/blob/v0.3.1/desktop/apps/desktop/src/pages/core/dashboard.rs)适配不同信息密度 | 保留经典、地标、聚焦、紧凑布局及 macOS 标题栏。窄窗口将节点和订阅操作移到下一行，开发工具的目录与端口放到标题下方。 |
| 连接状态与菜单 | 桌面主界面和托盘都有快捷操作 | 保留系统代理、TUN、启动取消、失败恢复以及程序坞连接标记。系统权限和实际接管状态分别判断。 |
| 节点和策略组 | [节点](https://github.com/hacrubin/HacBox/blob/v0.3.1/desktop/apps/desktop/src/pages/core/proxies.rs)与[策略组](https://github.com/hacrubin/HacBox/blob/v0.3.1/desktop/apps/desktop/src/pages/core/policy_groups.rs)可查看当前成员及选择 | 解决策略模式下查看普通节点不方便的问题。增加本页切换，浏览时不改实际出站模式。按来源、组名、节点名、协议和地址筛选。 |
| 测速与清理 | 组内检查、候选节点延迟、失败切换 | 统一可见成员和批量操作范围，合并重复目标。区分没有结果、配置错误、超时和一般失败。清理继续核对本轮结果、当前组和配置修订。 |
| 订阅与配置 | 多格式导入、提供方、完整配置和覆写 | 保留本地节点与个人规则。补齐只有子提供方的节点订阅，刷新时某个来源失败则保留旧组。检查链接、Base64、Clash、sing-box 和扩展协议间的字段差异。 |
| 二维码与分享 | 链接、二维码和批量操作 | 保留图片、剪贴板和多选分享。修正编码后的加号、百分号和部分带特殊字符的凭据，保留 VLESS 的 ALPN 和封包方式。无法还原本地前置或链式引用时继续拒绝有损分享。 |
| 策略与路由 | [路由方案、规则和组引用](https://github.com/hacrubin/HacBox/blob/v0.3.1/desktop/apps/desktop/src/pages/core/routing.rs) | 保留规则集、订阅绑定、手动选择、自动优选和故障转移。修正未指定当前来源时错误展开全部节点的问题。 |
| 流量统计 | [分时趋势与应用、域名、节点排行](https://github.com/hacrubin/HacBox/blob/v0.3.1/desktop/apps/desktop/src/pages/tools/telemetry.rs) | 拆开清空历史、重置节点累计值、两项一起清空三种操作。仅计算当前榜单。修正小数阈值重新保存后变化、重编号后统计错归等问题。 |
| 连接和日志 | 连接筛选、应用信息与日志排查 | 保留活动连接、关闭连接、级别筛选和暂停。窗口不可见时暂停轮询，恢复可见时重新获取，避免在后台持续刷新。 |
| DNS 与网络适配 | 备用 DoH、设备网络切换和协议兼容 | 统一 HTTP/2 与 HTTP/3 的 DoH 请求目标，保留路径、查询和非标准端口。修正变更网络后仍可能交回旧连接的问题。 |
| TUN、分应用和开发工具 | Windows 与 Linux 分别适配其网络栈 | 沿用 macOS 网络助手、TUN 应用白名单与绕过名单、本地端口和开发工具设置。Windows 的 WinDivert 与 Android 电池权限无对应的 macOS 开关。 |
| Tailscale | 设备、状态、出口节点 | 两版保留会话、设备列表、出口选择与退出。离线用例检查状态和失败回退，未对真实组织网络做修改。 |
| 备份与云同步 | [七类内容可选择同步](https://github.com/hacrubin/HacBox/blob/v0.3.1/desktop/apps/desktop/src/pages/tools/services.rs) | 保留加密备份、规则文件、恢复预览、冲突检查和本机接管偏好。修正已有目录和恢复时本地统计的兼容性，仍按 Radium 的整份配置同步。 |
| 设置与更新 | 主题、语言和桌面更新 | 保留简中、繁中、英文与外观选项，核对更新页、更新器、签名、图标和内置核心绑定。仅构建本地包，没有发布新版本。 |
| 自动化 | [独立 CLI、stdio MCP 和远程控制入口](https://github.com/hacrubin/HacBox/blob/v0.3.1/docs/agent-setup.md) | Radium 保留现有控制器。此次没有新增面向外部的 CLI、MCP 或远程监听入口。 |

## 修订对数据的影响

### 优先防止配置和统计误改

- **订阅刷新**　[下载与合并](../core-shared/subscription/providers.go)每批最多并行请求 4 个来源，每个响应最多 8 MiB。按原顺序合并，给后续批次保留时间。首次仅导入节点时可以保留成功子集并给出警告。已存在的订阅刷新和完整配置应用遇到来源失败时，继续保留原配置。详见[配置应用条件](../core-daemon/internal/rpc/fullsub.go)。
- **同名节点和重编号**　[节点匹配](../core-daemon/internal/store/store.go)把“哪些规则仍应引用该节点”和“哪些测量数据可以继承”分开。节点重编号后，只有能唯一确认同一端点的记录才继承计数与延迟。不能只凭名称转移。正在验证时产生的新流量在提交成功后再归并。提交失败保留旧记录。
- **测速结果**　编辑端点、删除节点、应用新订阅或恢复备份后，已过期的测速结果不能再写回。批量操作的范围由当前分组、筛选和选择一起确定。旧配置没有测速分类时，零延迟显示为待测。无效的清理范围或重置参数会被拒绝。
- **同步和恢复**　[目录检测和写入](../core-daemon/internal/cloudsync/webdav.go)区分目录已存在、没有权限与服务不可用。新建文件用 `If-None-Match: *`，替换时要求有效的强 ETag。验证失败时不覆盖。遇到不提供强 ETag 的服务，可保留本地加密备份，换用支持条件写入的服务再同步。

### 合并重复实现

- 节点字段由[共享配置类型](../core-shared/topology/compiler.go)定义，移除两套逐字段拷贝。保留桌面默认值与只针对桌面的 HTTP 代理识别规则。
- [分享链接解析](../core-shared/subscription/sharelink.go)和[订阅解析](../core-shared/subscription/parser.go)共用协议字段处理。VLESS、VMess URI 和 Trojan 共用传输参数解析，VLESS 和 Trojan 共用导出步骤。原有[导出回读校验](../core-daemon/internal/parser/sharelink.go)继续执行。
- [连接追踪](../core-shared/internal/conntrack/)与[复用会话](../core-shared/internal/session/)分别处理普通连接和共享连接的生命周期。网络重置允许下一次拨号，最终关闭后禁止新拨号。重置前启动、重置后才返回的连接会被释放。
- [旧版流量页](../desktop/src/renderer/src/pages/TrafficStatsPage.tsx)统一应用和域名的过滤、排行与展开明细计算。移除未使用的状态方法、重复的版本比较与无效导入。保留入口不同、语义不同的原生版、旧版及网络助手构建流程。

## 验证方法与边界

1. [macOS 离线回归](../scripts/test_macos.sh)在临时目录内验证 Go 配置、订阅、云同步、规则、网络助手及前端交互。WebDAV 测试使用回环测试服务器，覆盖目录创建、二次写入、冲突、认证失败、无效响应和版本检查。
2. [网络恢复测试](../scripts/test_rust_network_go.sh)使用模拟驱动，检查核心退出、系统代理恢复、唤醒重复通知和 TUN 中断。实际接管依赖来宾的授权状态与真实上游。
3. [更新器与应用包校验](../scripts/test_rust_updater.sh)使用各自源码根目录中的脚本。v1.0.2 运行 Tauri、React 和 TypeScript，v1.1.0 由 Rust 直接驱动 AppKit。两版均由 Go 核心运行 sing-box。
4. 额外在没有外部网卡的 ARM Linux 虚拟机中，用虚构节点与本地服务验证网络逻辑、协议回环、订阅提交失败、故障转移及 Rust 模型。故障转移用例在内核启动前准备两条新鲜的延迟记录，验证优先级、失效切换、恢复和删除记录后的选择。
5. 本次没有在 UTM 中覆盖已安装应用，没有使用真实订阅或启用系统代理、TUN。模拟切换、DNS 请求构造和本地回环成功均不能证明公网出口或 DNS 实际路径。仍需独立确认真实双出口、实际服务商响应、第三方 WebDAV 兼容性及登录项升级后的授权。

两份本地包使用同一应用标识，不能并排运行。安装测试前建议先导出加密备份并保留原安装包。核心变更后，系统可能要求重新授权网络助手。源码补丁只适用于上文指定的基线，不应对已修改的同一份源码重复应用。
