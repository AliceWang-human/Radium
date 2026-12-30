# Radium v1.0.7 维护说明

本版基于正式标签 `v1.0.6`（`8a6a030b`）。桌面版使用 React、WebKit、Rust/Tauri 桌面进程和 Go/sing-box 网络核心。沿用 v1.0.6 的应用标识、数据目录、助手名称和图标。

[更新日志](releases/v1.0.7.md#简体中文) · [从 v1.0.6 升级](../RADIUM.md#从-v106-升级) · [手动覆盖安装](../RADIUM.md#手动覆盖安装) · [构建与更新](../rust-desktop/UPDATES.md)

[本轮 30 项功能对照、责任边界与回归入口](client-compatibility.md)

## v1.0.7 回归重点

| 场景 | 判定依据 | 代码入口 |
| --- | --- | --- |
| 完全退出后关机 | 从菜单完全退出，关机后再开机。先用 Safari 搜索，随后核对代理、监听、DNS 和路由。 | [退出](../rust-desktop/src/lifecycle.rs) · [助手恢复](../core-daemon/internal/sysproxy/sysproxy_darwin.go) |
| 异常退出与旧记录 | 分别在系统代理与 TUN 模式强制结束测试界面和核心。核对直连、重连及 PID 已被占用的旧端点。 | [后台会话](../rust-desktop/src/core/network.rs) · [恢复核对](../core-daemon/internal/sysproxy/verify_darwin.go) |
| Hosts 与私网 IP | 无关拒绝不改变映射顺序。核对显式拒绝、订阅和覆写中的私网前缀。 | [覆写](../core-shared/override/override.go) · [导入](../core-shared/subscription/parser.go) |
| 策略组与故障转移 | 仅余下级组时仍能保留合法代理路径。区分目标网站失败、用户取消和节点本身故障。 | [策略修复](../core-daemon/internal/rpc/policy_repair.go) · [故障转移](../core-shared/outboundgroup/fallback.go) |
| 更新与重启 | 从原版覆盖，再分开验证旧版和新版发起的更新。复测临时错误、完整包重开、异常试启动与撤回。 | [续传](../rust-desktop/src/updater/resume.rs) · [应用替换](../rust-desktop/src/install/transaction.rs) |
| 订阅与外部来源 | 预览确认只应用原内容。来源或修订变化后重新核对，限定代理时不回退到直连。 | [订阅预览](../core-daemon/internal/rpc/subscription_preview.go) · [来源策略](../core-shared/subscription/provider_policy.go) |
| 云同步与引用 | 检查加密格式、仅同步订阅的本地引用、冲突停止和替换范围展示。 | [同步](../core-daemon/internal/rpc/cloud_legacy.go) · [合并](../core-daemon/internal/store/content_merge.go) |
| 草稿与撤销 | 核心重启后草稿可以复制，不能写到新实例中同编号的规则。误删后恢复单节点和最后一个策略组。 | [路由编辑](../desktop/src/renderer/src/pages/RoutingPage.tsx) · [配置变更](../core-daemon/internal/store/edits.go) |

## 沿用的回归用例

| 场景 | 需要保留的行为 | 代码入口 |
| --- | --- | --- |
| 完整配置切换为仅节点 | 自建分流默认暂停，连同依赖一起保留。明确清除前核对分组和版本，切回时不激活其他分组的规则。 | [订阅范围](../core-daemon/internal/store/subscription_scope.go) · [分组确认](../desktop/src/renderer/src/components/GroupChangeDialog.tsx) |
| 订阅换源或整组删除 | 先校验再提交，失败时保留原配置。无变化的去重操作不改变撤销状态。 | [分组编辑](../core-daemon/internal/rpc/group_edit.go) · [订阅校验](../core-daemon/internal/rpc/subscriptions.go) |
| 规则编辑与窗口缩放 | 共享草稿，保留并发修改的其他字段。同一字段冲突时不覆盖。 | [规则保存](../core-daemon/internal/rpc/rule_edit.go) · [布局](../desktop/src/renderer/src/prism/PrismLayout.tsx) |
| 测速和流量统计 | 旧事件不回填，合并重复节点时保留最终增量，按注册域名归类流量。 | [测速事件](../desktop/src/renderer/src/store/probes.ts) · [流量合并](../core-daemon/internal/store/traffic_projection.go) |
| 出口、后台任务与退出 | 以最新选择为准，任务重开可查，退出时只取消可安全中止的读取操作，等待写入和网络恢复。 | [出口状态](../desktop/src/renderer/src/store/egress.ts) · [任务结果](../desktop/src/shared/operations.ts) · [退出](../rust-desktop/src/core/network.rs) |
| 软件更新 | 只提示更高版本。当前版本的说明来自应用内置文档。自动核验下载文件，只有核验通过才允许安装。正式包使用 GitHub 更新源。 | [发布校验](../scripts/radium-release.mjs) · [更新器](../rust-desktop/src/updater.rs) · [更新页](../desktop/src/renderer/src/pages/UpdatePage.tsx) |

## 代码导航

Go 路径以 `core-daemon/internal/` 为根。表内同目录文件省略前缀。

| 改动方向 | 首先阅读 | 维护时检查 |
| --- | --- | --- |
| 节点和策略组 | `rpc/commands_selection.go`、`selection.go` | 快速切换同时核对引擎和配置，菜单只确认已生效的选择。 |
| 批量写入 | `rpc/operations.go`、`operation/registry.go`、`desktop/src/shared/operations.ts` | 排队即登记，超时后在同一核心查询结果。 |
| 规则和云同步 | `rpc/rulesets.go`、`rule_restore.go`、`cloud_push.go`、`store/edits.go` | 下载期间释放目录锁，提交时核对版本。 |
| 网络和退出 | `rpc/network_start.go`、`network_lifecycle.go`、`shutdown.go` | 退出前核实代理、TUN 和助手状态。将恢复失败交给调用方处理。 |
| 速率和榜单 | `engine/tracker.go`、`rpc/traffic.go`、`store/traffic_projection.go` | 按真实出站归属记账，换代或清零时重建基线。 |
| 桌面通信 | `rust-desktop/src/core/commands.rs`、`transport.rs`、`issues.rs` | 统一描述权限、读写、超时和试启动范围。私有能力走专用入口。 |
| 窗口与升级 | `rust-desktop/src/session_owner.rs`、`lifecycle.rs`、`update_flow.rs`、`tray/idle.rs` | 窗口回调读取已发布状态，异步收尾再次核对代号。 |
| 界面状态 | `desktop/src/renderer/src/store/useAppStore.ts`、`session.ts`、`model.ts` | 通过 `createAppSession(host)` 创建实例。监听器和定时器随会话释放。 |
| IP、日志和测速 | 同目录 `egress.ts`、`egressCache.ts`、`logFeed.ts`、`probes.ts` | 丢弃迟到事件，测速按节点归并、按帧提交。 |
| 版本和兼容 | `scripts/radium-release.mjs`、`rust-desktop/compatibility.json`、`scripts/adapters/` | 分别维护版本和历史身份，按依赖复核版本、输入与预期命中次数。 |

## 五项优先修复

### R01　节点切换失败后的恢复

`profile/select` 和 `policy/select` 共用 `selectionPlan.execute`。先记下旧选择、引擎实时状态和配置版本。应用失败时分别处理配置与引擎的恢复错误。仍不一致就发布待核对状态，阻止下一次快速切换。菜单不会把尝试过的目标误报为生效。离线选择仍可用。

### R02　分开确认云端写入和本机记账

上传前在本机保存目标和待上传内容的摘要。上传成功但本地提交失败时返回 `sync_remote_written_local_pending`。下次先读取同一目标，核对密文摘要并解码，匹配时只补记。远端被删除或发生变化时重新预览并确认。已有对象继续要求强 ETag。发出写入后丢失应答时报告结果未知，避免切换路径再覆盖一次。待核对记录不随备份导出。

### R11　统一通信结束处理

队列满时拒绝本次请求，接收端消失时终止传输。读写线程同时报告失效也只收尾和通知一次。已经受理的写入丢失应答或超时后报告结果未知。重连后先读状态，禁止自动重发。正常交接不会触发重连。

### R03　长任务跨越单次桌面请求

`ruleset/updateAll`、`sync/push`、`subscription/refreshAll` 使用独立操作 ID。`operation/list` 和 `operation/get` 用于发现和查询，`operation/cancel` 请求取消，`operation/ack` 确认已收到结果。准备阶段可以中止，进入提交阶段后要等待结果。更新和后台交接通过写入屏障排除未完成的任务。

注册表保存在当前核心内存中，容量 32 项，完成结果保留窗口为 10 分钟，单项摘要上限 256 KiB。窗口重建可以恢复同一核心的任务。核心已经替换、结果到期或记录不可用时应重读实际状态。WebDAV 待核对摘要有独立的持久化路径。

### R09　批量刷新与窗口寿命分离

核心遍历订阅组并记录进度，支持在当前组结束后停止。界面展示进度、处理确认和重新接管。自动释放与手动交接检查任务和编辑状态，收到旧回调时核对版本。释放被否决后恢复日志订阅。

## 其余整改与定位

编号用于关联修改与测试。点击文件名可跳转到代码。以下列出每项的主要入口，同一行为可能还涉及调用端和测试。

| 编号 | 修改点 | 主要入口 |
| --- | --- | --- |
| R04 | 关闭和计数使用同一份归属，采样不会漏计或重复归并已关闭连接 | [`engine/tracker.go`](../core-daemon/internal/engine/tracker.go) |
| R05 | 快停快启与范围清零分别切换采样基线 | [`rpc/traffic.go`](../core-daemon/internal/rpc/traffic.go) |
| R06 | 节点累计和历史榜单按连接实际出站归属汇总 | [`rpc/traffic.go`](../core-daemon/internal/rpc/traffic.go) |
| R07 | 查询和写盘解耦，异常可见，未写入的增量保留重试，退出有时限 | [`store/traffic_projection.go`](../core-daemon/internal/store/traffic_projection.go) |
| R08 | 区分旧格式缺项和显式清空，预览和确认同时绑定本地版本与文件 | [`rpc/rule_restore.go`](../core-daemon/internal/rpc/rule_restore.go) |
| R10 | 窗口释放被否决后重新订阅，旧订阅迟到事件失效 | [`store/logFeed.ts`](../desktop/src/renderer/src/store/logFeed.ts) |
| R12 | 耗时调用期间释放会话槽锁，关闭回调可即刻读取已发布状态 | [`session_owner.rs`](../rust-desktop/src/session_owner.rs) |
| R13 | 试启动结合宿主状态、界面就绪与重试，阻止旧会话误确认 | [`update_flow.rs`](../rust-desktop/src/update_flow.rs) |
| R14 | 按会话管理重连和重同步，瞬时失败按限次策略重试 | [`store/useAppStore.ts`](../desktop/src/renderer/src/store/useAppStore.ts) |
| R15 | 启动查询由桌面进程登记，窗口重建不重复消耗查询机会 | [`core/idle_ip.rs`](../rust-desktop/src/core/idle_ip.rs) |
| R16 | 网络变化时使旧 IP 和组织查询失效，确认断开后才刷新 | [`store/egress.ts`](../desktop/src/renderer/src/store/egress.ts) |
| R17 | 局部状态响应同样检查会话与事件版本，拒绝迟到的部分结果 | [`store/useAppStore.ts`](../desktop/src/renderer/src/store/useAppStore.ts) |
| R18 | 测速结束时用最终结果补齐遗失的进度，跳过已编辑或重新测速的节点 | [`store/probes.ts`](../desktop/src/renderer/src/store/probes.ts) |
| R19 | 按节点保存测速增量，按帧合并提交，降低菜单全量重建频率 | [`store/probes.ts`](../desktop/src/renderer/src/store/probes.ts) |
| R20 | 手动粘贴沿用结构化导入诊断，保留可定位的错误与现有数据 | [`parser/subscription.go`](../core-daemon/internal/parser/subscription.go) |
| R21 | 将搜索无匹配与当前组无节点分开提示，保留清除搜索入口 | [`pages/ProxiesPage.tsx`](../desktop/src/renderer/src/pages/ProxiesPage.tsx) |
| R22 | 节点选择具有原生键盘入口，菜单与主选择动作相互独立 | [`pages/ProxiesPage.tsx`](../desktop/src/renderer/src/pages/ProxiesPage.tsx) |
| R23 | 能力暂时不可用时停在分应用代理页并说明限制，恢复后可编辑 | [`pages/ToolsPage.tsx`](../desktop/src/renderer/src/pages/ToolsPage.tsx) |
| R24 | 同一快照核对配置、状态和运行代号，最多重取一次，再冲突时标为待刷新 | [`rpc/snapshot.go`](../core-daemon/internal/rpc/snapshot.go) |
| R25 | 按功能独立检测宿主能力，缺失单项时保留其他可用入口 | [`utils/macAccess.ts`](../desktop/src/renderer/src/utils/macAccess.ts) |
| R26 | 共享公共错误代码和安全字段，保留旧宿主兼容与未知错误兜底 | [`rpc/public_errors.json`](../core-daemon/internal/rpc/public_errors.json) |
| R27 | 节点与策略组视图读取已保存偏好，切换视图不触发核心重启 | [`pages/ProxiesPage.tsx`](../desktop/src/renderer/src/pages/ProxiesPage.tsx) |
| R28 | 停止或更新时取消 IP 查询。写入未完成、网络恢复未确认时继续拦截，移交后台仍须等待全部请求 | [`network.rs`](../rust-desktop/src/core/network.rs) · [`rpc/operations.go`](../core-daemon/internal/rpc/operations.go) · [`rpc/shutdown.go`](../core-daemon/internal/rpc/shutdown.go) |
| R29 | 下载在锁外进行，复核配置与文件摘要后成批提交元数据，失败恢复文件 | [`rpc/rulesets.go`](../core-daemon/internal/rpc/rulesets.go) |
| R30 | 拆分派发、按领域处理命令、设置计划、运行生命周期、传输和快照 | [`rpc/dispatch.go`](../core-daemon/internal/rpc/dispatch.go) |
| R31 | 提取会话工厂、资源所有者、页面导航、更新、日志、出口与测速模块 | [`store/useAppStore.ts`](../desktop/src/renderer/src/store/useAppStore.ts) |
| R32 | 统一版本来源与校验，固定兼容身份，隔离正式和测试通道 | [`scripts/radium-release.mjs`](../scripts/radium-release.mjs) |
| R33 | 将九组上游改动按依赖和用途拆为可核对的适配清单 | [`scripts/adapters/`](../scripts/adapters/) |

另修复了校验配置时的资源回收。构造 WireGuard 或 AmneziaWG 端点后，即使配置校验在正式启动前结束，也要释放构造阶段已创建的工作线程。相关逻辑见 [`engine/construct.go`](../core-daemon/internal/engine/construct.go)。堆内存回收请求合并执行，避免延长停止路径。

## 后续改动的验证顺序

1. **调整 RPC 时**，从 Go 分发和参数检查开始，再决定 Rust 层的权限、超时和写入语义。补齐 `scripts/rpc-fixture.cjs` 和错误样例，检查试启动、后台交接、丢失回复与旧宿主行为。不要把私有命令加入通用界面调用。
2. **调整页面时**，先确认资源归属和失效条件。跨窗口生存的操作交给核心，单个页面自己的交互保留在组件内。重建、取消释放、迟到响应和失去网络分别验证。
3. **调整依赖时**，逐个检查 `scripts/adapters/` 下适配项。输入变化时人工复核上游行为和测试，不放宽匹配次数。版本与说明通过 `node scripts/radium-release.mjs --check` 核对。
   在 `core-daemon` 目录运行 `HACBOX_TARGET_OS=darwin go run -mod=readonly ../scripts/with_clash_names.go --manifest`，可按正式版的适配步骤核对依赖版本、文件与替换次数。标准输出为包含回归用例和移除条件的 JSON 清单，标准错误输出包含适配前后的摘要。命令只改临时副本。直接运行 `go test` 适合独立模块，无法覆盖打包时采用的适配和构建标签。

4. **合并前在 macOS 上验证**，以下命令要求依赖、离线工具链和对应 SDK 已就绪。第一个脚本覆盖两种核心配置、类型检查和界面测试。后两个脚本使用隔离环境检查网络驱动和打包后的更新流程。

```sh
bash scripts/test_macos.sh
bash scripts/test_rust_network_go.sh
bash scripts/test_rust_updater.sh "/path/to/Radium.app"
```

5. **打包后在单独的 macOS 来宾检验**。先备份并记录应用、数据和网络基线。使用私有副本刷新订阅，分别检查系统代理、TUN、断开及重连。更新测试使用独立回环源，覆盖正常重启和异常回滚。最后核对正式应用身份、网络助手、系统代理、路由、DNS、进程和原始数据。

## 兼容与边界

- 保留原有菜单、路由、主题和图标。仅修正键盘入口、空状态、错误提示、部分窄窗长文案和数据刷新行为。
- 旧备份未携带自定义规则集范围时保留已有规则集。带 `custom-v1` 范围并显式传入空集合时，按清空处理，仍需通过预览、引用和版本检查。
- 保留旧数据与应用路径使用的历史标识，避免覆盖升级后出现空配置、重复授权或第二个实例。
- RPC 分发与界面状态管理按职责拆分，保留原有入口和调用方式。新增功能时优先扩展对应模块。
