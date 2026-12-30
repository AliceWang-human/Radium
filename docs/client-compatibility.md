# v1.0.7 功能对照与回归入口

本页沿用 Radium 与 HacBox 实现对照表中的编号，方便按问题查找代码和验证方法。对照基线为 HacBox `fac541b9`。原表的 102 行覆盖两个客户端的共同能力、平台差异和改进建议。下表列出其中需要在 Radium 落地或验证的 30 项。使用步骤见[手册](../RADIUM.md)。

## 路由优先级

| 编号 | 责任边界与行为 | 关键回归 |
| --- | --- | --- |
| C13 | `core-shared/override.ApplyForMode` 只在规则模式合并覆写路由和出站。模式取自本次构建，切换不改用户保存的覆写。保留日志、DNS 和 Hosts。 | `TestMacOverrideModeLifecycle` 从预览、保存、运行中切换验证到重启。确认全局走选定节点，直连走本机，规则模式仍按原规则。 |
| C09 | `core-shared/rulematch` 负责单端口与闭区间。导入、存储、冲突检查和配置生成共用同一组约束。无效项不保存。 | `TestMacRangePriorityOnLiveTraffic` 按域名分别请求 999、1000、1030、1031。仅同域名的两个端点命中。另测倒序、越界、列表和 QUIC 例外。 |
| C07 | `store/rule_order.go` 在同一方案内一次交换两条规则，沿用修订号和撤销。 | `TestSwapRulesIsAtomicScopedAndUndoable` 检查旧视图、跨方案和撤销。用重叠规则检查生效顺序。 |
| C10 | `subscription/matchers.go` 与 `model/matchers.go` 解析进程路径、名称与域名正则。DNS、解析和路由共用域名条件。 | `TestClashConditionRoundtrip`、`TestDomainRegexInDNSResolveAndRoute`。 |
| C14 | `override.RuleSetTags` 收集覆写中的规则集引用。订阅更新时仍按节点映射重写组成员。 | `TestOverrideOnlySet`，再刷新并检查只被覆写引用的规则集。 |
| D14 | `model/intranet.go` 解析后缀和私网前缀。`rpc/routing_context.go`、配置构建和 TUN 共用同一次模式决定。 | `TestIntranetBoundaries`、`TestIntranetModeDNSAndRoute`。别名、后缀边界、公共域名、非私网、清空与模式切换。 |
| F12 | `routeplan` 离线读已构建规则。运行态由 `rpc/route_preview.go` 提供选组和已观测记录。条件不全要说明原因。 | `TestRouteUncertainty`、`TestRouteLocalSet`、`TestMacRouteObservationsStaySeparate`。实际连接和推演分列。 |

## 订阅、协议与测速

| 编号 | 责任边界与行为 | 关键回归 |
| --- | --- | --- |
| B03 | `rpc/subscription_route.go` 选择更新路径。`engine/subscription_dial.go` 将主请求和子请求绑定到当前代理。默认设置沿用原路径。 | `TestMacSubscriptionProxyOnlyTransport`、`TestSubscriptionOnlyUsesPinnedProxy`。代理失败时，严格模式下服务端直连请求数须为零。 |
| B05 | `rpc/subscription_review.go` 报告首个无法按原意导入的条件，区分继续、需确认及仅节点。 | `TestImportCompatibilityBeforeWriting`。取消时核对原配置未写入。 |
| B09 | `rpc/mac_subscription.go` 按实际影响决定是否重载并给出原因。 | `TestMacContinuitySubscriptionDecisions`。分开测试流量头变化、非活动组和当前出口变化。 |
| B10 | `store/group_bundle.go` 导出节点与组内可还原策略。`rpc/mac_backup.go` 和 `rust-desktop/src/backup.rs` 复用现有加密、预览和确认。 | `TestGroupBundle` 检查新增本地组，不带入订阅源、Hosts 或路由。 |
| B12 | `parser/portable.go` 回读分享结果。无法无损分享时仅提示字段，不带值。 | `TestMacLinkParameterRoundTrip`、`TestShareLinkDetailsNeverContainValues`。 |
| C19 | 导入前检查沿用拓扑编译器的协议兼容性判断。 | `TestNetworkOptionsPreserveWireSemantics`。能识别链接、能创建出站和能传输数据分别验证。 |
| C17 | `core-shared/transportopt` 选择 MASQUE 传输。`masqueoutbound` 分开实现 HTTP/2 与 HTTP/3，复用胶囊收发。 | `TestMasqueOutboundDatagramAndCapsuleModes` 验证本地端到端数据，含显式传输。 |
| C18 | `naiveoutbound` 保留 UDP over TCP 版本。导入、分享和运行配置使用相同取值。 | `TestNaiveUOTVersions` 分别连接本地 v1 和 v2 对端，核对数据。 |
| C02 | 保留锁定的 Restls 版本，构建继续经 `scripts/with_clash_names.go` 应用适配。 | `TestRestlsPluginDuplexReconnect` 用 TLS 1.2 和 1.3 验证双向读写与重连。普通会话通过不等于覆盖所有服务端时序。 |
| D09 | `model/probe_timing.go` 记录可测的阶段，桌面显示实际可用数据。 | `TestMacProbeStageTiming` 在同一目标区分启动、首个请求、复用和补测。各阶段可能重叠，不能将它们相加作为总延迟。 |

## 系统、诊断与数据

| 编号 | 责任边界与行为 | 关键回归 |
| --- | --- | --- |
| E07 | `sysproxy.AppliedState` 只读核对系统值。用户主动接管时再查一次，仅在代理仍关闭时执行。 | `TestMacObservedProxyNeverStealsSettings` 用替身模拟关闭、外部占用与点击前发生变化。 |
| E12 | `core/resetNetwork` 只通知运行中的网络核心。 | `TestMacResetOnlyRunningCore` 分开检查未运行和运行中刷新，系统网络设置保持不变。 |
| F10 | `scripts/macos/dashboard/install.mjs` 安装锁定摘要的本地资源。`internal/dashboard` 只在回环地址短暂交接，不在链接中放长期 API 凭据。 | `TestBrowserHandoff`、`TestMacLocalDashboardLifecycle`。包内资源另测浏览器首次打开、刷新和失效。 |
| F13 | `rpc/change_preview.go` 调用已有设置规划器。内网例外先预览再提交，内存中仅留最近 32 条动作名、结果和时间。 | `TestMacChangesStayLocalAndRedacted`。不记录操作参数、节点、地址或密码。 |
| G06 | `cloudsync/content.go` 区分远端文件，`store/content_projection.go` 与 `content_merge.go` 分离导出和合入。 | `TestSyncSelectedContent`、`TestMacRoutingKeepsUnrelatedManualNodes` 用本地 WebDAV 替身核对未选范围和跨组依赖。 |
| G09 | `rust-desktop/src/updater/resume.rs` 以已安装版本、目标和资产信息匹配暂存。明确取消时清理，安装前始终核验完整文件。 | 重启再查、目标变化、服务器忽略 Range、错误摘要和安装回退。仅用本机测试源演练更新。 |
| H03 | `rust-desktop/src/storage.rs` 盘点占用并预检目标目录。 | `inventory_does_not_follow_links_or_move_a_file`。只做预检，不移动数据。 |

## 跨层约定和维护

| 编号 | 单一入口 | 回归方式 |
| --- | --- | --- |
| A03 | `core-daemon/internal/rpc/write_contract.json` 描述订阅添加、策略选择和设置更新。Go 处理命令，Rust 保留本机访问边界，TypeScript 消费结果。 | `scripts/test-rpc-contract.mjs` 校对注册表。三层各自读取同一份输入和响应样例。 |
| A05 | `rpc/testdata/state_order.json` 和 `write_cases.json` 固定乱序事件与写操作样本。 | 旧进程迟到、同版本重复、状态先到和明确重新连接时换代。 |
| A07 | `rpc/operations.go` 跟踪批量规则集更新、批量订阅刷新、云端上传及恢复、备份导入。 | `TestRestoreReceiptCannotReapplyOrExposeInput`。应答丢失先查结果，不能假定核心重启后内存记录仍在。 |
| A08 | 导入与匹配放在 `core-shared`。状态、提交和运行生命周期由 `core-daemon/internal` 负责。文件选择、安装和浏览器打开留在 Rust 桌面层。 | 比较上游变动时先补能复现的样本。小范围移植，重放样本并比较最终配置与实际出站。 |
| H04 | 当前构建从 [UPDATES.md](../rust-desktop/UPDATES.md) 进入。旧 Electron 和早期原型文档保留历史说明。 | 检查 `--channel=updater`、正式编译标签和应用包内容。测试源只供 QA 产物使用。 |
| H05 | `scripts/test_macos.sh`、`scripts/test_rust_network_go.sh`、`scripts/test_rust_updater.sh` | 先用回环服务跑独立断言，再用同一份正式包在 UTM 核对安装、联网、完全退出和重启。 |

### 验证顺序

在 macOS 的源码根目录使用已准备好依赖的环境。开发期间可先运行契约检查。交付前通过正式构建脚本生成应用，传入本次生成的应用路径。

```sh
node scripts/radium-release.mjs --check --channel=updater
node --test scripts/test-rpc-contract.mjs
bash scripts/test_macos.sh
bash scripts/test_rust_network_go.sh
bash scripts/build_rust_network.sh --updater
bash scripts/test_rust_updater.sh "$APP"
```

真实网络只在隔离的 macOS 来宾中验证。先记录代理、DNS 和配置基线。覆盖安装后以临时配置测试订阅、节点、系统代理、TUN、断开重连和退出。正常关机后在未启动 Radium 的情况下先用 Safari 联网。比较前后状态并按用户选择恢复。测试记录不应带有订阅地址、凭据或实际出口。
