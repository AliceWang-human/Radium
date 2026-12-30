# Radium 版权与修改声明

Radium 修改部分 © 2026 Radium contributors。2026 年 12 月 23 日，基于 Barium v1.0.8 和 Radium Build 14 整理首版源码。桌面外壳、后台交接和更新安装流程由 Rust 实现，保留 React 界面、Go 网络核心与上游修改。首版独立更新源、分语言日志及更新界面见 rust-desktop/UPDATES.md。

Radium v1.0.7 改进了桌面启动、后台会话识别和网络恢复，修正了 Hosts 与私网规则、嵌套策略组和故障转移的处理。订阅确认改用预览时的内容，完善了选择性同步、配置撤销、更新续传与启动失败回退。详见 [v1.0.7 更新日志](docs/releases/v1.0.7.md)和[维护说明](docs/maintenance.md)。

Radium v1.0.6 修正了 macOS 网络恢复记录的写入与读取、退出与关机交接、测速、订阅和 DNS 分流，并改进安装前的校验、进度提示、下载续传及失败回退。详见 [v1.0.6 更新日志](docs/releases/v1.0.6.md)和[维护说明](docs/maintenance.md)。本版的 [macOS 适配清单](scripts/adapters/)还包括 sing-box 测速与规则集解码调整，以及移除 restls-client-go 中并发读取计数器的调试输出。

Radium v1.0.5 加入自建分流保留、分组撤销和规则编辑冲突处理，修正流量合并、订阅校验及更新说明的显示。本版还改进了节点切换失败后的恢复、订阅批量刷新、WebDAV 同步、测速和流量统计，调整了桌面进程与网络核心之间的任务管理和更新交接，并拆分了相关模块。详见 [v1.0.5 更新日志](docs/releases/v1.0.5.md)。

Radium v1.0.4 在工具页增加独立的规则集和本机 MCP 服务入口，在侧边栏显示实时速率，新增直连 IP 与组织自动刷新，并调整更新前的连接关闭与网络恢复流程。详见 [v1.0.4 更新日志](docs/releases/v1.0.4.md)。

Radium v1.0.3 调整了多来源订阅刷新、策略组与节点列表、测速范围、流量统计、分享链接、WebDAV 和更新日志显示。详见 [v1.0.3 更新日志](docs/releases/v1.0.3.md)。

Radium v1.0.2 整合了订阅与手动分组、测速清理、策略组与规则保存、备份恢复、WebDAV 同步和连接状态等改动，更新了 macOS 图标与软件更新页动效。详见 [v1.0.2 更新日志](docs/releases/v1.0.2.md)。

项目按 GPL-3.0-or-later 提供。请保留 LICENSE 和 NOTICE。当前图标来源、历史图稿许可及品牌说明见 rust-desktop/icons/SOURCE.md（安装包内为 icon-source.md）。第三方组件各自的声明见 THIRD_PARTY_NOTICES.txt。以下历史记录中的 Electron 和旧版图标指原 Barium。

本版签名包的声明在 Radium.app/Contents/Resources 内。Rust 版本锁定于 rust-desktop/Cargo.lock。应用附带的七个二进制规则集沿用 Barium v1.0.8，位于 app/src/main/assets/rulesets。更新源为 [sing-geoip](https://github.com/SagerNet/sing-geoip) 与 [sing-geosite](https://github.com/SagerNet/sing-geosite)。本项说明仅标示来源，不主张对第三方数据的权利。

# Barium 版权与修改声明

**Barium v1.0.0** 于 2026 年 12 月 20 日首次公开发布。

- Barium 修改部分 © 2026 Barium contributors
- HacBox 原作 Copyright (C) 2026 hacrubin

Barium 基于 [HacBox v0.2.9.1](https://github.com/hacrubin/HacBox) 独立开发。相较于上游，本版修改了 macOS 界面和图标、连接与退出流程、代理冲突检测、特权网络辅助服务、分应用路由、数据存储与备份、更新检查和构建流程。本仓库的首次提交及随附源代码包含上述修改。修改日期为 2026 年 12 月 20 日。

v1.0.1 于 2026 年 12 月 20 日调整了 macOS 默认接入方式、断开与模式切换流程、仪表盘和侧栏。

v1.0.2 于 2026 年 12 月 20 日将 macOS 网络辅助程序改为按需启动，更新了授权、撤销和旧版启动项迁移流程。

v1.0.3 于 2026 年 12 月 20 日修复 macOS 切换出站模式时的 DNS 服务注册和内置规则加载问题，改进内核离线提示与诊断。

v1.0.4 于 2026 年 12 月 20 日加入应用内下载、校验、安装和重启流程，并改进了更新日志排版。

v1.0.5 候选版于 2026 年 12 月 20 日修复了订阅路由、WireGuard 多对端、策略组引用、备份与空规则恢复问题，改进了控制器降级处理及后台交接验证。

Barium 与上游项目独立维护。提及上游名称仅用于标明来源，不表示原作者或其他项目对本软件的支持、认可或担保。

## 许可与再分发

本项目按 GNU GPL 第 3 版或任何后续版本分发。请一并阅读 [LICENSE](LICENSE) 与原始 [NOTICE](NOTICE)。再分发时请保留版权、许可和法律声明，明确标明修改及日期，并遵守提供对应源代码的要求。上游商标、名称和图标的权利未随软件许可转让。

首版 v1.0.0 的[对应源代码及构建脚本](https://github.com/AliceWang-human/Barium/tree/v1.0.0)公开提供。第三方组件的权利归各自权利人所有，适用各自许可。依赖许可见 THIRD_PARTY_NOTICES.txt。安装包中的法律文件位于 Barium.app/Contents/Resources 及其 licenses 子目录。

- [sing-box](https://github.com/SagerNet/sing-box) 及 [sing-box-dashboard](https://github.com/SagerNet/sing-box-dashboard) 由各自的上游项目维护。面板使用固定版本，详见 scripts/fetch_singbox_dashboard.mjs 和 licenses/sing-box-dashboard.txt。
- Electron 与 Chromium 随附的第三方许可见安装包内的 LICENSE.electron.txt 和 LICENSES.chromium.html。面板字体声明位于 sb-dashboard/licenses 目录。

## 依赖源代码

本版采用的 Go 模块路径及精确版本记录在 [core-daemon/go.mod](core-daemon/go.mod) 与 [core-shared/go.mod](core-shared/go.mod)，校验值记录在各自的 go.sum 中。请在相应目录执行 `go mod download` 获取这些版本的源代码。构建时对 sing-box 的修改包含在 [构建脚本](scripts/with_clash_names.go) 中。桌面依赖版本和下载地址见 [package-lock.json](desktop/package-lock.json)，[构建说明](desktop/README.md)列出了完整步骤。

本软件按现状提供，不保证适用于任何特定用途。在适用法律允许的范围内，作者与贡献者不承担因使用本软件产生的损失。本声明不限制适用法律或软件许可赋予你的权利。
