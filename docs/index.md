# Radium for Mac

**[下载 Radium v1.0.6 正式版 · Apple 芯片 Mac](https://github.com/AliceWang-human/Radium/releases/download/v1.0.6/Radium-v1.0.6-macos-arm64.dmg)** · [更新日志](releases/v1.0.6.md#简体中文) · [English](en.md)

Radium 让你为不同应用和网站选择线路。在菜单栏切换节点，或把代理地址复制给终端。需要排查连接时，打开「活跃连接」就能看到请求来自哪个应用、匹配了哪条规则。

v1.0.6 修复了退出后系统代理可能残留、端口范围在路由中失效的问题。关机前在菜单栏选择「完全退出并断开代理」，Radium 会恢复原有网络设置。要检查分流，可以用「路由解释」查看预期路径，再到「活跃连接」核对实际结果。

**首次安装**　打开 DMG，把 Radium 拖入「应用程序」，再从那里打开。

**从 v1.0.5 升级**　在「工具 → 版本与更新 → 软件更新」检查并下载更新。看到「更新已验证」后，点「更新并重启」并确认。应用会自动断开代理，恢复网络后再安装。重新打开后按需连接。

[升级指南](../RADIUM.md#从旧版升级) · [项目介绍](../README.md) · [使用手册](../RADIUM.md) · [从源码构建](../rust-desktop/UPDATES.md) · [许可证](../LICENSE)

> 已在 macOS 14 验证。安装包采用本地签名，未经 Apple 公证。请自备节点或订阅。

![Radium 的仪表盘与实时速率](images/dashboard-zh.png)

_v1.0.6 仪表盘，使用演示数据。_
