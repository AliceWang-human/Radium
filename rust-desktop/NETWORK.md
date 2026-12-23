# Radium

第 3 阶段在 Apple 芯片 macOS 14 上测试。正式版保留 Electron。网络实验版复用桌面界面和 Go 的网络事务，Rust 负责权限入口、桌面进程、交接、唤醒和断线后的恢复协调。默认构建仍关闭更新功能，第 4 阶段可单独构建[支持更新与回退的实验版](UPDATES.md)。本地临时签名的构建尚未公证。

## 从旧版 Rust Network Lab 切换

Radium 是这个 Rust 实验通道的新名称，使用[天空蓝折纸雨燕图标](icons/SOURCE.md)。原 Electron 正式版仍为 Barium。两者使用不同的应用标识和配置目录，但默认端口都是 17891。请勿同时连接或在当前依赖的 VPN 运行时切换接管。

旧 Rust Network Lab 与 Radium 共用配置和授权标识。切换前请在旧 Lab 断开连接、关闭登录项、撤销已授予的实验网络权限并完全退出。确认没有未完成的升级或恢复任务，按需备份配置。只保留一个可启动的 Rust 网络版副本。将磁盘镜像中的 Radium 拖到 Applications，使用 /Applications/Radium.app 启动。需使用系统代理或 TUN 时在新位置重新核对授权。

## 构建与自动回归

先按[桌面版说明](README.md)准备依赖。在仓库根目录以普通用户顺序执行，保持两版的界面构建互不干扰。

```sh
bash scripts/build_rust_network.sh
# APP 取上一步最后输出的绝对路径
bash scripts/test_rust_network.sh "$APP"
bash scripts/test_rust_network_go.sh
bash scripts/test_macos.sh
```

构建脚本将 `network` 功能、Tauri 配置、网络版 UI、`mac_release,mac_rust_network` 编译标记及辅助程序摘要一起打包。脚本不安装或启动应用。仍可用 `bash scripts/build_rust_lab.sh --desktop` 构建[本地端口版](README.md)。

- [Rust 回归](../scripts/test_rust_network.sh)验证桥接、Rust 状态机、格式与 Clippy。传入包路径时还核对应用身份、签名、架构、声明及辅助程序摘要。只将核心和规则复制到临时禁网沙箱，测试合成配置、文件恢复和重开。
- [Go 回归](../scripts/test_rust_network_go.sh)对照正式版和实验版身份，使用模拟网络驱动和临时目录验证接管、切换、撤销、异常恢复、保留外部修改及后台交接。测试不启动真实网络辅助程序。

## 仅在隔离测试机进行接管

1. 确保正式版和其他代理客户端已退出。两者的默认混合端口同为 17891，操作系统代理、路由和 DNS 也属于同一台机器。记录接管前的系统设置和直连状态。
2. 安装至 `/Applications/Radium.app`。首次启动先阅读声明。应用只使用 `~/Library/Application Support/io.github.beargrandfather.boreallab.rust.network/Private` 下的私有主目录。不要覆盖正式数据目录。
3. 在工具的设置页操作“系统网络权限”。授权需要来宾管理员确认。辅助程序标识为 `io.github.beargrandfather.boreallab.rust.network.helper`。签名、授权对象和 TUN DNS 服务键均与正式版分开。恢复配置或编辑偏好不能产生授权。
4. 从断开状态点连接应启动系统代理，开启 TUN 时应同时保留系统代理。关闭 TUN 后检查系统代理，断开后确认两项均关闭。核对系统代理字典、回环端口、路由、DNS 和实际出口，再与初始状态比对。
5. 设置页“仅保留代理进程”或菜单“退出界面并保留代理”会在代理稳定运行时请求交接。重新打开应用接回原核心。选择“完全退出并断开代理”会等待恢复确认，失败时保留窗口供重试。开启自动轻量化后，窗口隐藏或最小化达到设定时长才会尝试释放界面。托盘模式保留菜单和核心。仅核心模式在代理稳定运行时交接，未连接时回退为托盘模式。重新显示窗口取消待执行计划。
6. 测完后断开，在设置页撤销实验授权，再完全退出。若遇到恢复提示，先核实当前网络设置并重试，避免手动删除仍在使用的恢复记录或后台端点。

## 故障处理

[会话代码](src/core.rs)校验实例及状态版本，停止操作与交接期间挡住新请求。[后台连接](src/core/network.rs)只使用本用户的私有文件及回环地址，检查核心路径、摘要、监听归属和认证回执。存活进程的身份不匹配时拒绝继续，确认原进程消失后才清理未变的旧记录。令牌不经渲染进程。

[桌面生命周期](src/lifecycle.rs)转发系统睡眠和唤醒事件。已连接的核心异常退出后，桌面会有限次重试通信。重新启动空闲核心时不会自动重放上一次网络接管或权限申请。独立辅助程序负责进程异常消失后的网络清理。恢复需要人工介入时，界面提示用户处理。
