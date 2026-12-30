# Barium Rust Desktop Lab

> 本文记录早期 Rust Desktop Lab，保留原版本语境。当前 Radium v1.0.7 使用 React、WebKit、Rust/Tauri 和 Go 网络核心。请从[构建与更新](../rust-desktop/UPDATES.md)或[维护说明](../docs/maintenance.md)进入。

第 3 阶段的 [Radium（原 Rust Network Lab）](NETWORK.md) 使用独立安装目录、配置和辅助程序，支持系统代理、TUN、后台交接和恢复。第 4 阶段增加[可选的 Rust 更新与回退](UPDATES.md)。下文介绍保留的第 2 阶段无接管版本。各构建共用前端输出目录，请顺序构建。

第 2 阶段在 Apple 芯片 Mac 上复用现有 React 页面、Go Lab 核心和规则集。Tauri 2 负责桌面窗口、原生菜单和进程管理。正式版仍使用 Electron。[上一阶段的只读原型](../rust-lab/README.md)保留独立入口。

## 构建与验收

本阶段及后续只在 macOS 14 验证。沿用项目的最低部署版本设置，不据此承诺其他系统已经通过测试。需要 Xcode Command Line Tools、Go 1.26.12、Node.js 26、npm、Python 3，以及带 rustfmt 和 Clippy 的 Rust 工具链。本轮使用 Rust 1.100.1。以普通用户在仓库根目录执行，首次准备依赖需要联网。

```sh
(cd desktop && npm ci --ignore-scripts --no-fund --no-audit)
(cd core-shared && go mod download && go mod verify)
(cd core-daemon && go mod download && go mod verify)
(cd rust-desktop && cargo fetch --locked --target aarch64-apple-darwin)
bash scripts/build_rust_lab.sh --desktop
```

构建脚本最后打印本地签名的应用路径，位置在 `rust-desktop/out/build.*/Barium Rust Desktop Lab.app`。默认不安装，不注册登录项。省略 `--desktop` 会构建旧的只读版。此 Lab 未经公证，仅供本地开发验收。

```sh
# APP 取上一步的完整绝对路径
bash scripts/test_rust_desktop.sh "$APP"
bash scripts/test_macos.sh
```

- 第一条执行类型检查、前端构建、托盘事件测试、Rust 单测、格式检查、Clippy 和签名检查。另起禁网沙箱，单独执行两个要求真实 Lab 核心的集成用例。去掉应用路径会省略包级、真实核心和图形测试。
- [图形测试](smoke.py)使用临时目录和合成配置。它检查九个页面的内容与尺寸、实际状态事件、三种主题、原生托盘、三次重开和子进程退出。该模式禁止启动核心代理、远程同步、打开外部地址和修改登录项。
- 第二条执行 Go 共享模块、Lab、Release 和辅助程序的 macOS 测试选集及原有桌面回归。网络测试只允许回环。脚本使用离线模式，需提前缓存依赖。

## 数据与操作边界

应用标识为 `io.github.beargrandfather.boreallab.rust.desktop`。普通启动会保留自己的数据，目录为 `~/Library/Application Support/io.github.beargrandfather.boreallab.rust.desktop/Private`。传给 Go 的主目录指向此处。开发工具涉及主目录的操作也使用实验目录，请勿据此判断宿主工具已配置成功。测试时使用合成订阅和临时备份。

- [Rust 会话](src/core.rs)只启动包内的 `boreal-lab-core --stdio`。校验版本、实例与网络能力，对请求设置上限和超时，并给测速取消保留位置。同一目录只允许一个写入者。退出时回收子进程。
- [页面适配](ui/bridge.ts)复用桌面端类型和状态管理。仅允许主窗口内的本地文档访问受限接口。托盘在页面就绪后处理导航，过期菜单点击不会执行。原生文件选择、剪贴板和登录项由 AppKit 与 ServiceManagement 处理。
- [文件备份](src/backup.rs)走单独的操作接口。文件由原生侧打开，预览后页面用一次性编号确认。取消、隐藏窗口、超时或重新选择会使旧预览失效。WebDAV 保留原有独立的远端预览和确认流程。
- 交互模式下手动添加订阅、同步、测速或启用本地代理会产生网络请求。Lab 包没有网络辅助程序，不接管系统代理或 TUN，未接入后台托管和应用更新。
- 结束试用时从菜单中退出 Lab。若曾手动启用登录项，先在设置中关闭。正式版和只读原型可继续独立使用，无需迁移数据。不要把实验目录覆盖到正式目录。
