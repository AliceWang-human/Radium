# Barium Rust Lab · 第 1 阶段

> 本文记录早期 Rust 只读原型，保留原版本语境。当前 Radium v1.0.6 使用 React、WebKit、Rust/Tauri 和 Go 网络核心。请从[构建与更新](../rust-desktop/UPDATES.md)或[维护说明](../docs/maintenance.md)进入。

基于 [v1.0.5](https://github.com/AliceWang-human/Barium/tree/v1.0.5) 的 Apple 芯片 macOS 只读原型。它在独立窗口中显示实验核心、合成节点与规则计数和日志级别。现有 Electron 版仍是正式应用。两者的启动、构建和安装路径分开。

## 隔离范围

- Rust 管理一个 Go Lab 子进程，Go 继续负责存储和内嵌 sing-box。应用标识为 `io.github.beargrandfather.boreallab.rust`。目录锁限制同一用户同时启动多个实例。
- 每次启动在权限为 0700 的临时主目录里放入[固定样本](fixtures/seed.json)。子进程仅继承显式设置的主目录、临时目录及最小 PATH，数据目录固定为该主目录下的 `Library/Application Support/Boreal Lab`。退出后清理会话。被系统强制终止时可能遗留合成文件，后续启动不会复用。
- 标准输入只发送 [3 个固定请求](fixtures/requests.jsonl)。`ping` 成功后并发发送 `logs/setStream` 和 `state/get`。仅允许已停止且不具系统代理、TUN 和按应用接管能力的 Lab 核心。没有后台移交、网络启动、订阅导入、授权、更新或任意 RPC 接口。
- 窗口关闭时隐藏，点击 Dock 图标显示同一窗口。用 ⌘Q 退出，先关闭核心标准输入，超时后终止并等待回收。意外退出后保持错误状态，不会连接其他实例。
- React 使用现有桌面端的依赖锁、版本检查、图标组件与 Lab 图标。页面只能调用 `lab_snapshot` 和 `lab_visible`，后者只在自测或基准模式中记录两次渲染帧后的就绪信号。日志最多显示 80 条固定摘要，原文、凭据和节点配置均留在原生侧。

## 首屏加载

注册只读核心后立即创建 WebKit 窗口，系统菜单在应用就绪时安装。可见主文档在加载 React 模块期间开始一次异步快照读取。首次结果与后续轮询共享校验、脱敏和实例版本判断。窗口隐藏时不使用预读结果，预读失败时经原有接口重试。首份结果返回前只显示“正在启动”。数据就绪后，React 提交的仪表盘仍需经过两次动画帧回调才通知计时器。

## 构建与测试

在普通用户下使用 Apple 芯片 Mac、Xcode Command Line Tools、Go 1.26.12、Node.js 26、npm、Python 3 及带 rustfmt、Clippy 的 Rust 1.89 或更新工具链。本次验证使用 Rust 1.100.1。所有命令从仓库根目录运行。第一次准备依赖和构建需要联网。

```sh
(cd desktop && npm ci --ignore-scripts --no-fund --no-audit)
(cd core-daemon && go mod download && go mod verify)
bash scripts/build_rust_lab.sh
```

最后一行打印新生成的本地签名应用绝对路径。应用在 `rust-lab/out/build.*/Barium Rust Lab.app`，没有公证或安装步骤。脚本使用系统 WebKit，不需要 Tauri CLI。请勿覆盖现有 Barium，勿导入真实数据。

```sh
# 将 APP 设为上一步打印的实际绝对路径
bash scripts/test_rust_lab.sh "$APP"
bash scripts/test_macos.sh
```

第一条依次跑 P95 判定测试、React 测试、类型检查、构建、Rust 测试、Clippy、真实 Lab 核心的无网络沙箱测试、三轮关窗重开和重复启动测试。第二个进程使用同一临时目录，必须在原窗口存活时退出，原核心仍应可用。无应用参数时只运行不启动窗口的部分。真实核心的测试使用 `--ignored --exact bundled_real_core` 单独执行。第二条独立运行 Go 的 macOS 选集及原有桌面三轮回归，无需 Rust。第 1 阶段附带的订阅预览和批量刷新属于 Go 与原 Electron 界面，Rust 原型未开放这些写入功能。

在只有应用包的另一台 Mac 上也可直接执行以下命令。正常返回码为 0，应输出含 `ready`、`reopened` 的两条 JSON 和 `cycles=3`，并在退出后没有该应用的 Lab 核心。

```sh
"$APP/Contents/MacOS/barium-rust-lab" --smoke-test
```

## 协议及对照

[样本](fixtures/replay.jsonl)前 3 行来自 v1.0.5 Lab 合成数据的真实响应，已移除节点正文、设置和随机标识。最后两行是构造的状态与日志通知。仅在维护协议样本时执行 `python3 -B rust-lab/fixtures/record.py "$APP/Contents/Resources"`，该命令会覆盖样本。测试还覆盖半帧、截断、超长行、乱序、重复响应、实例与修订号、首次解锁、未请求的后台交接、进程崩溃、无响应、重复实例与退出回收。

如需对照，使用 desktop 锁定版本的未修改 Electron.app，路径由 ELECTRON 指定。两种壳使用同一份生产构建的 React 页面、相同 Go 二进制及全新合成目录。测试会打开并自动关闭窗口。

```sh
# 首次运行单列。每次应将结果写到新目录。
results="$(mktemp -d)"
python3 -B rust-lab/bench/run.py "$APP" --electron "$ELECTRON" --runs 1 > "$results/first.jsonl"
python3 -B rust-lab/bench/run.py "$APP" --electron "$ELECTRON" --runs 20 > "$results/bench.jsonl" &&
  python3 -B rust-lab/bench/gate.py "$results/bench.jsonl"
```

判定脚本要求恰好 20 对按轮交换顺序的有效样本，并复核末行汇总。两边各自排序后的第 19 个值为 P95。Rust P95 不超过同轮 Electron P95 的 1.10 倍时返回 0，超出返回 1，数据无效返回 2。不得把单列的首次启动、烟雾测试或其他版本的样本拼入本轮。

计时从创建进程前到收到页面就绪信号。RSS 为其后约 200 毫秒的进程树采样，Go 已计入总值。WebKit 可能由 launchd 托管，脚本另列测试期间新建且退出后消失的 WebKit 进程内存，计算含这些进程的估算总值。并发启动其他 WebKit 应用会干扰估算，共享页可能重复计算。该对照衡量新进程打开只读页面的开销，未覆盖完整客户端、已有用户库、长时间托盘驻留和真实网络接管。
