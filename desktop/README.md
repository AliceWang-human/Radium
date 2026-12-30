# 构建 Barium

> 本文记录 Barium 的 Electron 打包流程，保留原版本语境。当前 Radium v1.0.7 使用 React、WebKit、Rust/Tauri 和 Go 网络核心。请从[构建与更新](../rust-desktop/UPDATES.md)或[维护说明](../docs/maintenance.md)进入。

[返回首页](../README.md) · [English](README.en.md) · [安装指南](../docs/guide.md)

第 1 阶段的 [Rust Lab 只读原型](../rust-lab/README.md) 有独立的构建与回归脚本。现有 Electron 构建不依赖 Rust。

首版构建环境为 Apple 芯片 Mac、Xcode Command Line Tools、Node.js 26、npm 和 Go 1.26.12。请使用普通用户。所有命令从仓库根目录开始执行。

## 准备依赖

```sh
cd desktop
npm ci
npm run fetch:dashboard
cd ../core-daemon
go mod download
go mod verify
cd ../desktop
npm run build:icons
npm run typecheck
```

首次构建需要联网获取依赖。内置面板固定到上游提交并校验压缩包摘要，内置规则位于 app/src/main/assets/rulesets。桌面应用、内核和辅助服务需使用同一份源码构建。

## 隔离测试与打包

```sh
npm run test:mac
npm run dist:mac
```

测试脚本使用临时主目录，在受限进程中执行内核回归用例，运行三个轮次的桌面测试。请确保依赖已缓存。默认构建生成 Barium Lab，使用独立数据目录，仅监听本地端口，不含特权辅助服务。

## 正式版

```sh
npm run dist:mac:release
node scripts/check-public-package.mjs dist/release/mac-arm64/Barium.app
node ../scripts/third_party.mjs --check
stage=$(mktemp -d /private/tmp/barium-check.XXXXXXXX)
ditto dist/release/mac-arm64/Barium.app "$stage/Barium.app"
python3 -B ../scripts/test_mac_release_rules.py "$stage/Barium.app"
```

发布前用 Python 3 在临时副本中跑三轮完整规则测试。每轮分别以全局和规则模式冷启动，核对内置规则、新连接的路由、已有连接的收发和停止后的端口释放。测试仅使用本机回环地址、自建测试节点和空白数据目录。测试后可删除本次创建的临时副本。

正式版输出到 desktop/dist/release。正式版仅在使用系统代理或 TUN 时按需运行网络辅助程序。授权时在系统目录安装经校验的辅助程序（root:admin，04750），内核和界面继续以普通用户身份运行。程序通过继承的匿名套接字验证父进程，按连接管理权限，不注册常驻任务。构建本身不会安装服务、修改系统代理或启动客户端。构建脚本会校验辅助服务摘要，打包时须保留 LICENSE、NOTICE、COPYRIGHT.md 和第三方许可。

### 后续版本

1. 同步更新 desktop/package.json 的 version、displayVersion 以及锁文件。稳定版使用三段数字版本，标签形如 v1.0.0。
2. 确认 desktop/src/shared/release-source.json 指向本仓库。变更依赖后，按 scripts/third_party.mjs 的说明重新生成第三方声明。
3. 通过测试并从同一提交构建正式版。核对版本、签名和安装包内容，生成 SHA256SUMS.txt。
4. 在本仓库对应标签下发布正式 Release，上传安装包和校验文件。草稿和预发布版本不会触发稳定版更新提醒。
