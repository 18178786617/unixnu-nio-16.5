# Motorola Edge S / NIO — iOS 16.5 arm64

独立设备仓库：<https://github.com/18178786617/unixnu-nio-16.5>。
仅针对 **iPhone X iOS 16.5 / 20F66 + public XNU 8796.101.5 + arm64**；不再把 iPadOS 基线当作手机版交付。

## 当前状态与边界

- 本轮完成配置、原始输入与补丁预检；CI 结果必须按源码 SHA、运行 ID 和产物摘要单独核验。
- 原 iPadOS 892 的桌面、中文和实体点按证据只属于历史基线，不能算本目标已经上机。
- 当前构建是源码/预链接迁移阶段。存储、显示、HID、AES 的 20F66 二进制接口及 root/SystemOS/Data 仍待适配；禁止拿它搭旧根镜像直接启动。
- 最终要求：使用本机全部可用物理 RAM（扣除必要硬件/固件保留区），iOS 拥有 **128GB 永久存储**。安卓剩余空间不是优先约束，但分区写入仍须列清范围、备份和确认。
- 2GiB RAM Data 是排障存储盘，不是 RAM 总量；12GiB 尾部测试窗口不是最终 ROM 容量。

## 固定输入

| 输入 | 固定版本 |
|---|---|
| UniXNU | `04573c510c5fd4892ca6948739389141cc9e05f5` |
| XNU 源码、DriverKit、TrustCache 头 | `xnu-8796.101.5` / `aca3beaa3dfbd42498b42c5e5ce20a938e6554e5` |
| SM8250 公共层 | `a6e7e36caab58f5b9a5625dbdb8da2bf290fa5cc` |
| ArmCpu | `a9c4585dbb1b75b8594dd0ae54962cc59969d98f` |
| 供体 | `iPhone10,3 / d22ap / 20F66` |
| 解压后的 arm64 kernelcache | SHA256 `e6fa75598f47b5a9460a60913e2ac8e4cd6cd60eb475bb31da65b68ffbcfdad5` |

Apple 原供体报告 `8796.122.4 / Darwin 22.5.0`，用户指定的公开源码是 `8796.101.5`，其 MasterVersion 为 `22.4.0`。二者同系列不是“精确同版”或 ABI 已通过的证明。

## 目录与迁移来源

- `board.toml`、`feeds.toml`、`configs/`、`os-profiles/ios-16.5-20F66/`：唯一启用的目标。
- `patches/xnu-8796/`：70 项按原顺序重基的基础/SoC/预链接补丁。不导入旧 235 项实验链。
- `drivers/NioUfs/`、`package/`：保留 NIO 的 UFS、A650、实体 SPI 触摸与 USB 实现；尚未通过 20F66 ABI 迁移的部分不进入当前归档计划。
- `reference/abi-21H461/`：明确隔离的旧构建配方/ABI 表，不作为新目标默认值。该目录按来源分类保存，不表示其中每个文件都只适用于一个版本。
- `firmware/nioPkg/`：NIO UEFI 平台源码。排除生成的 PayloadBlob、PayloadVolumeBlob；完整 Mu-Silicium 依赖和新系统负载仍需构建。
- `migration-provenance.json`：源仓库、源提交、文件摘要和排除项；不把旧提交历史、CI 结果分支混入新 main。
- `progress/state.json`、`tools/render-progress.py`：中文施工看板的数据及生成器。

## 构建与核验

推送 main 中的构建输入只启动一次 CI，也可手动选择 runner。流程为固定框架 → 配置 → 固定源码 → 从 Apple CDN 取外部供体并校验 → 一次内核构建/预链接 → 核验目标、版本符号与产物 SHA。

每轮结果同时写入 artifact 和唯一的 `ci-results/run-<number>-<id>-a<attempt>` 分支，通过原 SSH 可读取；不覆盖 latest，不向旧仓库发布，不重复失败构建碰运气。

本地审计入口：`scripts/check-ios16-target.py`、`scripts/test-ios16-target.py`、`scripts/check-series.py`、`scripts/check-source-snapshot.py`。`--require-runtime` 在运行资格未通过时拒绝交付。

看板生成：`python tools/render-progress.py --html <目标HTML路径>`。看板显示的是最后核验快照，不伪造实时 CI 或实机状态。

## 内存整改记录

本机安卓只读 `MemTotal = 7,852,856 KiB`（约 7.49GiB Linux-managed RAM）。旧硬件表曾保守声明 6GiB，旧启动请求固定 3GiB；新分支已移除该固定默认请求，但运行时全内存映射尚未验收。不得只改 memory class、营销容量或 UI 数字代替实际 VM 页数。

## 来源与许可

由 `18178786617/UniXNU-nio@76508c6d` 的现存 NIO 实现及 `efa00ace` 的 8796 重基补丁导入。保留各文件原版权与 SPDX 标注；共享来源许可见 `licenses/`。Apple 开源片段保留原声明。

本仓库不存放 IPSW、原版 kernelcache、root/Data 镜像、生成内嵌负载、SSH 密钥或个人日志。固件/系统输入由各自权利人许可约束，构建时外部提供；不作 Apple、Motorola 或 Qualcomm 官方支持声明。
