# NetGuard 更新日志

[项目主页](README.md) · [macOS 安装](macos/README.md) · [Windows 部署](docs/WINDOWS.md) · [GitHub Releases](https://github.com/fenghualu-bb/netguard/releases)

macOS 与 Windows 独立编号。以下日期按源码提交或预发行日期记录。ClaudeGuard 的镜像使用单独的标签。

## 未发布 · macOS

- 系统日期异常时提供离线校时提示。检测到时钟回退后重新核验出口、隔离地址表和代理权限，校时跳变不会单独触发唤醒宽限期。
- 菜单应用在使用内置电池且电量降至 30% 和 10% 时分级提醒，接电后撤下。不会改动休眠或自动校时设置。
- 对配置了系统 Touch ID 的 Mac，管理操作可通过指纹确认，并保留系统密码选项。恢复入口提示解除保护的风险。

## macOS 2.1.0-dev-mac · 2026-12-26

**预发行 · 源码**　[发布说明](https://github.com/fenghualu-bb/netguard/releases/tag/v2.1.0-dev-mac) · [与上一版比较](https://github.com/fenghualu-bb/netguard/compare/v2.0.0-dev-mac...v2.1.0-dev-mac) · [安装与升级](macos/README.md#安装)

### 会话暂停与恢复

- 对已登记固定出口且符合[暂停条件](macos/README.md#暂停会话与恢复)的配置，达到隔离条件时先撤销授权，暂停可确认身份的进程并限制旧连接。菜单新增“会话已暂停”。无法确认隔离、进程身份或连接安全时，仍会结束相关进程。
- 桌面版尽量保留原窗口，必要时单独结束网络辅助进程。受控 Claude Code 会关闭旧连接并暂拒新连接。恢复前必须确认原登记出口并取得新授权。进行中的请求可能需要重试。
- 网页版对可确认的受保护目标定向撤销旧连接，保留浏览器窗口。共享代理、未知域名和已经发送的数据仍有覆盖限制。
- 新增 `release --require-enrolled`，可在手动解锁时强制匹配预先登记的精确出口。升级保留已有配置和隔离状态。

### 减少重复检查

- 在[限定条件](macos/README.md#减少重复的出口复核)下，合并已过期的局域网 IPv6 前缀被原样删除和重建的通知。路由、网卡、DNS、可见连接、隧道、授权及防火墙均须通过复核。单独删除、证据不足或复核期间出现相关变化时，撤销旧授权并重新检查。
- Claude 专用出口策略下，符合条件的日常巡检并行获取普通出口信息与 Claude 出口结果。错址判定无需等待普通出口返回。完整核验的 30 秒有效期保持不变。
- 对符合条件的空响应和传输中断，区分隔离前限时复核与隔离后的恢复检查。快检无法续期，单次正常采样也无法解除旧锁。

### 会话与路由验证

[程序提交 `0f18c3f`](https://github.com/fenghualu-bb/netguard/commit/0f18c3f169adf1fee676dcab66aba38576ac50f9) 的 [Intel 虚拟机](https://github.com/fenghualu-bb/netguard/actions/runs/52012294158)和[含 Apple Silicon 的交叉测试](https://github.com/fenghualu-bb/netguard/actions/runs/52012293911)各通过 6 项任务。发版提交另更新版本元数据、文档、徽章和校验用例，保护逻辑保持一致。

| 验证项目 | 结果与边界 |
| --- | --- |
| [路由与进程](https://github.com/fenghualu-bb/netguard/actions/runs/52012294158/job/160817251081) | 24 对合成路由通知保留原授权及到期时间。6 种异常均先撤权再发起新探测。虚拟机使用真实防火墙、替身进程与模拟前缀证据。 |
| [签名桌面版](https://github.com/fenghualu-bb/netguard/actions/runs/52012294158/job/160817250665) | 连续 3 轮暂停恢复保留原进程，模拟错址后拒绝重启。FlClash 与普通流量共用公网出口。 |
| [原生 CLI](https://github.com/fenghualu-bb/netguard/actions/runs/52012294158/job/160817250885)与 [Chrome](https://github.com/fenghualu-bb/netguard/actions/runs/52012293911/job/160823503655) | CLI 连接本地模拟服务，验证撤权和连接关闭。Chrome 本地测试页的目标新连接被拒绝，对照页面和草稿保留。未测试登录会话。 |
| [防火墙](https://github.com/fenghualu-bb/netguard/actions/runs/52012294158/job/160820322783)与[回退](https://github.com/fenghualu-bb/netguard/actions/runs/52012294158/job/160817250993) | 146 项防火墙集成检查通过。另验证从 1.3.8 升级、备份、隔离延续与恢复。 |
| [离线测试](https://github.com/fenghualu-bb/netguard/actions/runs/52012294158/job/160817250921) | Python 共 945 项，虚拟机通过 941 项，缺少上游源码的 4 项跳过。本地提供固定版 ClaudeGuard 源码后，945 项全部通过。Swift 状态测试通过。 |

这次发布只更新 macOS。Windows 保持 1.3.5。出口采样无法保证服务商为每条连接分配相同地址。实际切换线路、睡眠唤醒和长期稳定性仍需在目标环境验证。

## macOS 2.0.0-dev-mac · 2026-12-23

**预发行 · 源码**　[发布说明](https://github.com/fenghualu-bb/netguard/releases/tag/v2.0.0-dev-mac) · [与 1.3.8 的程序差异](https://github.com/fenghualu-bb/netguard/compare/3e33c7a...a4f30c3) · [验收清单](macos/ACCEPTANCE.md)

### 日常使用

- 在 Claude 专用出口策略下，菜单单独显示 Claude 的登记 IP 匹配结果。整机预检继续显示普通出口的证据，旧锁、授权过期和规则异常优先提示。
- 桌面版和原生 Claude Code 增加可选的核验启动入口。桌面版会核对应用签名与本地代理端口。原生 CLI 入口会限制子进程的联网范围，在授权失效时撤销转发。
- 固定出口预检只读。移除旧整机强制模式的新启用入口，保留已有安装的[恢复说明](macos/STRICT.md)。

### 修复与保护

- 调整 Claude 快检的并发时序。默认阻断策略下，首条请求的截止点从第 2 秒移到第 3.5 秒，保留 150 毫秒的并发间隔和第 2 秒的路径检查。整轮仍限 4 秒，完整核验仍在 30 秒后失效。
- 对符合条件的传输中断，隔离后可复核原出口。连续两轮匹配并通过最终检查才能解除此次临时隔离。发生地址冲突、证书异常或后台重启时，不能借此清除旧锁。
- 隔离前优先保存明确的错址结果。结束进程前再次核对身份，减少 PID 复用导致的误杀。解锁接口拒绝不完整或相互矛盾的响应。
- 更新器会检查提交历史、版本、测试记录和恢复结果。更新或回退时保留当前隔离。已登记固定出口的安装暂停通用自动更新。

### 验证范围

| 证据 | 已验证的内容 |
| --- | --- |
| [主分支防火墙任务](https://github.com/fenghualu-bb/netguard/actions/runs/51369637252/job/158751302276) | 一次性 macOS 虚拟机，146 项通过，0 失败，0 警告。 |
| [命令行与本地模拟服务](https://github.com/fenghualu-bb/netguard/actions/runs/51268904580/job/158368676790) | 原生 CLI 进程、受限连接、锁定撤权和旧状态拒绝。 |
| [桌面版与代理](https://github.com/fenghualu-bb/netguard/actions/runs/51268904580/job/158368676772) | 桌面进程、本机代理监听中断、错址隔离及锁定后重启。普通流量与代理共用公网出口。 |
| [升级与回退](https://github.com/fenghualu-bb/netguard/actions/runs/51268904580/job/158368675577) | 从 1.3.8 升级、备份、隔离延续和恢复。 |
| [离线测试](https://github.com/fenghualu-bb/netguard/actions/runs/51369637252/job/158734283576) | Python 共 810 项，远端通过 806 项，另 4 项需要 ClaudeGuard 源码。本地使用固定的 `61b61e1` 源码通过全部 810 项。Swift 状态测试通过。 |

以上结果对应[程序提交 `a4f30c3`](https://github.com/fenghualu-bb/netguard/commit/a4f30c3b6a42ef6300c3cfacd571f055cf892703)。网络抖动仍可能触发预防性锁定。单次采样无法保证所有连接的出口。系统扩展单独构建，默认安装不含此扩展。

## macOS 1.3.8-mac · 2026-12-03

[源码](https://github.com/fenghualu-bb/netguard/tree/3e33c7a97479c50c6145a94030b9a8d1a7fd399d/macos) · [此前版本记录](https://github.com/fenghualu-bb/netguard/commits/3e33c7a97479c50c6145a94030b9a8d1a7fd399d/macos/netguard/__init__.py)

修正自检在解锁后仍显示旧锁定原因的问题。1.3.6 引入了可选的 Claude 专用出口检查，1.3.7 增加对不稳定探测的重试。

## Windows 1.3.5 · 2026-11-11

[源码](https://github.com/fenghualu-bb/netguard/commit/dba5baab3285162182805f61990da20bfb8485c7) · [完整 Windows 变更记录](docs/CHANGELOG.md) · [验证记录](docs/VALIDATION.md)

开机、登录和睡眠唤醒后，给代理与守护程序预留 180 秒就绪时间。出口不符、规则缺失和程序路径失效等高风险情况仍按原策略处理。工作台增加宽限期状态和保护事件。

## 历史依赖

[ClaudeGuard 2.2](https://github.com/fenghualu-bb/netguard/releases/tag/claudeguard-2.2) 是 2026-11-27 保存的第三方依赖镜像。它有独立的版本和许可。历史记录缺少当前更新器要求的部分来源与发布者信息。请按 [macOS 依赖说明](macos/README.md#前提)选择兼容版本，保留原安装包及上游源码供追溯。
