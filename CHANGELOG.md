# NetGuard 更新日志

[项目主页](README.md) · [macOS 安装](macos/README.md) · [Windows 部署](docs/WINDOWS.md) · [GitHub Releases](https://github.com/fenghualu-bb/netguard/releases)

macOS 与 Windows 独立编号。以下日期按源码提交或预发行日期记录。ClaudeGuard 的镜像使用单独的标签。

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
