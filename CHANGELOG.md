# NetGuard 更新日志

[项目主页](README.md) · [macOS 安装](macos/README.md) · [Windows 部署](docs/WINDOWS.md) · [GitHub Releases](https://github.com/fenghualu-bb/netguard/releases)

macOS 与 Windows 独立编号。以下日期按源码提交或预发行日期记录。ClaudeGuard 的镜像使用单独的标签。

## 待发布 · macOS 构建 19

- 修复桌面辅助进程在恢复前退出时，快速查询过早耗尽次数的问题。原时限内复读内核状态，必须确认进程已退出。存活、身份变化或外部恢复仍会否决继续执行。

- 修复内置或独立 Code 留有半关闭连接时反复等待的问题。仅对精确匹配原隧道、无待发数据且防火墙已逐条拒绝的旧连接启用新恢复流程。
- 检测页传输中断时区分无正文、完整登记字段和其他残缺响应。残缺响应无法授权联网。满足严格条件时可在隔离中重新核验，沿用原时限。
- 工作台和菜单栏提示具体受阻会话，允许用户确认结束选定范围，随后仍需核验。增加半关闭连接、受阻范围变化和错误出口的回归测试。

## 待发布 · macOS 构建 18

- 修复 macOS 系统 Python 3.9 下的跨进程计时错误。工作台刚提交的申请可以进入后台独立核验，已运行数小时的后台也能正确识别申请年龄。
- 手动申请、自动复核和暂停名单恢复共用系统单调时钟。保留 90 秒隔离复核窗口和 30 秒联网授权时限。时钟回退、旧版计时记录、配置变化与实际超时分别记录原因。
- 新增跨进程回归测试，覆盖无暂停进程的网页隔离、重复点击，以及长时间运行的后台与新控制进程之间的核验。工作台联测逐项比对应用和后台的构建号。

## 待发布 · macOS 构建 17

- 在原隔离中完成登记地址与独立隧道核验。清理旧连接、核对暂停状态和新授权后恢复会话。对仍在排队的可识别旧 TCP 连接保留精确拒绝规则。
- [工作台](macos/README.md#在隔离中结束指定会话)可以在隔离中按进程组结束指定会话，区分桌面、内置 Code、独立 Code、后加入的实例及残留进程。操作需要确认，未保存内容可能丢失。
- 对可安全重试的等待进行限时复核。分别记录复核次数、风险变化、等待原因、发出的终止信号与确认退出数。工作台区分请求送达与恢复完成，风险提示优先。
- 补上暂停名单丢失、恢复信号延迟、身份变化、辅助进程退出和防火墙回读异常的处理。没有新增绕过开关，也不会自动替换登记 IP 或清除旧锁。

## macOS 2.2.0-dev-mac · 2026-12-29

**源码预发行 · 构建 16**　[发布说明](https://github.com/fenghualu-bb/netguard/releases/tag/v2.2.0-dev-mac) · [与上一版比较](https://github.com/fenghualu-bb/netguard/compare/v2.1.0-dev-mac...v2.2.0-dev-mac) · [安装与升级](macos/README.md#安装)

### 解锁后保留原会话

- 修复工作台已提示解锁、随后又因旧连接仍活跃而强制退出的问题。对[可暂停的会话](macos/README.md#暂停会话与恢复)，先在隔离中预检旧连接。初检通过后工作台显示恢复进度，后台重新核对隧道、连接和进程身份，完成恢复才记录解锁成功。
- 旧连接仍可传输或暂时读不全时，只要能确认暂停和隔离有效，就继续等待。恢复途中发现这类问题会重新确认隔离，保留原会话，不重复计算保护次数。若旧连接长期不关闭，窗口可能一直暂停。无法确认隔离或身份时仍会强制结束相关进程。
- 桌面版可单独回收仍持有旧连接的网络辅助进程。受控 Claude Code 的中继可撤销旧通道。浏览器按已识别的目标地址隔离，不会暂停整个浏览器。中断的请求可能需要重试。

### 出口波动与登记地址

- 对符合条件的空传输中断、已核验证书且只收到 HTTP 200 响应头的中断，在原有复核时限内最多发起三次独立请求。等待时不发新授权，所有已发请求都要按时结束，至少一份完整结果匹配原出口且没有冲突，再通过本机路径检查才能恢复授权。
- 证书错误、残缺正文、结果缺失或出口冲突不能借此放行。快检上限仍为 4 秒，隔离前复核最多 8 秒，完整授权仍在 30 秒后过期。
- 已登记 IP、仅核验 Claude 出口且断线阻断的常规配置，在快检、完整核验、发放授权和解锁时均要求原地址。另一白名单地址无法代替。已启用此约束后登记文件丢失也会拒绝放行。

### 工作台与系统提醒

- 系统日期异常时提供离线校时提示。检测到时钟回退后重新核验出口、隔离地址表和代理权限，校时跳变不会单独触发唤醒宽限期。
- 菜单应用在使用内置电池且电量降至 30% 和 10% 时分级提醒，接电后撤下。不会改动休眠或自动校时设置。
- 对配置了系统 Touch ID 的 Mac，管理操作可通过指纹确认，并保留系统密码选项。恢复入口提示解除保护的风险。

### 出口与会话恢复验证

以下验证对应[程序提交 `5b76822`](https://github.com/fenghualu-bb/netguard/commit/5b76822c1fa45d534f1657a603496cfb3b1355bf)。发版提交只更新版本、文档和徽章，Windows 保持 1.3.5。

| 验证项目 | 结果与边界 |
| --- | --- |
| [Intel 完整测试](https://github.com/fenghualu-bb/netguard/actions/runs/52439516949) | 六项任务通过，含 992 项 Python 测试、146 项防火墙检查和升级回退。会话任务首次在模拟 IPv6 路由刷新时失败，原提交重跑通过。 |
| [Apple 芯片测试](https://github.com/fenghualu-bb/netguard/actions/runs/52439516839) | 会话与原生命令行任务通过。离线任务两次未分配到虚拟机，依赖该任务的完整防火墙测试未运行，整轮未通过。 |
| [会话与浏览器](https://github.com/fenghualu-bb/netguard/actions/runs/52439516949/job/162223967920) | 真实防火墙和进程配合模拟探测，验证复核、旧连接等待和错址拒绝。Chrome 本地页的目标新连接被拒绝，对照页面与草稿保留。 |
| [签名桌面版](https://github.com/fenghualu-bb/netguard/actions/runs/52439516949/job/162223970150)与[原生 CLI](https://github.com/fenghualu-bb/netguard/actions/runs/52439516949/job/162224040127) | 桌面版连续三轮暂停恢复保留原主进程，虚拟机与代理共用公网出口。CLI 连接本地模拟服务，验证连接限制和授权撤销。 |

未使用登录账号。直接运行的 CLI、浏览器独立代理及未知域名可能不受同等限制。测试无法证明每条连接都使用同一 IP，也未验证真实服务商换线、睡眠唤醒或长期误锁率。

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
