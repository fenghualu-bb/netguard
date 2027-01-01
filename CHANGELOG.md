# NetGuard 更新日志

[项目主页](README.md) · [macOS 安装](macos/README.md) · [Windows 部署](docs/WINDOWS.md) · [GitHub Releases](https://github.com/fenghualu-bb/netguard/releases)

macOS 与 Windows 独立编号。以下日期按源码提交或预发行日期记录。ClaudeGuard 的镜像使用单独的标签。

## 未发布 · macOS 减少误封与新工作台

**减少误封，不放宽保护。** 30 秒有效期、白名单、断网规则和默认配置不变。查到错误出口、代理断开或线路真的变化时，拦截速度与原来相同。

- claude.ai 没有回应时，同时问 Anthropic 的第二个官方地址。地址不符立即隔离。地址相符只用来继续等待，不能代替 claude.ai，也不延长有效期。因此 claude.ai 持续无响应时，隔离可能比原来晚，但不超过上次核验后 30 秒。
- 复核中收到路由通知时先核对线路。确有变化立即隔离，没有变化则在原时限内重新检查，不再一律隔离。
- 空连接的重试相隔约 1 秒。`exit` 策略下，快检整轮超时也先做限时复核。
- 只因没有回应而触发的隔离，在登记出口恢复并持续正常后自动解锁。出现过路由通知、隔离较久或 15 分钟内重复发生时，需要稳定 1 分钟。查到别的地址或线路变过，仍只能手动解锁。Claude 不会自动启动。
- 完整检查不再拖过有效期终点，到期时结束进程和切断网络同时进行。
- 解锁前如果取证太慢，会重新测一次。剩余有效期不足 8 秒时拒绝解锁，避免刚解锁又被拦住。

**新工作台**

- **保护记录**写明原因。触发、结束进程和解除合并为一条，用一句话说明为什么拦住 Claude、多久后解除，展开后有处理建议和原始日志。区分“没查到出口”与“查到白名单以外的 IP”。当时没有 Claude 进程时，不再写成“关掉了 Claude”。
- **监控台**成为主页。上半部分整块用颜色表示状态，显示结论、出口 IP 和完整线路。每轮出口检查有一道光沿线路走过，停在异常的一环。默认窗口 940×700，最小 660×460。
- 新增**最近 24 小时**时间线，标出每次拦住 Claude 的时段、时长和原因。被拦住时，直接显示原因、接下来会怎样和自动解锁进度。
- **顶部导航**取代侧栏。高亮随鼠标滑动，停留展开菜单，可直达最近记录、记录类型、进程分类、白名单和各组设置，也支持键盘和旁白。
- 窗口被遮住或最小化时不播放动画。遵循系统的“减弱动态效果”。

## macOS 2.3.0-dev-mac · 2027-01-01

**源码预发行 · 构建 20**　[发行说明](https://github.com/fenghualu-bb/netguard/releases/tag/v2.3.0-dev-mac) · [与 2.2 比较](https://github.com/fenghualu-bb/netguard/compare/v2.2.0-dev-mac...v2.3.0-dev-mac) · [安装与升级](macos/README.md#安装)

### 隔离时可以选择退出

- 新增 [`claude_risk_action`](macos/README.md#隔离时暂停或退出)。选择 `exit` 后，正式触发保护时结束桌面版、内置与独立 Claude Code 及受保护子进程。**未保存的工作可能丢失。** 核验通过、重新授权后手动打开应用。
- 后台核对进程身份并确认退出。进程仍在、核验中再次启动、进程表不可用或为空时保持隔离。已登记的单出口配置仍要求原地址匹配，并核实独立隧道、防火墙和旧连接。
- 独立浏览器继续运行，网页靠已识别目标的网络规则隔离。正常关闭桌面版仍使用原来的 `claude_cleanup` 设置。未配置新选项时沿用 `pause`，升级不清除旧锁。

### 暂停会话与旧连接

- 工作台显示具体受阻范围。可[确认结束指定组](macos/README.md#在隔离中结束指定会话)，区分桌面进程、内置 Code、独立 Code 及其子进程。记录分别显示发送信号和确认退出的数量。
- 对可确认属于原隧道且已精确阻断的半关闭 HTTPS 连接，允许在重新授权后恢复原进程。无法确认归属、仍有待发数据或隔离不完整时不放行。旧连接一直无法关闭时，暂停仍可能持续。
- 改进辅助进程退出时的状态复查。连续读到进程在运行时让出处理器，再核对原截止时间与内核状态。发现外部唤醒或身份改变仍会拒绝恢复。

### 核验和计时

- 修复系统 Python 3.9 中工作台和后台计时起点不同，可能让刚提交的核验申请被判过期的问题。重复点击不会重置 90 秒复核窗口，联网授权仍为 30 秒。
- 区分无正文、完整登记字段与残缺响应。符合条件的暂时中断可在原时限内复核。残缺正文、出口冲突或路径变化不能据此获得授权。

### 构建 20 验证记录

[程序提交 `91acff7`](https://github.com/fenghualu-bb/netguard/commit/91acff728e05b2b1e07b53b0e3bd197856e270a5) 的 [7 个虚拟机任务](https://github.com/fenghualu-bb/netguard/actions/runs/52825086350)全部通过。下表对应该提交。发布时更新了版本标识、文档和发布检查，保护逻辑相同。Windows 版本仍为 1.3.5。

| 测试 | 结果与范围 |
| --- | --- |
| [Apple 芯片](https://github.com/fenghualu-bb/netguard/actions/runs/52825086350/job/163520294566) · [Intel 防火墙](https://github.com/fenghualu-bb/netguard/actions/runs/52825086350/job/163520294385) | macOS 15 两种架构各通过 146 项防火墙检查，均无失败或警告。 |
| [会话与进程](https://github.com/fenghualu-bb/netguard/actions/runs/52825086350/job/163520294511) | 用替身进程持有隔离表外的真实半关闭 TCP 连接，验证退出、旧连接关闭、错误出口拒绝和重新授权。两种架构各完成 96 轮辅助进程退出测试。 |
| [签名桌面版](https://github.com/fenghualu-bb/netguard/actions/runs/52825086350/job/163520294628) · [原生 Code](https://github.com/fenghualu-bb/netguard/actions/runs/52825086350/job/163520294102) | 桌面版验证模拟出口不符和锁定期间重启。原生 Code 访问本地模拟服务。浏览器使用本地页面。 |
| [离线测试](https://github.com/fenghualu-bb/netguard/actions/runs/52825086350/job/163520294644) · [升级与回退](https://github.com/fenghualu-bb/netguard/actions/runs/52825086350/job/163520294405) | 1,095 项 Python 测试、Swift 状态检查、13 组工作台联调，以及从旧版本升级、回退和保留隔离。 |

测试未登录个人账号。模拟出口与回环连接无法证明服务商始终使用同一 IP，也不能替代登录后的业务、真实换线及长期稳定性验证。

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
