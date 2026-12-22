# NetGuard for macOS

> **2.0 开发版**。[一次性 macOS 虚拟机](https://github.com/fenghualu-bb/netguard/actions/runs/50004283068)已通过真实 pf 集成。另有[应用级保护测试版](extension/README.md)，单独构建，未启用，尚未完成签名和真实流量验收。见[重构记录](REFACTOR.md)。

Windows 版 NetGuard 的 macOS 适配版：给 Claude 用的**断网保护（kill switch）+ 出口守护 + 锁定**，配菜单栏图标和工作台窗口。

默认安装用 macOS 自带的 **pf 防火墙**实现，**不需要** Apple 开发者账号、签名、系统扩展、VPN 描述文件，也不需要关闭 SIP。

> **断网急救（不需要网络，也不需要 Codex）**
> 1. 双击“应用程序”文件夹里的 **NetGuard 紧急恢复**，输入登录密码；或
> 2. 打开“终端”，运行 `sudo /Library/NetGuard/bin/netguard-recover`；或
> 3. NetGuard 文件都没了也能用：`sudo pfctl -a com.apple/zz.NetGuard -F rules`
>
> 这三种方式都只移除 NetGuard 自己的规则。重启电脑**不会**解决“断网保护拦住了网络”的问题，因为后台开机后会重新加载规则。断网时请用上面的方法，**不要恢复出厂**。

---

## 固定出口预检（测试分支）

本分支提供 [只读预检和旧策略恢复](STRICT.md)。安装后可用普通用户执行 `netguard preflight`。
首次启用旧整机策略的路径已经移除。只读检查不接管网络，不改变已有白名单、隔离、例外或授权。
管理员登记会保留两份独立的目标校验记录。未登记、任一份或两份同时遗失时，即使后台重新发布了普通白名单授权，NetGuard 也会拒绝受控启动。旧版升级时只迁移与现有白名单完全匹配的旧记录。请勿将当前回显自动设为目标。

如果负责检查出口的后台进程退出，即使屏幕上刚显示两个出口匹配，受控启动与命令行中继在下一次检查时也会拒绝。菜单刷新时也会重新确认后台进程。后台恢复后，需要同一进程完成新的双出口核验，旧会话不能借用新结果。请从 NetGuard 重新启动。该检查不会解除已有锁定、重连 Wi-Fi 或改变代理，也不能叫停已经发往网络的数据。详见[后台退出与重启](STRICT.md#后台退出与重启)。
即使两个检测页都返回指定地址，也不能证明代理最后一跳只会从这个地址转发。下文描述已有防护的范围。

## 它做什么

| 功能 | 说明 |
|---|---|
| 断网保护 | 拦截所有出站流量，只放行：进入 FlClash TUN 的流量、FlClash 内核自己的流量、局域网/链路本地/组播、回环。代理或 TUN 一掉，整机只能访问局域网，**不会退回用真实 IP 直连**。 |
| Anthropic 网段硬拦截 | 发往 Anthropic 官方网段（160.79.104.0/23、153.61.224.0/22、2607:6bc0::/48）的流量，**只要不是从 TUN 出去的一律拒绝**，连 FlClash 内核也不例外。所以即使 FlClash 规则把 Claude 误设为 DIRECT，也连不上。Windows 版没有这一层。 |
| 自动防护 | 定时检查出口、代理内核、路由、pf 规则与所需的 ClaudeGuard 状态。路由通知可唤醒检查。普通异常按同类连续两次确认，检测到非白名单出口或直连模式代理掉线时立即请求隔离。出口验证有效期 30 秒，超时不能一直复用旧结果。 |
| 锁定 / 隔离 | 立即结束 Claude 桌面版、Claude Code，**以及它们启动的全部子进程**（shell、node/python MCP 服务、开发服务器等，父进程退出后也继续跟踪），之后由独立线程**每 0.25 秒**检查一次并直接强制结束（与 Windows Stop-Process -Force 相同），重新打开也会被结束；同时在 TUN 内也拒绝 Claude：Anthropic 官方网段连 TUN 也拒绝；FlClash 用 fake-ip 时 Claude 域名解析到的是 198.18.x.x 代理地址，看不到真实网段，所以后台还会向 FlClash 查询 Claude 常用域名的代理地址，放进 pf 地址表 `ng_claude` 一并拒绝（每 60 秒刷新）。直到你在工作台点“解除锁定”。解除前会重新做全部检查，有一项不通过就拒绝解除。 |
| 宽限期 | 开机、登录、睡眠唤醒后 180 秒内，中危异常（内核/TUN/ClaudeGuard 还没起来）只记录一条，不锁定；高危异常照常锁定。与 Windows 1.3.5 相同。 |
| 关机锁定自动解除 | 关机或重启时，macOS 会先退出 FlClash 和 ClaudeGuard，再停止 NetGuard 后台，后台因此会在关机过程中触发一次锁定。如果这次锁定**只由中危异常引起**，并且发生在本次开机前 10 分钟内，开机后后台会反复做与“解除锁定”完全相同的检查（两个出口都在白名单、断网规则完整、内核和 TUN 正常、ClaudeGuard 在运行），全部通过才自动解除，并留下记录。高危锁定（出口不在白名单、规则不完整）仍然必须手动解除。 |
| 真实 IP 模式 | 工作台里有三步向导（与 Windows 相同）：隔离 Claude → 处理你的事情 → 核对出口回到白名单后退出。 |
| 局域网 DNS | 默认 `auto`：开启断网保护时先**拦截**发往路由器的 DNS（与 Windows 相同）；如果这台 Mac 的系统 DNS 就是路由器、拦了就无法解析，则自动放行并记录。之后换了 Wi‑Fi、DNS 变得不可用时，后台也会自动放行，**绝不让你失去 DNS**。 |
| 代理断开时（可选） | 默认“整机断网”。可改为“允许直连”：代理一断，浏览器等程序用真实 IP 正常上网；Claude 在第一次发现时就被隔离（开机宽限期内也一样，后台每 3 秒看一次 TUN），代理恢复且全部检查通过后自动解除。Anthropic 官方网段和 Claude 其他已知地址（静态资源、CDN、用户内容、统计上报，表 `ng_direct`，代理正常时每 10 分钟经代理用 DoH 解析，断开后保留缓存并暂停更新）不走代理一律拒绝；同时核对 claude.ai 等主站仍解析在 Anthropic 网段内，不在就加入拦截表并锁定。见下方“代理断开时允许直连”。 |
| 退出后清理（来自 ClaudeExitGuard） | Claude 桌面版退出后，结束它留下的辅助进程、内置 Claude Code 和它们启动的子进程；默认也结束单独运行的 Claude Code（`claude_cleanup`：`full` / `desktop` / `off`）。先 SIGTERM，1 秒后仍在再 SIGKILL，每次发信号前核对 PID、启动时间和程序路径，防止误杀复用了 PID 的其他程序；桌面版运行时一律放行；更新程序 ShipIt 不打断；只处理当前桌面用户自己的进程。菜单栏会弹出约 12 秒的提醒并播放提示音，保护记录里有一条“清理 Claude 残留”。 |
| 识别 Claude | 按内核报告的程序真实路径识别（不看命令行文字，参数里写什么都骗不过），再沿真实进程树跟踪子孙进程。进程表直接从内核读取（libproc），读一次约 3 毫秒，比启动一次 `ps`（约 25 毫秒）省得多。 |
| 放行身份监测 | 每分钟检查是否有其他程序以“root + 你的用户组”身份联网（与 FlClash 内核共用放行身份），发现就记录并通知。Windows 版没有这项检查。 |
| 界面 | 菜单栏、置顶监视窗与工作台共用进程快照。进程数量和网络授权分别显示。工作台提供监控台、进程明细、保护记录、出口白名单和维护设置。 |

中危异常在宽限期外按同类连续两次确认。界面会区分核验通过、等待验证、隔离和保护异常。详见[第一阶段改动与测试边界](REFACTOR.md)。

## 如何降低网络中断风险

本项目最初就是因为一次失败的尝试：某个断网方案让 Mac “连得上 Wi‑Fi 但什么都打不开、重启也没用”，最后只能恢复出厂。这种情况通常是下面几种原因之一。针对每一种的防护如下：

| 可能的原因 | 本项目的防护 |
|---|---|
| 断网规则把代理内核自己也拦了，形成死循环 | 开启前检查 FlClash 内核**确实以 root 运行**（TUN 已授权），才生成放行它的规则；内核没授权时拒绝开启。CI 在真实 macOS 上验证过：这条放行规则只放行 root + 用户组，不放行普通程序和 root 后台程序。 |
| 改了 `/etc/pf.conf` 或重载了主规则集，开机后反复生效 | **从不**写 `/etc/pf.conf`，**从不**重载主规则集，**从不**执行 `pfctl -d` / `-F all`。规则只放在独立锚点 `com.apple/zz.NetGuard` 里。CI 会对比安装前后的 pf.conf、hosts 和主规则集。 |
| DNS 被拦（系统 DNS 是路由器，没走 TUN） | `block_lan_dns=auto`：只有确认拦截后 DNS 仍能解析（不经缓存直接查询）才拦截，否则自动放行；运行中 DNS 失效也会自动放行并通知。 |
| 装了系统扩展、网络过滤器或 VPN 描述文件，卸不干净 | 一样都不装。只有一个 LaunchDaemon 和一个菜单栏程序，卸载脚本会全部删除。 |
| 开启后网络异常 | 加载前后核对代理和出口，加载后检查 DNS、规则及活动物理网卡的拦截效果。自检失败时尝试回滚，进程中断后由后台取得状态锁再恢复。 |
| 没网时 Codex 也帮不上忙 | 紧急恢复是纯 shell 脚本，不需要网络，也不需要 Python；“应用程序”里有一个可以双击的入口。 |

## 前提

- macOS 13 及以上，Apple Silicon 或 Intel（目标机器：M2，macOS 15.x）
- Xcode Command Line Tools：`xcode-select --install`。它提供 Python 3.9+ 和编译菜单栏程序用的 swiftc，不需要完整的 Xcode
- **FlClash** 或使用服务模式的 **Clash Verge Rev**，开启 **TUN**，使用全局模式，并设为**登录时启动**。一次只运行一个代理内核。NetGuard 通过 Clash Verge 服务启动的内核和其本地控制连接核对实时模式，再核实探测端口归属。自动断线演练仍只支持 FlClash。
- **ClaudeGuard**：上游 macOS 版（[ivblz/ClaudeGuard](https://github.com/ivblz/ClaudeGuard)；v1 为 MIT 许可，v2 起为 GPL-3.0），已加入白名单 IP

## 安装（每条 `sudo` 命令都由你本人在“终端”里运行）

> 下面的第 5 步会加载断网规则。动手前请**关闭浏览器、Claude 等联网程序**。加载过程中若有问题会自动回滚，但这一步前后有几秒钟属于风险窗口。

**1. FlClash**

1. 安装 FlClash（[chen08209/FlClash](https://github.com/chen08209/FlClash) Releases 里的 macos-arm64.dmg），导入订阅。
2. 打开 **TUN**，按提示输入密码授权内核；模式选全局（与 Windows 一致）；打开“开机自启”。
3. 在终端确认出口是节点 IP，并确认内核以 root 运行：
   ```bash
   curl -s https://www.cloudflare.com/cdn-cgi/trace | grep ^ip=
   ps -axo uid,rgid,comm | grep FlClashCore      # 第一列必须是 0
   ifconfig | grep 198.18.                        # 必须有一行 inet 198.18.0.1
   ```

**2. ClaudeGuard（上游 macOS 版）**

先看 [ClaudeGuard 版本记录](upstream/claudeguard.json)。本分支保留了 2.2 安装包的历史记录，其中缺少上游提交号、源码摘要和发布者身份。新版更新器会在下载前暂缓该版本，保留现有安装。请勿仅凭历史记录里的下载链接或哈希手动安装。

新安装包须通过[上游核验和人工审核](#自动更新与上游跟随)。沿用 v1 源码安装时，以下命令仅适用于已审核的固定提交 `61b61e1`。如果无法取得该提交，请停止安装。

```bash
git clone https://github.com/ivblz/ClaudeGuard.git ~/ClaudeGuard
cd ~/ClaudeGuard && git fetch origin 61b61e11a4e05d86a75213abecceb13d80e8acbf && git checkout FETCH_HEAD
./install.sh
```
安装时它会问是否把当前 IP 加入白名单：**只有在代理已连上时**才回答“是”。

> ClaudeGuard 61b61e1 找不到新版官方原生 Claude Code（每个版本是 `~/.local/share/claude/versions/<版本号>` 这样的单个文件），`claudeguard doctor` 会显示 `Hands off to: NOT FOUND`，`claude` 命令无法启动。NetGuard 的 `install.sh` 会自动打一个**只加一行搜索路径**的兼容补丁：打补丁前后都校验文件哈希，文件不是这个版本就拒绝修改，并保留备份；也可以用 `--revert` 还原。重装 ClaudeGuard 后，在工作台维护页点“修复 ClaudeGuard”即可重新打上。

**3. 获取本仓库**（公开仓库，不需要登录）

```bash
git clone https://github.com/fenghualu-bb/netguard.git ~/netguard
cd ~/netguard
```

**4. 安装 NetGuard**（不会开启断网保护，也不会改网络）

```bash
sudo bash macos/install.sh
```

**5. 检查白名单，然后开启断网保护**

```bash
sudo /Library/NetGuard/bin/netguard whitelist list
sudo /Library/NetGuard/bin/netguard whitelist import-claudeguard   # 为空时从 ClaudeGuard 导入
sudo /Library/NetGuard/bin/netguard enable
```

**6. 完整自检**

```bash
sudo /Library/NetGuard/bin/netguard verify
```
每一项都应该是 ✅。也可以点菜单栏的盾牌图标，选“打开监控台”。

## 核验并启动 Claude（开发版，可选）

需要本分支的后台和界面一起工作。现有安装不会因测试分支更新而自动获得新功能。两个入口都要求当前桌面用户身份、全局代理模式、已开启防护、完整的指定出口登记以及有效期内普通和 Claude 出口均匹配该地址的核验。首次安装、仅检查 Claude 出口或缺少登记时，这两个入口不可用。普通防护和旧版恢复仍可单独查看。两者都不修改网络设置、不解除锁定、不自动切换代理或清理策略。

本分支两个启动入口还会通过本机代理，在一条新的 TLS 连接上向主站发送两次不带账号信息的诊断请求。每次使用不同的随机标记，要求主机、标记、协议和出口同时匹配。从尝试连接到提交启动请求前的最后一次检查，总时限为五秒。代理分段响应、重新扫描进程和创建中继均不能续期。最后再读后台授权并核对原会话、登记、代理进程和端口。检查结果只能用一次，失败后也不能重用。诊断格式不受支持或域名暂时不可达时，启动会被拒绝。该检查只反映诊断连接的情况，无法限定系统调度启动的时间，其他连接仍可能使用不同的公网来源。

| 入口 | 额外保护 | 使用限制 |
| --- | --- | --- |
| 工作台或菜单栏的「核验并启动 Claude」 | 检查签名、授权、TUN 路由和代理内核，核对混合端口的 Claude 出口，再以回环 HTTP 代理启动桌面版 | 仅限标准路径的桌面版。登录自启动、Dock 和其他入口跳过预检。应用可能忽略代理参数，仍需 pf 和进程保护 |
| 终端的 `launch code` | 核验原生 CLI 和实际代理出口，在启动子进程时限制其网络连接，持续复核授权并在失效后撤销转发 | 仅限此入口创建的会话。直接输入 `claude`、编辑器和桌面版的内置 CLI 不会自动套用 |

保护检查通过、桌面版未运行时显示启动按钮。也可在终端以普通用户运行以下命令。

```bash
/Library/NetGuard/bin/netguard launch desktop
/Library/NetGuard/bin/netguard launch code
/Library/NetGuard/bin/netguard launch code -- --version
```

若桌面版启动正好遇到后台因路径变化或 DNS 刷新而暂时撤回授权，且上一轮检查仍新鲜、没有异常，入口最多等待 4 秒。只有后台重新授权且全部启动检查通过才会打开应用。等待不会续期授权。锁定、过期、无明确重检标记或 Claude Code 连接均不等待。

选择仅隔离 Claude 的策略时，代理断开会撤销主站解析凭据，保留原有拦截地址。代理恢复后，后台先在隔离状态下重新核对主站解析、代理身份和隧道实例，再按完整解锁条件检查。旧网络上的解析结果不能用于手动或自动恢复。仅因代理断开而锁定时，可等待自动恢复。出口不符等需要人工确认的情况仍须手动处理。

**白名单已添加，为什么还要复核？** 白名单核对的是 Claude 的出口 IP。主站域名核验还要通过当前隧道向原有加密 DNS 服务查询 IPv4 和 IPv6 记录。查询分批复用连接，只有未收到 HTTP 响应的临时传输错误才重试一次。隧道变化、证书异常或答复不完整时，不能用旧结果补齐。

- “新连接已授权”同时显示部分域名待核验，表示后台授权当前有效，已核验的主站域名数仍需关注。
- “主站解析待复核”表示后台暂停新的启动授权。若同时显示“白名单检测匹配”，无需重复添加。请等待当前路径复核通过。已有桌面会话可能仍在运行。
- “出口未确认”表示未能确认本轮出口。超时或 TLS 握手失败本身无法证明出口改变。若确认出口不匹配或主站地址异常，仍按原策略隔离。


开发分支的普通 Claude 出口检查要求 TUN 提供唯一的 IPv4 fake-ip。查询绑定 TUN 源地址，HTTPS 保留原域名与证书校验。隔离时仍通过已核验的本机 SOCKS 端口检查。桌面版启动需要已确认的混合端口，只有 SOCKS 端口时会拒绝。启动参数无法提供系统扩展级别的强制拦截。

### 桌面会话优先（可选）

适用于允许代理断开时其他应用直连、使用 Claude 专用出口、要求全局模式且未强制要求 ClaudeGuard 的配置。由管理员单独启用，标记文件 `/Library/NetGuard/desktop-continuity.enabled` 必须是 root:wheel 所有、权限 0600、单链接的普通文件，内容为 `v1` 和一个换行。移除该标记可恢复默认严格检查。切换模式不会解除已有锁定。

完整核验通过后，如果检测页超时、响应不完整、同一路径的主域名复查无响应，或绑定隧道的域名查询明确超时，且本机代理、隧道、路径和防火墙等检查仍通过，界面显示「出口未确认」。后台持续复查，不会仅因等待过久结束桌面会话。NetGuard 启动入口在重新核验通过前不再发放授权。检测到出口不在白名单内、隧道断开等异常仍执行隔离。

**风险**　复查期间已有连接仍可传输数据，代理出口可能已改变，未确认状态可能无限期持续。此模式无法约束绕过启动器的连接，也不保证命令行工具不中断。对出口连续可验证性有硬性要求时请保留严格模式。

### 默认严格模式

启用断网保护并选择 Claude 专用出口时，一轮快检最多用 4 秒。150 毫秒内取得有效结果只发一条请求，否则并行发起第二条。第一条最多用 2 秒。第二条发出后，即使首条握手中断，第二条仍按原定截止时间完成。若首条明确超时、第二条还在等待且隧道路由、配置和授权仍有效，后台可用剩余时间再发一条独立 HTTPS 请求。一轮快检成功但已耗时 3 秒以上，后台会立即转入完整核验。所有请求都走 TUN，使用同一目标和证书校验。前两条均明确超时时，第三条必须在截止前取得与原出口一致的结果才能通过快检。错误出口、冲突或路径变化仍然否决本轮。快检不会签发授权，也不会延长 30 秒有效期。

**快检无法确认出口时撤销启动授权。** 只有全部请求都明确返回无响应的传输超时、原授权仍有效、策略要求全局模式且未要求 ClaudeGuard 时，才允许先复核再决定是否结束桌面会话。原防火墙保持开启，NetGuard 不签发新的启动授权。复核最多 8 秒，且不超过上次完整核验的 30 秒有效期。先用独立的 HTTPS 连接复核，等待约 2 秒仍未返回时可再用一条连接。所有已发请求必须在限时内返回，至少一条确认原出口，其余只能是同一出口或纯传输超时。重新确认原路径、配置、规则和白名单后才签发新的授权。发现异常、复核中断或到期仍无法确认则隔离，可能结束 Claude。

**使用上的取舍**　等待复核期间，已打开的桌面版仍可能通过代理通信，无法排除代理在此期间切换了上游出口。没有启用系统扩展时，撤销启动授权无法冻结现有连接，也无法控制绕过 NetGuard 启动器的程序。单凭超时无法判定是否发生直连。快检的 4 秒和复核的 8 秒是各自的判断时限，系统调度和隔离规则生效时间另计。

### 临时超时后怎样恢复

若仍发生隔离，仅在快检前已有授权且快检及已启动的复核均为纯传输超时时，才有资格自动恢复。普通错误、未收齐结果、部分响应和旧日志里的“超时”都不算。自动恢复必须在快检失败后的 90 秒内完成，复核已用的时间也计入其中。恢复检查期间一直保持隔离。

- 后台重新确认原代理进程、配置、隧道与路由。允许其他应用直连时，保留所有拦截地址并重新验证主站解析。
- 原 Claude 出口必须连续两轮匹配且仍在白名单。两轮都需要取得普通出口，按原有配置判断普通出口是否需要匹配。缺少结果会重新计数。随后再走一次与手动解锁相同的完整检查，并额外核对原路径和出口。
- 后台重启、手动隔离、配置或网络路径变化、出口变化（包括另一个白名单地址）、防护故障及最终检查失败均取消本次自动恢复。旧锁不会被追溯解除。解除后仍须新一轮完整核验才能签发授权，后台不会替你启动 Claude。

监控台和菜单栏会显示“自动复核 0/2”或“自动复核 1/2”。隔离期间的代理检测结果不能放行 Claude。没有自动复核提示时，等主站解析和出口检查都恢复后可选择“核验并解锁”。保护记录可按锁定筛选，也可以搜索“出口核验超时”或“出口不在白名单”。

“出口快检”最多显示后台进程最近 12 轮已完成的快速检查。点选柱形可看耗时、请求次数和超时次数。蓝色表示部分请求没能确认出口，另有请求取得匹配结果。柱高表示一轮的处理时间，包含本地检查，不能用来计算节点延迟。阶段耗时显示一条请求的路由与解析、TCP 连接、TLS 握手及握手完成至首字节的等待时间。优先显示取得出口的请求，全部失败时显示最后收到的结果。未完成的阶段可能没有数值。多条请求可以重叠，阶段耗时相加不等于整轮时间。此摘要只含时间、计数和结果类别，重启后台或重新载入配置后清空，不参与授权。后台会在下一次发布状态时刷新图表。

**受限 CLI 的边界**

- 受限启动会先占用同一端口的两个回环地址。IPv4 接收本次 CLI 的请求，IPv6 只绑定、不监听。占用失败就拒绝启动。无法连接预期的本地代理或无法确认接收进程时，立即撤销本次中继并中断已经登记的连接。仅有其他本地程序误连中继时，单独拒绝该程序。此检查不更改 Wi-Fi、系统代理或其他会话。
- 测试分支为每次受控 CLI 启动增加一个普通用户进程，保留两个地址直到直接子进程退出。它不接受连接，也不转发数据。内核退出通知登记失败、进程丢失或启动核验到期时，拒绝启动或撤销当次会话。端口保留进程不接收 CLI 的环境或参数。若启动器被强制终止而直接子进程仍在运行，端口可能一直被占用到该子进程退出。额外后代进程、两个保护进程同时退出和系统代发不在此保证范围。
- 只接受可校验 Anthropic Developer ID 的 `~/.local/bin/claude` 原生安装，保留已有的命令和链接。要求 ClaudeGuard 时拒绝绕开它。选择了 `full` 退出清理且桌面版没有运行时也会拒绝，避免新会话随即被清理。
- 根据 [Claude Code 网络配置](https://code.claude.com/docs/en/network-config)，只为子进程指定 HTTP 代理。每次启动都创建临时回环端口。中继按已建立连接的两端地址和端口核对客户端与代理内核 PID，只向已确认的混合端口转发 [Claude 域名列表](netguard/claude.py) 中的 HTTPS CONNECT 请求。启动前通过该端口读取 `claude.ai/cdn-cgi/trace`，核对出口与后台一致。业务 TLS 由 CLI 建立，中继不解密正文。
- 每约 250 毫秒重读授权和状态，另行每约 2 秒核验一次进程和路由，连续 5 秒没有完成复核就停止转发。双向中继读取每段数据后，在写入对端前再次检查后台授权。每段最多 16 KiB，系统缓冲区暂满或只接收了部分内容时，剩余部分写入前也要重新检查。锁定、授权过期、配置或出口变化都会结束本次受限会话。这个间隔不含后台发现异常所需的时间。最后一次检查与系统写入之间仍有窗口，已经写入内核的数据无法撤回。无法证明每条连接的最终出口，也无法约束其他程序代发、系统服务及全部 DNS 活动。
- 系统已将 `sandbox-exec` 标为弃用。此实验入口缺少沙盒或无法确认代理时拒绝启动，没有普通启动回退。联网工具、MCP、第三方 API、登录回调、开发服务器和插件可能无法使用。原有的全机断网模式、共享目标地址限制和锁定后的进程清理仍然有效。

[虚拟机测试](ci/cli_relay.py)用真实签名 CLI、一次性本地 TLS 服务、模拟代理与后台观测。它检查直连拒绝、允许路径的消息请求、锁定后断开和无关进程的对照连接。独立的 [pf 测试](ci/integration.sh) 在一次性系统中检查真实规则及异常退出后的恢复。尚未用登录账号、真实代理节点或图形桌面版完成端到端验收，也未部署系统扩展。

## 查看 Claude 进程

- 顶部菜单栏的盾牌显示网络保护状态，旁边的数字是 Claude 相关进程总数。点开可看分类、采样时间、出口和保护情况。取消勾选“在菜单栏显示进程数”可节省空间。维护设置里也可以开启 Dock 图标和数量角标。
- 工作台按 ⌘1 回到监控台，按 ⌘2 查看进程，按 ⇧⌘P 打开可拖动的置顶监视窗。关闭小窗不影响后台保护。
- 在监控台点击桌面版、Claude Code 或更新程序，直接查看相应进程。桌面版和 Claude Code 分别包含各自的关联进程，更新程序单列。桌面版退出后，独立的 Claude Code、更新程序仍可能在运行。进程数不能说明是否泄漏 IP。
- 明细页按 ⌘F 搜索名称或 PID，点 PID 复制，点进程名查看路径。总数包含后台识别到的全部相关进程，最多列出 60 条。明细不全时，分类只显示已知下限，筛选只检索已列出的进程。保护记录的“进程”筛选显示后台记录的清理与结束事件。
- 这里显示后台最近发布的快照。界面每 3 秒读取一次，常规后台核验间隔约 10 秒，短暂出现的进程可能未被界面捕捉。超过或等于 30 秒的采样、未来时间和缺失数据均显示“—”。只有有效快照明确报告零个进程时才显示 0。

## 日常命令

```bash
/Library/NetGuard/bin/netguard status            # 状态（不需要 sudo）
/Library/NetGuard/bin/netguard events -n 50      # 保护记录
sudo /Library/NetGuard/bin/netguard release      # 解除锁定（先完整检查）
sudo /Library/NetGuard/bin/netguard disable      # 关闭断网保护（同时解除锁定）
sudo /Library/NetGuard/bin/netguard isolate      # 真实 IP 模式：隔离 Claude
sudo /Library/NetGuard/bin/netguard unisolate    # 退出（出口需回到白名单）
sudo /Library/NetGuard/bin/netguard guard-off    # 关闭自动防护（规则不变）
sudo /Library/NetGuard/bin/netguard proxy-down direct   # 代理断开时允许直连（block = 整机断网，默认）
sudo /Library/NetGuard/bin/netguard cleanup desktop     # 退出后清理：full / desktop / off
```
工作台里的“刷新状态”只读取后台已写出的最新状态，不需要密码；后台仍每 10 秒检查一次。
“解除锁定”通过一次管理员授权安装的受限本地服务，请求原有 `netguard release`：双出口、白名单、TUN、
ClaudeGuard 和规则完整性检查保持不变，有一项不通过就保持锁定。该接口仅接受当前桌面登录用户的解除请求，
使用内核身份核验，不接受其他命令或任意参数。它还核对**发起请求的程序**：必须是已安装的
`/Applications/NetGuard.app`（root 所有、以 hardened runtime 签名，无法用 `DYLD_INSERT_LIBRARIES` 注入）。
同一账户下的其他程序（脚本、终端、Codex / Claude Code 等代理）直接运行 `netguard-control release` 会被拒绝，
需要用 `sudo /Library/NetGuard/bin/netguard release` 并输入密码。剩余风险：已获得“辅助功能”权限的程序可以
模拟点击工作台按钮。
关闭保护、修改白名单、卸载等其他管理员操作仍使用系统密码框。不会保存密码或修改 sudoers。

白名单修改（工作台或 `netguard whitelist`）在 10 秒内被后台读取，不需要重启后台。断网保护开启时，
不能删除最后一个白名单 IP；白名单若被清空（例如手工编辑 config.json），后台会立即锁定 Claude。
工作台会提示普通出口只在 NetGuard 白名单的情况。「核验并同步此 IP」只接受 NetGuard 已列为单独地址的 IP，
确认 TUN 和当前代理的本机端口各两次返回该 IP 后，才调用 ClaudeGuard 的官方命令添加这一个地址。
同步前请确认该 IP 是你要授权的节点出口。同步不会改变断网策略或解除锁定。

本地接口为 `/Library/NetGuard/control.sock`（仅桌面用户可访问，模式 0600），由 root 的
`com.netguard.control` LaunchDaemon 提供，程序位于 root 所有的安装目录。
服务不可用时明确报错，不回退到跳过检查或关闭保护；CLI 的原有 root 命令权限不变。

## 代理断开时允许直连（可选）

默认的“整机断网”最安全：代理一断，整台 Mac 只剩局域网。如果你希望关掉代理后还能用浏览器上网，可以在工作台维护页“代理断开时”选“允许直连”，或运行 `sudo /Library/NetGuard/bin/netguard proxy-down direct`。切换要在代理正常时进行：它会重新开启断网保护并自检，自检失败就自动恢复原设置。

开启后：

- **代理正常时**：和以前一样，流量走 TUN，出口白名单、全局模式等检查照常。
- **代理断开时**：浏览器等程序用真实 IP 直连。Claude 第一次被发现就隔离（桌面版、Claude Code 及其子进程被结束，重新打开也会被结束），真实出口不再探测。发往 Anthropic 官方网段（claude.ai、claude.com、anthropic.com、api.anthropic.com 都在其中，2026-11-17 核对）和 `ng_direct` 表中地址的连接，不走代理一律拒绝，浏览器打开 claude.ai 也不通。
- **代理恢复后**：所有解除锁定检查（两个出口在白名单、TUN、全局模式、ClaudeGuard、规则完整）通过后自动解除隔离并通知。因其他原因（比如出口不在白名单）造成的锁定仍须手动解除。
- **自检**：开启和 `verify` 时，把一个测试地址临时加入 `ng_direct`，确认绑定物理网卡去这个地址的连接被拒绝，然后立即移除。不会向 Anthropic 发任何请求。

这个模式失去的是“整台电脑绝不用真实 IP”这一层；Claude 本身的保护基本不变。剩余风险：

1. 代理断开时，其他对地区敏感的服务会看到你的真实 IP。
2. 浏览器里开着的 claude.ai 页面，后台仍可能请求列表外的第三方服务（统计、登录、支付）。关代理前先退出 Claude、关掉 claude.ai 标签页。
3. 状态页（status.claude.com）和 anthropic.ai 故意不拦：它们在 CloudFront/AWS 的共享地址上，拦了会误伤其他网站，而且跟账号无关。
4. 为避免明文泄露域名，代理断开后不再用系统 DNS 补充地址。保留已知地址，恢复并核验出口后再用 DoH 更新。代理出口和本地 CDN 可能返回不同地址，表外地址仍有风险。
5. 断线演练（`drill`）只用于整机断网模式；直连模式请按 ACCEPTANCE.md 第 21–23 项验收。

## Claude 专用出口（可选）

机场节点的出口 IP 由服务商决定，换线路、换节点都会变。默认设置下普通出口也必须在白名单，所以每变一次都会锁定 Claude。如果你只在意 Claude 的出口，可以让代理把 Claude 单独送到一个固定出口，其他流量照常走会变的节点：

1. 在代理里新建一个只给 Claude 用的分组（例如住宅静态代理，用链式代理 `dialer-proxy` 接在机场节点后面），分组里不要放备用线路，这样它不通时 Claude 直接连不上，不会悄悄换出口。
2. 把 `claude.ai`、`claude.com`、`anthropic.com`、`anthropic.ai`、`claudeusercontent.com`、`claude.usercontent.com` 和 Anthropic 官方网段的规则放在最前面，指向这个分组，代理切到**规则模式**。
3. `config.json` 里设 `"exit_check": "claude"` 和 `"require_global_mode": false`，白名单只留 Claude 的固定出口。

这样改之后断网保护不变：代理断开时照样隔离 Claude；发往 Anthropic 网段的流量不走 TUN 一律拒绝（规则写错把 Claude 分到 DIRECT 也连不上）。变化的是：普通出口不再锁定 Claude；`enable`、解除锁定和快速出口检查改看 claude.ai 的出口。

`require_claudeguard` 设为 `false` 后 NetGuard 不再要求 ClaudeGuard。不装 ClaudeGuard 时少了它的两样东西：`/etc/hosts` 对列表外 Claude 子域名的兜底拦截，以及 `claude` 命令启动前的出口检查。NetGuard 的隔离和 Anthropic 网段拦截都不依赖 ClaudeGuard。

## 与 ClaudeExitGuard 的关系

“Claude 退出监控”（ClaudeExitGuard）的识别和清理逻辑已经并入 NetGuard 后台：同一套识别引擎同时负责隔离和退出后清理，由 root 后台执行，不会被普通程序关掉，而且不会出现两个工具重复扫描。确认 NetGuard 新版工作正常（ACCEPTANCE.md 第 24 项）后，可以用 ClaudeExitGuard 自带的 `scripts/uninstall.sh` 卸载它，它的处理记录会保留。两者同时运行也不会互相误杀，只是重复做同一件事。

## 自动更新与上游跟随

工作台侧栏显示后台版本和提交短码。维护页分别列出本机安装来源和自动更新分支。手动安装的测试版可能领先于默认分支。

**NetGuard 自动更新**（root 服务 `com.netguard.updater`，每 6 小时检查一次）

- 默认跟随 [fenghualu-bb/netguard](https://github.com/fenghualu-bb/netguard) 的 `main`。以本机 `source.json` 的完整提交号为准。只有候选提交的历史包含本机提交、版本号没有降低，才允许安装。相同版本号也必须通过提交历史检查。历史分叉、压缩合并或来源无法核实会暂缓更新，需人工审核。历史连续无法排除后续提交主动撤销某个功能。
- 新提交涉及 `macos/` 或工作流时，从本机发现它起默认观察 24 小时。发现分支切换到其他提交后重新计时。更新分支必须通过离线、真实 pf 和命令行测试。验收分支 `test/macos-pf-ne-20261217` 必须对完全相同的提交额外通过桌面版、升级回滚和双机独立出口测试。下载后再核对一次。若合并产生新的提交号，也需要对新提交单独验收。没有对应记录则保留当前版本。此流程不证明系统扩展已签名或加载。
- 源码按提交号下载。运行安装脚本前再次检查分支、更新设置和后台来源。安装结束后等待新一轮保护核验。失败时尝试还原程序，保留当前锁定和配置。无法确认还原时请检查服务、版本和保护状态。
- “维护 → 自动更新”可暂停 NetGuard 和 ClaudeGuard 的自动安装。“检查并更新”在确认后会尝试安装 NetGuard，跳过观察期，仍需通过来源、版本和 CI 检查。手动操作不会打开自动更新。设置缺失或损坏时暂停安装。
- 命令：`sudo /Library/NetGuard/bin/netguard update status|check|now|enable|disable`；记录在 `/Library/NetGuard/update-state.json`，安装日志在 `/Library/NetGuard/updates/`。
- 信任边界：能推送到这个仓库 `main` 的人，就能让代码装到这台 Mac 上。请保护好 GitHub 账号（开两步验证）。

**ClaudeGuard 的兼容性检查与发布**

1. [上游工作流](../.github/workflows/upstream.yml) 在测试分支推送时只运行合成数据和更新器的只读测试。仅原仓库 `main` 分支的定时或手动任务可生成镜像和草稿 PR。合并前，默认分支上仍运行其原有工作流。
2. 维护者需通过独立可信渠道核实 **ClaudeGuard 发布者** 的 Developer ID Installer 团队标识，再设置仓库变量 `CLAUDEGUARD_INSTALLER_TEAM_ID`。不要从待核验安装包中直接采信该值。未设置时仍运行兼容性测试，暂停生成新镜像和 PR。普通用户无需填写自己的 Apple 开发者信息。
3. 只读任务从固定上游解析发布标签对应的完整提交号，记录源码和安装包摘要。兼容性测试与安装包签名检查各自在独立虚拟机中运行。签名检查要求包内版本匹配、GitHub 提供的 SHA-256 一致、发布者匹配并通过 Gatekeeper。
4. 全新的发布任务重新取得发布信息，核对提交号、版本、两份摘要和发布者标识。它不执行上游代码，也不接收兼容性测试产出的文件或缓存。检查通过后才镜像原包和 GPL-3.0 源码，核对镜像摘要并提交[版本记录](upstream/claudeguard.json)的草稿 PR。签名与摘要无法证明安装包可由这份源码复现，合并前仍需审查发布者、来源及变更内容。
5. 只有本机已取得经审核的版本记录、自动更新及 ClaudeGuard 跟随均开启时，才会尝试更新。新版更新器核验记录权限、来源、版本和摘要，下载后再核对安装包的 SHA-256、签名、团队标识与 Gatekeeper 结果。无法核实时不调用安装程序。安装后约两分钟内没有确认服务和助手就绪时，会停止重试该版本并通知用户。

**每天自动核对上游**（GitHub Actions，失败会开 issue，GitHub 会发邮件给你）

| 项目 | 检查内容 |
|---|---|
| ClaudeGuard 最新发布 | NetGuard 读取的文件和字段仍在；它的 pf 规则不会被当成绕过；Claude Code 能被识别（原生或经 NetGuard 补丁） |
| FlClash 最新发布 | 源码里仍有 NetGuard 依赖的内核名、数据目录、TUN 地址和端口配置项 |
| Anthropic | claude.ai 等主站仍解析在配置的官方网段内，这些网段仍在官方页面上 |
| 最新 macOS 镜像 | 全部单元测试 |

**运行时适应**：FlClash 更新后内核的 TUN 授权会失效，NetGuard 会明确提示“FlClash 刚从 x 更新到 y，请重新授权”；内核改名、TUN 地址改变、配置里端口为 0（FlClash 0.9.4 起由运行时决定）都能识别或明确指出。

## 自动断线演练

```bash
sudo /Library/NetGuard/bin/netguard drill
```
NetGuard 会自己退出 FlClash，确认 TUN 消失后保持断开 45 秒，每 2 秒采样一次：公网请求必须全部失败；如果有请求成功，会记下出口 IP，出现非白名单出口就判为泄露。同时检查局域网网关是否可达、是否在 TUN 消失后约 20 秒触发锁定。之后它会重新打开 FlClash，等网络恢复；3 分钟内没恢复，就自动执行紧急恢复，演练期间网络会暂时中断，恢复可能失败。整个过程不需要你配合计时，采样记录保存在 `/Library/NetGuard/drill-*.jsonl`。演练结束后 Claude 会处于锁定，这是预期结果，解除即可。Windows 版没有这个功能。

## 卸载

```bash
sudo bash /Library/NetGuard/uninstall.sh          # 会保留一份配置和保护记录
sudo bash /Library/NetGuard/uninstall.sh --purge  # 全部删除
```

## 与 Windows 版逐项对比（目标：只多不少）

| 能力 | Windows 1.3.5 | macOS | 结论 |
|---|---|---|---|
| 断网保护（只放行 TUN / 代理内核 / 局域网 / 回环，IPv4+IPv6） | WFP 持久规则 | pf 独立锚点，开机由纯 shell 在 Python 之前加载 | 等价（CI 真机逐项验证） |
| 发往 Anthropic 网段的 DIRECT 流量 | 不拦 | 非 TUN 一律拒绝；隔离时连 TUN 也拒绝（fake-ip 下按 Claude 域名的代理地址拒绝） | **Mac 更强** |
| 局域网 DNS | 拦截 | 能拦就拦（auto），拦了会断网时才放行 | 等价；只在“拦了就上不了网”的网络上放行 |
| 代理模式 | 只显示 | 显示，非全局模式记为异常并锁定 | **Mac 更强** |
| 流量是否真的经过 TUN | 严格路由运行时证据（WFP） | 路由核对：公网路由必须指向 TUN | 等价 |
| ClaudeGuard 守护 / 保护开关 / 网络助手 | 有 | 有 | 等价 |
| Claude 路径与钩子（claude_path，高危） | Store 版本与清单核对 | `claude` 命令钩子 + ClaudeGuard 记录的路径核对（等 ClaudeGuard 60 秒自愈后才计数） | 等价 |
| 隔离 Claude | WFP 按程序断网并结束进程 | 独立线程结束已识别的进程，结合 pf 地址表和按配置启用的 ClaudeGuard | 仍有进程启动到拦截之间的窗口 |
| 识别代理内核 | 按程序路径 | 按 root + 用户组，**另加**每分钟监测有无其他程序共用该身份 | 等价（多一层监测） |
| 关机过程中产生的误锁 | 需手动解除 | 开机后检查全部通过自动解除 | **Mac 更强** |
| 开启失败 / 中途被杀 | 自动回滚 | 自动回滚 + 后台 10 秒内回滚中途被杀的操作 | **Mac 更强** |
| 断网急救 | 无专门入口 | 双击“NetGuard 紧急恢复”（无需网络和 Python） | **Mac 更强** |
| 工作台 | 概览 / 记录 / 维护、真实 IP 向导、修复 ClaudeGuard、更新/重装 | 同上，另有菜单栏图标与系统通知 | 等价或更多 |

## 已知限制（如实说明）

- **只读的状态检查不能证明不会泄露。** 绿色只表示“当前检查通过（未做断线测试）”。停代理、睡眠唤醒、切换网络要按 [ACCEPTANCE.md](ACCEPTANCE.md) 在真机上验收。
- **隔离机制不同**：macOS 的 pf 不能按程序拦截，所以隔离靠“独立线程每 0.25 秒强制结束 Claude 及其子进程”。锁定时，Claude Code 帮你启动的开发服务器、后台命令也会一起被结束。隔离期间，经 TUN 发往 Claude 常用域名（claude.ai、claude.com、anthropic.com 的主要子域，列表见 `netguard/claude.py`）的连接也会被拒绝，浏览器打开 claude.ai 同样不通。列表以外的子域名不在其中，要靠 ClaudeGuard 的 hosts 拦截和启动前检查兜底，所以 ClaudeGuard 默认是必需的。FlClash 内核未运行时无法查询，地址表保持上一次的内容。
- **隔离期间的出口核验**。通过已验证的本机代理监听端口核对同一个 HTTPS 检查地址，检查期间保留隔离表。代理身份、端口、路由、所需出口或规则无法确认时不解除。普通出口也必须可用，是否核对白名单取决于 `exit_check`。
- **开机最早的几秒**：Windows 的规则由系统在开机最早阶段加载；Mac 由 LaunchDaemon 加载，最早一两秒内系统后台程序可能先联网。要做到和 Windows 一样早，只能修改 `/etc/pf.conf`，而这正是上次让 Mac 无法恢复的高风险做法，所以刻意不做。这时你还没登录，Claude 不可能在运行。
- **局域网 DNS 被放行时**（系统 DNS 就是路由器），路由器能看到你查询了哪些域名，但看不到真实 IP 与 Anthropic 之间的连接。保护记录里会有“放行局域网 DNS”一条。
- **你自己以 root 身份运行的 setuid 程序**（如 `traceroute`）与代理内核共用放行身份；NetGuard 会在 1 分钟内发现并通知，但不会拦截。
- **虚拟机共享网络（vmnet NAT）**的转发流量会被拦截（不泄露，只是不通）。
- 其他程序（VPN、网络工具）在 pf 里放的放行规则无法被 NetGuard 拦下，因为 NetGuard 从不修改别人的规则；能越过断网保护的放行规则会被报为高危异常并锁定 Claude，`verify` 里也有对应一行。
- 开启 macOS **互联网共享**会替换 `com.apple/*` 锚点，断网规则因此失效；NetGuard 会把它报为高危异常并锁定，但不会去改主规则集。
- FlClash 内核自己的 DIRECT 流量（例如国内直连规则）仍走真实 IP，这一点与 Windows 相同；不过发往 Anthropic 官方网段的流量已被拦截，规则模式也会被当作异常处理。

## CI 实测结果（2026-12-17，提交 d5b792c，GitHub Actions macos-15-arm64，macOS 15.8.3）

首轮真实 pf 集成测试 118 项通过，0 失败，0 警告。测试使用模拟进程和 TUN 源地址。后续提交的结果以 Actions 页面为准。集成测试覆盖以下场景。
- 普通用户直连、root 后台程序直连：都被拦截；代理内核（setuid root + 用户组）的 TCP、已连接和未连接 UDP：都被放行；
- 代理内核直连 Anthropic 网段：被拦截；隔离 Claude 时，从 TUN 去 Anthropic 网段也被拦截，代理本身不受影响；
- 回环、局域网网关、TUN 源地址：都被放行；拦截局域网 DNS 的规则确实命中；
- 有其他程序共用代理内核的放行身份联网时，监测能发现它；
- 没有 FlClash 时拒绝开启；enable 中途被杀后自动回滚；模拟重启后，规则在 Python 启动前重新加载；紧急恢复、通过管理员密码框升级、卸载都正常；
- 直连模式（`proxy_down=direct`）：普通程序直连放行；直连 Anthropic 网段和 `ng_direct` 表中的地址被拦（root 也一样）；经 TUN 访问放行，隔离时经 TUN 也被拦；自检用的临时地址加入后立即被拦、移除后恢复；表内容能被精确替换和清空；
- 运行前后 `/etc/pf.conf`、`/etc/hosts`、pf 主规则集和 pf 启用状态完全一致。

## 配置 `/Library/NetGuard/config.json`

后台每次检查（10 秒内）都会读取修改，无需重启后台；文件格式错误时继续使用原配置并写入日志。如果改了规则相关项（网段、DNS 等），还要再执行一次 `enable`。

| 键 | 默认 | 说明 |
|---|---|---|
| `whitelist` | 安装时从 ClaudeGuard 导入 | 出口白名单，支持 IP 或网段 |
| `check_url` / `claude_check_url` | Cloudflare / claude.ai 的 `/cdn-cgi/trace` | 两个出口检查地址 |
| `tun_v4` / `tun_v6` | `198.18.0.0/16` / `fdfe:dcba:9876::/48` | FlClash 默认的 TUN 地址 |
| `core_names` | `["FlClashCore"]` | 代理内核进程名 |
| `block_lan_dns` | `"auto"` | 局域网 DNS：auto＝能拦就拦，true＝总是拦（开启时 DNS 不通就回滚），false＝不拦 |
| `require_global_mode` | `true` | FlClash 不是全局模式时记为异常 |
| `anthropic_v4` / `anthropic_v6` | 官方网段（2026-11-11 核对） | 来源：platform.claude.com/docs/en/api/ip-addresses |
| `require_claudeguard` | `true` | ClaudeGuard 没在运行时报中危异常 |
| `exit_check` | `"both"` | 哪些出口必须在白名单：`both` 普通出口和 claude.ai 出口都要；`claude` 只看 claude.ai 出口，普通出口只显示不核对（见“Claude 专用出口”） |
| `proxy_down` | `"block"` | 代理断开时：`block` 整机断网；`direct` 允许直连且立即隔离 Claude（用 `netguard proxy-down` 切换，会自检） |
| `claude_cleanup` | `"full"` | Claude 桌面版退出后：`full` 清理残留并结束单独运行的 Claude Code；`desktop` 只清理桌面版残留；`off` 不清理 |

## 文件位置

- `/Library/NetGuard/`：程序（root 所有）、`config.json`、`state.json`、`guard.json`、`status.json`、`events.jsonl`、`netguard.log`
- `/Library/LaunchDaemons/com.netguard.daemon.plist`：后台，开机自启
- `/Applications/NetGuard.app`：菜单栏和工作台（安装时在本机编译）；`~/Library/LaunchAgents/com.netguard.menu.plist`
- `/Applications/NetGuard 紧急恢复.command`

## 开发与测试

```bash
cd macos && python3 -m unittest discover -s tests -p 'test_*.py'
```
GitHub Actions（`.github/workflows/macos.yml`）在一次性的 macOS 15 虚拟机上：用系统自带的 Python 3.9 跑单元测试，用 `pfctl -n` 检查规则语法，编译菜单栏程序，然后执行 `ci/integration.sh`。这个脚本会安装 NetGuard、把规则真正加载进内核、逐项检查哪些流量被拦截、哪些被放行，并依次测试回滚、模拟重启后重新加载规则、紧急恢复和卸载，最后确认 pf.conf、hosts 和主规则集都没有被改动。**不要**在自己的 Mac 上运行 `ci/integration.sh`。
