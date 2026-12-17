# NetGuard macOS 2.0 开发版 · 第一阶段

后续进展见[虚拟机测试与应用级保护](extension/README.md)。第一阶段最初保存在本地分支 `refactor/macos-guard-state`。基线为 `3e33c7a`，保留了此前“隔离期间开启保护”的本地修复。没有安装、发布或修改本机的运行策略。

## 五项 P0

| 故障 | 处理方式 | 离线验证 |
| --- | --- | --- |
| 出口长期查不到，沿用旧成功结果 | 上次通过的出口核验自采样开始起有效 30 秒。结果缺失时界面立即转为待核验。保护与自动防护均开启时，可信隧道上持续取不到所需出口，过期后在检查中请求隔离。收到非白名单出口或直连模式下代理中断时，首次发现即触发 | 时钟回拨、超时、多次失败、短时恢复、快速检查发现异常但下一次正常 |
| 隔离加载失败却沿用普通规则指纹 | 先提交隔离意图并清空指纹，再结束进程、加载规则。回读模式、锚点、启用引用及地址表。读取失败或表未核验时报错并重试，解析失败保留旧表 | 加载失败、旧指纹、空表、替换表、重启重建 |
| 解锁中断造成两个状态文件相互矛盾 | `state.json` 原子保存防火墙意图与锁定状态。`guard.json` 仅用于旧版本兼容。解除前保留旧快照，写失败时尝试恢复隔离。进程被强制中止后，下一轮对照实际规则修复 | 旧版半解锁、最终提交失败、兼容副本写失败、模拟进程退出后重启 |
| 自动、手动和真实 IP 向导的放行条件不同 | 三条路径共用 `_release_checked`。核对出口、白名单、唯一代理内核与身份、TUN 路由、配置要求及 pf。切换后再次确认。原本可自动恢复的锁定遇到异常出口时改为需手动确认 | 切换代理进程、路由或配置、未知代理模式、ClaudeGuard 状态缺失、其他 pf 规则绕行 |
| 后台异常时界面继续显示绿色 | 后台心跳、上次完成检查、上次有效出口验证分开记录。CLI、JSON 与 Swift 端重新判断时间，写入新心跳不能延长旧验证 | 异常、过期、时间异常、缺字段、配置变化、旧状态读取 |

30 秒是本轮选定的验证有效期，不保证在第 30 秒精确完成隔离。检查周期、系统调度、DNS、代理响应和进程权限均会影响实际时间。

## 其他五个方向

1. **底层拆分**。[`inspection.py`](netguard/inspection.py) 收集网络证据，[`policy.py`](netguard/policy.py) 负责判定，[`state.py`](netguard/state.py) 管理快照，[`service.py`](netguard/service.py) 协调执行。相同异常才累计次数。
2. **网络变化**。[`route_events.py`](netguard/route_events.py) 只接收路由和接口事件，可提前唤醒检查，失败时退回定时采样。切换、唤醒时旧验证失效。开启保护前后都核对 Claude 出口，用户设定的普通出口策略保留。
3. **进程和自身故障**。独立线程维持已知隔离。已成功核验过的会话若后台检查和验证同时超时，线程会尝试结束 Claude 进程，直至采样恢复。单个终止信号失败会报告异常并继续处理其他目标。自动隔离可能中止 Claude Code 及其子任务，和常规退出清理的开关相互独立。
4. **启动、升级和恢复**。启动脚本核对已提交策略和规则文件，跳过未完成的切换。安装前先备份，更新后检查提交、服务、策略和验证时间。回滚恢复程序和来源信息，保留当前锁定。紧急恢复脚本能替换损坏的状态副本。
5. **界面与验收**。区分最初触发原因与当前阻塞原因，未确认隔离时提示保持当前网络。保护日志未变化时跳过重复解析。直连模式禁止整机断网演练。新增 Swift 状态测试并接入 CI。

## 测试记录

2026-12-17 在本机以普通用户运行。Python 3.9.6 离线套件 326 项全部通过，0 跳过。包含本机已有的 ClaudeGuard `61b61e1` 兼容测试、临时进程样本、模拟 pf、故障注入和重启文件选择测试。Swift 状态测试通过，优化编译通过，5 份 plist 与 shell 语法检查通过。

从 macos 目录可复现离线验证。CG_SRC 指向已有的对应 ClaudeGuard 源码，缺少它时上游兼容测试会跳过 4 项。

```sh
PYTHONDONTWRITEBYTECODE=1 CG_SRC="$HOME/ClaudeGuard" /usr/bin/python3 -B -m unittest discover -s tests -p 'test_*.py'
mkdir -p ../build
xcrun swiftc -swift-version 5 -parse-as-library -DNETGUARD_UI_TESTS -target "$(uname -m)-apple-macos13.0" \
  -o ../build/NetGuardStatusTests app/NetGuardApp.swift tests/StatusTests.swift -framework AppKit -framework SwiftUI
../build/NetGuardStatusTests
xcrun swiftc -O -swift-version 5 -parse-as-library -target "$(uname -m)-apple-macos13.0" \
  -o ../build/NetGuard app/NetGuardApp.swift -framework AppKit -framework SwiftUI
plutil -lint app/Info.plist launchd/*.plist
```

## 第一阶段结束时未验证和未实现

- 未运行真实 pf 集成、停代理、重启、切网、安装或回滚。真实规则矩阵只在一次性虚拟机跑。合并或安装前需通过本提交对应的 macOS CI，并按 [验收清单](ACCEPTANCE.md) 另行记录。
- 进程终止和地址拦截有时间窗口，当前没有实现按应用身份在首个网络包之前拦截的 Network Extension。共享 CDN 地址也可能影响其他程序访问同一地址。
- 后台整个进程停止时，进程线程也会停止。磁盘写入与内核 pf 更新不能组成一次原子操作，强制中止后仍有到重新核对之间的窗口。没有签名发布或独立更新信任链。
- “允许直连”模式保留其他应用的一般联网能力。它并不提供全机出口限制。测试没有改变用户的代理、TUN、DNS、白名单或已安装版本。
