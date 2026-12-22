# Claude 新连接保护 · 独立测试版

本版仅允许在可识别的 macOS 虚拟机中申请启用。默认安装、更新、启动菜单栏程序均不会部署这个扩展。它与原有 pf 防护并行。测试包未签名，未在任何用户机器上注册。**不能从编译成功或配置已启用推断出系统实际拦截了流量。**

## 处理范围

1. macOS 13 或更新版本的系统扩展通过 [NEFilterDataProvider](https://developer.apple.com/documentation/networkextension/nefilterdataprovider) 处理系统交付的新出站套接字。规则包括 IPv4、IPv6 和到本机代理的显式回环匹配。入站流量放行，不申请包过滤，不读取正文。独立隔离验收模式只在本机系统日志里记录回环拦截的进程号、端口和判定。
2. 对实际进程和来源应用的审计令牌分别用 Security.framework 取签名并验证 Developer ID 签名链。只匹配团队 `Q6L2SF6YDW` 和 `com.anthropic.claudefordesktop`、`com.anthropic.claudefordesktop.helper`、`com.anthropic.claude-code`。两个令牌不同时必须分别核对。识别出受保护标识但团队或签名不符、签名不可验证，或者已确认一方受保护而另一份已提供的令牌无法解析时，即使网络授权有效也拒绝。每次新连接都重新判断，不缓存放行结果。
3. 只有后台完整检查通过才能在原子写入的 `state.json` 中发布 `flow_grant`。配置文件修改时间、长度、inode 共同绑定本次检查。锁定、回滚、故障、配置变化和其他状态提交会使旧放行失效。心跳不能续期。下一次完整采样成功后才重新放行。
4. 读取固定的 `/Library/NetGuard` 目录，要求目录与文件属于 root 且组和其他用户不可写，拒绝符号链接。还要核对 `status.json` 中的 pf 状态、出口检查结果及隧道接口。检查超过 30 秒、时钟倒退、接口消失、状态不一致、文件缺失或不可读均拒绝已识别 Claude 的新连接。旧版后台不会产生放行记录，控制窗口会拒绝首次启用。
5. 独立应用仅在用户点击并确认后才申请注册及启用。“启用保护”依赖后台验证。“隔离验收”仅用于未安装后台的干净虚拟机，固定拒绝签名匹配的 Claude 新连接。会检查本应用的过滤配置，拒绝覆盖其他提供者或包过滤。选择“移除扩展”先删除本应用的过滤配置，再申请注销。**应先移除独立扩展，再卸载后台**。只删除后台会导致已识别的 Claude 新连接一直被拒绝。原有 pf 恢复工具不操作系统扩展。

## 独立分支固定出口检查

扩展预览版逐次核对后台发布的状态、授权、代理身份、隧道实例和同一轮出口记录。存在固定目标登记时，普通白名单授权仍需同时满足双出口与登记目标一致、后台复核未过期、登记文件身份未变化。只读取两份登记文件的元数据，内容由后台核对。只有两份都缺失时才按未登记路径判断。任一份单独存在都会拒绝，包括旧普通授权尚未过期时。登记损坏、检查途中替换文件、旧整机模式、暂停或维护标记均拒绝已识别 Claude 的新连接。无登记时保留普通策略，不能将此状态称为指定出口已生效。

测试用两个都在合成白名单中的地址，只有登记的那个可以通过。Swift 离线测试还在读取过程中替换状态、登记或授权文件。虚拟机另用签名 CLI 和普通进程核对接收端判断。接收端判断发生在建立 TCP 连接之后，无法证明系统扩展拦住了第一包。该预览版不会加载到日常使用的电脑上。

## 可复现的验证

从项目根目录运行 `bash macos/ci/test-extension.sh`。以普通用户在忽略的 `build/` 下构建主机与嵌套扩展。测试程序只使用系统 API 构造规则、查询自身签名、读取临时目录下模拟后台产生的状态。它不会启动控制窗口、请求授权、修改 pf 或调用系统安装程序。单独构建使用 `bash macos/extension/build.sh --unsigned`。

[首轮 macOS 15.8.3 arm64 测试](https://github.com/fenghualu-bb/netguard/actions/runs/50004283068) 在扩展开发前完成，真实 pf 118 项通过，0 失败、0 警告。覆盖表漂移、规则命中、目标隔离与无关 HTTPS 并行、回滚、模拟重启恢复、卸载。TUN 源地址和 Claude 进程均使用替身。后续 CI 增加了默认安装隔离和锁定撤销放行的检查。最新提交请核对 [macOS 工作流](https://github.com/fenghualu-bb/netguard/actions/workflows/macos.yml)。

## 签名与隔离机验收（待完成）

构建方式针对 Developer ID 分发。按 Apple 的[系统扩展部署要求](https://developer.apple.com/documentation/systemextensions/)、[Network Extension 部署说明](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)和[网络扩展权限说明](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.networking.networkextension)准备同一团队的签名和两个描述文件。

- 主机 `com.netguard.flowguard` 与提供者 `com.netguard.flowguard.filter` 均需 `content-filter-provider-systemextension`，主机另需 `com.apple.developer.system-extension.install`。若使用自己的注册 ID，同步修改构建路径、两个 plist、主机常量及测试。不要上传凭证或描述文件。
- 签名预检、公证、隔离测试和恢复步骤见[虚拟机验收](VM-ACCEPTANCE.md)。普通编译和公开工作流不签名、不提交公证，也不申请启用扩展。
- 独立拦截通过后，另用带后台的虚拟机确认代理、白名单和规则均正常，并用真实桌面版、Helper、原生 CLI 验证系统归属和权限。分别覆盖直连、本机代理、TCP、UDP/QUIC、过期、锁定、切网和重启，同时验证普通应用。仅有 pf 命中或进程结束不能证明扩展生效。

## 保护边界

- 只检查新连接，已经放行的长连接仍依靠 pf 和进程隔离。出口采样存在时间窗口，接口仍在并不能证明每条连接都走了正确出口。扩展不会重写路由或强制流量走代理。
- 内存最多记住最近 512 个曾出现受保护标识的完整审计令牌。同一令牌突然查不到签名或变成其他程序时拒绝，重新验证身份和新授权后才允许后续连接。授权读取期间出现冲突或对应记录被淘汰会否决这次连接。普通流量不能挤占记录。扩展重启或记录被淘汰后，后续判断没有该条历史。
- 从未识别到受保护标识、没有令牌或只有未知来源时不扩大到其他应用。仍可能遗漏新的标识、通用 Node 启动器、独立子进程以及没有来源信息的系统代发。扩展停止运行时没有独立的拦截保证。离线测试验证了冲突判定和历史容量，未实测全机高负载下逐次查询签名的开销。
- 原有 pf 策略保持不变。整机阻断模式仍可能影响其他应用，直连模式下共享目标地址也可能受影响。未验证签名后的系统权限、真实代理组合和真实断线，不能据此承诺零泄露或零网络影响。
