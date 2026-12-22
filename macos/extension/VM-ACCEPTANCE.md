# FlowGuard 虚拟机验收

本轮面向 macOS 13 及以上的独立测试包。控制窗口和提供者在启用时均检查虚拟机标识。不要在日常电脑上安装或尝试授权。测试包默认不注册，不随菜单栏程序安装。

## 证据分级

| 验收项 | 怎么取得证据 | 哪些结论还不能得出 |
| --- | --- | --- |
| 离线编译与策略 | `bash macos/ci/test-extension.sh` 读取临时状态，在 SDK 上构造规则并检查签名匹配逻辑 | 没有系统交付的网络流 |
| 真实防火墙 | [真实 pf 验收](https://github.com/fenghualu-bb/netguard/actions/runs/50009796769/job/154156954248) 121 项通过。GitHub 一次性 macOS 15.8.3 虚拟机运行防火墙矩阵，含模拟进程、模拟 TUN 源地址 | 不能证明扩展运行 |
| 原生进程与真实 TCP | [独立 CLI 测试](https://github.com/fenghualu-bb/netguard/actions/runs/50009796769/job/154156252897) 在相同端口对照签名 CLI 和 curl。接收端核对已建立的连接、发起者 PID、内核审计令牌及签名。Swift 读取模拟后台状态给出判断 | 连接已建立，拒绝发生在接收端。此项不计入扩展拦截 |
| 独立沙箱对照 | 一次性虚拟机上仅限制新启动的 CLI 子进程。必须有拒绝错误或匹配的沙箱日志、接收端无连接及前后对照。仅用于对照的 [sandbox-exec](https://man.freebsd.org/cgi/man.cgi?manpath=macOS+27.0&query=sandbox-exec&sektion=1) 已弃用 | 不能归功于 Network Extension，也不构成持久防护 |
| 签名扩展独立拦截 | 下文的原生 CLI 对照、扩展判定和接收端观测必须同时通过 | **待验收**。范围只覆盖 CLI 的 IPv4 回环 TCP |
| 签名扩展与后台联动 | 另在有后台、受控代理的虚拟机验证白名单、锁定、过期、恢复、断线、切网与重启 | **待验收**。桌面版、Helper、IPv6、UDP/QUIC 和外网链路须独立取证 |

## 出站数据复核仍待系统验收

离线测试只能证明判定函数在收到给定输入时的行为。签名客户端与临时目录中的授权文件可用于接收端对照，无法观察扩展是否得到回调。以下项目需另用具备测试签名、系统授权、可还原快照和本地模拟上游的虚拟机执行。

1. 分别记录签名 CLI、桌面、Helper 与普通应用的结果。在 IPv4 和 IPv6 上确认受保护 TCP 连接可以连续双向传输。检查分段、偏移量、正常结束、协议字段、吞吐量和延迟。普通应用必须持续可用。验证 UDP 和 QUIC 拒绝时需要独立的可达对照。
2. 同一条 TCP 连接先完成可观察的合成操作。撤销、超时、更换后台、改址或遗失凭据后再次发送，要求接收端无新字节，并独立确认系统确实交付了相应回调。不要记录网址、正文、令牌或用户资料。
3. 两次写入之间完成错址及恢复。新连接应通过，旧连接应被拒绝。复测重放、并发、扩展停止或重启、空闲回收和容量耗尽。分别记录入站单向流和回调前的在途数据。若缺少回调、正常连接不可用或无法归因，保留为未通过。

## 签名机

需要可用的 [Developer ID Application 身份](https://developer.apple.com/help/account/certificates/create-developer-id-certificates/)，以及对应主机和扩展的两个 Developer ID 描述文件。证书私钥保留在签名机钥匙串。公开 CI 不接收这些材料。不要通过聊天发送密码、验证码、签名私钥或描述文件。

- 团队标识放在 `NG_TEAM`，可选的签名身份名或指纹放在 `NG_IDENTITY`。若团队只有一个可用身份，脚本会选择它。主机 `com.netguard.flowguard` 和提供者 `com.netguard.flowguard.filter` 的描述文件绝对路径分别放在 `NG_HOST_PROFILE` 和 `NG_FILTER_PROFILE`。签名团队应有这两个标识的注册权限。
- 运行 `bash macos/extension/build.sh --preflight` 核对钥匙串、团队、到期时间、证书指纹、应用标识和权限。脚本不会签名或上传。Apple 的签名验证和实际安装仍是最终依据。
- `bash macos/extension/build.sh --sign` 执行签名和回读验证。使用加固运行时和时间戳，先扩展再主机。不安装，不公证。
- 需要提交 Apple 公证时，先在签名机上用 `xcrun notarytool store-credentials` 安全保存认证信息，`NG_NOTARY_PROFILE` 只放钥匙串配置名。在确认允许把签名包提交给 Apple 后，运行 `bash macos/extension/build.sh --notarize`。它会构建签名包、提交 Apple、等待接受、装订票据、重新验证并在输出目录生成 `FlowGuard-VM.zip`。参考 [Apple 公证说明](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution/)。若超时先查看公证历史，不要重复提交。任何阶段失败均不交付测试包。
- 不得用临时签名、自签证书或关闭 SIP、Gatekeeper 代替正式验收。机器架构须与构建产物一致。预检、签名和交互式流程还需在有证书的环境验证。

## 干净 macOS 虚拟机

1. 使用能登录图形桌面的 Apple Silicon macOS 虚拟机，带命令行开发工具。使用隔离的临时账号并保存快照。不要装 NetGuard 后台或其他会终止 Claude 的工具，不导入日常账号、代理订阅或个人数据。不要桥接宿主机的日常网络。不要在公开 CI 中远程登录个人 Apple 账号。
2. 把公证包解压到虚拟机的“应用程序”目录，保留原文件名。使用同一提交的测试脚本。准备[官方原生 Claude Code](https://code.claude.com/docs/en/overview) 的 [2.1.322 arm64 可执行文件](https://downloads.claude.ai/claude-code-releases/2.1.322/darwin-arm64/claude)，仅放到虚拟机临时目录。脚本校验 SHA-256 和 Anthropic Developer ID。CLI 在空目录以 [bare 模式](https://code.claude.com/docs/en/cli-reference) 启动，使用占位认证值和回环测试接收端，不需要登录。脚本不加载 pf，也不改代理、路由、DNS 或系统扩展。
3. 打开虚拟机内的 FlowGuard 控制窗口，暂不启用。以普通用户从虚拟机项目根目录运行 `/usr/bin/python3 -IB macos/ci/vm_accept.py "$NG_TEAM" "$CLI_PATH"`，其中 CLI_PATH 是虚拟机内的可执行文件路径，NG_TEAM 为签名团队。脚本会再次检查虚拟机标记、签名、公证和后台缺失。基线要求 CLI 和 curl 在同一端口成功建立连接且归属正确。
4. 仅在提示时点击“隔离验收”，亲自批准系统扩展和内容过滤。这个配置对匹配 Claude 签名的新连接一律拒绝，不依赖后台。只记录虚拟机回环拦截的进程号和端口，不记录正文、密钥或目标网址。控制窗口显示启用后按回车。脚本要求两次普通客户端对照均成功、测试端未接受 Claude 连接、系统日志中有同一时间窗、进程、端口对应的拒绝事件，并验证运行提供者的签名和文件摘要。若系统不提供日志或权限不足，结果为未验证。不要降低安全设置来通过测试。
5. 无论成功或失败，点击“移除扩展”。正常流程还会复测 CLI 和普通客户端都能重新连接。保存结论后还原虚拟机快照。实际系统如先建立连接再拒绝数据，本检查会按未通过处理，不作首包阻断承诺。

虚拟机标记为误操作防护，无法独立证明机器隔离。VM 验收通过前，不发布日常使用版本。
