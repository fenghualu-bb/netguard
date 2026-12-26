<h1 align="center"><img src="docs/assets/netguard.svg" alt="NetGuard" width="100%"></h1>

<p align="center"><strong>为 Claude 桌面版和 Claude Code 核验代理出口，在连接异常时保护会话。</strong></p>

<p align="center">
  <a href="https://github.com/fenghualu-bb/netguard/releases/tag/v2.1.0-dev-mac"><img src="docs/assets/macos.svg" alt="macOS 2.1.0-dev-mac"></a>
  <a href="docs/WINDOWS.md"><img src="docs/assets/windows.svg" alt="Windows 1.3.5"></a>
</p>

<p align="center">
  <a href="#快速开始">快速开始</a> ·
  <a href="CHANGELOG.md">更新日志</a> ·
  <a href="docs/ARCHITECTURE.md">架构</a> ·
  <a href="README.en.md">English</a>
</p>

## macOS 2.1 新变化

网络抖动时，NetGuard 会先判断连接是否需要隔离。对于已登记固定出口、符合[暂停条件](macos/README.md#暂停会话与恢复)的会话，后台会尽量保留窗口和终端进程。

| 遇到的情况 | NetGuard 如何处理 |
| --- | --- |
| macOS 反复刷新已过期的局域网 IPv6 路由 | 核实路由归属和受保护路径后保留原授权。证据不足就重新核验，授权到期时间不变。 |
| 短暂中断，需要隔离 | 暂停可确认身份的进程并处理旧连接。重新核验原出口并取得新授权后，尝试恢复原会话。 |
| 确认出口不在白名单内 | 立即请求隔离。无法确认隔离或进程身份时，仍会结束相关进程。 |

[本版更新日志](CHANGELOG.md#会话暂停与恢复) · [复核条件](macos/README.md#减少重复的出口复核) · [验证范围](CHANGELOG.md#会话与路由验证)

## 快速开始

NetGuard 在本机检查代理隧道、出口 IP 和防火墙规则。使用前请准备好代理，确认哪些出口地址可信。节点和出口 IP 由你的代理服务商提供。

**[macOS 安装](macos/README.md)** · [`2.1.0-dev-mac`](https://github.com/fenghualu-bb/netguard/releases/tag/v2.1.0-dev-mac) · [验收](macos/ACCEPTANCE.md)

源码预发行，适用于 macOS 13 及以上的 Apple 芯片和 Intel 设备。安装时用 Xcode 命令行工具在本机编译。

**[Windows 部署](docs/WINDOWS.md)** · [`1.3.5`](docs/CHANGELOG.md) · [运维](docs/OPERATIONS.md)

Windows 11 源码快照，适用于已有 FlClash 和 ClaudeGuard 的环境。部署前先核对程序路径和网络助手清单。

> [!IMPORTANT]
> 开启保护前，先保存工作、关闭联网应用并阅读恢复步骤。默认策略下，代理断开可能导致整机无法访问公网，即使 Wi-Fi 显示已连接。
>
> [ClaudeGuard 2.2](https://github.com/fenghualu-bb/netguard/releases/tag/claudeguard-2.2) 是历史依赖镜像。请勿用其中的 `ClaudeGuard.pkg` 安装 NetGuard。

## 代理掉线与出口变化

- **代理掉线**时，基础防火墙规则限制绕过隧道的直连。
- **代理在线但出口变化**时，后台根据本机白名单核验地址。触发隔离后，NetGuard 会限制 Claude 连接，并可能结束 Claude 和相关子进程。

### 看懂 macOS 菜单

出口检测恢复后，旧锁仍可能保留。菜单会单独显示核验和授权状态。

| 菜单提示 | 应该怎么做 |
| --- | --- |
| **Claude 已核验** | Claude 专用出口策略下，本轮匹配登记地址且后台已授权。普通流量可能使用其他出口。 |
| **出口不符** | 暂停使用，核对代理线路和登记 IP。白名单里其他地址仍可能符合原授权策略。 |
| **会话已暂停** | 窗口可能暂时无响应。先查看复核进度，按提示核验并解锁。恢复后确认上一条请求是否送达。 |
| **隔离复核中** | 保持当前网络，等待后台核对原出口。只有符合条件的临时故障才会自动恢复。 |
| **预防性锁定** | 查看保护记录。确认线路与地址已恢复后，再选“核验并解锁”。一次正常采样不会清除旧锁。 |

已安装的 Mac 可以用普通用户查看当前状态。这两条命令只读，不会切换代理或解除隔离。

```bash
/Library/NetGuard/bin/netguard version
/Library/NetGuard/bin/netguard status
```

## 各入口的保护范围

- **桌面版**　macOS 菜单里的“核验并启动 Claude”会额外检查应用签名、隧道和代理出口。从 Dock 启动会跳过这一步。
- **Claude Code**　macOS 的 `netguard launch code` 为它启动的原生 CLI 增加连接限制。编辑器内置会话和直接执行 `claude` 的会话不自动继承这些限制。
- **网页版**　macOS 隔离规则覆盖已识别的服务地址。其他域名、浏览器已有连接和独立代理路径仍有覆盖空隙。普通浏览器没有逐标签页的隔离保证。
- **Windows**　工作台和 SYSTEM 后台按受保护程序清单核验桌面版及 CLI，使用 WFP 规则拦截连接。安装路径变化后要重新确认程序身份。

[保护机制与局限](docs/ARCHITECTURE.md) · [macOS 实验性系统扩展](macos/extension/README.md) · [Windows 验证记录](docs/VALIDATION.md)

## 测试与贡献

[![macOS CI](https://github.com/fenghualu-bb/netguard/actions/workflows/macos.yml/badge.svg?branch=main)](https://github.com/fenghualu-bb/netguard/actions/workflows/macos.yml?query=branch%3Amain) [![License: MIT](docs/assets/license.svg)](LICENSE)

[Intel 虚拟机](https://github.com/fenghualu-bb/netguard/actions/runs/52012294158)和[包含 Apple Silicon 的交叉测试](https://github.com/fenghualu-bb/netguard/actions/runs/52012293911)均在程序提交 `0f18c3f` 上完成 6 项任务，覆盖防火墙、会话恢复、命令行、签名桌面版及升级回退。桌面测试使用同一公网出口。换线、睡眠唤醒和长期稳定性仍需单独验证。

- [参与开发](CONTRIBUTING.md) · [报告普通问题](https://github.com/fenghualu-bb/netguard/issues/new?template=bug_report.md)。提交前请删掉 IP、用户名、本机路径、节点、订阅和凭据。
- 涉及出口泄露、绕过或权限问题，请按[安全策略](SECURITY.md)进行[私密报告](https://github.com/fenghualu-bb/netguard/security/advisories/new)。

NetGuard 是独立的非官方项目，与 Anthropic、FlClash 和 ClaudeGuard 无隶属关系。项目自有代码使用 [MIT 许可](LICENSE)，第三方组件及历史补丁见[许可说明](THIRD_PARTY_NOTICES.md)。
