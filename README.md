<h1 align="center"><img src="docs/assets/netguard.svg" alt="NetGuard" width="100%"></h1>

<p align="center"><strong>为 Claude 桌面版、Claude Code 和网页版核验代理出口，发现风险时隔离流量。</strong></p>

<p align="center">
  <a href="https://github.com/fenghualu-bb/netguard/releases/tag/v2.3.0-dev-mac"><img src="docs/assets/macos.svg" alt="macOS 2.3.0-dev-mac"></a>
  <a href="docs/WINDOWS.md"><img src="docs/assets/windows.svg" alt="Windows 1.3.5"></a>
</p>

<p align="center">
  <a href="#快速开始">快速开始</a> ·
  <a href="CHANGELOG.md">更新日志</a> ·
  <a href="docs/ARCHITECTURE.md">架构</a> ·
  <a href="README.en.md">English</a>
</p>

## macOS 2.3 · 隔离时暂停或退出

**构建 20 · 源码预发行**　有些应用暂停后无法关闭旧连接，导致解锁一直等待。新版保留默认的暂停策略，也支持在隔离时直接退出。

| 策略 | 触发隔离后 |
| --- | --- |
| **暂停** | 尽量保留符合条件的会话。工作台列出受阻的进程组，可单独结束一组后重新核验。 |
| **退出** | 强制结束受保护的桌面版和 Code 进程，确认退出后再核验。未保存的内容可能丢失，解锁后需手动重开。 |

独立浏览器保持运行，网页版按已识别的目标地址隔离。检测超时本身不能证明出口已变。符合条件的短暂波动会在原时限内复核。

[发行说明](https://github.com/fenghualu-bb/netguard/releases/tag/v2.3.0-dev-mac) · [选择隔离策略](macos/README.md#隔离时暂停或退出) · [验证记录](CHANGELOG.md#构建-20-验证记录)

## 快速开始

NetGuard 在本机检查代理隧道、出口 IP 和防火墙规则。使用前请准备好代理，确认哪些出口地址可信。节点和出口 IP 由你的代理服务商提供。

**[macOS 安装](macos/README.md)** · [`2.3.0-dev-mac`](https://github.com/fenghualu-bb/netguard/releases/tag/v2.3.0-dev-mac) · [验收](macos/ACCEPTANCE.md)

源码预发行，适用于 macOS 13 及以上的 Apple 芯片和 Intel 设备。安装时用 Xcode 命令行工具在本机编译。

**[Windows 部署](docs/WINDOWS.md)** · [`1.3.5`](docs/CHANGELOG.md) · [运维](docs/OPERATIONS.md)

Windows 11 源码快照，适用于已有 FlClash 和 ClaudeGuard 的环境。部署前先核对程序路径和网络助手清单。

> [!IMPORTANT]
> 开启保护前，先保存工作、关闭联网应用并阅读恢复步骤。默认策略下，代理断开可能导致整机无法访问公网，即使 Wi-Fi 显示已连接。
>
> [ClaudeGuard 2.2](https://github.com/fenghualu-bb/netguard/releases/tag/claudeguard-2.2) 是历史依赖镜像。请勿用其中的 `ClaudeGuard.pkg` 安装 NetGuard。

## 代理掉线与出口变化

- **代理掉线**时，基础防火墙规则限制绕过隧道的直连。
- **代理在线但出口变化**时，后台按策略核验地址。已登记 IP、只核验 Claude 出口且代理断线即阻断的常规配置要求精确匹配原地址。出口采样无法保证每条业务连接经过同一 IP。

### 看懂 macOS 菜单

出口 IP 恢复后，后台还要核对隔离和授权状态。升级保留已有设置和旧锁。

| 菜单提示 | 应该怎么做 |
| --- | --- |
| **Claude 已核验** | Claude 专用出口策略下，本轮匹配登记地址且后台已授权。普通流量可能使用其他出口。 |
| **出口不符** | 先核对代理线路和登记 IP。切回原线路后再核验。 |
| **会话已暂停** | 窗口可能暂时无响应。先查看复核进度，按提示核验并解锁。恢复后确认上一条请求是否送达。 |
| **会话暂停 · 旧连接待确认** | 先看复核进度。持续受阻时点[“处理旧连接”](macos/README.md#在隔离中结束指定会话)，核对范围后再决定是否结束该组。 |
| **正在检查会话恢复条件** | 正在核对隧道、旧连接和进程身份。等待检查完成，无需反复解锁。 |
| **隔离复核中** | 保持当前网络，等待后台核对原出口。只有符合条件的临时故障才会自动恢复。 |
| **预防性锁定** | 查看保护记录，确认原线路恢复后点“核验并解锁”。使用退出策略时，等工作台确认已授权再重开。 |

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

[构建 20 验证记录](CHANGELOG.md#构建-20-验证记录)覆盖 Intel 和 Apple 芯片虚拟机。测试包括真实防火墙、隔离地址表外的半关闭 TCP 连接、进程退出与恢复、Chrome 本地页面和升级回退。未使用个人账号。服务商换线、睡眠唤醒和长期稳定性仍需单独验证。

- [参与开发](CONTRIBUTING.md) · [报告普通问题](https://github.com/fenghualu-bb/netguard/issues/new?template=bug_report.md)。提交前请删掉 IP、用户名、本机路径、节点、订阅和凭据。
- 涉及出口泄露、绕过或权限问题，请按[安全策略](SECURITY.md)进行[私密报告](https://github.com/fenghualu-bb/netguard/security/advisories/new)。

NetGuard 是独立的非官方项目，与 Anthropic、FlClash 和 ClaudeGuard 无隶属关系。项目自有代码使用 [MIT 许可](LICENSE)，第三方组件及历史补丁见[许可说明](THIRD_PARTY_NOTICES.md)。
