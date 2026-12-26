<h1 align="center"><img src="docs/assets/netguard.svg" alt="NetGuard" width="100%"></h1>

<p align="center"><strong>Check the proxy exit for Claude Desktop and Claude Code. Isolate them when checks fail.</strong></p>

<p align="center">
  <a href="https://github.com/fenghualu-bb/netguard/releases/tag/v2.1.0-dev-mac"><img src="docs/assets/macos.svg" alt="macOS 2.1.0-dev-mac"></a>
  <a href="docs/WINDOWS.md"><img src="docs/assets/windows.svg" alt="Windows 1.3.5"></a>
</p>

<p align="center">
  <a href="#getting-started">Setup</a> ·
  <a href="CHANGELOG.md">Changes</a> ·
  <a href="docs/ARCHITECTURE.md">Design</a> ·
  <a href="README.md">中文</a>
</p>

## What’s new in macOS 2.1

When a network check fails, NetGuard tries to keep eligible windows and terminal sessions open. [Session recovery](macos/README.md#暂停会话与恢复) requires a previously enrolled exit and a compatible policy.

| Event | Response |
| --- | --- |
| macOS repeatedly recreates an expired local IPv6 route | Keep the original grant only after verifying the local prefix and protected path. Unclear evidence triggers a fresh check. The expiry time stays the same. |
| A temporary failure requires isolation | Pause identified processes and retire old connections. Resume eligible sessions only after verifying the original exit and obtaining a fresh grant. |
| An exit falls outside the allowlist | Request isolation immediately. NetGuard can still terminate processes if identity or isolation cannot be verified. |

[Release notes](https://github.com/fenghualu-bb/netguard/releases/tag/v2.1.0-dev-mac) · [Route checks](macos/README.md#减少重复的出口复核) · [Test coverage](CHANGELOG.md#会话与路由验证)

## Getting started

NetGuard checks the local proxy, tunnel, exit IP and firewall rules. Bring your own proxy and independently confirm which addresses you trust. Your provider controls the IP that remote services see.

**[macOS setup](macos/README.md)** · [`2.1.0-dev-mac`](https://github.com/fenghualu-bb/netguard/releases/tag/v2.1.0-dev-mac) · [Checks](macos/ACCEPTANCE.md)

Source pre-release for macOS 13 or later on Apple silicon and Intel. Building locally requires Xcode Command Line Tools, a supported proxy in TUN mode and, by default, a compatible ClaudeGuard installation.

**[Windows setup](docs/WINDOWS.md)** · [`1.3.5`](docs/CHANGELOG.md) · [Operations](docs/OPERATIONS.md)

Windows 11 source snapshot for existing FlClash and ClaudeGuard deployments. Verify program paths and the network helper inventory before installation. Detailed setup guides are in Chinese.

> [!IMPORTANT]
> Save your work, close networked apps and review the recovery procedure before enabling protection. Losing the proxy can block internet access while Wi-Fi stays connected. The historical `ClaudeGuard.pkg` asset belongs to a separate project. NetGuard ships as source.

On a Mac with NetGuard installed, these commands read the installed version and local status without changing network settings.

```bash
/Library/NetGuard/bin/netguard version
/Library/NetGuard/bin/netguard status
```

## What each check covers

- **Tunnel loss.** In the default blocking mode, local firewall rules restrict direct connections outside the tunnel. Rules have exceptions, including the proxy itself.
- **Exit changes.** A working tunnel can still lead to an unexpected IP. NetGuard checks the configured allowlist. Isolation can stop Claude and related child processes. A single matching sample does not clear a previous lockdown.
- **macOS launch paths.** The desktop launcher checks the signature, proxy and exit. `netguard launch code` adds network restrictions to the native CLI session it starts. Launching from the Dock, an editor or a regular shell skips those extra checks.
- **Windows.** Windows Filtering Platform rules cover the executables in the protected inventory. Recheck that inventory after application updates.
- **Browsers.** Known service addresses can be blocked on macOS. Other domains, existing connections and separate browser proxies need individual verification. The [experimental system extension](macos/extension/README.md) is separate from the default installation.

## Verification and support

[![macOS CI](https://github.com/fenghualu-bb/netguard/actions/workflows/macos.yml/badge.svg?branch=main)](https://github.com/fenghualu-bb/netguard/actions/workflows/macos.yml?query=branch%3Amain) [![License: MIT](docs/assets/license.svg)](LICENSE)

The [Intel VM run](https://github.com/fenghualu-bb/netguard/actions/runs/52012294158) and [cross-checks including Apple silicon](https://github.com/fenghualu-bb/netguard/actions/runs/52012293911) each passed six jobs on code revision `0f18c3f`. They covered firewall rules, session recovery, CLI, signed Desktop, upgrades and rollback. The desktop VM used a shared public exit. Provider changes, sleep and wake still require separate testing.

See the [contribution guide](CONTRIBUTING.md) and [Windows validation notes](docs/VALIDATION.md). Redact IPs, usernames, paths, proxy settings and credentials before opening a [public issue](https://github.com/fenghualu-bb/netguard/issues/new?template=bug_report.md). Use [private vulnerability reporting](https://github.com/fenghualu-bb/netguard/security/advisories/new) for security issues.

NetGuard is an independent project unaffiliated with Anthropic, FlClash or ClaudeGuard. [MIT license](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md)
