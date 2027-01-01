<h1 align="center"><img src="docs/assets/netguard.svg" alt="NetGuard" width="100%"></h1>

<p align="center"><strong>Check the proxy exit for Claude Desktop, Claude Code and the web app.</strong></p>

<p align="center">
  <a href="https://github.com/fenghualu-bb/netguard/releases/tag/v2.3.0-dev-mac"><img src="docs/assets/macos.svg" alt="macOS 2.3.0-dev-mac"></a>
  <a href="docs/WINDOWS.md"><img src="docs/assets/windows.svg" alt="Windows 1.3.5"></a>
</p>

<p align="center">
  <a href="#getting-started">Setup</a> ·
  <a href="CHANGELOG.md">Changes</a> ·
  <a href="docs/ARCHITECTURE.md">Design</a> ·
  <a href="README.md">中文</a>
</p>

## macOS 2.3 · Pause or quit on isolation

**Build 20 · Source pre-release.** Pausing an app can prevent it from closing an old connection and delay recovery. NetGuard still tries to pause eligible sessions by default. You can now opt to quit instead.

| Policy | What happens when protection triggers |
| --- | --- |
| **Pause** | Keep eligible sessions paused while NetGuard checks old connections. The workbench identifies blocked groups. You can end a selected group and verify again. |
| **Quit** | Force protected Desktop and Code processes to exit. NetGuard checks that they are gone before release. Unsaved work can be lost. Reopen the app manually after verification. |

Independent browsers stay open. Network rules cover known service addresses. Eligible probe interruptions get a bounded recheck. A timeout alone does not establish that the exit changed.

[Release notes](https://github.com/fenghualu-bb/netguard/releases/tag/v2.3.0-dev-mac) · [Policy guide](macos/README.md#隔离时暂停或退出) · [Test evidence](CHANGELOG.md#构建-20-验证记录)

## Getting started

NetGuard checks the local proxy, tunnel, exit IP and firewall rules. Bring your own proxy and independently confirm which addresses you trust. Your provider controls the IP that remote services see.

**[macOS setup](macos/README.md)** · [`2.3.0-dev-mac`](https://github.com/fenghualu-bb/netguard/releases/tag/v2.3.0-dev-mac) · [Checks](macos/ACCEPTANCE.md)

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
- **Exit changes.** With an enrolled IP, Claude-only exit checks and blocking on proxy loss, the regular macOS policy requires an exact match. One sample cannot prove which exit every connection uses.
- **Recovery.** An IP match alone cannot clear an existing lock. In the enrolled Claude-only configuration, recovery also checks the tunnel and firewall. Upgrading keeps the current policy and any existing lock.
- **macOS launch paths.** The desktop launcher checks the signature, proxy and exit. `netguard launch code` adds network restrictions to the native CLI session it starts. Launching from the Dock, an editor or a regular shell skips those extra checks.
- **Windows.** Windows Filtering Platform rules cover the executables in the protected inventory. Recheck that inventory after application updates.
- **Browsers.** Known service addresses can be blocked on macOS. Other domains, existing connections and separate browser proxies need individual verification. The [experimental system extension](macos/extension/README.md) is separate from the default installation.

## Verification and support

[![macOS CI](https://github.com/fenghualu-bb/netguard/actions/workflows/macos.yml/badge.svg?branch=main)](https://github.com/fenghualu-bb/netguard/actions/workflows/macos.yml?query=branch%3Amain) [![License: MIT](docs/assets/license.svg)](LICENSE)

[Build 20 tests](CHANGELOG.md#构建-20-验证记录) ran on Intel and Apple silicon. They covered real firewall rules, a half-closed TCP connection outside the isolation table, process exit and recovery, local Chrome pages, upgrades and rollback. No personal account was used. A provider changing exits between requests, sleep and wake, and long-term reliability require separate checks.

See the [contribution guide](CONTRIBUTING.md) and [Windows validation notes](docs/VALIDATION.md). Redact IPs, usernames, paths, proxy settings and credentials before opening a [public issue](https://github.com/fenghualu-bb/netguard/issues/new?template=bug_report.md). Use [private vulnerability reporting](https://github.com/fenghualu-bb/netguard/security/advisories/new) for security issues.

NetGuard is an independent project unaffiliated with Anthropic, FlClash or ClaudeGuard. [MIT license](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md)
