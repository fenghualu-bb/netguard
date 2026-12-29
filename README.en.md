<h1 align="center"><img src="docs/assets/netguard.svg" alt="NetGuard" width="100%"></h1>

<p align="center"><strong>Check the proxy exit for Claude. Isolate traffic and preserve sessions when possible.</strong></p>

<p align="center">
  <a href="https://github.com/fenghualu-bb/netguard/releases/tag/v2.2.0-dev-mac"><img src="docs/assets/macos.svg" alt="macOS 2.2.0-dev-mac"></a>
  <a href="docs/WINDOWS.md"><img src="docs/assets/windows.svg" alt="Windows 1.3.5"></a>
</p>

<p align="center">
  <a href="#getting-started">Setup</a> ·
  <a href="CHANGELOG.md">Changes</a> ·
  <a href="docs/ARCHITECTURE.md">Design</a> ·
  <a href="README.md">中文</a>
</p>

## macOS 2.2 · Check old connections before resuming

**The workbench now shows recovery progress after the enrolled IP matches.** NetGuard checks old connections, the tunnel and process identities before reporting success. This fixes a premature unlock message followed by a forced exit when a connection was still active.

| Event | Response for [eligible sessions](macos/README.md#暂停会话与恢复) |
| --- | --- |
| A probe times out or returns only headers | Withhold new grants. Retry eligible interruptions within the existing deadline and require a complete matching result. |
| The enrolled IP matches but a connection is still active | Keep the session paused under isolation. Desktop may need to replace its network helper. |
| A different allowlisted IP appears | Require the original enrolled address before resuming. |
| Isolation or process identity cannot be verified | NetGuard can still terminate affected processes. |

[Release notes](https://github.com/fenghualu-bb/netguard/releases/tag/v2.2.0-dev-mac) · [Recovery guide](macos/README.md#登记-ip-和恢复进度) · [Test coverage](CHANGELOG.md#出口与会话恢复验证)

## Getting started

NetGuard checks the local proxy, tunnel, exit IP and firewall rules. Bring your own proxy and independently confirm which addresses you trust. Your provider controls the IP that remote services see.

**[macOS setup](macos/README.md)** · [`2.2.0-dev-mac`](https://github.com/fenghualu-bb/netguard/releases/tag/v2.2.0-dev-mac) · [Checks](macos/ACCEPTANCE.md)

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
- **Recovery.** If the workbench reports a pending connection, keep the window open and retry verification after the connection closes. While recovery checks are in progress, wait for the result before retrying a request.
- **macOS launch paths.** The desktop launcher checks the signature, proxy and exit. `netguard launch code` adds network restrictions to the native CLI session it starts. Launching from the Dock, an editor or a regular shell skips those extra checks.
- **Windows.** Windows Filtering Platform rules cover the executables in the protected inventory. Recheck that inventory after application updates.
- **Browsers.** Known service addresses can be blocked on macOS. Other domains, existing connections and separate browser proxies need individual verification. The [experimental system extension](macos/extension/README.md) is separate from the default installation.

## Verification and support

[![macOS CI](https://github.com/fenghualu-bb/netguard/actions/workflows/macos.yml/badge.svg?branch=main)](https://github.com/fenghualu-bb/netguard/actions/workflows/macos.yml?query=branch%3Amain) [![License: MIT](docs/assets/license.svg)](LICENSE)

[VM test records](CHANGELOG.md#出口与会话恢复验证) cover real firewall rules, three consecutive Desktop recovery cycles, native Claude Code connection revocation, local Chrome pages, upgrades and rollback. Tests ran without a signed-in account. Provider changes, sleep and wake, and long-term behavior require separate checks.

See the [contribution guide](CONTRIBUTING.md) and [Windows validation notes](docs/VALIDATION.md). Redact IPs, usernames, paths, proxy settings and credentials before opening a [public issue](https://github.com/fenghualu-bb/netguard/issues/new?template=bug_report.md). Use [private vulnerability reporting](https://github.com/fenghualu-bb/netguard/security/advisories/new) for security issues.

NetGuard is an independent project unaffiliated with Anthropic, FlClash or ClaudeGuard. [MIT license](LICENSE) · [Third-party notices](THIRD_PARTY_NOTICES.md)
