# 参与 NetGuard

[项目主页](README.md) · [架构](docs/ARCHITECTURE.md) · [安全策略](SECURITY.md)

## 反馈问题

- 普通故障请使用[问题模板](https://github.com/fenghualu-bb/netguard/issues/new?template=bug_report.md)。写明平台、版本、预期行为、实际行为与最短复现步骤。发生锁定时，请区分上一次锁定的原因和本轮复核结果。
- 真实出口泄露、防护绕过或权限问题，请通过[私密漏洞报告](https://github.com/fenghualu-bb/netguard/security/advisories/new)提交。
- 两种渠道都要移除 IP、机器名、用户名、本机路径、凭据和节点信息。请勿上传整份配置、订阅、运行日志或工作台截图。

## 修改与验证

先阅读[仓库约定](AGENTS.md)。在 macOS 上另读 [macOS 约定](macos/AGENTS.md) 和[操作手册](macos/README.md)。提交说明应写清修改影响哪个平台、哪些行为保持不变、测试覆盖及尚未验证的场景。

在仓库根目录可以运行以下离线检查。第二条需要 macOS 的命令行工具。

```bash
python3 -B docs/check_versions.py
(cd macos && /usr/bin/python3 -B -m unittest discover -s tests -p 'test_*.py')
```

涉及上游源码的测试需要 `CG_SRC` 指向独立的 ClaudeGuard 源码目录。请记录跳过的测试。Windows 的 PowerShell、Python 和布局检查见[Windows 验证步骤](docs/WINDOWS.md#离线验证)。

> [!WARNING]
> `macos/ci/integration.sh` 会修改虚拟机里的真实防火墙规则。只在一次性 CI 虚拟机中运行。不要为了让测试通过而关闭保护、放宽白名单或清除锁定。

## 发布文档维护

1. 分别核对 [macOS](macos/netguard/__init__.py) 和 [Windows](workbench.pyw) 的 `VERSION`。更新中英文首页的版本文字、徽章替代文本、目标链接以及[更新日志](CHANGELOG.md)。
2. 运行 `python3 -B docs/check_versions.py --write-badges` 重新生成两枚本地 SVG。然后运行不带参数的检查，核对源码、链接和日志版本。
3. macOS 发行标签使用 `v` 加源码版本。开发版在 GitHub 标为 Pre-release，说明源码形态、测试对应提交和已知限制。检查两个平台的相对链接与窄屏布局。
4. 将第三方镜像保留在独立的标签下，注明原项目、许可证和历史用途。保留上游源码及校验值，不把依赖安装包列为 NetGuard 下载项。
