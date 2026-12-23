# NetGuard for Windows

[项目主页](../README.md) · [Windows 变更记录](CHANGELOG.md) · [验证记录](VALIDATION.md) · [运维说明](OPERATIONS.md)

**Windows 11 · 1.3.5 · 源码快照**　[版本声明](../workbench.pyw#L40) · [源码校验值](SOURCE_SNAPSHOT.md)

此版本面向已有 FlClash 和 ClaudeGuard 环境的用户。首次部署需要核对本机安装路径、程序清单与出口白名单。仓库不提供通用安装包或个人网络配置。

## 部署前

1. 确认 FlClash 正在运行、TUN 就绪，并核对当前出口。再确认 ClaudeGuard 的守护进程和网络助手工作正常，受保护清单对应当前桌面版和 CLI。
2. 核对以下目录。工作台使用 ClaudeGuard 的 Python 环境，需要 Tk 和 `psutil`。源码快照验证环境为 Python 3.13.12 和 psutil 7.2.2。
3. 先按[只读诊断](OPERATIONS.md#只读诊断)检查状态。更新已有安装前备份自定义配置，管理员操作由使用者本人确认 UAC。

```text
%LOCALAPPDATA%\Programs\ClaudeGuard\
%LOCALAPPDATA%\Programs\FlClash\
%LOCALAPPDATA%\Programs\NetGuard\
%ProgramData%\NetGuard\
```

## 启动已有工作台

用普通用户的 PowerShell 运行以下命令。若路径不存在，请先检查本机部署，避免为查看界面直接运行管理员安装器。

```powershell
& "$env:LOCALAPPDATA\Programs\ClaudeGuard\venv\Scripts\pythonw.exe" "$env:LOCALAPPDATA\Programs\NetGuard\workbench.pyw"
```

工作台的“更新 / 重新安装管理脚本”会更新 NetGuard 的后台任务。初次安装不会自动开启保护。更新后检查程序身份、规则完整性、守护状态和两个出口，再按[更新与验收](OPERATIONS.md#更新与验收)核对实际保护。

## 组件

| 位置 | 作用 |
| --- | --- |
| [workbench.pyw](../workbench.pyw) | 普通权限 Tk 工作台，显示出口、规则、路由证据和保护记录。 |
| [admin/netguard.ps1](../admin/netguard.ps1) | 管理员及 SYSTEM 后台，处理核验、隔离、人工解除与状态输出。 |
| [admin/netguard_wfp.cs](../admin/netguard_wfp.cs) | 以事务维护 Windows Filtering Platform 的 IPv4 和 IPv6 规则。 |
| [install.ps1](../install.ps1) | 部署受保护的脚本、备份已有配置并注册 SYSTEM 任务。 |
| [ClaudeGuard 补丁](../patches/claudeguard/runtime.py) | 保留历史兼容源码。应用前需要核对上游版本。 |
| [tests](../tests) | 工作台、脚本和布局回归，用模拟数据验证。 |

## 离线验证

以下命令在仓库根目录运行，要求 Windows PowerShell 5.1、已有 ClaudeGuard Python 环境及其源模块：

```powershell
$python = "$env:LOCALAPPDATA\Programs\ClaudeGuard\venv\Scripts\python.exe"
& $python -X utf8 -m unittest discover -s tests -p 'test_*.py'
if ($LASTEXITCODE -ne 0) { throw 'Python tests failed' }
foreach ($test in @('test_admin.ps1', 'test_isolation_sync.ps1', 'test_release_requirements.ps1', 'test_store_lifecycle.ps1', 'test_state_mutex.ps1')) {
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path tests $test)
    if ($LASTEXITCODE -ne 0) { throw "Failed: $test" }
}
& $python -X utf8 tests/check_layout.py 96
if ($LASTEXITCODE -ne 0) { throw '96ppi layout check failed' }
& $python -X utf8 tests/check_layout.py 192
if ($LASTEXITCODE -ne 0) { throw '192ppi layout check failed' }
```

ClaudeGuard 补丁测试加载本仓库的 runtime 快照，并使用已安装 ClaudeGuard 的其余依赖；不会自动覆盖已安装文件。测试数据中的 `203.0.113.10` 是文档示例地址，与实际白名单无关。布局检查会短暂创建离线 Tk 测试窗口。

源码测试不能代替实际出口、规则新鲜度、直连/DNS/LAN 和应用使用验证。界面绿色只表示“当前检查通过（未做断线测试）”。真实停代理、启动阶段、WSL/VM 等边界不能据此宣称没有泄露。

## 同步范围

源码仓库不保存本机状态、节点、订阅、凭据、助手清单或备份。不要把个人配置复制到公开问题里。版本差异可查看[变更记录](CHANGELOG.md)，第三方来源见[许可说明](../THIRD_PARTY_NOTICES.md)。
