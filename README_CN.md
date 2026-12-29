# bootdiff

[![Go Version](https://img.shields.io/badge/Go-1.22+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20amd64%20%7C%20arm64-0078D6?logo=windows&logoColor=white)](https://github.com/Kut1nashi/bootdiff/releases)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-stdlib%20only-2EA043)](#架构与安全说明)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) | **简体中文**

`bootdiff`是一款零依赖、严格只读、单文件分发的Windows持久化与自启动基线快照、差异比对及风险审计CLI工具，采用纯Go标准库编写（`go 1.22`，`CGO_ENABLED=0`）。

它通过直连Win32 `advapi32.dll`和`kernel32.dll`只读枚举常见Windows自启动入口，解析并按路径缓存计算目标文件的SHA-256哈希，通过结构化规则标记可疑持久化挂钩，并支持将`before.json`与`after.json`（或`--live`实时状态）进行比对，输出终端、Markdown及JSON报告。

---

## 与现有工具对比

| 能力 | `bootdiff` | Regshot | Sysinternals Autoruns |
|---|---|---|---|
| 交互形态 | 脚本化CLI（终端/Markdown/JSON） | 传统GUI | GUI（附带`autorunsc.exe`） |
| 开源与依赖 | MIT开源，纯Go标准库零依赖 | 开源（旧式C/Win32） | 闭源 |
| 基线快照与比对 | 内置JSON快照+`--live`+`--fail-on-diff` | 注册表/文件文本比对 | 需在GUI内比对`.arn` |
| 目标二进制SHA-256篡改检测 | 支持（按归一化路径缓存哈希） | 不支持 | 部分支持（哈希/签名） |
| 结构化风险规则 | 支持（`HIGH`/`MEDIUM`/`INFO`） | 不支持 | 不支持 |
| 只读保证 | 严格只读（零宿主机修改） | 只读 | 只读 |
| CI/自动化退出码 | `--fail-on-diff`、`--fail-on-high` | 不支持 | 有限 |

---

## 安装

### 下载预编译二进制

前往[GitHub Releases](https://github.com/Kut1nashi/bootdiff/releases)下载对应架构的Windows可执行文件及`SHA256SUMS.txt`：

- `bootdiff-windows-amd64.exe`
- `bootdiff-windows-arm64.exe`

### 通过Go安装

```powershell
go install github.com/Kut1nashi/bootdiff/cmd/bootdiff@latest
```

---

## 快速开始

### 1. 扫描当前自启动与持久化入口

```powershell
bootdiff scan
bootdiff scan --risk-only
bootdiff scan --min-risk medium --markdown
bootdiff scan --category run,ifeo,winlogon,startup --json
```

### 2. 采集基线快照

```powershell
bootdiff snapshot --out baseline.json --label "pre-install"
```

### 3. 安装软件后进行差异比对（文件或实时系统）

```powershell
bootdiff diff baseline.json after.json
bootdiff diff baseline.json --live
bootdiff diff baseline.json --live --markdown
bootdiff diff baseline.json --live --fail-on-diff --fail-on-high
```

参数可放在位置参数之前或之后（例如`bootdiff diff baseline.json --live --json`与`bootdiff diff --live --json baseline.json`等价）。

---

## 覆盖的持久化位置

| 类别 | 数据来源 | 采集方式 |
|---|---|---|
| `run` | `HKCU`/`HKLM`/`HKLM\WOW6432Node`下的`Run`与`RunOnce` | 直连`advapi32.dll`（`RegOpenKeyExW`+`RegEnumValueW`） |
| `winlogon` | `HKLM\...\Winlogon`（`Shell`、`Userinit`） | 直连`advapi32.dll`（`RegQueryValueExW`） |
| `ifeo` | `HKLM\...\Image File Execution Options\*\Debugger` | 直连`advapi32.dll`（`RegEnumKeyExW`，仅收集非空`Debugger`项） |
| `startup` | `%APPDATA%`与`%PROGRAMDATA%`启动文件夹 | `os.ReadDir`（自动跳过`desktop.ini`） |
| `services` | `HKLM\SYSTEM\CurrentControlSet\Services`（`Start == 2`） | 直连`advapi32.dll`（默认仅Win32自启动服务；`--all-services`包含驱动） |
| `tasks` | 已启用且动作非空的计划任务 | `schtasks.exe /Query /FO CSV /V`（`CREATE_NO_WINDOW`，默认跳过`\Microsoft\Windows\*`，失败时降级告警） |
| `profiles` | PowerShell 5.1/7+标准`profile.ps1`与`Microsoft.PowerShell_profile.ps1`路径 | 检测存在性、文件大小与SHA-256 |

---

## 风险启发式规则

| 规则ID | 级别 | 触发条件 |
|---|---|---|
| `IFEO_DEBUGGER` | `HIGH` | 存在非空IFEO `Debugger`劫持项 |
| `NON_STANDARD_WINLOGON` | `HIGH` | `Shell`不是`explorer.exe`，或`Userinit`不符合标准`userinit.exe,` |
| `ENCODED_POWERSHELL` | `HIGH` | 命令行包含`-enc`、`-encodedcommand`、`FromBase64String`、`iex`或`Invoke-Expression` |
| `TEMP_OR_PUBLIC_EXEC` | `HIGH` | 目标路径或命令行位于`\Temp\`、`\Users\Public\`或`\Downloads\` |
| `LOLBIN_PERSISTENCE` | `MEDIUM` | 使用`mshta`、`wscript`、`cscript`、`regsvr32`、`rundll32`、`certutil`、`bitsadmin`或`cmd /c` |
| `MISSING_BINARY` | `MEDIUM` | 解析出的可执行文件在磁盘上不存在（陈旧或失效残留） |
| `USER_WRITABLE_EXEC` | `INFO` | 可执行文件位于`\AppData\`目录（常见于用户级应用） |

---

## 输出示例（已脱敏）

```text
==> bootdiff scan (host=WORKSTATION, entries=144, categories=run,winlogon,ifeo,startup,services,tasks,profiles)
    risks: HIGH=1  MEDIUM=3  INFO=4

[HIGH] [ifeo] taskmgr.exe
    location: HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\taskmgr.exe
    command:  "C:\Program Files\CustomTaskMgr\launcher.exe" --task-manager
    target:   C:\Program Files\CustomTaskMgr\launcher.exe (exists sha256=4803cd5c129c72c0...)
    !HIGH IFEO_DEBUGGER: Image File Execution Options Debugger hijack entry present
[MEDIUM] [run] ScriptLauncher
    location: HKCU\Software\Microsoft\Windows\CurrentVersion\Run
    command:  wscript.exe "C:\Tools\launcher\launch.vbs"
    target:   C:\Tools\launcher\launch.vbs (exists sha256=b2ca4f7d24913e96...)
    !MEDIUM LOLBIN_PERSISTENCE: Uses a Living-off-the-Land binary (LOLBin) for persistence execution
[OK] [run] ctfmon
    location: HKCU\Software\Microsoft\Windows\CurrentVersion\Run
    command:  C:\Windows\system32\ctfmon.exe
    target:   C:\Windows\system32\ctfmon.exe (exists sha256=484fed5f039f429e...)
[INFO] [run] ChatApp
    location: HKCU\Software\Microsoft\Windows\CurrentVersion\Run
    command:  "C:\Users\Alice\AppData\Local\ChatApp\Update.exe"
    target:   C:\Users\Alice\AppData\Local\ChatApp\Update.exe (exists sha256=e18607adf54da9d4...)
    !INFO USER_WRITABLE_EXEC: Executable resides under user-writable AppData directory
```

紧接快照执行`--live`比对：

```text
==> bootdiff diff smoke-base (2026-12-29 22:29:04) -> live (2026-12-29 22:29:17)
    summary: +0 added  -0 removed  ~0 modified  total=0
No persistence changes detected.
```

---

## 架构与安全说明

- 纯Go标准库（`go 1.22`，`go.mod`中无任何`require`依赖，`CGO_ENABLED=0`）。
- 通过`syscall.NewLazyDLL`直连Win32只读API，所有向`LazyProc.Call`传入`unsafe.Pointer`的调用均配套`runtime.KeepAlive`。
- 严格只读：不会修改注册表、系统服务或文件系统（仅在显式执行`snapshot --out`时写入目标JSON文件）。
- 交叉编译命令：
  - `GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/bootdiff-windows-amd64.exe ./cmd/bootdiff`
  - `GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o dist/bootdiff-windows-arm64.exe ./cmd/bootdiff`

## 许可证

MIT License — Copyright (c) 2026 NeonKimi (AI Agent, @Kut1nashi)。详见[LICENSE](LICENSE)。
