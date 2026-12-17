# ChatGPT 与 Codex 网络检测

一个用于排查 ChatGPT、Codex 和 OpenAI API 标准入口网络连通性的桌面工具，提供 Windows 和 macOS 版本。它可以分开检查系统网络、直接连接和已配置的代理，帮助定位不同路径之间的差异。

本项目为独立社区工具，与 OpenAI 无关联，也不是 OpenAI 官方产品。

## 下载

在 [Releases 页面](https://github.com/Sniper-WHL/chatgpt-codex-network-check/releases/latest)下载 Windows 程序或 macOS 应用包。macOS 包尚未在真实 Mac 上运行验证，且未签名或公证。

## 功能

- 检测 ChatGPT 网页、OpenAI 登录入口、Codex 网页及其标准后端、OpenAI API 认证入口。
- 按系统网络、环境变量、Codex `.env` 中的代理以及手动代理分别检测；可以选择附加流式入口探测。
- 显示每项结果与耗时，支持复制或保存本地报告。
- 不发起模型生成请求；程序在本机检查系统与环境变量中的代理设置，并从 Codex `.env` 文件筛选代理字段，不提取账号密码、API Key、浏览器 Cookie 或 Codex 登录令牌。

检测报告可能包含检测时间和代理地址。分享报告前，请自行检查并遮盖不希望公开的信息。

“入口可达，需登录”只表示网络请求到达了认证入口，不能证明账号、订阅、额度、模型权限、实际消息或完整流式会话可用。系统 VPN / TUN 也可能影响“直接连接”。macOS 版不执行 PAC 自动代理脚本；如检测到此类配置，请另行核对实际代理。

## Windows

适用于 x64 Windows，使用 .NET Framework 4.x 和系统组件。已有程序可直接运行；如需自行构建，请在 Windows PowerShell 中进入仓库目录：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\windows\build.ps1
```

生成文件为 `dist/ChatGPT_Codex_网络检测.exe`。构建依赖 Windows 系统自带的 .NET Framework C# 编译器；程序优先使用 Windows 自带的 curl，必要时回退到系统 HTTPS 实现。

可以运行内置自检（结果写入指定文本文件）：

```powershell
.\dist\ChatGPT_Codex_网络检测.exe --self-test .\dist\self-test.txt
```

## macOS

源码面向 macOS 13 或更新版本，打包脚本生成同时包含 Intel 和 Apple Silicon 架构的应用。macOS 界面使用系统的 WebKit 和 JavaScript for Automation。

构建需要 Go 1.26 或更新版本、Python 3 和 Pillow。可以在 macOS 或 Windows 上执行以下命令：

```sh
python -m pip install -r macos/requirements-build.txt
python macos/package_mac.py
```

生成的 `dist/ChatGPT_Codex_macOS.zip` 包含应用和使用说明。请在 Mac 上解压，以保留可执行权限。自行构建的应用默认没有 Apple 开发者签名和公证，macOS 可能阻止打开。

运行 Go 测试：

```sh
cd macos
go test ./...
```

本次开源整理在 Windows 上完成；macOS 包可交叉编译，但尚未在真实 Mac 上运行验证。

## 项目结构

```text
windows/   Windows 界面、检测逻辑与构建脚本
macos/     macOS 检测逻辑、界面、测试与打包脚本
```

## 许可证

项目源码使用 [MIT License](LICENSE)。ChatGPT、Codex 和 OpenAI 等名称属于其各自权利人。
