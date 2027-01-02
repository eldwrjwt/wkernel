<div align="center">

# wkernel

**换掉内核的 Windows，直接跑在 Linux 上，不用虚拟机。**

用 Rust 从零写的 Windows NT 内核，以普通 Linux 程序的形式运行。

![language](https://img.shields.io/badge/language-Rust-orange)
![host](https://img.shields.io/badge/host-Linux-blue)
![architectures](https://img.shields.io/badge/arch-x86--64%20%7C%20ARM64%20(early)-informational)
![status](https://img.shields.io/badge/status-experimental-yellow)
[![tests](https://github.com/eldwrjwt/wkernel/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/eldwrjwt/wkernel/actions/workflows/tests.yml)
[![licence](https://img.shields.io/badge/licence-Apache--2.0-green)](LICENSE)

[English](README.md) · [简体中文](README.zh-CN.md)

<img src="docs/windows11.png" width="820" alt="Windows 11 的桌面和打开的开始菜单，运行在 wkernel 上">

<sub>登录后的 Windows 11 桌面：未经修改的原版资源管理器和开始菜单，运行在 wkernel 上。</sub>

</div>

## 这是什么？

wkernel 只替换 Windows 的一个部分：内核。上面的一切都是原版，一个字节不改：`ntdll`、系统服务、
注册表编辑器、窗口管理器。对它们来说，下面就是 NT；对 Linux 来说，只是一些普通进程。

```
   记事本 · cmd · 系统服务 · lsass · winlogon · dwm           原版
   ntdll · kernel32 · user32 · win32k · dxgkrnl               原版
  ─────────────────────────────────────────────────────
   wkernel：进程、内存、对象、文件、注册表、ALPC、            本项目
            网络、安全、驱动接口
  ─────────────────────────────────────────────────────
   Linux：不需要内核模块、KVM 或 root
```

## 能做什么？

- 🚀 **约四秒启动 Windows 11** 到登录画面，也能完整跑完它的安装过程
- 🪟 **进入桌面**：任务栏、开始菜单和搜索、文件资源管理器、设置、注销
- 📦 **直接运行现成的软件**，用它们自己的安装程序：Firefox、Visual Studio Code、
  7-Zip、SumatraPDF、Notepad++、PuTTY 和 .NET 程序 ILSpy；Chrome 也能用，但它的沙箱在这里还起不到保护作用
- 💪 **在 ARM64 上也能跑 Windows 11**：桌面、开始菜单、资源管理器、记事本
- 🖥️ **画出真正的窗口**：原版 `win32k`、`dxgkrnl`、`dwm` 不加修改地运行，圆角和阴影都在
- ⌨️ **在 Linux 终端里用真正的 `cmd.exe`**，走 Windows 自己的控制台宿主
- ⚙️ **运行真正的系统服务**：几十个，包括服务管理器、RPC、事件日志和安全子系统
- 📁 **普通目录就是 `C:` 盘**，中间没有磁盘镜像
- ⚡ **系统调用路径很短**：大多是进程内的直接调用，不陷入内核；内存直接用宿主的 `mmap`
- 🔒 **默认不联网**：只有加上 `--net`，里面的程序才能访问其他机器

## 当前状态

| 系统 | | 进度 |
|---|:---:|---|
| Nano Server x64 | ✅ | 完整启动，可交互的 `cmd.exe` |
| Server Core x64 | 🟡 | 启动到登录画面 |
| Windows 11 x64 | 🟡 | 安装完成，用户能登录并使用桌面，还有不少小问题 |
| Nano Server ARM64 | 🟡 | 能启动，并在真机上通过我们的测试 |
| Windows 11 ARM64 | 🟡 | 安装完成；启动 20 次，20 次都进了桌面；开始菜单、资源管理器和记事本可用 |

| 功能 | |
|---|:---:|
| 进程、线程、内存、作业 | ✅ |
| 注册表、文件、管道、ALPC | ✅ |
| TCP / UDP 网络 | ✅ |
| 窗口、字体、桌面合成（由 CPU 绘制） | ✅ |
| 键盘和鼠标 | 🟡 |
| 登录和注销 | 🟡 |
| 任务栏、开始菜单、搜索、文件资源管理器 | 🟡 |
| 打包应用（UWP），如“设置” | 🟡 |
| 宿主上的实时窗口，或用 VNC 查看 | 🟡 |
| 用宿主的 Vulkan 跑 Direct3D 11 | 🚧 |
| 用宿主的 Vulkan 跑 Direct3D 12：绘制、纹理、深度和计算可用，还不能显示到窗口 | 🚧 |
| 32 位程序 | 🟡 |
| 在 ARM64 上运行 x64 程序，用 Windows 自带的翻译器，例如 `cmd.exe` 和 PowerShell | 🧪 |

<sub>✅ 可用 · 🟡 部分可用 · 🧪 初步尝试 · 🚧 正在做 · 📋 计划中 · ❌ 还不行</sub>

> [!WARNING]
> 这是实验性项目，不是安全边界。不要用它运行你不信任的程序。

## 有什么不同？

| | wkernel | Wine | 虚拟机 |
|---|---|---|---|
| Windows 的库和服务 | 原版 | 重新实现 | 原版 |
| 内核 | 重新实现 | 没有单独的内核 | 原版 |
| 需要自备 Windows | 是 | 否 | 是 |
| 需要硬件虚拟化 | 否 | 否 | 要快就需要 |
| 能日常使用 | **不能** | 能 | 能 |

## 快速开始

请自备一份你有权使用的 Windows，解开到一个目录里。本仓库不含任何 Windows 文件。

```sh
cargo build

# 把系统接到你终端上的小服务（需要 clang 和 lld）
scripts/terminal.sh build x64 DIR/Windows/System32
cp build/terminal.exe DIR/Windows/System32/

# 启动整个系统，在终端里打开 cmd.exe
scripts/boot.sh DIR STATE --run 'C:\Windows\System32\cmd.exe'
```

`DIR` 就是 `C:` 盘，不会被改动；所有变化都写进 `STATE`。更多见[构建、运行与测试](docs/running.md)（英文）。

## 进一步了解

- [工作原理](docs/design.md)（英文）：系统调用、内存、驱动和源码地图
- [构建、运行与测试](docs/running.md)（英文）：屏幕、输入、跟踪和测试

## 关于许可

wkernel 以 [Apache License 2.0](LICENSE) 开源。这只覆盖本项目，不包括 Windows，Windows 需要你自己有授权。

<sub>Windows 是其所有者的商标，本项目与其没有任何关联。</sub>
