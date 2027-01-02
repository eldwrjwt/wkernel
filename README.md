<div align="center">

# wkernel

**Windows, without its kernel. On Linux, without a virtual machine.**

A Windows NT kernel written from scratch in Rust, running as an ordinary Linux program.

![language](https://img.shields.io/badge/language-Rust-orange)
![host](https://img.shields.io/badge/host-Linux-blue)
![architectures](https://img.shields.io/badge/arch-x86--64%20%7C%20ARM64%20(early)-informational)
![status](https://img.shields.io/badge/status-experimental-yellow)
[![tests](https://github.com/eldwrjwt/wkernel/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/eldwrjwt/wkernel/actions/workflows/tests.yml)
[![licence](https://img.shields.io/badge/licence-Apache--2.0-green)](LICENSE)

[English](README.md) · [简体中文](README.zh-CN.md)

<img src="docs/windows11.png" width="820" alt="The desktop of Windows 11 with the Start menu open, on wkernel">

<sub>The desktop of Windows 11 after signing in: the original, unmodified Explorer and Start menu, on wkernel.</sub>

</div>

## What is it?

wkernel replaces one single part of Windows: the kernel. Everything above it is the original,
byte for byte: `ntdll`, the services, the registry editor, the window manager. To them it looks
like NT; to Linux it is a handful of ordinary processes.

```
   Notepad · cmd · services · lsass · winlogon · dwm          original
   ntdll · kernel32 · user32 · win32k · dxgkrnl               original
  ─────────────────────────────────────────────────────
   wkernel: processes, memory, objects, files, registry,      this project
            ALPC, sockets, security, driver interface
  ─────────────────────────────────────────────────────
   Linux: no kernel module, no KVM, no root
```

## What can it do?

- 🚀 **Start Windows 11 in about four seconds**, up to the logon screen, and run its setup to the end
- 🪟 **Bring up the desktop**: taskbar, Start menu with search, File Explorer, Settings and signing out
- 📦 **Run programs as they come**, with their own installers: Firefox, Visual Studio Code, 7-Zip,
  SumatraPDF, Notepad++ and PuTTY, the .NET program ILSpy, and Chrome, whose sandbox keeps
  Windows' rules here but is no protection against hostile native code
- 💪 **Run Windows 11 on ARM64 too**: the desktop, Start, Explorer, Notepad
- 🖥️ **Draw real windows**: the original `win32k`, `dxgkrnl` and `dwm` run unmodified, with
  rounded corners, shadows and all
- ⌨️ **Give you a real `cmd.exe`** in your Linux terminal, through Windows' own console host
- ⚙️ **Run the real services**: dozens of them, among them the service manager, RPC, the event log and
  the security subsystem
- 📁 **Use a plain directory as drive `C:`**, with no disk image in between
- ⚡ **Keep system calls short**: most are direct calls within the process instead of traps, and
  memory is the host's own `mmap`
- 🔒 **Stay offline unless told otherwise**: guests reach other machines only with `--net`

## Status

| System | | How far it gets |
|---|:---:|---|
| Nano Server x64 | ✅ | starts completely, interactive `cmd.exe` |
| Server Core x64 | 🟡 | starts to the logon screen |
| Windows 11 x64 | 🟡 | setup completes, a user is signed in and has a desktop; rough edges remain |
| Nano Server ARM64 | 🟡 | starts, and passes our tests for it on a real machine |
| Windows 11 ARM64 | 🟡 | setup completes; the desktop came up in 20 of 20 starts; Start, Explorer and Notepad work |

| Feature | |
|---|:---:|
| Processes, threads, memory, jobs | ✅ |
| Registry, files, pipes, ALPC | ✅ |
| TCP and UDP sockets | ✅ |
| Windows, fonts, composition (drawn by the processor) | ✅ |
| Keyboard and mouse | 🟡 |
| Signing in and out | 🟡 |
| Taskbar, Start menu, search, File Explorer | 🟡 |
| Packaged apps (UWP), such as Settings | 🟡 |
| The screen in a window on the host, or for VNC viewers | 🟡 |
| Direct3D 11 on the host's Vulkan | 🚧 |
| Direct3D 12 on the host's Vulkan: drawing, textures, depth, compute and windows | 🚧 |
| 32-bit programs | 🟡 |
| x64 and x86 programs on ARM64, by Windows's own translators, such as `cmd.exe` and PowerShell | 🧪 |

<sub>✅ works · 🟡 works in part · 🧪 barely tried · 🚧 being worked on · 📋 planned · ❌ not yet</sub>

> [!WARNING]
> This is an experiment and no security boundary. Do not run programs in it that you do not trust.

## How is it different?

| | wkernel | Wine | Virtual machine |
|---|---|---|---|
| Windows libraries and services | original | written anew | original |
| Kernel | written anew | no separate one | original |
| Needs a copy of Windows | yes | no | yes |
| Needs virtualization | no | no | for speed |
| Ready for daily use | **no** | yes | yes |

## Quick start

Bring your own copy of Windows, licensed for your use and unpacked into a directory. There is
none in this repository.

```sh
cargo build

# the small service that connects a guest to your terminal (needs clang and lld)
scripts/terminal.sh build x64 DIR/Windows/System32
cp build/terminal.exe DIR/Windows/System32/

# a whole system, with cmd.exe in your terminal
scripts/boot.sh DIR STATE --run 'C:\Windows\System32\cmd.exe'
```

`DIR` is drive `C:` and stays as it is; changes go to `STATE`. More in
[Building, running, testing](docs/running.md).

## Learn more

- [How it works](docs/design.md): system calls, memory, drivers, and a map of the source
- [Building, running, testing](docs/running.md): a screen in a window, input, tracing, the tests

## About licences

wkernel is free software under the [Apache License 2.0](LICENSE). That covers this project only,
not Windows, for which you need a licence of your own.

<sub>Windows is a trademark of its owner. This project has no connection with it.</sub>
