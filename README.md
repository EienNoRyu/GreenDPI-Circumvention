<div align="center">

<img src="docs/assets/hero-banner.svg" alt="GreenDPI Circumvention Banner" width="100%"/>

<br/>

[![Latest Release](https://img.shields.io/github/v/release/ShinraBanshouNoRyuushin/GreenDPI-Circumvention?style=for-the-badge&color=10b981&label=Release)](https://github.com/ShinraBanshouNoRyuushin/GreenDPI-Circumvention/releases/latest)
[![Native Windows CI](https://img.shields.io/github/actions/workflow/status/ShinraBanshouNoRyuushin/GreenDPI-Circumvention/ci_build_and_release.yml?branch=Master&style=for-the-badge&logo=githubactions&logoColor=white&label=Windows%20CI%20%2B%20LBBDSA)](https://github.com/ShinraBanshouNoRyuushin/GreenDPI-Circumvention/actions/workflows/ci_build_and_release.yml)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C?style=for-the-badge&logo=cplusplus&logoColor=white)](https://isocpp.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20x64%20Native-0078D6?style=for-the-badge&logo=windows11&logoColor=white)](https://github.com/ShinraBanshouNoRyuushin/GreenDPI-Circumvention/releases/latest)
[![License](https://img.shields.io/github/license/ShinraBanshouNoRyuushin/GreenDPI-Circumvention?style=for-the-badge&color=10b981)](LICENSE)

<p align="center">
  <strong>Native C++20 Windows DPI Circumvention Engine, Persistent sing-box-Style Wintun Adapter &amp; Encrypted DoH Router.</strong><br/>
  Built with surgical 2–3 segment SNI-midpoint fragmentation, zero-restart Wi-Fi ↔ USB Tethering failover, adaptive 1280B mobile MSS, dual-service adapter persistence, and live Windows VM LBBDSA verification.
</p>

[Quick Install (One-Liner)](#-one-liner-windows-installation) •
[Key Features](#-key-features) •
[Architecture](#-architecture) •
[Windows CI & LBBDSA](#-live-windows-vm-lbbdsa-verification) •
[Build From Source](#-build-from-source)

</div>

---

## 🎯 Purpose & Why GreenDPI Circumvention Exists

ISP Deep Packet Inspection (DPI) blocks websites by inspecting plaintext TLS **SNI (Server Name Indication)** and HTTP `Host` headers, while mobile carriers (such as 464XLAT IPv6-native 5G USB tethering) introduce 1280-byte MTU blackholes and aggressive packet-rate pacing on naive byte-by-byte fragmenters.

**GreenDPI Circumvention (`SingGreenRouter.exe`)** solves all of this in a single, zero-dependency native Win64 C++20 application:

- **Surgical 2–3 Segment SNI-Midpoint Splitting:** Slices modern 2 KB post-quantum ML-KEM TLS 1.3 ClientHellos directly through the SNI extension in **3 surgical TCP segments** instead of 45–58 tiny packets — defeating DPI while eliminating carrier NAT pacing stalls.
- **Persistent sing-box-Style Wintun L3 Adapter:** Exposes full adapter profile configuration (`name`, `tunnel_type`, `MTU`, `inet4`/`inet6`, `route_metric`, `exclude_cidrs`, `auto_route`) with **Dual-Service Persistence** (`Service 1` Engine + `Service 2` Adapter Keeper) so your virtual adapter stays present cleanly even when the engine is paused.
- **Zero-Restart Live Uplink Failover (`UplinkMonitor`):** Watches Windows IP Helper events (`NotifyIpInterfaceChange`, `NotifyUnicastIpAddressChange`, `NotifyRouteChange2`) to seamlessly switch between Wi-Fi and Phone USB Tethering in real time, rejecting APIPA (`169.254.x.x`), clamping mobile RNDIS MSS to `1240` bytes (`MTU=1280`), and preserving per-NIC on-link LAN routes.
- **Unthrottled User-Space TCP Stack:** RFC 7323 Window Scaling (`WScale=7`), decoupled `WSAEventSelect` full-duplex I/O, per-session `unacked` retransmission queue with 3-dupACK fast retransmit, and 250 ms exponential-backoff RTO recovery.
- **Encrypted DNS (UDP/53 + TCP/53 -> DoH):** Intercepts both UDP and TCP port 53 traffic with HTTP/2 DoH pooling, in-flight coalescing, and instant `localhost` synthesis.
- **Per-Process Exclusion & Rich System Tray Control:** Uses `GetExtendedTcpTable` to bypass DPI for kernel-anti-cheat games and selected apps, controlled from a dark-themed Explorer-style multi-select Tray Popup (`Ctrl+A`, `Ctrl+Click`, `Shift+Click`, checkboxes) with smart Start/Stop/Restart service controls.

---

## ⚡ One-Liner Windows Installation

Run this single command in **Windows PowerShell (Administrator)** to download the latest permanent Windows x64 release, extract it cleanly, and fetch `wintun.dll` automatically:

```powershell
$d="$PWD\GreenDPI_Circumvention"; $z="$env:TEMP\greendpi_latest.zip"; Invoke-WebRequest -Uri "https://github.com/ShinraBanshouNoRyuushin/GreenDPI-Circumvention/releases/latest/download/GreenDPI_Circumvention_v4_8_1_Win64.zip" -OutFile $z; Expand-Archive -Path $z -DestinationPath $d -Force; Remove-Item $z -Force; Write-Host "Ready: $d" -ForegroundColor Green; Get-ChildItem $d
```

> **First Launch:** Run `setup_deps.ps1` once (fetches signed `wintun.dll` and `nssm.exe`), then launch `SingGreenRouter.exe` as Administrator.

---

## ✨ Key Features

| Subsystem | Implementation |
|---|---|
| **DPI Bypass Engine** | Surgical 2–3 segment SNI-midpoint TCP split + optional RFC 8446 TLS record framing + HTTP `Host` split (`src/dpi_engine.hpp`) |
| **Local Proxy Server** | Native Win64 HTTP `CONNECT` + SOCKS5 mixed proxy on `127.0.0.1:8000` with live uplink binding (`src/proxy_server.hpp`) |
| **Wintun L3 Router** | Full-duplex `WSAEventSelect`, `WScale=7`, adaptive `1240B`/`1420B` MSS, `unacked` fast-retransmit + RTO (`src/wintun_tun_router.hpp`) |
| **Encrypted DNS** | Pooled WinHTTP DoH (`1.1.1.1` / `8.8.8.8`), UDP/53 + TCP/53 interception, `localhost` synthesis (`src/dns_resolver.hpp`) |
| **Live Uplink Monitor** | Zero-restart Wi-Fi ↔ RNDIS USB Tethering failover, APIPA rejection, per-NIC LAN route pinning (`src/uplink_monitor.hpp`, `src/wintun_adapter.hpp`) |
| **Dual-Service Persistence** | `Service 1` (Engine) + `Service 2` (Adapter Keeper) coordinated via evidence file (`src/keeper_state.hpp`, `src/nssm_manager.hpp`) |
| **Process Excluder & Tray** | Live PID lookup (`GetExtendedTcpTable`) + dark GDI+ multi-select Tray Popup (`src/process_excluder.hpp`, `src/tray_popup.hpp`) |

---

## 🏗 Architecture

```text
  Windows Apps / Browsers / Proxifier
        │                         │
        ▼ (System Proxy)          ▼ (Global Wintun L3 Adapter: 10.77.0.1)
  127.0.0.1:8000            WintunTunRouter (WScale=7, Adaptive MSS 1240/1420)
  MixedProxyServer          ├── UDP/53 & TCP/53 ──► EncryptedDnsResolver (DoH)
        │                   ├── Excluded PIDs   ──► Direct Physical Bypass
        └─────────┬─────────┘
                  ▼
        DpiEngine (Surgical 2–3 Segment SNI-Midpoint Split)
                  │
                  ▼
        UplinkMonitor (Live Wi-Fi ↔ USB Tethering, Per-NIC LAN Pinning)
```

---

## 🧪 Live Windows VM LBBDSA Verification

Every commit and release is built and verified natively on **GitHub Actions `windows-latest` (Administrator)** via `tests/win_lbbdsa_harness.py`:

1. **Native Win64 Compilation & PE Audit:** Zero non-system DLL dependencies.
2. **Native Unit Tests (`9/9 PASS`):** Checksums, WinDivert 80B ABI, surgical SNI split (including 2.2 KB PQ ML-KEM ClientHello), DNS wire codec, INI config, and trace logger.
3. **Live Mock-DPI End-to-End Test:** Sends a 2.2 KB ClientHello through `SingGreenRouter.exe` against a local DPI-resetting mock server, proving SNI is severed in `<= 4` segments and traffic passes cleanly.
4. **Live Windows Memory / Handle / GDI Leak Audit:** Samples `GetProcessMemoryInfo`, `GetProcessHandleCount`, and `GetGuiResources` under active load.
5. **Live Native GUI Screenshot Audit:** Captures `SingGreenRouter.exe` via Win32 `PrintWindow` (`PW_RENDERFULLCONTENT`) and enforces strict `taskkill /F /T` process-tree teardown.

---

## 🔧 Build From Source

```bash
# Native Windows (MSYS2 / MinGW-w64) or Linux Cross-Compile
windres src/app.rc -O coff -o build/app.res
g++ -std=c++20 -O2 -Wall -Wno-cast-function-type -DUNICODE -D_UNICODE -DWIN32_LEAN_AND_MEAN   -municode -static -static-libgcc -static-libstdc++ -mwindows   src/main_gui.cpp build/app.res -o SingGreenRouter.exe   -lws2_32 -liphlpapi -lwinhttp -lwininet -lgdi32 -lgdiplus -lcomctl32 -lshell32 -ladvapi32 -lole32 -luuid -lshlwapi -lpsapi -ldnsapi
```
