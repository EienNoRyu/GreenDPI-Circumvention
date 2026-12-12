<div align="center">
  <img src="docs/assets/hero-banner.webp" alt="GreenDPI Circumvention" width="100%" />
  <br /><br />
  <a href="https://github.com/ShinraBanshouNoRyuushin/GreenDPI-Circumvention/releases/latest"><img src="https://img.shields.io/github/v/release/ShinraBanshouNoRyuushin/GreenDPI-Circumvention?style=flat-square&color=10B981" alt="Release" /></a>
  <img src="https://img.shields.io/badge/C%2B%2B-20-00599C?style=flat-square" alt="C++20" />
  <img src="https://img.shields.io/badge/TUN-Wintun_Win64-10B981?style=flat-square" alt="Wintun" />
  <a href="LICENSE"><img src="https://img.shields.io/github/license/ShinraBanshouNoRyuushin/GreenDPI-Circumvention?style=flat-square" alt="License" /></a>
  <br /><br />
  <p><b>System-wide DPI circumvention through a persistent Wintun adapter—never touches Windows System Proxy.</b></p>
  <p><a href="https://github.com/ShinraBanshouNoRyuushin/GreenDPI-Circumvention/releases/latest">Download Latest</a> · <a href="https://shinrabanshounoryuushin.github.io/projects/GreenDPI-Circumvention/">Project Page</a> · <a href="https://github.com/ShinraBanshouNoRyuushin/GreenDPI-Circumvention/tree/old-versions">Archive</a></p>
</div>

<div align="center">
  <img src="docs/assets/demo.gif" alt="GreenDPI Live GUI Walkthrough" width="84%" />
</div>

## Why this exists

Proxy-based DPI tools break apps that ignore Windows System Proxy (games, CLI tools, Electron updaters). GreenDPI runs a persistent `wintun.dll` virtual interface (`10.77.0.1:10808`) with surgical 3-segment Post-Quantum TLS 1.3 SNI splitting and a TCP/53 DoH interceptor so traffic is cleaned transparently at the adapter layer.

## Quick Install

```powershell
$r = Invoke-RestMethod "https://api.github.com/repos/ShinraBanshouNoRyuushin/GreenDPI-Circumvention/releases/latest"
$a = $r.assets | Where-Object { $_.name -like "*Win64.zip" } | Select-Object -First 1
Invoke-WebRequest $a.browser_download_url -OutFile "$env:TEMP\greendpi.zip"
Expand-Archive "$env:TEMP\greendpi.zip" "$env:LOCALAPPDATA\GreenDPI" -Force
```

## Specs & Network Architecture

| Layer | Implementation |
| --- | --- |
| Virtual NIC | Persistent `wintun.dll` (`10.77.0.1:10808`) + ephemeral WinDivert fallback |
| TLS evasion | 3-segment Post-Quantum TLS 1.3 SNI-midpoint split |
| Mobile / tether safety | Adaptive `1240 B` / `1420 B` MSS for RNDIS & 464XLAT |
| DNS privacy | Built-in TCP/53 DoH interceptor + APIPA startup guard |
| LAN routing | Per-NIC metric-1 pinning without touching System Proxy |

## Screenshots

| GreenTunnel Engine | Wintun Adapter Profile |
| :---: | :---: |
| ![Engine](docs/assets/screenshots/01_greentunnel_engine.png) | ![Adapter](docs/assets/screenshots/02_wintun_adapter.png) |
| **Service & Dependencies** | **Live Console** |
| ![Services](docs/assets/screenshots/03_service_deps.png) | ![Console](docs/assets/screenshots/04_live_console.png) |

<details>
<summary><b>Build from Source & Version History</b></summary>

```powershell
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

- [CHANGELOG.md](CHANGELOG.md) · [Old Versions](https://github.com/ShinraBanshouNoRyuushin/GreenDPI-Circumvention/tree/old-versions) · Licensed under [MIT](LICENSE).
</details>
