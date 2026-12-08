# SingGreenRouter C++ v3.2.1 (Zero-System-Proxy Native Edition)

Native C++20 Windows 11 GUI & headless service engine combining:
- **Global Ephemeral Kernel DPI Bypass** via [WinDivert 2.2](https://reqrypt.org/windivert.html) with native RFC 1071/793/768 IPv4/TCP/UDP checksums and GreenTunnel-matched 40-byte + SNI-midpoint TCP splitting.
- **Transparent UDP/53 -> DoH Interceptor** (RFC 8484 via `1.1.1.1`, `8.8.8.8`, `9.9.9.9`) with zero Windows DNS or System Proxy edits.
- **Dedicated Proxifier Virtual Adapter** via [Wintun](https://www.wintun.net/) (`10.77.0.1:10808` Mixed SOCKS5/HTTP CONNECT proxy) with [GreenTunnel](https://github.com/sadeghhayeri/greentunnel) DPI splitting.
- **Optional Windows Service** via [NSSM](https://nssm.cc/).

## Quick Start
1. Copy `wintun.dll`, `WinDivert.dll`, `WinDivert64.sys`, and `nssm.exe` into `.\bin\` (or run `setup_deps.ps1` / click **Fetch Binaries** in Settings).
2. Run `SingGreenRouter.exe` as Administrator and click **Start Engine**.
3. Click **Test nyaa.si** to verify both Direct Global WinDivert+DoH and the Proxifier proxy endpoint.
