# Changelog

All notable changes to **GreenDPI Circumvention (GreenTunnel Studio C++)** are documented here.

## [v4.8.1] — 2026-12-04

### Added
- **GitHub Cloud CI/CD & Live Windows VM LBBDSA Pipeline:** Native `windows-latest` compilation, native unit tests, live Mock-DPI + Wintun + Win32 memory/handle/GDI leak profiling, `PrintWindow` UI screenshot verification, and Permanent GitHub Releases.
- **Surgical 2–3 Segment SNI-Midpoint Split (`src/dpi_engine.hpp`):** Splits 2 KB post-quantum ML-KEM TLS 1.3 ClientHellos into 3 surgical segments (cutting directly through the SNI midpoint) instead of 45–58 tiny 40-byte packets, eliminating mobile carrier NAT pacing stalls.
- **Adaptive Mobile/RNDIS MSS (`src/wintun_tun_router.hpp`, `src/uplink_monitor.hpp`):** Detects RNDIS/USB Tethering and clamps advertised/transmit MSS to `1240` bytes (`MTU=1280` 464XLAT-safe) on mobile tethering and `1420` bytes on Wi-Fi/Ethernet.
- **User-Space TCP Retransmission Queue & Fast-Retransmit (`src/wintun_tun_router.hpp`):** Added per-session `unacked` segment deque with 3-dupACK fast retransmit and 250 ms exponential-backoff RTO recovery.
- **TCP/53 DoH Interceptor (`src/wintun_tun_router.hpp`):** Intercepts Windows TCP port 53 fallback against `10.77.0.2:53` and resolves over DoH with 2-byte RFC 1035 framing.

### Fixed
- **APIPA (`169.254.x.x`) Rejection & Startup Race (`src/uplink_monitor.hpp`):** Strictly rejects `169.254.x.x`, `127.x.x.x`, and `0.0.0.0` across all fallback probes and retries up to `5x` on startup to prevent `ifIndex=0` / `wsa=10051`/`10065` bursts.
- **Per-NIC On-Link LAN Route Preservation (`src/wintun_adapter.hpp`):** Pins every UP physical NIC's on-link subnet on its own interface at metric `1`, preventing USB Tethering failover from hijacking local Wi-Fi LAN devices.

## [v4.8.0] — 2026-11-28

- Real-time `UplinkMonitor` (`NotifyIpInterfaceChange` / `NotifyUnicastIpAddressChange` / `NotifyRouteChange2`) for zero-restart Wi-Fi <-> USB Tethering failover.
- Full RFC 7323 TCP Window Scaling (`WScale=7`), decoupled `WSAEventSelect` TX/RX, native IP Helper routing (`< 0.05s` startup), and `localhost` DNS short-circuit.

## [v4.7.0] — 2026-11-24

- Dual Windows Service persistence (`Service 1` Engine + `Service 2` Adapter Keeper with evidence file coordination).
- Process Excluder (`GetExtendedTcpTable`) + rich dark-theme System Tray Popup with Explorer-style multi-select (`Ctrl+A`, `Ctrl+Click`, `Shift+Click`, checkboxes) and smart service controls.
