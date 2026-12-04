# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `v4.8.x` | Yes |
| `< v4.8.0` | No — please upgrade to the latest Permanent GitHub Release |

## Reporting a Vulnerability

Please open a private security advisory on GitHub or report via Issues without posting personal tokens, private IPs, or session logs.

## Privacy & Runtime Hygiene

- All DNS queries are resolved over encrypted DoH (`1.1.1.1` / `8.8.8.8`) when Strict Encrypted DNS is enabled; zero telemetry or analytics are transmitted anywhere.
- Ephemeral System Proxy settings are snapshotted before activation and automatically restored on stop, close, or crash.
