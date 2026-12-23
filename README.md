# CertGuard (证书守卫)

[English](README.md) | [简体中文](README.zh-Hans.md)

On-device full-tunnel iOS/macOS TLS security shield powered by `NEPacketTunnelProvider` and a pure-Swift TLS 1.2 / TLS 1.3 (`CryptoKit`) certificate chain inspector.

## Capabilities
- Captures all device IPv4/IPv6 traffic through a local tunnel with a userspace TCP/UDP transparent proxy (QUIC is suppressed so HTTPS falls back to inspectable TCP).
- Detects **CVE-2026-114015** malformed leaf certificate bypasses (parser differential between BoringSSL and Apple `SecCertificateCreateWithData`).
- Detects dual-leaf / certificate chain shift attacks (`cert[1]` non-CA leaf matching SNI) and untrusted rogue CA MitM interception.
- Immediately blocks compromised connections (with optional automatic Kill Switch), logs forensic details via App Group (`group.fun.suse.certguard`), and alerts the user via local notifications (English / Simplified Chinese).
- Includes one-tap active network auditing to test the current Wi-Fi/cellular network for transparent MitM proxies.
