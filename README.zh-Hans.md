# CertGuard (证书守卫)

[English](README.md) | [简体中文](README.zh-Hans.md)

本地全隧道 iOS / macOS TLS 安全防护，基于 `NEPacketTunnelProvider` 与纯 Swift 实现的 TLS 1.2 / TLS 1.3（`CryptoKit`）证书链检测引擎。

## 主要能力
- 通过本地隧道接管设备全部 IPv4/IPv6 流量，使用用户态 TCP/UDP 透明代理转发（抑制 QUIC，使 HTTPS 回退到可检测的 TCP）。
- 检测 **CVE-2026-114015** 畸形叶子证书绕过攻击（BoringSSL 与 Apple `SecCertificateCreateWithData` 的解析差异）。
- 检测双叶子 / 证书链移位攻击（`cert[1]` 为匹配 SNI 的非 CA 叶子证书）以及不可信 CA 的中间人劫持。
- 立即阻断受感染连接（可选自动熔断），通过 App Group（`group.fun.suse.certguard`）记录取证日志，并发送本地告警通知（简体中文 / 英文）。
- 支持一键主动巡检当前 Wi-Fi / 蜂窝网络，排查透明中间人代理。
