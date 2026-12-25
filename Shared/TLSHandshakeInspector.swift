import Foundation
import CryptoKit
import Security
import Darwin

/// Result of raw TLS certificate extraction (completely bypassing libboringssl).
struct RawTLSProbeResult {
    let host: String
    let port: UInt16
    let remoteIP: String
    let tlsVersion: String
    let rawCertificates: [Data]
    let error: String?
}

/// Evaluation verdict from analyzing a raw certificate chain against CVE-2026-114015 and MitM signatures.
struct ChainAnalysisResult {
    let isSafe: Bool
    let isInconclusive: Bool
    let threatKind: ThreatKind?
    let severity: ThreatSeverity
    let summary: String
    let detail: String
    let certificates: [CertificateSummary]
}

/// Pure-Swift TLS 1.2 + TLS 1.3 (RFC 8446 via CryptoKit) raw certificate inspector.
/// Bypasses Apple's libboringssl bridge so malformed leaf certificates (CVE-2026-114015)
/// are never silently dropped before inspection.
enum TLSHandshakeInspector {

    // MARK: - Passive ClientHello SNI Parser

    static func extractSNI(fromClientHello data: Data) -> String? {
        let bytes = Array(data)
        // TLS record header: 0x16 (Handshake), version (2), length (2)
        guard bytes.count >= 43, bytes[0] == 0x16 else { return nil }
        // Handshake header: 0x01 (ClientHello), length (3), version (2), random (32)
        guard bytes[5] == 0x01 else { return nil }
        var idx = 5 + 1 + 3 + 2 + 32

        // Session ID
        guard idx < bytes.count else { return nil }
        let sessionIDLen = Int(bytes[idx])
        idx += 1 + sessionIDLen

        // Cipher suites
        guard idx + 2 <= bytes.count else { return nil }
        let cipherSuitesLen = (Int(bytes[idx]) << 8) | Int(bytes[idx + 1])
        idx += 2 + cipherSuitesLen

        // Compression methods
        guard idx < bytes.count else { return nil }
        let compLen = Int(bytes[idx])
        idx += 1 + compLen

        // Extensions length
        guard idx + 2 <= bytes.count else { return nil }
        let extTotalLen = (Int(bytes[idx]) << 8) | Int(bytes[idx + 1])
        idx += 2
        let extEnd = min(bytes.count, idx + extTotalLen)

        while idx + 4 <= extEnd {
            let extType = (Int(bytes[idx]) << 8) | Int(bytes[idx + 1])
            let extLen = (Int(bytes[idx + 2]) << 8) | Int(bytes[idx + 3])
            idx += 4
            guard idx + extLen <= extEnd else { break }

            if extType == 0x0000 { // server_name
                if extLen >= 5 {
                    let nameType = bytes[idx + 2]
                    let nameLen = (Int(bytes[idx + 3]) << 8) | Int(bytes[idx + 4])
                    if nameType == 0x00, idx + 5 + nameLen <= extEnd {
                        return String(bytes: bytes[(idx + 5)..<(idx + 5 + nameLen)], encoding: .ascii)
                    }
                }
            }
            idx += extLen
        }
        return nil
    }

    // MARK: - ClientHello Version Detection

    /// Returns true when the TLS ClientHello advertises TLS 1.3 (0x0304) in supported_versions.
    static func clientOffersTLS13(fromClientHello data: Data) -> Bool {
        let bytes = Array(data)
        guard bytes.count >= 43, bytes[0] == 0x16, bytes[5] == 0x01 else { return false }
        var idx = 5 + 1 + 3 + 2 + 32

        guard idx < bytes.count else { return false }
        let sessionIDLen = Int(bytes[idx])
        idx += 1 + sessionIDLen

        guard idx + 2 <= bytes.count else { return false }
        let cipherSuitesLen = (Int(bytes[idx]) << 8) | Int(bytes[idx + 1])
        idx += 2 + cipherSuitesLen

        guard idx < bytes.count else { return false }
        let compLen = Int(bytes[idx])
        idx += 1 + compLen

        guard idx + 2 <= bytes.count else { return false }
        let extTotalLen = (Int(bytes[idx]) << 8) | Int(bytes[idx + 1])
        idx += 2
        let extEnd = min(bytes.count, idx + extTotalLen)

        while idx + 4 <= extEnd {
            let extType = (Int(bytes[idx]) << 8) | Int(bytes[idx + 1])
            let extLen = (Int(bytes[idx + 2]) << 8) | Int(bytes[idx + 3])
            idx += 4
            guard idx + extLen <= extEnd else { break }
            if extType == 0x002B, extLen >= 1 {
                let listLen = Int(bytes[idx])
                var p = idx + 1
                let end = min(idx + extLen, p + listLen)
                while p + 2 <= end {
                    let version = (Int(bytes[p]) << 8) | Int(bytes[p + 1])
                    if version == 0x0304 { return true }
                    p += 2
                }
            }
            idx += extLen
        }
        return false
    }

    // MARK: - Active Raw Probe (TLS 1.3 + TLS 1.2)

    static func probeRawCertificates(host: String, port: UInt16 = 443, timeoutSeconds: Int = 5, connectHost: String? = nil) -> RawTLSProbeResult {
        let perAttemptTimeout = timeoutSeconds >= 4 ? min(timeoutSeconds, 3) : max(1, timeoutSeconds)
        let first = probeOnce(host: host, port: port, timeoutSeconds: perAttemptTimeout, connectHost: connectHost, forceTLS12: false)
        if !first.rawCertificates.isEmpty || first.error == nil {
            return first
        }
        // Fallback: some servers/middleboxes stall or abort our TLS 1.3 handshake; retry with a
        // plaintext TLS 1.2 Certificate message so inspection still completes without false blocks.
        let fallback = probeOnce(host: host, port: port, timeoutSeconds: perAttemptTimeout, connectHost: connectHost, forceTLS12: true)
        if !fallback.rawCertificates.isEmpty {
            return fallback
        }
        return first
    }

    private static func probeOnce(host: String, port: UInt16, timeoutSeconds: Int, connectHost: String?, forceTLS12: Bool) -> RawTLSProbeResult {
        let totalSeconds = max(1, timeoutSeconds)
        let deadline = Date().addingTimeInterval(TimeInterval(totalSeconds))
        let connectTarget = connectHost ?? host
        let fd = SocketSupport.connect(host: connectTarget, port: port, timeoutSeconds: TimeInterval(totalSeconds))
        guard fd >= 0 else {
            return RawTLSProbeResult(
                host: host, port: port, remoteIP: connectTarget,
                tlsVersion: "unknown", rawCertificates: [],
                error: CertGuardLocalization.string("probe.error.connect", comment: "")
            )
        }
        defer { Darwin.close(fd) }

        var sendTimeout = timeval(tv_sec: 3, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &sendTimeout, socklen_t(MemoryLayout<timeval>.size))

        var resolvedIP = host
        var peerAddr = sockaddr_storage()
        var peerLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let peerResult = withUnsafeMutablePointer(to: &peerAddr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getpeername(fd, $0, &peerLen)
            }
        }
        if peerResult == 0 {
            var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let nameResult = withUnsafePointer(to: &peerAddr) { ptr -> Int32 in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    getnameinfo($0, peerLen, &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST)
                }
            }
            if nameResult == 0 {
                resolvedIP = String(cString: hostBuf)
            }
        }

        let clientPrivKey = Curve25519.KeyAgreement.PrivateKey()
        let clientPubBytes = clientPrivKey.publicKey.rawRepresentation
        let clientHelloHandshake = buildClientHello(host: host, x25519PublicKey: clientPubBytes, forceTLS12: forceTLS12)
        let record = wrapTLSRecord(contentType: 0x16, legacyVersion: (0x03, 0x01), payload: clientHelloHandshake)

        guard sendAll(fd: fd, data: record) else {
            return RawTLSProbeResult(
                host: host, port: port, remoteIP: resolvedIP,
                tlsVersion: "unknown", rawCertificates: [],
                error: CertGuardLocalization.string("probe.error.send_hello", comment: "")
            )
        }

        // Read ServerHello and subsequent handshake records
        var handshakeBuffer = Data()
        var negotiatedTLS13 = false
        var selectedCipher: UInt16 = 0
        var serverX25519Pub: Data?
        var serverHelloHandshake: Data?
        var decryptedHandshakeBuffer = Data()
        var hsKey: SymmetricKey?
        var hsIV: Data?
        var hsSeq: UInt64 = 0
        var isChaCha = false

        for _ in 0..<40 {
            guard let (recType, recPayload) = readTLSRecord(fd: fd, deadline: deadline) else { break }

            if recType == 0x15 { // Alert
                let desc = recPayload.count >= 2 ? recPayload[1] : 0
                return RawTLSProbeResult(
                    host: host, port: port, remoteIP: resolvedIP,
                    tlsVersion: negotiatedTLS13 ? "TLS 1.3" : "TLS 1.2",
                    rawCertificates: [],
                    error: String(format: CertGuardLocalization.string("probe.error.alert", comment: ""), Int(desc))
                )
            }

            if recType == 0x14 { // ChangeCipherSpec (middlebox compatibility)
                continue
            }

            if recType == 0x16 { // Plaintext Handshake
                handshakeBuffer.append(recPayload)
                while let (hsType, hsBody, fullMsg) = popHandshakeMessage(from: &handshakeBuffer) {
                    if hsType == 0x02 { // ServerHello
                        serverHelloHandshake = fullMsg
                        if let sh = parseServerHello(body: hsBody) {
                            selectedCipher = sh.cipherSuite
                            negotiatedTLS13 = sh.isTLS13
                            serverX25519Pub = sh.x25519KeyShare
                            if sh.isHelloRetryRequest {
                                return RawTLSProbeResult(
                                    host: host, port: port, remoteIP: resolvedIP,
                                    tlsVersion: "TLS 1.3 (HRR)", rawCertificates: [],
                                    error: CertGuardLocalization.string("probe.error.hrr", comment: "")
                                )
                            }
                            if negotiatedTLS13, let pub = serverX25519Pub, let shMsg = serverHelloHandshake {
                                if let derived = deriveTLS13ServerHandshakeKeys(
                                    clientPrivKey: clientPrivKey,
                                    serverPubKeyBytes: pub,
                                    cipherSuite: selectedCipher,
                                    transcript: clientHelloHandshake + shMsg
                                ) {
                                    hsKey = derived.key
                                    hsIV = derived.iv
                                    isChaCha = derived.isChaCha
                                }
                            }
                        }
                    } else if hsType == 0x0B { // TLS 1.2 Plaintext Certificate
                        let certs = parseTLS12CertificateList(body: hsBody)
                        return RawTLSProbeResult(
                            host: host, port: port, remoteIP: resolvedIP,
                            tlsVersion: "TLS 1.2", rawCertificates: certs, error: nil
                        )
                    }
                }
            } else if recType == 0x17, negotiatedTLS13, let key = hsKey, let iv = hsIV {
                // TLS 1.3 Encrypted Handshake Record
                guard let inner = decryptTLS13Record(
                    ciphertext: recPayload,
                    recordLength: UInt16(recPayload.count),
                    key: key,
                    baseIV: iv,
                    seq: hsSeq,
                    isChaCha: isChaCha
                ) else {
                    return RawTLSProbeResult(
                        host: host, port: port, remoteIP: resolvedIP,
                        tlsVersion: "TLS 1.3", rawCertificates: [],
                        error: CertGuardLocalization.string("probe.error.decrypt", comment: "")
                    )
                }
                hsSeq += 1
                guard inner.contentType == 0x16 else { continue }
                decryptedHandshakeBuffer.append(inner.payload)

                while let (hsType, hsBody, _) = popHandshakeMessage(from: &decryptedHandshakeBuffer) {
                    if hsType == 0x0B { // TLS 1.3 Certificate
                        let certs = parseTLS13CertificateList(body: hsBody)
                        return RawTLSProbeResult(
                            host: host, port: port, remoteIP: resolvedIP,
                            tlsVersion: "TLS 1.3", rawCertificates: certs, error: nil
                        )
                    }
                }
            }
        }

        return RawTLSProbeResult(
            host: host, port: port, remoteIP: resolvedIP,
            tlsVersion: negotiatedTLS13 ? "TLS 1.3" : "TLS 1.2",
            rawCertificates: [],
            error: CertGuardLocalization.string("probe.error.no_cert", comment: "")
        )
    }

    // MARK: - Certificate Chain Analyzer (CVE-2026-114015 & MitM Detection)

    static func analyze(probe: RawTLSProbeResult, policy: GuardPolicy) -> ChainAnalysisResult {
        func inconclusive(_ reason: String) -> ChainAnalysisResult {
            return ChainAnalysisResult(
                isSafe: false,
                isInconclusive: true,
                threatKind: nil,
                severity: .info,
                summary: String(
                    format: CertGuardLocalization.string("analysis.probe_failed.summary", comment: ""),
                    reason
                ),
                detail: String(
                    format: CertGuardLocalization.string("analysis.probe_failed.detail", comment: ""),
                    reason
                ),
                certificates: []
            )
        }

        guard !probe.rawCertificates.isEmpty else {
            return inconclusive(probe.error ?? CertGuardLocalization.string("probe.error.no_cert", comment: ""))
        }
        var summaries: [CertificateSummary] = []
        var secCerts: [SecCertificate] = []

        for (idx, der) in probe.rawCertificates.enumerated() {
            let parsed = ASN1Parser.parseX509(der: der)
            let secCert = SecCertificateCreateWithData(nil, der as CFData)
            if let secCert {
                secCerts.append(secCert)
            }
            summaries.append(CertificateSummary(
                index: idx,
                byteLength: der.count,
                sha256: ASN1Parser.sha256Hex(der),
                appleSecurityParseable: secCert != nil,
                subject: parsed.subject,
                issuer: parsed.issuer,
                isCA: parsed.isCA,
                sanDNSNames: parsed.sanDNSNames,
                parseNote: parsed.parseNote
            ))
        }

        // RULE 1 (CRITICAL): CVE-2026-114015 Malformed Leaf Parser Differential
        // Leaf cert[0] was sent in TLS handshake, yet Apple SecCertificateCreateWithData rejects it!
        if policy.detectMalformedLeaf, let leaf = summaries.first, !leaf.appleSecurityParseable {
            let shiftedMatchesHost = summaries.count >= 2 && matchesHost(host: probe.host, cert: summaries[1])
            let header = String(
                format: CertGuardLocalization.string("analysis.cve.header", comment: ""),
                probe.host,
                probe.remoteIP,
                probe.tlsVersion,
                leaf.byteLength,
                String(leaf.sha256.prefix(16))
            )
            let tail: String
            if shiftedMatchesHost {
                tail = String(
                    format: CertGuardLocalization.string("analysis.cve.confirmed", comment: ""),
                    summaries[1].subject,
                    probe.host
                )
            } else {
                tail = String(
                    format: CertGuardLocalization.string("analysis.cve.chain", comment: ""),
                    summaries.count
                )
            }
            return ChainAnalysisResult(
                isSafe: false,
                isInconclusive: false,
                threatKind: .malformedLeafCVE2026114015,
                severity: .critical,
                summary: String(
                    format: CertGuardLocalization.string("alert.cve2026114015.summary", comment: ""),
                    probe.host
                ),
                detail: header + "\n" + tail,
                certificates: summaries
            )
        }

        // RULE 1b (HIGH): Any non-leaf certificate rejected by Apple Security also breaks chain validation.
        if policy.detectMalformedLeaf,
           let badIndex = summaries.firstIndex(where: { !$0.appleSecurityParseable }) {
            let bad = summaries[badIndex]
            let detail = String(
                format: CertGuardLocalization.string("analysis.cve.intermediate_failed", comment: ""),
                badIndex,
                bad.byteLength,
                String(bad.sha256.prefix(16))
            )
            return ChainAnalysisResult(
                isSafe: false,
                isInconclusive: false,
                threatKind: .untrustedCertificate,
                severity: .high,
                summary: String(
                    format: CertGuardLocalization.string("alert.untrusted.summary", comment: ""),
                    probe.host
                ),
                detail: detail,
                certificates: summaries
            )
        }

        // RULE 2 (CRITICAL): Dual-leaf / Chain-Shift Topology Attack
        // cert[1] in a valid TLS chain MUST be a CA certificate, never a leaf matching SNI.
        if policy.detectChainShift, summaries.count >= 2 {
            let c0 = summaries[0]
            let c1 = summaries[1]
            let secondIsNotCA = (c1.isCA == false)
            let secondMatchesSNI = matchesHost(host: probe.host, cert: c1)
            let brokenLink = (!c0.issuer.isEmpty && !c1.subject.isEmpty && c0.issuer != c1.subject && secondIsNotCA)

            if secondIsNotCA && (secondMatchesSNI || brokenLink) {
                let detail = String(
                    format: CertGuardLocalization.string("analysis.chainshift.detail", comment: ""),
                    probe.host,
                    probe.tlsVersion,
                    c0.subject,
                    c0.issuer,
                    c1.subject,
                    c1.sanDNSNames.prefix(3).joined(separator: ", ")
                )
                return ChainAnalysisResult(
                    isSafe: false,
                    isInconclusive: false,
                    threatKind: .chainShiftDualLeaf,
                    severity: .critical,
                    summary: String(
                        format: CertGuardLocalization.string("alert.chain_shift.summary", comment: ""),
                        probe.host
                    ),
                    detail: detail,
                    certificates: summaries
                )
            }
        }

        // RULE 3 (HIGH): Standard Apple SecTrust verification on intact chain
        if policy.detectUntrustedCA {
            guard secCerts.count == probe.rawCertificates.count else {
                return inconclusive(CertGuardLocalization.string("probe.error.no_cert", comment: ""))
            }
            let policyRef = SecPolicyCreateSSL(true, probe.host as CFString)
            var trust: SecTrust?
            let status = SecTrustCreateWithCertificates(secCerts as CFArray, policyRef, &trust)
            guard status == errSecSuccess, let trust else {
                return inconclusive(SecCopyErrorMessageString(status, nil) as String? ?? "SecTrust (\(status))")
            }
            var cfError: CFError?
            var trusted = SecTrustEvaluateWithError(trust, &cfError)

            // Some Apple services (e.g. courier.push.apple.com / APNs) carry an Apple-private
            // host pinning requirement that ordinary third-party SecTrust evaluation cannot
            // satisfy ("certificates do not meet pinning requirements", OSStatus -67612).
            // Fall back to a chain-only SSL trust evaluation; hostname/SNI matching is still
            // verified separately via matchesHost, and rogue/untrusted CAs still fail here.
            if !trusted {
                let nsError = cfError as NSError?
                let isPinningRequirementFailure = nsError?.code == -67612
                    || ((nsError?.userInfo[NSLocalizedDescriptionKey] as? String)?.contains("pinning requirements") ?? false)
                if isPinningRequirementFailure, matchesHost(host: probe.host, cert: summaries[0]) {
                    var chainTrust: SecTrust?
                    if SecTrustCreateWithCertificates(secCerts as CFArray, SecPolicyCreateSSL(true, nil), &chainTrust) == errSecSuccess,
                       let chainTrust {
                        var chainError: CFError?
                        if SecTrustEvaluateWithError(chainTrust, &chainError) {
                            trusted = true
                            cfError = nil
                        } else {
                            cfError = chainError
                        }
                    }
                }
            }

            if !trusted {
                let errDesc = (cfError as Error?)?.localizedDescription ?? "SecTrust evaluation failed"
                let leaf = summaries[0]
                let isHostnameIssue = !matchesHost(host: probe.host, cert: leaf)
                return ChainAnalysisResult(
                    isSafe: false,
                    isInconclusive: false,
                    threatKind: isHostnameIssue ? .sniMismatch : .untrustedCertificate,
                    severity: .high,
                    summary: String(
                        format: CertGuardLocalization.string("alert.untrusted.summary", comment: ""),
                        probe.host
                    ),
                    detail: String(
                        format: CertGuardLocalization.string("analysis.untrusted.detail", comment: ""),
                        probe.host,
                        probe.remoteIP,
                        probe.tlsVersion,
                        errDesc,
                        leaf.subject,
                        leaf.issuer
                    ),
                    certificates: summaries
                )
            }
        }

        return ChainAnalysisResult(
            isSafe: true,
            isInconclusive: false,
            threatKind: .auditPassed,
            severity: .info,
            summary: String(format: CertGuardLocalization.string("alert.safe.summary", comment: ""), probe.host),
            detail: String(
                format: CertGuardLocalization.string("analysis.safe.detail", comment: ""),
                summaries.count,
                probe.tlsVersion,
                probe.host,
                probe.remoteIP,
                summaries.first?.subject ?? "unknown"
            ),
            certificates: summaries
        )
    }

    static func matchesHost(host: String, cert: CertificateSummary) -> Bool {
        let target = host.lowercased()
        for san in cert.sanDNSNames {
            if wildcardMatch(pattern: san.lowercased(), host: target) {
                return true
            }
        }
        guard cert.sanDNSNames.isEmpty else { return false }
        // Fallback check CN= inside subject
        for part in cert.subject.split(separator: ",") {
            let trimmed = part.trimmingCharacters(in: .whitespaces)
            if trimmed.uppercased().hasPrefix("CN=") {
                let cn = String(trimmed.dropFirst(3)).lowercased()
                if wildcardMatch(pattern: cn, host: target) {
                    return true
                }
            }
        }
        return false
    }

    private static func wildcardMatch(pattern: String, host: String) -> Bool {
        if pattern == host { return true }
        if pattern.hasPrefix("*.") {
            let suffix = String(pattern.dropFirst(1)) // ".example.com"
            guard host.hasSuffix(suffix) else { return false }
            let prefix = host.dropLast(suffix.count)
            return !prefix.isEmpty && !prefix.contains(".")
        }
        return false
    }

    // MARK: - TLS 1.3 Wire Builders & Parsers

    private static func buildClientHello(host: String, x25519PublicKey: Data, forceTLS12: Bool = false) -> Data {
        var body = Data()
        // legacy_version: TLS 1.2 (0x0303)
        body.append(contentsOf: [0x03, 0x03])
        // 32 bytes random
        var random = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, 32, &random)
        body.append(contentsOf: random)
        // legacy_session_id (32 random bytes for middlebox compatibility)
        var sessID = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, 32, &sessID)
        body.append(32)
        body.append(contentsOf: sessID)

        // Cipher suites: TLS 1.3 + modern TLS 1.2 AEAD + legacy TLS 1.2 RSA/CBC fallback
        let suites: [UInt16] = [
            0x1301, // TLS_AES_128_GCM_SHA256
            0x1302, // TLS_AES_256_GCM_SHA384
            0x1303, // TLS_CHACHA20_POLY1305_SHA256
            0xC02F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            0xC02B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            0xC030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            0xC02C, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            0xCCA8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
            0xCCA9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            0xC013, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA
            0xC014, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA
            0xC027, // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256
            0xC028, // TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
            0x009C, // TLS_RSA_WITH_AES_128_GCM_SHA256
            0x009D, // TLS_RSA_WITH_AES_256_GCM_SHA384
            0x002F, // TLS_RSA_WITH_AES_128_CBC_SHA
            0x0035  // TLS_RSA_WITH_AES_256_CBC_SHA
        ]
        appendUInt16(&body, UInt16(suites.count * 2))
        for s in suites { appendUInt16(&body, s) }

        // legacy_compression_methods: 1 byte [0x00]
        body.append(contentsOf: [0x01, 0x00])

        // Extensions
        var exts = Data()

        // 1. server_name (0x0000)
        if let hostBytes = host.data(using: .ascii) {
            var sniPayload = Data()
            appendUInt16(&sniPayload, UInt16(hostBytes.count + 3))
            sniPayload.append(0x00) // host_name
            appendUInt16(&sniPayload, UInt16(hostBytes.count))
            sniPayload.append(hostBytes)
            appendExtension(&exts, type: 0x0000, payload: sniPayload)
        }

        // 2. supported_groups (0x000A): x25519 (0x001D), secp256r1 (0x0017)
        appendExtension(&exts, type: 0x000A, payload: Data([0x00, 0x04, 0x00, 0x1D, 0x00, 0x17]))

        // 3. signature_algorithms (0x000D)
        let sigAlgs: [UInt16] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601]
        var sigPayload = Data()
        appendUInt16(&sigPayload, UInt16(sigAlgs.count * 2))
        for a in sigAlgs { appendUInt16(&sigPayload, a) }
        appendExtension(&exts, type: 0x000D, payload: sigPayload)

        // 4. supported_versions (0x002B): TLS 1.3 (0x0304), TLS 1.2 (0x0303) — or TLS 1.2 only
        if forceTLS12 {
            appendExtension(&exts, type: 0x002B, payload: Data([0x02, 0x03, 0x03]))
        } else {
            appendExtension(&exts, type: 0x002B, payload: Data([0x04, 0x03, 0x04, 0x03, 0x03]))
        }

        // 5. key_share (0x0033): X25519 (0x001D)
        var ksEntry = Data()
        appendUInt16(&ksEntry, 0x001D)
        appendUInt16(&ksEntry, UInt16(x25519PublicKey.count))
        ksEntry.append(x25519PublicKey)
        var ksPayload = Data()
        appendUInt16(&ksPayload, UInt16(ksEntry.count))
        ksPayload.append(ksEntry)
        appendExtension(&exts, type: 0x0033, payload: ksPayload)

        // 6. ec_point_formats (0x000B): uncompressed
        appendExtension(&exts, type: 0x000B, payload: Data([0x01, 0x00]))

        // 7. application_layer_protocol_negotiation (0x0010): h2, http/1.1
        //    Mimic a normal browser ClientHello so servers do not treat the probe as anomalous.
        let alpn: [UInt8] = [0x00, 0x0C, 0x02, 0x68, 0x32, 0x08, 0x68, 0x74, 0x74, 0x70, 0x2F, 0x31, 0x2E, 0x31]
        appendExtension(&exts, type: 0x0010, payload: Data(alpn))

        // 8. session_ticket (0x0023) empty
        appendExtension(&exts, type: 0x0023, payload: Data())

        // 9. extended_master_secret (0x0017) empty
        appendExtension(&exts, type: 0x0017, payload: Data())

        // 10. psk_key_exchange_modes (0x002D): psk_dhe_ke
        appendExtension(&exts, type: 0x002D, payload: Data([0x01, 0x01]))

        // 11. renegotiation_info (0xFF01) empty
        appendExtension(&exts, type: 0xFF01, payload: Data([0x00]))

        appendUInt16(&body, UInt16(exts.count))
        body.append(exts)

        // Wrap Handshake header: type=0x01 (ClientHello), 24-bit length
        var hs = Data([0x01])
        appendUInt24(&hs, body.count)
        hs.append(body)
        return hs
    }

    private struct ServerHelloInfo {
        let cipherSuite: UInt16
        let isTLS13: Bool
        let isHelloRetryRequest: Bool
        let x25519KeyShare: Data?
    }

    private static let hrrRandom: [UInt8] = [
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
        0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
        0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
    ]

    private static func parseServerHello(body: Data) -> ServerHelloInfo? {
        let b = Array(body)
        guard b.count >= 38 else { return nil }
        let randomSlice = Array(b[2..<34])
        let isHRR = (randomSlice == hrrRandom)

        var idx = 34
        let sessLen = Int(b[idx])
        idx += 1 + sessLen
        guard idx + 3 <= b.count else { return nil }
        let cipher = (UInt16(b[idx]) << 8) | UInt16(b[idx + 1])
        idx += 3 // cipher (2) + compression (1)

        var isTLS13 = false
        var x25519Key: Data?

        if idx + 2 <= b.count {
            let extLen = (Int(b[idx]) << 8) | Int(b[idx + 1])
            idx += 2
            let end = min(b.count, idx + extLen)
            while idx + 4 <= end {
                let extType = (UInt16(b[idx]) << 8) | UInt16(b[idx + 1])
                let eLen = (Int(b[idx + 2]) << 8) | Int(b[idx + 3])
                idx += 4
                guard idx + eLen <= end else { break }

                if extType == 0x002B, eLen == 2 {
                    let ver = (UInt16(b[idx]) << 8) | UInt16(b[idx + 1])
                    isTLS13 = (ver == 0x0304)
                } else if extType == 0x0033, eLen >= 4 {
                    let group = (UInt16(b[idx]) << 8) | UInt16(b[idx + 1])
                    let kLen = (Int(b[idx + 2]) << 8) | Int(b[idx + 3])
                    if group == 0x001D, kLen == 32, idx + 4 + kLen <= end {
                        x25519Key = Data(b[(idx + 4)..<(idx + 4 + kLen)])
                    }
                }
                idx += eLen
            }
        }

        return ServerHelloInfo(
            cipherSuite: cipher,
            isTLS13: isTLS13,
            isHelloRetryRequest: isHRR,
            x25519KeyShare: x25519Key
        )
    }

    static func parseTLS12CertificateList(body: Data) -> [Data] {
        let b = Array(body)
        guard b.count >= 3 else { return [] }
        let totalLen = (Int(b[0]) << 16) | (Int(b[1]) << 8) | Int(b[2])
        var idx = 3
        let end = min(b.count, 3 + totalLen)
        var certs: [Data] = []
        while idx + 3 <= end {
            let cLen = (Int(b[idx]) << 16) | (Int(b[idx + 1]) << 8) | Int(b[idx + 2])
            idx += 3
            guard idx + cLen <= end else { break }
            certs.append(Data(b[idx..<(idx + cLen)]))
            idx += cLen
        }
        return certs
    }

    private static func parseTLS13CertificateList(body: Data) -> [Data] {
        let b = Array(body)
        guard !b.isEmpty else { return [] }
        // certificate_request_context (1-byte length + bytes)
        let ctxLen = Int(b[0])
        var idx = 1 + ctxLen
        guard idx + 3 <= b.count else { return [] }
        let listLen = (Int(b[idx]) << 16) | (Int(b[idx + 1]) << 8) | Int(b[idx + 2])
        idx += 3
        let end = min(b.count, idx + listLen)

        var certs: [Data] = []
        while idx + 3 <= end {
            let cLen = (Int(b[idx]) << 16) | (Int(b[idx + 1]) << 8) | Int(b[idx + 2])
            idx += 3
            guard idx + cLen <= end else { break }
            certs.append(Data(b[idx..<(idx + cLen)]))
            idx += cLen
            // per-certificate extensions (2-byte length)
            guard idx + 2 <= end else { break }
            let extLen = (Int(b[idx]) << 8) | Int(b[idx + 1])
            idx += 2 + extLen
        }
        return certs
    }

    // MARK: - TLS 1.3 Key Schedule (RFC 8446 Section 7.1)

    private struct DerivedHandshakeKeys {
        let key: SymmetricKey
        let iv: Data
        let isChaCha: Bool
    }

    private static func deriveTLS13ServerHandshakeKeys(
        clientPrivKey: Curve25519.KeyAgreement.PrivateKey,
        serverPubKeyBytes: Data,
        cipherSuite: UInt16,
        transcript: Data
    ) -> DerivedHandshakeKeys? {
        guard let serverPubKey = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: serverPubKeyBytes),
              let sharedSecret = try? clientPrivKey.sharedSecretFromKeyAgreement(with: serverPubKey) else {
            return nil
        }

        let sharedBytes = sharedSecret.withUnsafeBytes { Data($0) }
        let useSHA384 = (cipherSuite == 0x1302)
        let keyLen: Int = (cipherSuite == 0x1301) ? 16 : 32
        let isChaCha = (cipherSuite == 0x1303)

        if useSHA384 {
            let zeros = Data(repeating: 0, count: 48)
            let emptyHash = Data(SHA384.hash(data: Data()))
            let transcriptHash = Data(SHA384.hash(data: transcript))

            let earlySecret = HKDF<SHA384>.extract(inputKeyMaterial: SymmetricKey(data: zeros), salt: zeros)
            let derived = hkdfExpandLabelSHA384(secret: earlySecret, label: "derived", context: emptyHash, length: 48)
            let handshakeSecret = HKDF<SHA384>.extract(inputKeyMaterial: SymmetricKey(data: sharedBytes), salt: derived)
            let serverHSTraffic = hkdfExpandLabelSHA384(secret: handshakeSecret, label: "s hs traffic", context: transcriptHash, length: 48)

            let sKey = hkdfExpandLabelSHA384(secret: serverHSTraffic, label: "key", context: Data(), length: keyLen)
            let sIV = hkdfExpandLabelSHA384(secret: serverHSTraffic, label: "iv", context: Data(), length: 12)
            return DerivedHandshakeKeys(key: SymmetricKey(data: sKey), iv: sIV, isChaCha: isChaCha)
        } else {
            let zeros = Data(repeating: 0, count: 32)
            let emptyHash = Data(SHA256.hash(data: Data()))
            let transcriptHash = Data(SHA256.hash(data: transcript))

            let earlySecret = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: zeros), salt: zeros)
            let derived = hkdfExpandLabelSHA256(secret: earlySecret, label: "derived", context: emptyHash, length: 32)
            let handshakeSecret = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: sharedBytes), salt: derived)
            let serverHSTraffic = hkdfExpandLabelSHA256(secret: handshakeSecret, label: "s hs traffic", context: transcriptHash, length: 32)

            let sKey = hkdfExpandLabelSHA256(secret: serverHSTraffic, label: "key", context: Data(), length: keyLen)
            let sIV = hkdfExpandLabelSHA256(secret: serverHSTraffic, label: "iv", context: Data(), length: 12)
            return DerivedHandshakeKeys(key: SymmetricKey(data: sKey), iv: sIV, isChaCha: isChaCha)
        }
    }

    private static func buildHKDFLabel(label: String, context: Data, length: Int) -> Data {
        let fullLabel = Data(("tls13 " + label).utf8)
        var info = Data()
        appendUInt16(&info, UInt16(length))
        info.append(UInt8(fullLabel.count))
        info.append(fullLabel)
        info.append(UInt8(context.count))
        info.append(context)
        return info
    }

    private static func hkdfExpandLabelSHA256(secret: HashedAuthenticationCode<SHA256>, label: String, context: Data, length: Int) -> Data {
        let info = buildHKDFLabel(label: label, context: context, length: length)
        let key = HKDF<SHA256>.expand(pseudoRandomKey: secret, info: info, outputByteCount: length)
        return key.withUnsafeBytes { Data($0) }
    }

    private static func hkdfExpandLabelSHA256(secret: Data, label: String, context: Data, length: Int) -> Data {
        let info = buildHKDFLabel(label: label, context: context, length: length)
        let prk = SymmetricKey(data: secret)
        let key = HKDF<SHA256>.expand(pseudoRandomKey: prk, info: info, outputByteCount: length)
        return key.withUnsafeBytes { Data($0) }
    }

    private static func hkdfExpandLabelSHA384(secret: HashedAuthenticationCode<SHA384>, label: String, context: Data, length: Int) -> Data {
        let info = buildHKDFLabel(label: label, context: context, length: length)
        let key = HKDF<SHA384>.expand(pseudoRandomKey: secret, info: info, outputByteCount: length)
        return key.withUnsafeBytes { Data($0) }
    }

    private static func hkdfExpandLabelSHA384(secret: Data, label: String, context: Data, length: Int) -> Data {
        let info = buildHKDFLabel(label: label, context: context, length: length)
        let prk = SymmetricKey(data: secret)
        let key = HKDF<SHA384>.expand(pseudoRandomKey: prk, info: info, outputByteCount: length)
        return key.withUnsafeBytes { Data($0) }
    }

    private static func decryptTLS13Record(
        ciphertext: Data,
        recordLength: UInt16,
        key: SymmetricKey,
        baseIV: Data,
        seq: UInt64,
        isChaCha: Bool
    ) -> (contentType: UInt8, payload: Data)? {
        guard ciphertext.count >= 17, baseIV.count == 12 else { return nil }

        // Per-record nonce = baseIV XOR padded 64-bit seq
        var nonceBytes = Array(baseIV)
        var seqBE = seq.bigEndian
        withUnsafeBytes(of: &seqBE) { ptr in
            for i in 0..<8 {
                nonceBytes[4 + i] ^= ptr[i]
            }
        }

        // Additional data = TLSCiphertext header: [0x17, 0x03, 0x03, lenHi, lenLo]
        let aad = Data([0x17, 0x03, 0x03, UInt8(recordLength >> 8), UInt8(recordLength & 0xFF)])
        let ct = ciphertext.prefix(ciphertext.count - 16)
        let tag = ciphertext.suffix(16)

        let plaintext: Data
        if isChaCha {
            guard let nonce = try? ChaChaPoly.Nonce(data: nonceBytes),
                  let box = try? ChaChaPoly.SealedBox(nonce: nonce, ciphertext: ct, tag: tag),
                  let opened = try? ChaChaPoly.open(box, using: key, authenticating: aad) else {
                return nil
            }
            plaintext = opened
        } else {
            guard let nonce = try? AES.GCM.Nonce(data: nonceBytes),
                  let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag),
                  let opened = try? AES.GCM.open(box, using: key, authenticating: aad) else {
                return nil
            }
            plaintext = opened
        }

        // Strip trailing zero padding to find inner content type
        var end = plaintext.count
        while end > 0 && plaintext[end - 1] == 0 {
            end -= 1
        }
        guard end > 0 else { return nil }
        let innerType = plaintext[end - 1]
        return (innerType, Data(plaintext.prefix(end - 1)))
    }

    // MARK: - Record & Socket Helpers

    private static func wrapTLSRecord(contentType: UInt8, legacyVersion: (UInt8, UInt8), payload: Data) -> Data {
        var out = Data([contentType, legacyVersion.0, legacyVersion.1])
        appendUInt16(&out, UInt16(payload.count))
        out.append(payload)
        return out
    }

    private static func popHandshakeMessage(from buffer: inout Data) -> (type: UInt8, body: Data, full: Data)? {
        guard buffer.count >= 4 else { return nil }
        let start = buffer.startIndex
        let hsType = buffer[start]
        let hsLen = (Int(buffer[start + 1]) << 16) | (Int(buffer[start + 2]) << 8) | Int(buffer[start + 3])
        guard buffer.count >= 4 + hsLen else { return nil }
        let full = Data(buffer[start..<(start + 4 + hsLen)])
        let body = Data(buffer[(start + 4)..<(start + 4 + hsLen)])
        buffer.removeFirst(4 + hsLen)
        return (hsType, body, full)
    }

    private static func appendUInt16(_ data: inout Data, _ value: UInt16) {
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }

    private static func appendUInt24(_ data: inout Data, _ value: Int) {
        data.append(UInt8((value >> 16) & 0xFF))
        data.append(UInt8((value >> 8) & 0xFF))
        data.append(UInt8(value & 0xFF))
    }

    private static func appendExtension(_ data: inout Data, type: UInt16, payload: Data) {
        appendUInt16(&data, type)
        appendUInt16(&data, UInt16(payload.count))
        data.append(payload)
    }

    private static func sendAll(fd: Int32, data: Data) -> Bool {
        return data.withUnsafeBytes { rawBuf -> Bool in
            guard let base = rawBuf.baseAddress else { return false }
            var sent = 0
            while sent < data.count {
                let n = Darwin.send(fd, base.advanced(by: sent), data.count - sent, 0)
                if n <= 0 { return false }
                sent += n
            }
            return true
        }
    }

    private static func recvExact(fd: Int32, count: Int, deadline: Date) -> Data? {
        var buffer = [UInt8](repeating: 0, count: count)
        var received = 0
        while received < count {
            guard SocketSupport.waitReadable(fd: fd, deadline: deadline) else { return nil }
            let n = buffer.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.recv(fd, base.advanced(by: received), count - received, 0)
            }
            if n <= 0 {
                if n < 0, errno == EINTR { continue }
                return nil
            }
            received += n
        }
        return Data(buffer)
    }

    private static func readTLSRecord(fd: Int32, deadline: Date) -> (UInt8, Data)? {
        guard let header = recvExact(fd: fd, count: 5, deadline: deadline) else { return nil }
        let recType = header[0]
        let length = (Int(header[3]) << 8) | Int(header[4])
        guard length >= 0, length <= 18432 else { return nil }
        guard let payload = recvExact(fd: fd, count: length, deadline: deadline) else { return nil }
        return (recType, payload)
    }
}

/// Active network auditor: probes well-known HTTPS endpoints bypassing libboringssl
/// to detect active CVE-2026-114015 or MitM proxies on the current Wi-Fi/cellular network.
struct NetworkAuditTargetResult: Identifiable, Hashable {
    let id = UUID()
    let host: String
    let remoteIP: String
    let tlsVersion: String
    let analysis: ChainAnalysisResult
    let durationMs: Int

    static func == (lhs: NetworkAuditTargetResult, rhs: NetworkAuditTargetResult) -> Bool {
        lhs.id == rhs.id
    }
    func hash(into hasher: inout Hasher) {
        hasher.combine(id)
    }
}

/// Codable snapshot of an audit result exchanged between the app and the tunnel extension.
struct AuditResultPayload: Codable {
    let host: String
    let remoteIP: String
    let tlsVersion: String
    let durationMs: Int
    let isSafe: Bool
    let isInconclusive: Bool
    let threatKind: ThreatKind?
    let severity: ThreatSeverity
    let summary: String
    let detail: String
    let certificates: [CertificateSummary]
}

enum NetworkAuditEngine {
    static let defaultTargets: [String] = [
        "www.apple.com",
        "www.icloud.com",
        "cloudflare.com",
        "github.com"
    ]

    static func runAudit(targets: [String] = defaultTargets, policy: GuardPolicy, recordEvents: Bool = true) async -> [NetworkAuditTargetResult] {
        let completed = await withTaskGroup(of: NetworkAuditTargetResult.self) { group in
            for host in targets {
                group.addTask {
                    let start = DispatchTime.now().uptimeNanoseconds
                    let probe = TLSHandshakeInspector.probeRawCertificates(host: host, port: 443, timeoutSeconds: 5)
                    let analysis = TLSHandshakeInspector.analyze(probe: probe, policy: policy)
                    let ms = Int((DispatchTime.now().uptimeNanoseconds - start) / 1_000_000)

                    return NetworkAuditTargetResult(
                        host: host,
                        remoteIP: probe.remoteIP,
                        tlsVersion: probe.tlsVersion,
                        analysis: analysis,
                        durationMs: ms
                    )
                }
            }
            var results: [NetworkAuditTargetResult] = []
            for await item in group {
                results.append(item)
            }
            return results.sorted { $0.host < $1.host }
        }
        if recordEvents { Self.recordEvents(for: completed) }
        return completed
    }

    static func recordEvents(for results: [NetworkAuditTargetResult]) {
        for result in results {
            let analysis = result.analysis
            if !analysis.isSafe, let kind = analysis.threatKind {
                let event = SecurityEvent(
                    id: UUID(),
                    timestamp: Date(),
                    host: result.host,
                    port: 443,
                    remoteIP: result.remoteIP,
                    tlsVersion: result.tlsVersion,
                    threatKind: kind,
                    severity: analysis.severity,
                    action: .alertedOnly,
                    summary: analysis.summary,
                    detail: analysis.detail,
                    certificates: analysis.certificates
                )
                CertGuardStore.shared.appendEvent(event)
            }
        }
    }
}
