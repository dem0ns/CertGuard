// Run from the repo root on macOS:
// swiftc Shared/{ASN1Parser,CertGuardConstants,CertGuardLocalization,SecurityEvent,SocketSupport,TLSHandshakeInspector}.swift Tests/NetworkRegression.swift -o /tmp/certguard-regression && /tmp/certguard-regression
import Foundation

@main
enum NetworkRegression {
    static func main() throws {
        var policy = GuardPolicy()
        policy.killSwitchEngaged = true
        policy.reconcileHalt(on: "")
        precondition(policy.killSwitchEngaged && policy.haltNetworkSignature.isEmpty)
        policy.reconcileHalt(on: "a")
        let saved = try JSONEncoder().encode(policy)
        policy = try JSONDecoder().decode(GuardPolicy.self, from: saved)
        for network in ["", "a", "", "a"] {
            policy.reconcileHalt(on: network)
            precondition(policy.killSwitchEngaged && policy.haltNetworkSignature == "a")
        }
        policy.reconcileHalt(on: "b")
        precondition(!policy.killSwitchEngaged && policy.haltNetworkSignature.isEmpty)

        let cert = CertificateSummary(index: 0, byteLength: 0, sha256: "",
            appleSecurityParseable: true, subject: "CN=wrong.example", issuer: "",
            isCA: false, sanDNSNames: ["*.allowed.example"], parseNote: nil)
        precondition(!TLSHandshakeInspector.matchesHost(host: "wrong.example", cert: cert))
        precondition(TLSHandshakeInspector.matchesHost(host: "one.allowed.example", cert: cert))
        precondition(!TLSHandshakeInspector.matchesHost(host: "one.two.allowed.example", cert: cert))

        let invalid = RawTLSProbeResult(host: "test.invalid", port: 443, remoteIP: "192.0.2.1",
            tlsVersion: "TLS 1.2", rawCertificates: [Data([0])], error: nil)
        let detected = TLSHandshakeInspector.analyze(probe: invalid, policy: policy)
        precondition(detected.threatKind == .malformedLeafCVE2026114015)
        policy.detectMalformedLeaf = false
        let incomplete = TLSHandshakeInspector.analyze(probe: invalid, policy: policy)
        precondition(!incomplete.isSafe && incomplete.isInconclusive)
        print("Network and certificate regression checks passed")
    }
}
