import Foundation
import CryptoKit

/// Lightweight standalone DER/ASN.1 parser for X.509 certificates.
/// Runs completely independently of Apple's Security.framework / libboringssl,
/// allowing inspection of malformed leaf certificates (CVE-2026-114015) that
/// SecCertificateCreateWithBytes rejects.
enum ASN1Parser {
    struct Node {
        let tag: UInt8
        let valueRange: Range<Int>
        let totalRange: Range<Int>
        let children: [Node]

        var isConstructed: Bool { (tag & 0x20) != 0 }
    }

    struct ParsedX509Info {
        let subject: String
        let issuer: String
        let isCA: Bool?
        let sanDNSNames: [String]
        let parseNote: String?
    }

    static func parseNode(in data: Data, at offset: Int, limit: Int? = nil, depth: Int = 0) -> Node? {
        guard depth < 16 else { return nil }
        let endLimit = limit ?? data.count
        guard offset < endLimit else { return nil }

        let tag = data[offset]
        var idx = offset + 1
        guard idx < endLimit else { return nil }

        let firstLen = data[idx]
        idx += 1

        let length: Int
        if firstLen < 0x80 {
            length = Int(firstLen)
        } else {
            let count = Int(firstLen & 0x7F)
            if count == 0 || count > 4 || idx + count > endLimit {
                return nil
            }
            var acc = 0
            for _ in 0..<count {
                acc = (acc << 8) | Int(data[idx])
                idx += 1
            }
            length = acc
        }

        let valueStart = idx
        let valueEnd = valueStart + length
        guard valueEnd <= endLimit else { return nil }

        var children: [Node] = []
        if (tag & 0x20) != 0 {
            var childOffset = valueStart
            while childOffset < valueEnd {
                guard let child = parseNode(in: data, at: childOffset, limit: valueEnd, depth: depth + 1) else {
                    break
                }
                children.append(child)
                childOffset = child.totalRange.upperBound
            }
        }

        return Node(
            tag: tag,
            valueRange: valueStart..<valueEnd,
            totalRange: offset..<valueEnd,
            children: children
        )
    }

    static func parseX509(der: Data) -> ParsedX509Info {
        guard let root = parseNode(in: der, at: 0), root.tag == 0x30, !root.children.isEmpty else {
            return ParsedX509Info(
                subject: "Unparseable DER",
                issuer: "Unparseable DER",
                isCA: nil,
                sanDNSNames: [],
                parseNote: "Invalid top-level ASN.1 SEQUENCE"
            )
        }

        let tbs = root.children[0]
        guard tbs.tag == 0x30, tbs.children.count >= 6 else {
            return ParsedX509Info(
                subject: "Malformed TBSCertificate",
                issuer: "Malformed TBSCertificate",
                isCA: nil,
                sanDNSNames: [],
                parseNote: "TBSCertificate structure truncated"
            )
        }

        // TBSCertificate fields:
        // [0] version (optional, context tag 0xA0)
        // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, ... [3] extensions (0xA3)
        var cursor = 0
        if tbs.children[0].tag == 0xA0 {
            cursor = 1
        }
        guard tbs.children.count > cursor + 4 else {
            return ParsedX509Info(
                subject: "Incomplete X.509",
                issuer: "Incomplete X.509",
                isCA: nil,
                sanDNSNames: [],
                parseNote: "Missing issuer/subject fields"
            )
        }

        let issuerNode = tbs.children[cursor + 2]
        let subjectNode = tbs.children[cursor + 4]

        let issuer = extractDistinguishedName(node: issuerNode, in: der)
        let subject = extractDistinguishedName(node: subjectNode, in: der)

        var isCA: Bool? = nil
        var sanDNS: [String] = []
        var note: String? = nil

        // Locate [3] EXPLICIT Extensions (tag 0xA3)
        if let extWrapper = tbs.children.first(where: { $0.tag == 0xA3 }),
           let extSeq = extWrapper.children.first, extSeq.tag == 0x30 {
            for ext in extSeq.children where ext.tag == 0x30 && ext.children.count >= 2 {
                let oidNode = ext.children[0]
                guard oidNode.tag == 0x06 else { continue }
                let oid = decodeOID(data: der[oidNode.valueRange])

                // extnValue is the last OCTET STRING (0x04) child
                guard let octetNode = ext.children.last(where: { $0.tag == 0x04 }) else { continue }
                let extBytes = Data(der[octetNode.valueRange])

                if oid == "2.5.29.19" {
                    // BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, ... }
                    if let bcSeq = parseNode(in: extBytes, at: 0), bcSeq.tag == 0x30 {
                        if let boolNode = bcSeq.children.first(where: { $0.tag == 0x01 }),
                           boolNode.valueRange.count == 1 {
                            isCA = extBytes[boolNode.valueRange.lowerBound] != 0x00
                        } else {
                            isCA = false
                        }
                    }
                } else if oid == "2.5.29.17" {
                    // SubjectAltName ::= GeneralNames (SEQUENCE OF GeneralName)
                    if let sanSeq = parseNode(in: extBytes, at: 0), sanSeq.tag == 0x30 {
                        for entry in sanSeq.children where entry.tag == 0x82 {
                            // [2] dNSName IA5String
                            if let name = String(data: extBytes[entry.valueRange], encoding: .ascii) {
                                sanDNS.append(name.lowercased())
                            }
                        }
                    }
                }
            }
        }

        // Detect trailing garbage or non-canonical DER length mismatch
        if root.totalRange.upperBound != der.count {
            note = "Trailing bytes after X.509 SEQUENCE (\(der.count - root.totalRange.upperBound)B)"
        }

        return ParsedX509Info(
            subject: subject.isEmpty ? "Unknown" : subject,
            issuer: issuer.isEmpty ? "Unknown" : issuer,
            isCA: isCA,
            sanDNSNames: sanDNS,
            parseNote: note
        )
    }

    private static func extractDistinguishedName(node: Node, in data: Data) -> String {
        var parts: [String] = []
        for rdn in node.children where rdn.tag == 0x31 {
            for atv in rdn.children where atv.tag == 0x30 && atv.children.count >= 2 {
                let oidNode = atv.children[0]
                let valNode = atv.children[1]
                guard oidNode.tag == 0x06 else { continue }
                let oid = decodeOID(data: data[oidNode.valueRange])
                let label: String?
                switch oid {
                case "2.5.4.3": label = "CN"
                case "2.5.4.10": label = "O"
                case "2.5.4.11": label = "OU"
                default: label = nil
                }
                if let label,
                   let str = String(data: data[valNode.valueRange], encoding: .utf8)
                    ?? String(data: data[valNode.valueRange], encoding: .ascii) {
                    parts.append("\(label)=\(str)")
                }
            }
        }
        return parts.joined(separator: ", ")
    }

    private static func decodeOID(data: Data) -> String {
        let bytes = Array(data)
        guard !bytes.isEmpty else { return "" }
        let first = Int(bytes[0])
        var components = [first / 40, first % 40]
        var value = 0
        for b in bytes.dropFirst() {
            value = (value << 7) | Int(b & 0x7F)
            if (b & 0x80) == 0 {
                components.append(value)
                value = 0
            }
        }
        return components.map(String.init).joined(separator: ".")
    }

    static func sha256Hex(_ data: Data) -> String {
        let digest = SHA256.hash(data: data)
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
