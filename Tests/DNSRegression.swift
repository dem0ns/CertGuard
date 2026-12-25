// swiftc PacketTunnel/DNSMessage.swift Tests/DNSRegression.swift -o /tmp/certguard-dns && /tmp/certguard-dns
import Foundation

@main
enum DNSRegression {
    private static let name: [UInt8] = [3] + Array("www".utf8) + [7] + Array("example".utf8) + [0]
    private static let owner: [UInt8] = [0xc0, 12]  // www.example
    private static let zone: [UInt8] = [0xc0, 16]   // example
    private static let opt: [UInt8] = [0, 0, 41, 4, 208, 0, 0, 0x80, 0, 0, 0] // DO bit
    private static let ttl: [UInt8] = [0, 1, 0x51, 0x80] // 86400 seconds
    private static let zero: [UInt8] = [0, 0, 0, 0]

    private static func message(_ flags: [UInt8], type: UInt8 = 1, answers: UInt8 = 0,
                                authorities: UInt8 = 0) -> Data {
        var data = Data([0x32, 0x54] + flags)
        data.append(contentsOf: [0, 1, 0, answers, 0, authorities, 0, 1])
        data.append(contentsOf: name)
        data.append(contentsOf: [0, type, 0, 1])
        return data
    }

    private static func record(_ owner: [UInt8], _ type: UInt8, _ lifetime: [UInt8],
                               _ payload: [UInt8]) -> Data {
        var record = Data(owner)
        record.append(contentsOf: [0, type, 0, 1])
        record.append(contentsOf: lifetime)
        record.append(contentsOf: [0, UInt8(payload.count)])
        record.append(contentsOf: payload)
        return record
    }

    static func main() {
        let query = message([1, 0]) + Data(opt)
        let alias: [UInt8] = [3] + Array("cdn".utf8) + zone
        let ip: [UInt8] = [192, 0, 2, 4]
        func positive(_ lifetime: [UInt8]) -> Data {
            var reply = message([0x81, 0x80], answers: 2)
            reply.append(record(owner, 5, lifetime, alias))
            reply.append(record(alias, 1, lifetime, ip))
            reply.append(contentsOf: opt)
            return reply
        }
        precondition(DNSMessage.udpLimit(query) == 1232)
        let short = DNSMessage.replyHeader(for: query, truncated: true)!
        precondition(short.count == 12 + name.count + 4 && short[2] == 0x83 && short[11] == 0)
        precondition(DNSMessage.udpLimit(short) == 512)
        let answer = positive(ttl)
        var cyclic = answer
        cyclic[12 + name.count + 5] = UInt8(12 + name.count + 4)
        precondition(DNSMessage.validatedResponse(cyclic, for: query) == nil)
        precondition(DNSMessage.validatedResponse(short, for: query) == nil)
        precondition(DNSMessage.validatedResponse(answer, for: query) == positive(zero),
                     "CNAME and A TTLs must expire immediately without changing EDNS flags")
        precondition(DNSMessage.zeroTTLs(in: answer) == positive(zero),
                     "zeroTTLs must zero CNAME and A TTLs without changing EDNS flags")
        precondition(DNSMessage.zeroTTLs(in: query) == nil,
                     "zeroTTLs must reject DNS queries (QR=0)")
        let query6 = message([1, 0], type: 28) + Data(opt)
        let v6: [UInt8] = [0x20, 1, 0x0d, 0xb8] + Array(repeating: 0, count: 11) + [1]
        let header6 = message([0x81, 0x80], type: 28, answers: 1)
        let answer6 = header6 + record(owner, 28, ttl, v6) + Data(opt)
        let expected6 = header6 + record(owner, 28, zero, v6) + Data(opt)
        precondition(DNSMessage.validatedResponse(answer6, for: query6) == expected6)

        // Suppress AAAA immediately with a valid NOERROR/NODATA reply on IPv4-only uplinks.
        precondition(DNSMessage.queryType(for: query6) == 28)
        precondition(DNSMessage.queryType(for: query) == 1)
        guard let nodata6 = DNSMessage.emptyNoDataResponse(for: query6) else {
            fatalError("Expected valid NODATA response for AAAA query")
        }
        precondition(nodata6.count == 12 + name.count + 4)
        precondition(nodata6[0] == 0x32 && nodata6[1] == 0x54)
        precondition(nodata6[2] == 0x81 && nodata6[3] == 0x80)
        precondition(nodata6[6] == 0 && nodata6[7] == 0 && nodata6[8] == 0 && nodata6[9] == 0 && nodata6[10] == 0 && nodata6[11] == 0)

        // NXDOMAIN and NODATA can otherwise hide reachable hosts on the next network.
        let soa = [2] + Array("ns".utf8) + zone + [4] + Array("host".utf8) + zone
        let timers: [UInt8] = [0, 0, 0, 1, 0, 0, 14, 16, 0, 0, 2, 88, 0, 1, 81, 128, 0, 0, 1, 44]
        for code: UInt8 in [0x83, 0x80] {
            let header = message([0x81, code], authorities: 1)
            let negative = header + record(zone, 6, ttl, soa + timers) + Data(opt)
            guard let output = DNSMessage.validatedResponse(negative, for: query) else {
                fatalError("Valid SOA response rejected")
            }
            let offset = header.count + zone.count + 4
            precondition(Array(output[offset..<(offset + 4)]) == zero)
            precondition(output.suffix(opt.count).elementsEqual(opt))
            guard let rewritten = DNSMessage.zeroTTLs(in: negative) else {
                fatalError("zeroTTLs rejected valid SOA response")
            }
            precondition(Array(rewritten[offset..<(offset + 4)]) == zero)
            precondition(rewritten.suffix(opt.count).elementsEqual(opt))
        }

        // Same transaction ID alone must never let an unrelated reply win a resolver race.
        let end = 12 + name.count
        let mutations: [(Int, UInt8)] = [
            (0, 0xff), (2, 0x01), (5, 2), (7, 3), (13, 0x62), (end + 1, 28), (end + 3, 3)
        ]
        for (offset, byte) in mutations {
            var wrong = answer
            wrong[offset] = byte
            precondition(DNSMessage.validatedResponse(wrong, for: query) == nil,
                         "Accepted invalid or mismatched response at byte \(offset)")
        }
        for count in 0..<answer.count {
            precondition(DNSMessage.validatedResponse(answer.prefix(count), for: query) == nil,
                         "Accepted truncated response of \(count) bytes")
        }
        precondition(DNSMessage.validatedResponse(answer, for: Data()) == nil)

        // parseQuestion and buildResponse for physical-interface DNSServiceQueryRecord resolver.
        guard let parsedQ = DNSMessage.parseQuestion(for: query) else {
            fatalError("Expected parseQuestion to succeed")
        }
        precondition(parsedQ.name == "www.example")
        precondition(parsedQ.type == 1)
        precondition(parsedQ.qclass == 1)

        let builtRecords = [
            DNSMessage.AnswerRecord(type: 1, rclass: 1, rdata: Data([1, 2, 3, 4])),
            DNSMessage.AnswerRecord(type: 1, rclass: 1, rdata: Data([5, 6, 7, 8]))
        ]
        guard let built = DNSMessage.buildResponse(for: query, rcode: 0, answers: builtRecords) else {
            fatalError("Expected buildResponse to succeed")
        }
        precondition(built[6] == 0 && built[7] == 2)
        precondition((built[3] & 0x0F) == 0)
        guard let validatedBuilt = DNSMessage.validatedResponse(built, for: query) else {
            fatalError("buildResponse output failed validatedResponse")
        }
        precondition(validatedBuilt == built)
        let firstTTLOffset = parsedQ.end + 6
        let secondTTLOffset = parsedQ.end + 16 + 6
        precondition(Array(built[firstTTLOffset..<(firstTTLOffset + 4)]) == zero)
        precondition(Array(built[secondTTLOffset..<(secondTTLOffset + 4)]) == zero)

        guard let nxdomain = DNSMessage.buildResponse(for: query, rcode: 3, answers: []) else {
            fatalError("Expected NXDOMAIN buildResponse to succeed")
        }
        precondition((nxdomain[3] & 0x0F) == 3)
        precondition(nxdomain[6] == 0 && nxdomain[7] == 0)

        print("DNS response validation and cache lifetime checks passed")
    }
}
