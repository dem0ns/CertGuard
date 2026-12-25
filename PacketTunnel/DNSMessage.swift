import Foundation

/// DNS wire format for the tunnel's single-question stub resolver.
enum DNSMessage {
    struct Question {
        let name: String
        let type: UInt16
        let qclass: UInt16
        let end: Int
    }

    struct AnswerRecord {
        let type: UInt16
        let rclass: UInt16
        let rdata: Data
    }

    private static func word(_ b: [UInt8], _ i: Int) -> Int {
        Int(b[i]) << 8 | Int(b[i + 1])
    }

    // Follow only backward compression pointers. Bound both expansion and work.
    private static func name(_ b: [UInt8], _ offset: inout Int) -> [UInt8]? {
        var i = offset
        var end: Int?
        var labels = [UInt8]()
        for _ in 0..<128 {
            guard i < b.count else { return nil }
            let n = Int(b[i])
            if n == 0 {
                offset = end ?? (i + 1)
                return labels
            }
            if n >= 192 {
                guard i + 1 < b.count else { return nil }
                let target = word(b, i) & 0x3fff
                guard target >= 12, target < i else { return nil }
                if end == nil { end = i + 2 }
                i = target
                continue
            }
            guard n <= 63, i + n < b.count, labels.count + n + 1 < 255 else { return nil }
            labels.append(UInt8(n))
            for c in b[(i + 1)...(i + n)] { labels.append((65...90).contains(c) ? c + 32 : c) }
            i += n + 1
        }
        return nil
    }

    private static func question(_ b: [UInt8]) -> (key: [UInt8], end: Int)? {
        guard b.count >= 17, word(b, 4) == 1, b[2] & 0x78 == 0 else { return nil }
        var i = 12
        guard var key = name(b, &i), i + 4 <= b.count else { return nil }
        key += b[i..<(i + 4)]
        return (key, i + 4)
    }

    static func questionKey(for query: Data) -> [UInt8]? {
        let b = Array(query)
        guard let q = question(b), b[2] & 0x80 == 0 else { return nil }
        return q.key
    }

    static func queryType(for query: Data) -> Int? {
        let b = Array(query)
        guard let q = question(b), b[2] & 0x80 == 0, q.end >= 4 else { return nil }
        return word(b, q.end - 4)
    }

    static func parseQuestion(for query: Data) -> Question? {
        let b = Array(query)
        guard let q = question(b), b[2] & 0x80 == 0, q.end >= 4 else { return nil }
        var i = 12
        var parts: [String] = []
        var total = 0
        for _ in 0..<128 {
            guard i < b.count else { return nil }
            let n = Int(b[i])
            if n == 0 {
                let name = parts.joined(separator: ".")
                return Question(
                    name: name,
                    type: UInt16(word(b, q.end - 4)),
                    qclass: UInt16(word(b, q.end - 2)),
                    end: q.end
                )
            }
            guard n <= 63, i + n < b.count, total + n + 1 < 255 else { return nil }
            let labelBytes = b[(i + 1)...(i + n)].map { (65...90).contains($0) ? $0 + 32 : $0 }
            guard let label = String(bytes: labelBytes, encoding: .ascii) else { return nil }
            parts.append(label)
            total += n + 1
            i += n + 1
        }
        return nil
    }

    static func buildResponse(for query: Data, rcode: UInt8, answers: [AnswerRecord]) -> Data? {
        guard let q = parseQuestion(for: query), answers.count <= 64 else { return nil }
        var out = Data(query.prefix(q.end))
        out[2] = 0x80 | (out[2] & 1)
        out[3] = 0x80 | (rcode & 0x0F)
        out[4] = 0
        out[5] = 1
        let anCount = UInt16(answers.count)
        out[6] = UInt8((anCount >> 8) & 0xFF)
        out[7] = UInt8(anCount & 0xFF)
        out[8] = 0
        out[9] = 0
        out[10] = 0
        out[11] = 0
        for ans in answers {
            guard ans.rdata.count <= Int(UInt16.max) else { return nil }
            out.append(contentsOf: [0xC0, 0x0C])
            out.append(UInt8((ans.type >> 8) & 0xFF))
            out.append(UInt8(ans.type & 0xFF))
            out.append(UInt8((ans.rclass >> 8) & 0xFF))
            out.append(UInt8(ans.rclass & 0xFF))
            out.append(contentsOf: [0, 0, 0, 0]) // TTL = 0 so answers never leak across network switches
            let rdlen = UInt16(ans.rdata.count)
            out.append(UInt8((rdlen >> 8) & 0xFF))
            out.append(UInt8(rdlen & 0xFF))
            out.append(ans.rdata)
        }
        return out
    }

    static func emptyNoDataResponse(for query: Data) -> Data? {
        var b = Array(query)
        guard let q = question(b), b[2] & 0x80 == 0 else { return nil }
        b[2] = 0x80 | (b[2] & 1)
        b[3] = 0x80
        for i in 6..<12 { b[i] = 0 }
        return Data(b.prefix(q.end))
    }

    static func replyHeader(for query: Data, truncated: Bool = false) -> Data? {
        var b = Array(query)
        guard let q = question(b), b[2] & 0x80 == 0 else { return nil }
        b[2] = 0x80 | (b[2] & 1) | (truncated ? 2 : 0)
        b[3] = truncated ? 0x80 : 0x82
        for i in 6..<12 { b[i] = 0 }
        return Data(b.prefix(q.end))
    }

    static func udpLimit(_ query: Data) -> Int {
        let b = Array(query)
        guard let q = question(b), word(b, 10) > 0, q.end + 11 <= b.count,
              b[q.end] == 0, word(b, q.end + 1) == 41 else { return 512 }
        return min(1232, max(512, word(b, q.end + 3)))
    }

    static func zeroTTLs(in response: Data) -> Data? {
        var r = Array(response)
        guard r.count >= 12, (r[2] & 0x80) != 0 else { return nil }
        var i = 12
        for _ in 0..<word(r, 4) {
            guard name(r, &i) != nil, i + 4 <= r.count else { return nil }
            i += 4
        }
        for _ in 0..<(word(r, 6) + word(r, 8) + word(r, 10)) {
            guard name(r, &i) != nil, i + 10 <= r.count else { return nil }
            let type = word(r, i)
            let length = word(r, i + 8)
            guard i + 10 + length <= r.count else { return nil }
            // Preserve OPT (EDNS0) header flags/extended RCODE; zero ordinary and negative SOA TTLs.
            if type != 41 {
                for j in (i + 4)..<(i + 8) { r[j] = 0 }
            }
            i += 10 + length
        }
        guard i == r.count else { return nil }
        return Data(r)
    }

    static func validatedResponse(_ response: Data, for query: Data) -> Data? {
        let q = Array(query)
        var r = Array(response)
        guard let request = question(q), let reply = question(r),
              q[2] & 0x80 == 0, r[2] & 0x82 == 0x80,
              word(q, 0) == word(r, 0), request.key == reply.key,
              [0, 3].contains(r[3] & 15) else { return nil }
        var i = reply.end
        for _ in 0..<(word(r, 6) + word(r, 8) + word(r, 10)) {
            guard name(r, &i) != nil, i + 10 <= r.count else { return nil }
            let type = word(r, i)
            let length = word(r, i + 8)
            guard i + 10 + length <= r.count, type != 250 else { return nil }
            if type == 1 && length != 4 || type == 28 && length != 16 { return nil }
            // OPT uses this field for the extended RCODE, version and flags.
            // Expire authority SOA too, so NXDOMAIN and NODATA don't outlive a handover.
            if type != 41 {
                for j in (i + 4)..<(i + 8) { r[j] = 0 }
            }
            i += 10 + length
        }
        guard i == r.count else { return nil }
        return Data(r)
    }
}
