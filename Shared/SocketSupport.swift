import Foundation
import Darwin

/// A resolved socket address ready for a non-blocking `connect(2)`.
struct ResolvedEndpoint {
    let family: Int32
    let socktype: Int32
    let proto: Int32
    let addr: Data
}

/// Shared socket helpers with bounded DNS resolution and Happy-Eyeballs style connection racing,
/// so a hostile DNS server or blackholed address can never stall the tunnel for tens of seconds.
enum SocketSupport {
    private final class Box<T> {
        private let lock = NSLock()
        private var value: T

        init(_ value: T) {
            self.value = value
        }

        func get() -> T {
            lock.lock()
            defer { lock.unlock() }
            return value
        }

        func set(_ newValue: T) {
            lock.lock()
            value = newValue
            lock.unlock()
        }
    }

    static func remainingMilliseconds(until deadline: Date) -> Int32 {
        let ms = Int(deadline.timeIntervalSinceNow * 1000)
        return Int32(max(0, min(ms, Int(Int32.max))))
    }

    /// Resolves `host` on a background thread, giving up at `deadline`.
    static func resolve(host: String, port: UInt16, deadline: Date) -> [ResolvedEndpoint] {
        let waitMs = remainingMilliseconds(until: deadline)
        guard waitMs > 0 else { return [] }

        let result = Box<[ResolvedEndpoint]>([])
        let semaphore = DispatchSemaphore(value: 0)
        let portString = String(port)

        DispatchQueue.global(qos: .userInitiated).async {
            var hints = addrinfo()
            hints.ai_family = AF_UNSPEC
            hints.ai_socktype = SOCK_STREAM
            hints.ai_protocol = IPPROTO_TCP

            var res: UnsafeMutablePointer<addrinfo>?
            var endpoints: [ResolvedEndpoint] = []
            if getaddrinfo(host, portString, &hints, &res) == 0, let first = res {
                var ptr: UnsafeMutablePointer<addrinfo>? = first
                while let current = ptr {
                    if let aiAddr = current.pointee.ai_addr, current.pointee.ai_addrlen > 0 {
                        endpoints.append(ResolvedEndpoint(
                            family: current.pointee.ai_family,
                            socktype: current.pointee.ai_socktype,
                            proto: current.pointee.ai_protocol,
                            addr: Data(bytes: aiAddr, count: Int(current.pointee.ai_addrlen))
                        ))
                    }
                    ptr = current.pointee.ai_next
                }
                freeaddrinfo(first)
            }
            result.set(endpoints)
            semaphore.signal()
        }

        if semaphore.wait(timeout: .now() + .milliseconds(Int(waitMs))) == .timedOut {
            return []
        }
        return result.get()
    }

    /// Connects to `host:port`, racing all resolved addresses in parallel and enforcing an overall deadline.
    /// Returns a blocking socket file descriptor (with SIGPIPE disabled) or -1 on failure.
    static func connect(host: String, port: UInt16, timeoutSeconds: TimeInterval) -> Int32 {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        let endpoints = resolve(host: host, port: port, deadline: deadline)
        guard !endpoints.isEmpty else { return -1 }

        var pollFds: [pollfd] = []
        var immediateFD: Int32 = -1

        for ep in endpoints {
            guard remainingMilliseconds(until: deadline) > 0 else { break }
            let fd = Darwin.socket(ep.family, ep.socktype, ep.proto)
            guard fd >= 0 else { continue }

            var yes: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))

            let flags = fcntl(fd, F_GETFL, 0)
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

            let connectResult = ep.addr.withUnsafeBytes { raw -> Int32 in
                guard let base = raw.bindMemory(to: sockaddr.self).baseAddress else { return -1 }
                return Darwin.connect(fd, base, socklen_t(ep.addr.count))
            }

            if connectResult == 0 {
                immediateFD = fd
                break
            }
            if errno == EINPROGRESS {
                pollFds.append(pollfd(fd: fd, events: Int16(POLLOUT), revents: 0))
            } else {
                Darwin.close(fd)
            }
        }

        if immediateFD >= 0 {
            for p in pollFds { Darwin.close(p.fd) }
            finalizeConnectedSocket(immediateFD)
            return immediateFD
        }

        var winner: Int32 = -1
        while winner < 0, !pollFds.isEmpty {
            let waitMs = remainingMilliseconds(until: deadline)
            if waitMs <= 0 { break }
            let ready = Darwin.poll(&pollFds, UInt32(pollFds.count), waitMs)
            if ready < 0 {
                if errno == EINTR { continue }
                break
            }
            if ready == 0 { break }

            var index = 0
            while index < pollFds.count {
                let revents = pollFds[index].revents
                guard (revents & Int16(POLLOUT | POLLERR | POLLHUP | POLLNVAL)) != 0 else {
                    index += 1
                    continue
                }
                let fd = pollFds[index].fd
                pollFds.remove(at: index)

                var socketError: Int32 = 0
                var len = socklen_t(MemoryLayout<Int32>.size)
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &len)

                if socketError == 0, (revents & Int16(POLLERR | POLLNVAL)) == 0 {
                    winner = fd
                    continue
                }
                Darwin.close(fd)
            }
        }

        for p in pollFds { Darwin.close(p.fd) }
        guard winner >= 0 else { return -1 }
        finalizeConnectedSocket(winner)
        return winner
    }

    private static func finalizeConnectedSocket(_ fd: Int32) {
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK)
        }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
    }

    /// Polls a socket for readability until `deadline`. Returns false on timeout or error.
    static func waitReadable(fd: Int32, deadline: Date) -> Bool {
        while true {
            let waitMs = remainingMilliseconds(until: deadline)
            if waitMs <= 0 { return false }
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let ready = Darwin.poll(&pfd, 1, waitMs)
            if ready < 0 {
                if errno == EINTR { continue }
                return false
            }
            return ready > 0
        }
    }
}
