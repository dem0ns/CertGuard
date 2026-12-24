import Foundation

/// One ephemeral HTTPS connection pool per network. The engine discards the
/// pool on a path change and checks the network epoch before writing replies.
final class SecureResolver {
    private let delegate: ResolverDelegate
    private let session: URLSession

    init() {
        let delegate = ResolverDelegate()
        let callbacks = OperationQueue()
        callbacks.maxConcurrentOperationCount = 1
        callbacks.underlyingQueue = delegate.queue

        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.waitsForConnectivity = false
        config.timeoutIntervalForResource = 4
        config.httpMaximumConnectionsPerHost = 4
        self.delegate = delegate
        session = URLSession(configuration: config, delegate: delegate, delegateQueue: callbacks)
    }

    /// Completion runs on the resolver queue. Cancellation discards pending results.
    func resolve(_ query: Data, completion: @escaping (Data?) -> Void) -> () -> Void {
        let lookup = DNSLookup(query, completion: completion)
        delegate.queue.async { [delegate, session] in
            delegate.start(lookup, session: session)
        }
        return { [delegate, weak lookup] in
            guard let lookup else { return }
            delegate.queue.async { delegate.cancel(lookup) }
        }
    }

    func invalidate() {
        delegate.queue.async { [delegate, session] in
            delegate.invalidate()
            session.invalidateAndCancel()
        }
    }

    deinit { invalidate() }
}

// All mutable state below is confined to ResolverDelegate.queue, including
// URLSession delegate calls, scheduled retries and cancellation.
private final class DNSLookup: @unchecked Sendable {
    let query: Data
    let deadline: DispatchTime = .now() + .seconds(4)
    let completion: (Data?) -> Void
    var backupStarted = false
    var tasks: [URLSessionDataTask] = []

    init(_ query: Data, completion: @escaping (Data?) -> Void) {
        self.query = Data(query)
        self.completion = completion
    }
}

private final class ResolverDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    let queue = DispatchQueue(label: "fun.suse.certguard.doh", qos: .userInitiated)
    private struct Attempt {
        let lookup: DNSLookup
        var bytes = Data()
    }
    private var attempts: [Int: Attempt] = [:]
    private var invalidated = false

    func start(_ lookup: DNSLookup, session: URLSession) {
        guard !invalidated else { return }
        guard (12...65535).contains(lookup.query.count), attempts.count < 128,
              DispatchTime.now() < lookup.deadline else {
            lookup.completion(nil)
            return
        }
        send(lookup, session: session, backup: false)
        // Avoid disclosing common fast lookups to both providers.
        queue.asyncAfter(deadline: .now() + .milliseconds(350)) { [weak self, weak lookup, weak session] in
            guard let self, let lookup, let session, !lookup.tasks.isEmpty, !lookup.backupStarted else { return }
            self.send(lookup, session: session, backup: true)
        }
        queue.asyncAfter(deadline: lookup.deadline) { [weak self, weak lookup] in
            guard let self, let lookup, !lookup.tasks.isEmpty else { return }
            self.cancel(lookup)
            lookup.completion(nil)
        }
    }

    private func send(_ lookup: DNSLookup, session: URLSession, backup: Bool) {
        if backup { lookup.backupStarted = true }
        // Numeric HTTPS origins avoid a recursive system lookup. Leave TLS
        // chain and IP address verification to URLSession; never use HTTP.
        let url = backup ? "https://8.8.8.8/dns-query" : "https://1.1.1.1/dns-query"
        var request = URLRequest(url: URL(string: url)!)
        request.httpMethod = "POST"
        request.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
        request.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        // RFC 8484 uses the HTTP exchange to associate a response with its query.
        var wire = lookup.query
        wire[0] = 0
        wire[1] = 0
        request.httpBody = wire
        let task = session.dataTask(with: request)
        attempts[task.taskIdentifier] = Attempt(lookup: lookup)
        lookup.tasks.append(task)
        task.resume()
    }

    func cancel(_ lookup: DNSLookup) {
        for task in lookup.tasks {
            attempts.removeValue(forKey: task.taskIdentifier)
            task.cancel()
        }
        lookup.tasks.removeAll()
    }

    func invalidate() {
        invalidated = true
        while let lookup = attempts.values.first?.lookup { cancel(lookup) }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                    didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        guard attempts[dataTask.taskIdentifier] != nil,
              let http = response as? HTTPURLResponse, http.statusCode == 200,
              http.mimeType?.lowercased() == "application/dns-message",
              http.expectedContentLength <= 65535 else {
            completionHandler(.cancel)
            return
        }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        let id = dataTask.taskIdentifier
        guard let count = attempts[id]?.bytes.count, data.count <= 65535 - count else {
            dataTask.cancel()
            return
        }
        attempts[id]?.bytes.append(data)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        guard let attempt = attempts.removeValue(forKey: task.taskIdentifier) else { return }
        let lookup = attempt.lookup
        lookup.tasks.removeAll { $0.taskIdentifier == task.taskIdentifier }
        guard DispatchTime.now() < lookup.deadline else {
            cancel(lookup)
            lookup.completion(nil)
            return
        }
        var bytes = attempt.bytes
        if error == nil, bytes.count >= 12, bytes[0] == 0, bytes[1] == 0,
           bytes[3] & 0x0F == 0 || bytes[3] & 0x0F == 3 {
            bytes[0] = lookup.query[0]
            bytes[1] = lookup.query[1]
            if let answer = DNSMessage.validatedResponse(bytes, for: lookup.query) {
                cancel(lookup)
                lookup.completion(answer)
                return
            }
        }
        if !lookup.backupStarted {
            send(lookup, session: session, backup: true)
        } else if lookup.tasks.isEmpty {
            lookup.completion(nil)
        }
    }
}
