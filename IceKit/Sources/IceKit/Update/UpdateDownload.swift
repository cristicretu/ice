import Foundation
import Synchronization

/// Fetches a file, and stops as soon as more of it comes than was announced. Whoever answers chooses how much they send.
///
/// Through a delegate, because the short ways of `URLSession` don't say how far they are and take whatever comes.
public final class UpdateDownload: NSObject, URLSessionDataDelegate, Sendable {
    private struct State {
        var handle: FileHandle?
        var data = Data()
        var received: Int64 = 0
        var percent = -1
        var problem: (any Error)?
        var continuation: CheckedContinuation<Void, any Error>?
    }

    private let state = Mutex(State())
    private let limit: Int64
    private let isAllowed: @Sendable (URL) -> Bool
    private let progress: @Sendable (Double) -> Void

    private init(handle: FileHandle?, limit: Int64, isAllowed: @escaping @Sendable (URL) -> Bool, progress: @escaping @Sendable (Double) -> Void) {
        self.limit = limit
        self.isAllowed = isAllowed
        self.progress = progress
        super.init()
        state.withLock { $0.handle = handle }
    }

    /// Goes to `file`, or comes back as data without one. Every address on the way has to be allowed, also after a redirect.
    ///
    /// `patience` is how long it may take in all, and with `waits` that includes waiting until this Mac is online.
    @discardableResult
    public static func fetch(
        _ url: URL, to file: URL? = nil, limit: Int64, patience: TimeInterval, waits: Bool = false,
        isAllowed: @escaping @Sendable (URL) -> Bool, progress: @escaping @Sendable (Double) -> Void = { _ in }
    ) async throws -> Data {
        guard isAllowed(url) else { throw AppUpdateError.untrustedURL(url.host() ?? "") }
        var handle: FileHandle?
        if let file {
            try PrivateFile.write(Data(), to: file)
            handle = try FileHandle(forWritingTo: file)
        }
        defer { try? handle?.close() }
        let configuration = URLSessionConfiguration.ephemeral
        configuration.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        configuration.timeoutIntervalForRequest = 30
        configuration.timeoutIntervalForResource = patience
        configuration.waitsForConnectivity = waits
        // Otherwise macOS adds its own version, the build of Ice and the languages of the reader.
        configuration.httpAdditionalHeaders = ["User-Agent": "Ice", "Accept-Language": "*"]
        let download = UpdateDownload(handle: handle, limit: limit, isAllowed: isAllowed, progress: progress)
        let session = URLSession(configuration: configuration, delegate: download, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let task = session.dataTask(with: url)
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                download.state.withLock { $0.continuation = continuation }
                task.resume()
            }
        } onCancel: {
            task.cancel()
        }
        return download.state.withLock { $0.data }
    }

    public func urlSession(
        _ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest
    ) async -> URLRequest? {
        guard let url = request.url, isAllowed(url) else {
            state.withLock { $0.problem = AppUpdateError.untrustedURL(request.url?.host() ?? "") }
            task.cancel()
            return nil
        }
        return request
    }

    public func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse) async -> URLSession.ResponseDisposition {
        guard (response as? HTTPURLResponse)?.statusCode == 200 else {
            state.withLock { $0.problem = AppUpdateError.unavailable }
            return .cancel
        }
        guard response.expectedContentLength <= limit else {
            state.withLock { $0.problem = AppUpdateError.sizeLimitExceeded }
            return .cancel
        }
        return .allow
    }

    public func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        let percent: Int? = state.withLock { s in
            guard s.problem == nil else { return nil }
            s.received += Int64(data.count)
            guard s.received <= limit else {
                s.problem = AppUpdateError.sizeLimitExceeded
                return nil
            }
            do {
                if let handle = s.handle { try handle.write(contentsOf: data) } else { s.data.append(data) }
            } catch {
                s.problem = error
                return nil
            }
            let percent = Int(s.received * 100 / max(1, limit))
            guard percent != s.percent else { return -1 }
            s.percent = percent
            return percent
        }
        guard let percent else { return dataTask.cancel() }
        if percent >= 0 { progress(Double(percent) / 100) }
    }

    public func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: (any Error)?) {
        let (continuation, problem) = state.withLock { s in
            defer { s.continuation = nil }
            return (s.continuation, s.problem ?? error)
        }
        if let problem {
            continuation?.resume(throwing: (problem as? URLError)?.code == .cancelled ? CancellationError() : problem)
        } else {
            continuation?.resume()
        }
    }
}
