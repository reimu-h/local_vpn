import os

/// Forwards core log lines to the unified logging system (Console.app, `log stream`), so logs of
/// the packet tunnel extension are available even when the app cannot ask it for them.
final class OsLogSink: LogSink, @unchecked Sendable {
    private let logger: Logger

    init(category: String) {
        logger = Logger(subsystem: "app.lanvpn", category: category)
    }

    func log(level: LogLevel, message: String) {
        switch level {
        case .error:
            logger.error("\(message, privacy: .public)")
        case .warn:
            logger.warning("\(message, privacy: .public)")
        case .info:
            // `notice` rather than `info`: info messages are not persisted by default.
            logger.notice("\(message, privacy: .public)")
        case .debug, .trace:
            logger.debug("\(message, privacy: .public)")
        }
    }
}
