//! Logging: forwards `log` records to the platform (logcat / os_log) through a foreign
//! [`LogSink`] and keeps a ring buffer of recent lines for the in-app log viewer.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Log severity, ordered from most to least severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    fn to_filter(self) -> log::LevelFilter {
        match self {
            LogLevel::Error => log::LevelFilter::Error,
            LogLevel::Warn => log::LevelFilter::Warn,
            LogLevel::Info => log::LevelFilter::Info,
            LogLevel::Debug => log::LevelFilter::Debug,
            LogLevel::Trace => log::LevelFilter::Trace,
        }
    }

    fn from_level(level: log::Level) -> Self {
        match level {
            log::Level::Error => LogLevel::Error,
            log::Level::Warn => LogLevel::Warn,
            log::Level::Info => LogLevel::Info,
            log::Level::Debug => LogLevel::Debug,
            log::Level::Trace => LogLevel::Trace,
        }
    }
}

/// Implemented by the platform to receive log lines.
#[uniffi::export(foreign)]
pub trait LogSink: Send + Sync {
    fn log(&self, level: LogLevel, message: String);
}

const RING_CAPACITY: usize = 1000;

struct CoreLogger {
    sink: RwLock<Option<Arc<dyn LogSink>>>,
    ring: Mutex<VecDeque<String>>,
    max_level: AtomicUsize,
    echo_stderr: bool,
}

impl log::Log for CoreLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        // smoltcp and the noise libraries are very chatty at debug level.
        let noisy = metadata.target().starts_with("smoltcp") || metadata.target().starts_with("snow");
        let limit = self.max_level.load(Ordering::Relaxed);
        let level = metadata.level() as usize;
        level <= limit && !(noisy && metadata.level() > log::Level::Info)
    }

    fn log(&self, record: &log::Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let target = record.target().trim_start_matches("lanvpn::");
        let message = format!("{target}: {}", record.args());
        let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0);
        let line = format!("{secs:.3} {:5} {message}", record.level());
        {
            let mut ring = self.ring.lock().unwrap();
            if ring.len() == RING_CAPACITY {
                ring.pop_front();
            }
            ring.push_back(line.clone());
        }
        if self.echo_stderr {
            eprintln!("{line}");
        }
        let sink = self.sink.read().unwrap().clone();
        if let Some(sink) = sink {
            sink.log(LogLevel::from_level(record.level()), message);
        }
    }

    fn flush(&self) {}
}

static LOGGER: OnceLock<CoreLogger> = OnceLock::new();

fn logger(echo_stderr: bool) -> &'static CoreLogger {
    let mut installed = false;
    let l = LOGGER.get_or_init(|| {
        installed = true;
        CoreLogger {
            sink: RwLock::new(None),
            ring: Mutex::new(VecDeque::with_capacity(RING_CAPACITY)),
            max_level: AtomicUsize::new(log::Level::Info as usize),
            echo_stderr,
        }
    });
    if installed && log::set_logger(l).is_ok() {
        log::set_max_level(log::LevelFilter::Trace);
    }
    l
}

/// Initializes logging at `level`. Safe to call more than once.
#[uniffi::export]
pub fn init_logging(level: LogLevel) {
    let l = logger(false);
    l.max_level.store(level.to_filter() as usize, Ordering::Relaxed);
}

/// Routes log lines to the platform logger.
#[uniffi::export]
pub fn set_log_sink(sink: Arc<dyn LogSink>) {
    *logger(false).sink.write().unwrap() = Some(sink);
}

/// Returns up to `max` of the most recent log lines, oldest first.
#[uniffi::export]
pub fn recent_logs(max: u32) -> Vec<String> {
    let Some(l) = LOGGER.get() else {
        return Vec::new();
    };
    let ring = l.ring.lock().unwrap();
    let skip = ring.len().saturating_sub(max as usize);
    ring.iter().skip(skip).cloned().collect()
}

/// For the CLI and tests: log to stderr as well.
pub fn init_stderr_logging(level: LogLevel) {
    let l = logger(true);
    l.max_level.store(level.to_filter() as usize, Ordering::Relaxed);
}
