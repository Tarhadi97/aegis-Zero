//! Bounded, process-local admission control for expensive handshakes.
//!
//! The server must derive a stable, bounded source identifier before calling
//! [`AdmissionController::try_acquire`]. Hold the returned permit for the entire
//! handshake. This is not a network server or a distributed rate limiter.
//! Transport deadlines and connection limits remain the application's job.
//! See `docs/ADMISSION_INTEGRATION.md` for integration requirements.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Resource limits for handshake admission.
#[derive(Clone, Copy, Debug)]
pub struct AdmissionConfig {
    /// Maximum number of handshakes admitted concurrently.
    pub max_in_flight: usize,
    /// Maximum number of source identifiers retained.
    pub max_sources: usize,
    /// Immediately available tokens per source.
    pub per_source_burst: u64,
    /// Time needed to replenish one token.
    pub refill_interval: Duration,
    /// Idle source entries older than this may be evicted.
    pub source_idle_timeout: Duration,
    /// Maximum source identifier length in UTF-8 bytes.
    pub max_source_id_len: usize,
}

#[derive(Debug)]
struct Bucket {
    tokens: u64,
    active: usize,
    last_refill: Instant,
    last_seen: Instant,
}

#[derive(Debug)]
struct State {
    active: usize,
    sources: HashMap<String, Bucket>,
}

#[derive(Debug)]
struct Inner {
    config: AdmissionConfig,
    state: Mutex<State>,
}

/// Shared process-local handshake admission controller.
#[derive(Clone, Debug)]
pub struct AdmissionController {
    inner: Arc<Inner>,
}

/// Reasons why an admission request was rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionError {
    /// A configured limit or duration is zero.
    InvalidConfiguration,
    /// The source identifier is empty or too long.
    InvalidSource,
    /// The global concurrent-handshake limit was reached.
    AtCapacity,
    /// The source exhausted its token bucket.
    RateLimited,
    /// The bounded source table is full.
    SourceTableFull,
    /// The controller's state lock is poisoned.
    StateUnavailable,
}

impl core::fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::InvalidConfiguration => "invalid admission configuration",
            Self::InvalidSource => "invalid source identifier",
            Self::AtCapacity => "handshake admission capacity reached",
            Self::RateLimited => "source rate limit exceeded",
            Self::SourceTableFull => "admission source table is full",
            Self::StateUnavailable => "admission state unavailable",
        })
    }
}

impl std::error::Error for AdmissionError {}

/// A reservation that releases one global slot when dropped.
#[must_use = "keep the permit alive during the handshake; dropping it releases capacity"]
pub struct AdmissionPermit {
    inner: Arc<Inner>,
    source: String,
}

impl Drop for AdmissionPermit {
    fn drop(&mut self) {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.active = state.active.saturating_sub(1);
        if let Some(bucket) = state.sources.get_mut(&self.source) {
            bucket.active = bucket.active.saturating_sub(1);
            bucket.last_seen = Instant::now();
        }
    }
}

impl AdmissionController {
    /// Creates a controller after validating every configured limit.
    ///
    /// # Errors
    /// Returns [`AdmissionError::InvalidConfiguration`] if a limit or duration is zero.
    pub fn new(config: AdmissionConfig) -> Result<Self, AdmissionError> {
        if config.max_in_flight == 0
            || config.max_sources == 0
            || config.per_source_burst == 0
            || config.refill_interval.is_zero()
            || config.source_idle_timeout.is_zero()
            || config.max_source_id_len == 0
        {
            return Err(AdmissionError::InvalidConfiguration);
        }
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                state: Mutex::new(State {
                    active: 0,
                    sources: HashMap::new(),
                }),
            }),
        })
    }

    /// Attempts to reserve a global slot and consume one source token.
    ///
    /// The source key must be normalized and bounded by the caller. Hold the
    /// returned permit until the expensive handshake completes or fails.
    ///
    /// # Errors
    /// Returns an admission error if limits are reached or state is unavailable.
    pub fn try_acquire(&self, source: &str) -> Result<AdmissionPermit, AdmissionError> {
        let config = self.inner.config;
        if source.is_empty() || source.len() > config.max_source_id_len {
            return Err(AdmissionError::InvalidSource);
        }
        let now = Instant::now();
        let mut state = self
            .inner
            .state
            .lock()
            .map_err(|_| AdmissionError::StateUnavailable)?;
        if state.active >= config.max_in_flight {
            return Err(AdmissionError::AtCapacity);
        }
        state.sources.retain(|_, bucket| {
            bucket.active > 0
                || now.saturating_duration_since(bucket.last_seen) < config.source_idle_timeout
        });
        if !state.sources.contains_key(source) {
            if state.sources.len() >= config.max_sources {
                return Err(AdmissionError::SourceTableFull);
            }
            state.sources.insert(
                source.to_owned(),
                Bucket {
                    tokens: config.per_source_burst,
                    active: 0,
                    last_refill: now,
                    last_seen: now,
                },
            );
        }
        let bucket = state
            .sources
            .get_mut(source)
            .ok_or(AdmissionError::StateUnavailable)?;
        let elapsed = now.saturating_duration_since(bucket.last_refill);
        let intervals = elapsed.as_nanos() / config.refill_interval.as_nanos();
        let refill = u64::try_from(intervals).unwrap_or(u64::MAX);
        bucket.tokens = bucket
            .tokens
            .saturating_add(refill)
            .min(config.per_source_burst);
        if refill > 0 {
            let remainder_nanos = elapsed.as_nanos() % config.refill_interval.as_nanos();
            let remainder = Duration::new(
                u64::try_from(remainder_nanos / 1_000_000_000).unwrap_or(u64::MAX),
                u32::try_from(remainder_nanos % 1_000_000_000).unwrap_or(u32::MAX),
            );
            bucket.last_refill = now.checked_sub(remainder).unwrap_or(now);
        }
        bucket.last_seen = now;
        if bucket.tokens == 0 {
            return Err(AdmissionError::RateLimited);
        }
        bucket.tokens -= 1;
        bucket.active += 1;
        state.active += 1;
        Ok(AdmissionPermit {
            inner: Arc::clone(&self.inner),
            source: source.to_owned(),
        })
    }

    /// Returns the current active-handshake count for observability.
    ///
    /// # Errors
    /// Returns [`AdmissionError::StateUnavailable`] if the state lock is poisoned.
    pub fn active_count(&self) -> Result<usize, AdmissionError> {
        self.inner
            .state
            .lock()
            .map(|state| state.active)
            .map_err(|_| AdmissionError::StateUnavailable)
    }

    /// Returns the number of retained source buckets.
    ///
    /// # Errors
    /// Returns [`AdmissionError::StateUnavailable`] if the state lock is poisoned.
    pub fn tracked_source_count(&self) -> Result<usize, AdmissionError> {
        self.inner
            .state
            .lock()
            .map(|state| state.sources.len())
            .map_err(|_| AdmissionError::StateUnavailable)
    }
}
