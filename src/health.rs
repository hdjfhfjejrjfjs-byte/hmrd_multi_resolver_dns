use std::sync::Arc;
use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use parking_lot::Mutex;
use sing::CancelToken;

use crate::dns_wire::{
    RCODE_FORMAT_ERROR, RCODE_NAME_ERROR, RCODE_NOT_IMPLEMENTED, RCODE_REFUSED,
    RCODE_SERVER_FAILURE, RCODE_SUCCESS, wire_rcode,
};
use crate::error::MultiDnsError;
use crate::options::{Options, ResolverConfig, ResolverInfo, ResolverStat};
use crate::ratelimit::{SlidingCounter, TokenBucket};
use crate::relay::Dgram;
use crate::upstream::Upstream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum HealthState {
    Healthy = 0,
    RateLimited = 1,
    Down = 2,
}

impl HealthState {
    pub fn from_i32(v: i32) -> Self {
        match v {
            1 => Self::RateLimited,
            2 => Self::Down,
            _ => Self::Healthy,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::RateLimited => "rate_limited",
            Self::Down => "down",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailKind {
    None,
    Timeout,
    Network,
    RateLimit,
    BadResponse,
    Other,
}

pub fn classify(resp: Option<&[u8]>, err: Option<&MultiDnsError>) -> FailKind {
    if let Some(e) = err {
        if e.is_canceled() {
            return FailKind::BadResponse;
        }
        if e.is_timeout() {
            return FailKind::Timeout;
        }
        match e {
            MultiDnsError::RateLimited(_) | MultiDnsError::ServerError(_) => {
                return FailKind::RateLimit;
            }
            MultiDnsError::BadPacket(_) | MultiDnsError::ShortPacket => {
                return FailKind::BadResponse;
            }
            _ => return FailKind::Network,
        }
    }
    let Some(wire) = resp else {
        return FailKind::BadResponse;
    };
    let Some(rcode) = wire_rcode(wire) else {
        return FailKind::BadResponse;
    };
    match rcode {
        RCODE_SUCCESS | RCODE_NAME_ERROR => FailKind::None,
        RCODE_REFUSED | RCODE_SERVER_FAILURE => FailKind::RateLimit,
        RCODE_FORMAT_ERROR | RCODE_NOT_IMPLEMENTED => FailKind::BadResponse,
        _ => FailKind::Other,
    }
}

struct MutableMeta {
    failing_query: Option<Vec<u8>>,
    last_valid_sys: Option<SystemTime>,
    last_fail_sys: Option<SystemTime>,
    rr_additive_at: Option<Instant>,
    last_decrease: Option<Instant>,
    last_rate_limit: Option<Instant>,
    probe_cancel: Option<CancelToken>,
}

pub struct ResolverState {
    pub id: String,
    pub cfg: ResolverConfig,
    pub up: Arc<dyn Upstream>,
    pub opts: Arc<Options>,
    state: AtomicI32,

    pub valid_count: AtomicU64,
    pub invalid_count: AtomicU64,
    pub timeout_count: AtomicU64,
    pub rate_limited_count: AtomicU64,
    pub consecutive_fails: AtomicU64,

    pub dgram: Mutex<Option<Arc<Dgram>>>,
    pub inflight: AtomicUsize,
    pub sent: AtomicU64,
    pub last_probe_ns: AtomicU64,
    pub last_send_ns: AtomicU64,
    pub epoch: Instant,

    pub recent_reqs: SlidingCounter,
    pub recent_ok: SlidingCounter,
    pub recent_rl: SlidingCounter,
    pub recent_taught: SlidingCounter,
    pub recent_timeouts: SlidingCounter,
    pub recent_loss: SlidingCounter,

    pub bucket: TokenBucket,
    latency_ewma_ns: AtomicU64,
    latency_var_ns: AtomicU64,

    meta: Mutex<MutableMeta>,
}

impl ResolverState {
    pub fn new(
        id: String,
        cfg: ResolverConfig,
        up: Arc<dyn Upstream>,
        opts: Arc<Options>,
        epoch: Instant,
    ) -> Arc<Self> {
        let initial_rpm = cfg.initial_rpm;
        Arc::new(Self {
            id,
            cfg,
            up,
            opts,
            state: AtomicI32::new(HealthState::Healthy as i32),
            valid_count: AtomicU64::new(0),
            invalid_count: AtomicU64::new(0),
            timeout_count: AtomicU64::new(0),
            rate_limited_count: AtomicU64::new(0),
            consecutive_fails: AtomicU64::new(0),
            dgram: Mutex::new(None),
            inflight: AtomicUsize::new(0),
            sent: AtomicU64::new(0),
            last_probe_ns: AtomicU64::new(0),
            last_send_ns: AtomicU64::new(0),
            epoch,
            recent_reqs: SlidingCounter::new(),
            recent_ok: SlidingCounter::new(),
            recent_rl: SlidingCounter::new(),
            recent_taught: SlidingCounter::new(),
            recent_timeouts: SlidingCounter::new(),
            recent_loss: SlidingCounter::new(),
            bucket: TokenBucket::new(initial_rpm),
            latency_ewma_ns: AtomicU64::new(0),
            latency_var_ns: AtomicU64::new(0),
            meta: Mutex::new(MutableMeta {
                failing_query: None,
                last_valid_sys: None,
                last_fail_sys: None,
                rr_additive_at: None,
                last_decrease: None,
                last_rate_limit: None,
                probe_cancel: None,
            }),
        })
    }

    pub fn current_state(&self) -> HealthState {
        HealthState::from_i32(self.state.load(Ordering::Acquire))
    }

    pub fn set_state(&self, s: HealthState) {
        self.state.store(s as i32, Ordering::Release);
    }

    pub fn set_probe_cancel(&self, token: CancelToken) {
        self.meta.lock().probe_cancel = Some(token);
    }

    pub fn cancel_probe(&self) {
        if let Some(tok) = self.meta.lock().probe_cancel.take() {
            tok.cancel();
        }
    }

    pub fn failing_query(&self) -> Option<Vec<u8>> {
        self.meta.lock().failing_query.clone()
    }

    pub fn mark_recovered(&self, latency: Duration) {
        self.consecutive_fails.store(0, Ordering::Relaxed);
        self.bucket.set_cap(0);
        self.set_state(HealthState::Healthy);
        self.update_latency_ewma(latency);
        let mut g = self.meta.lock();
        g.last_valid_sys = Some(SystemTime::now());
        g.failing_query = None;
    }

    pub fn record(
        &self,
        now: Instant,
        kind: FailKind,
        latency: Duration,
        query: Option<&[u8]>,
    ) {
        self.record_outcome(now, kind, latency, query, true);
    }

    pub fn record_outcome(
        &self,
        now: Instant,
        kind: FailKind,
        latency: Duration,
        query: Option<&[u8]>,
        teach: bool,
    ) {
        self.recent_reqs.add(1);

        match kind {
            FailKind::None => {
                self.valid_count.fetch_add(1, Ordering::Relaxed);
                self.recent_ok.add(1);
                self.consecutive_fails.store(0, Ordering::Relaxed);
                self.update_latency_ewma(latency);
                {
                    let mut g = self.meta.lock();
                    g.last_valid_sys = Some(SystemTime::now());
                    g.failing_query = None;
                }
                self.maybe_additive_increase(now);
                if self.current_state() != HealthState::Healthy && self.bucket.cap() == 0 {
                    self.set_state(HealthState::Healthy);
                }
            }
            FailKind::BadResponse => {}
            FailKind::Timeout => {
                self.timeout_count.fetch_add(1, Ordering::Relaxed);
                self.recent_timeouts.add(1);
                self.invalid_count.fetch_add(1, Ordering::Relaxed);
                self.consecutive_fails.fetch_add(1, Ordering::Relaxed);
                self.meta.lock().last_fail_sys = Some(SystemTime::now());
                if teach {
                    self.recent_loss.add(1);
                }
                if teach
                    && self.recent_ok.sum_last(2) > 0
                    && self.recent_timeouts.sum_last(2) >= 3
                {
                    self.recent_taught.add(1);
                    self.apply_rate_limit_decrease(now, self.opts.rate_limit_drop_factor);
                }
                self.maybe_mark_down(query);
            }
            FailKind::Network => {
                self.invalid_count.fetch_add(1, Ordering::Relaxed);
                self.consecutive_fails.fetch_add(1, Ordering::Relaxed);
                self.meta.lock().last_fail_sys = Some(SystemTime::now());
                self.maybe_mark_down(query);
            }
            FailKind::RateLimit => {
                self.invalid_count.fetch_add(1, Ordering::Relaxed);
                self.rate_limited_count.fetch_add(1, Ordering::Relaxed);
                self.recent_rl.add(1);
                self.consecutive_fails.store(0, Ordering::Relaxed);
                if teach {
                    self.recent_taught.add(1);
                    self.apply_rate_limit_decrease(now, self.opts.rate_limit_decrease_factor);
                } else {
                    let mut g = self.meta.lock();
                    g.last_fail_sys = Some(SystemTime::now());
                    g.last_rate_limit = Some(now);
                }
            }
            FailKind::Other => {
                self.invalid_count.fetch_add(1, Ordering::Relaxed);
                self.meta.lock().last_fail_sys = Some(SystemTime::now());
            }
        }
    }

    fn maybe_mark_down(&self, query: Option<&[u8]>) {
        let threshold = self.opts.down_after_failures.max(1) as u64;
        if self.consecutive_fails.load(Ordering::Relaxed) < threshold {
            return;
        }
        if self.recent_ok.sum_last(3) > 0 {
            return;
        }
        if self.current_state() == HealthState::Down {
            return;
        }
        if let Some(q) = query {
            self.meta.lock().failing_query = Some(q.to_vec());
        }
        self.set_state(HealthState::Down);
    }

    fn apply_rate_limit_decrease(&self, now: Instant, factor: f64) {
        {
            let mut g = self.meta.lock();
            g.last_fail_sys = Some(SystemTime::now());
            if let Some(prev) = g.last_decrease
                && now.saturating_duration_since(prev) < self.opts.rate_limit_recovery_interval
            {
                g.last_rate_limit = Some(now);
                drop(g);
                self.set_state(HealthState::RateLimited);
                return;
            }
            g.last_decrease = Some(now);
            g.last_rate_limit = Some(now);
            g.rr_additive_at = Some(now + self.opts.rate_limit_recovery_interval);
        }

        let window_sec = (self.opts.rate_limit_window.as_secs() as usize).max(1);
        let ok_per_min =
            (self.recent_ok.sum_last(window_sec) as f64) / (window_sec as f64) * 60.0;
        let new_cap = ((ok_per_min * factor) as usize).max(self.opts.rate_limit_floor_rpm);
        self.bucket.set_cap(new_cap);
        self.set_state(HealthState::RateLimited);
    }

    fn maybe_additive_increase(&self, now: Instant) {
        let cap = self.bucket.cap();
        if cap == 0 {
            return;
        }
        let (due, quiet_for) = {
            let mut g = self.meta.lock();
            let is_due = g.rr_additive_at.is_some_and(|at| now >= at);
            if is_due {
                g.rr_additive_at = Some(now + self.opts.rate_limit_recovery_interval);
            }
            let qf = g
                .last_rate_limit
                .map_or(Duration::ZERO, |t| now.saturating_duration_since(t));
            (is_due, qf)
        };
        if !due {
            return;
        }
        let interval_sec = self
            .opts
            .rate_limit_recovery_interval
            .as_secs()
            .max(1) as usize;
        if self.recent_taught.sum_last(interval_sec) > 0 {
            return;
        }
        let step = ((cap as f64 * self.opts.rate_limit_increase_factor) as usize)
            .max(self.opts.rate_limit_additive)
            .max(1);
        let new_cap = cap.saturating_add(step);
        let not_limiting = !self.bucket.denied_within(now, self.opts.rate_limit_uncap_after);
        if (self.opts.rate_limit_uncap_rpm > 0 && new_cap >= self.opts.rate_limit_uncap_rpm)
            || (quiet_for >= self.opts.rate_limit_uncap_after && not_limiting)
        {
            self.bucket.set_cap(0);
            self.set_state(HealthState::Healthy);
            return;
        }
        self.bucket.set_cap(new_cap);
    }

    pub fn loss_rate(&self) -> f64 {
        let sent = self.recent_reqs.sum_last(10);
        if sent == 0 {
            0.0
        } else {
            self.recent_loss.sum_last(10) as f64 / sent as f64
        }
    }

    pub fn reject_rate(&self) -> f64 {
        let sent = self.recent_reqs.sum_last(10);
        if sent == 0 {
            0.0
        } else {
            (self.recent_rl.sum_last(10) + self.recent_timeouts.sum_last(10)) as f64 / sent as f64
        }
    }

    pub fn cost(&self, unmeasured: Duration) -> f64 {
        let mut lat = self.latency_ewma();
        if lat.is_zero() {
            lat = unmeasured;
        }
        if lat.is_zero() {
            lat = Duration::from_millis(1);
        }
        let inflight = self.inflight.load(Ordering::Relaxed) as f64;
        (lat.as_nanos() as f64) * (1.0 + self.loss_rate()) * (1.0 + inflight / 16.0)
    }

    pub fn attempt_timeout(&self) -> Duration {
        let cap = self.cfg.timeout;
        if self.opts.disable_adaptive_timeout || cap.is_zero() {
            return cap;
        }
        let ewma = self.latency_ewma();
        if ewma.is_zero() {
            return cap;
        }
        let adaptive = ewma.saturating_add(self.latency_var().saturating_mul(4));
        adaptive.clamp(self.opts.adaptive_timeout_min, cap)
    }

    pub fn hedge_delay(&self) -> Duration {
        if !self.opts.hedge_delay.is_zero() {
            return self.opts.hedge_delay;
        }
        let loss_window = self.opts.hedge_loss_window.as_secs().max(1) as usize;
        if self.recent_timeouts.sum_last(loss_window) == 0 {
            return self.attempt_timeout();
        }
        let mut delay = self.latency_ewma().saturating_add(self.latency_var().saturating_mul(2));
        if delay.is_zero() {
            delay = self.opts.hedge_min_delay.saturating_mul(3);
        }
        if delay < self.opts.hedge_min_delay {
            delay = self.opts.hedge_min_delay;
        }
        let timeout = self.attempt_timeout();
        if !timeout.is_zero() && delay > timeout {
            delay = timeout;
        }
        delay
    }

    pub fn update_latency_ewma(&self, latency: Duration) {
        let sample = latency.as_nanos().min(u128::from(u64::MAX / 8)) as u64;
        let cur = self.latency_ewma_ns.load(Ordering::Relaxed);
        if cur == 0 {
            self.latency_ewma_ns.store(sample.max(1), Ordering::Relaxed);
            self.latency_var_ns.store((sample / 2).max(1), Ordering::Relaxed);
            return;
        }
        let dev = sample.abs_diff(cur);
        let prev_var = self.latency_var_ns.load(Ordering::Relaxed);
        self.latency_var_ns
            .store((prev_var * 3 + dev) / 4, Ordering::Relaxed);
        self.latency_ewma_ns
            .store((cur * 7 + sample) / 8, Ordering::Relaxed);
    }

    pub fn latency_ewma(&self) -> Duration {
        Duration::from_nanos(self.latency_ewma_ns.load(Ordering::Relaxed))
    }

    pub fn latency_var(&self) -> Duration {
        Duration::from_nanos(self.latency_var_ns.load(Ordering::Relaxed))
    }

    pub fn snapshot(&self) -> ResolverStat {
        let (last_valid, last_fail) = {
            let g = self.meta.lock();
            (g.last_valid_sys, g.last_fail_sys)
        };
        ResolverStat {
            id: self.id.clone(),
            name: self.cfg.name.clone(),
            state: self.current_state().as_str().to_string(),
            valid_count: self.valid_count.load(Ordering::Relaxed),
            invalid_count: self.invalid_count.load(Ordering::Relaxed),
            timeout_count: self.timeout_count.load(Ordering::Relaxed),
            rate_limited: self.rate_limited_count.load(Ordering::Relaxed),
            current_rpm_cap: self.bucket.cap(),
            recent_rpm: self.recent_reqs.sum(),
            in_flight: self.inflight.load(Ordering::Relaxed),
            sent: self.sent.load(Ordering::Relaxed),
            loss_rate: self.loss_rate(),
            latency_ewma: self.latency_ewma(),
            last_valid,
            last_fail,
        }
    }

    pub fn info(&self) -> ResolverInfo {
        ResolverInfo {
            id: self.id.clone(),
            name: self.cfg.name.clone(),
            protocol: self.cfg.protocol,
            address: self.cfg.address.clone(),
            weight: self.cfg.weight,
        }
    }
}

pub fn best_latency(resolvers: &[Arc<ResolverState>]) -> Duration {
    let mut best = Duration::ZERO;
    for r in resolvers {
        let l = r.latency_ewma();
        if !l.is_zero() && (best.is_zero() || l < best) {
            best = l;
        }
    }
    best
}
