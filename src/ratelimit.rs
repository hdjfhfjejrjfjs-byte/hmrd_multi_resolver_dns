use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;

/// Counts events over a 60-second sliding window (1 bucket per second).
pub struct SlidingCounter {
    inner: Mutex<SlidingInner>,
}

struct SlidingInner {
    buckets: [u64; 60],
    last_sec: u64,
}

impl Default for SlidingCounter {
    fn default() -> Self {
        Self::new()
    }
}

impl SlidingCounter {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(SlidingInner {
                buckets: [0; 60],
                last_sec: 0,
            }),
        }
    }

    fn now_unix_sec() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    pub fn add(&self, n: u64) {
        let sec = Self::now_unix_sec();
        let mut g = self.inner.lock();
        g.advance(sec);
        g.buckets[(sec % 60) as usize] += n;
    }

    pub fn sum(&self) -> u64 {
        let sec = Self::now_unix_sec();
        let mut g = self.inner.lock();
        g.advance(sec);
        g.buckets.iter().sum()
    }

    pub fn sum_last(&self, seconds: usize) -> u64 {
        let span = seconds.clamp(1, 60) as u64;
        let sec = Self::now_unix_sec();
        let mut g = self.inner.lock();
        g.advance(sec);
        let mut total = 0u64;
        for i in 0..span {
            if sec >= i {
                total += g.buckets[((sec - i) % 60) as usize];
            }
        }
        total
    }
}

impl SlidingInner {
    fn advance(&mut self, now_sec: u64) {
        if self.last_sec == 0 {
            self.last_sec = now_sec;
            return;
        }
        if now_sec <= self.last_sec {
            return;
        }
        let gap = now_sec - self.last_sec;
        if gap >= 60 {
            self.buckets = [0; 60];
        } else {
            for i in 1..=gap {
                self.buckets[((self.last_sec + i) % 60) as usize] = 0;
            }
        }
        self.last_sec = now_sec;
    }
}

struct BucketInner {
    cap_per_min: usize,
    tokens: f64,
    burst: f64,
    last_refill: Option<Instant>,
    last_denied: Option<Instant>,
}

/// Token bucket enforcing a learned requests-per-minute (RPM) cap.
/// `cap_per_min == 0` means uncapped.
pub struct TokenBucket {
    inner: Mutex<BucketInner>,
}

impl TokenBucket {
    pub fn new(cap_per_min: usize) -> Self {
        let tb = Self {
            inner: Mutex::new(BucketInner {
                cap_per_min: 0,
                tokens: 0.0,
                burst: 0.0,
                last_refill: None,
                last_denied: None,
            }),
        };
        tb.set_cap(cap_per_min);
        tb
    }

    pub fn set_cap(&self, cap_per_min: usize) {
        let mut g = self.inner.lock();
        g.cap_per_min = cap_per_min;
        if cap_per_min == 0 {
            g.tokens = 0.0;
            g.burst = 0.0;
            return;
        }
        let burst = ((cap_per_min as f64) / 60.0).clamp(2.0, cap_per_min as f64);
        g.burst = burst;
        if g.tokens > burst || g.tokens <= 0.0 {
            g.tokens = burst;
        }
    }

    pub fn cap(&self) -> usize {
        self.inner.lock().cap_per_min
    }

    pub fn level(&self, now: Instant) -> f64 {
        let mut g = self.inner.lock();
        if g.cap_per_min == 0 || g.burst <= 0.0 {
            return 1.0;
        }
        g.refill(now);
        g.tokens / g.burst
    }

    pub fn available(&self, now: Instant) -> bool {
        let mut g = self.inner.lock();
        if g.cap_per_min == 0 {
            return true;
        }
        g.refill(now);
        g.tokens >= 1.0
    }

    pub fn try_acquire(&self, now: Instant) -> bool {
        let mut g = self.inner.lock();
        if g.cap_per_min == 0 {
            return true;
        }
        g.refill(now);
        if g.tokens >= 1.0 {
            g.tokens -= 1.0;
            true
        } else {
            g.last_denied = Some(now);
            false
        }
    }

    pub fn denied_within(&self, now: Instant, window: Duration) -> bool {
        let g = self.inner.lock();
        g.last_denied
            .is_some_and(|denied| now.saturating_duration_since(denied) < window)
    }
}

impl BucketInner {
    fn refill(&mut self, now: Instant) {
        let Some(prev) = self.last_refill else {
            self.last_refill = Some(now);
            return;
        };
        if now <= prev {
            return;
        }
        let elapsed = now.duration_since(prev).as_secs_f64();
        self.tokens = (self.tokens + elapsed * (self.cap_per_min as f64 / 60.0)).min(self.burst);
        self.last_refill = Some(now);
    }
}
