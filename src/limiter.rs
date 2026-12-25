//! Token buckets: up to `burst` actions at once, refilling at a steady rate.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const PRUNE_THRESHOLD: usize = 10_000;

#[derive(Clone, Copy, Debug)]
pub struct Rate {
    burst: f64,
    per_token: Duration,
}

impl Rate {
    /// `burst` tokens, refilling `refill` tokens per `window`. Zero disables the limit.
    pub fn new(burst: u32, refill: u32, window: Duration) -> Self {
        if burst == 0 || refill == 0 {
            return Self {
                burst: 0.0,
                per_token: Duration::ZERO,
            };
        }
        Self {
            burst: f64::from(burst),
            per_token: window / refill,
        }
    }

    fn is_disabled(&self) -> bool {
        self.burst == 0.0
    }
}

#[derive(Clone, Debug)]
pub struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    pub fn full(rate: &Rate, now: Instant) -> Self {
        Self {
            tokens: rate.burst,
            last: now,
        }
    }

    /// Takes a token, or returns how long until one is available.
    pub fn take(&mut self, rate: &Rate, now: Instant) -> Result<(), Duration> {
        if rate.is_disabled() {
            return Ok(());
        }
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed / rate.per_token.as_secs_f64()).min(rate.burst);
        self.last = now;

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            Err(rate.per_token.mul_f64(1.0 - self.tokens))
        }
    }

    fn is_full(&self, rate: &Rate, now: Instant) -> bool {
        let missing = rate.burst - self.tokens;
        now.saturating_duration_since(self.last) >= rate.per_token.mul_f64(missing.max(0.0))
    }
}

struct Buckets<K> {
    map: HashMap<K, Bucket>,
    prune_at: usize,
}

/// One bucket per key. A key without a bucket is treated as full.
pub struct KeyedLimiter<K> {
    rate: Rate,
    buckets: Mutex<Buckets<K>>,
}

impl<K: Hash + Eq + Clone> KeyedLimiter<K> {
    pub fn new(rate: Rate) -> Self {
        let buckets = Buckets {
            map: HashMap::new(),
            prune_at: PRUNE_THRESHOLD,
        };
        Self {
            rate,
            buckets: Mutex::new(buckets),
        }
    }

    pub fn take(&self, key: &K, now: Instant) -> Result<(), Duration> {
        if self.rate.is_disabled() {
            return Ok(());
        }
        let mut buckets = self.buckets.lock().unwrap();
        let result = buckets
            .map
            .entry(key.clone())
            .or_insert_with(|| Bucket::full(&self.rate, now))
            .take(&self.rate, now);

        // Full buckets are the same as missing ones, so they can be dropped.
        // Rescan only after the map doubles, so many active keys can't make every take O(n).
        if buckets.map.len() > buckets.prune_at {
            buckets.map.retain(|_, b| !b.is_full(&self.rate, now));
            buckets.prune_at = PRUNE_THRESHOLD.max(buckets.map.len() * 2);
        }
        result
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.buckets.lock().unwrap().map.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: Duration = Duration::from_secs(1);

    #[test]
    fn burst_then_refill() {
        let rate = Rate::new(3, 1, SEC);
        let t0 = Instant::now();
        let mut bucket = Bucket::full(&rate, t0);

        for _ in 0..3 {
            assert!(bucket.take(&rate, t0).is_ok());
        }
        assert_eq!(bucket.take(&rate, t0), Err(SEC));
        assert!(bucket.take(&rate, t0 + SEC / 2).is_err());
        assert!(bucket.take(&rate, t0 + SEC).is_ok());
        assert!(bucket.take(&rate, t0 + SEC).is_err());

        // Refill stops at the burst size.
        let later = t0 + SEC * 100;
        for _ in 0..3 {
            assert!(bucket.take(&rate, later).is_ok());
        }
        assert!(bucket.take(&rate, later).is_err());
    }

    #[test]
    fn zero_disables() {
        let now = Instant::now();
        for rate in [Rate::new(0, 10, SEC), Rate::new(10, 0, SEC)] {
            let mut bucket = Bucket::full(&rate, now);
            let limiter = KeyedLimiter::new(rate);
            for _ in 0..1000 {
                assert!(bucket.take(&rate, now).is_ok());
                assert!(limiter.take(&1, now).is_ok());
            }
            assert_eq!(limiter.len(), 0);
        }
    }

    #[test]
    fn keys_are_independent() {
        let limiter = KeyedLimiter::new(Rate::new(1, 1, SEC * 60));
        let now = Instant::now();
        assert!(limiter.take(&"a", now).is_ok());
        assert!(limiter.take(&"a", now).is_err());
        assert!(limiter.take(&"b", now).is_ok());
    }

    #[test]
    fn prunes_refilled_buckets() {
        let limiter = KeyedLimiter::new(Rate::new(1, 1, SEC));
        let t0 = Instant::now();
        for key in 0..PRUNE_THRESHOLD {
            assert!(limiter.take(&key, t0).is_ok());
        }
        let t1 = t0 + SEC * 2;
        assert!(limiter.take(&usize::MAX, t1).is_ok());
        assert_eq!(limiter.len(), 1);
    }

    #[test]
    fn keeps_buckets_that_are_not_full() {
        let limiter = KeyedLimiter::new(Rate::new(1, 1, SEC));
        let now = Instant::now();
        for key in 0..=PRUNE_THRESHOLD {
            assert!(limiter.take(&key, now).is_ok());
        }
        assert_eq!(limiter.len(), PRUNE_THRESHOLD + 1);
        assert!(limiter.take(&0, now).is_err());
    }
}
