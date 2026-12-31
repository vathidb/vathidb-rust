//! Timing: run a closure many times and report latency percentiles and throughput.

use std::time::{Duration, Instant};

/// One benchmark result, printed as a CSV row.
pub struct Row {
    pub group: &'static str,
    pub name: String,
    pub bytes: usize,
    pub samples: Vec<Duration>,
}

/// Time `f` once per iteration; each call is one sample.
pub fn measure(iterations: usize, mut f: impl FnMut(usize)) -> Vec<Duration> {
    (0..iterations)
        .map(|i| {
            let start = Instant::now();
            f(i);
            start.elapsed()
        })
        .collect()
}

pub const HEADER: &str = "group,name,bytes,samples,p50_us,p95_us,p99_us,mean_us,ops_per_sec";

impl Row {
    pub fn csv(&self) -> String {
        let mut sorted = self.samples.clone();
        sorted.sort();
        let pct = |p: f64| micros(sorted[((sorted.len() - 1) as f64 * p) as usize]);
        let total: Duration = sorted.iter().sum();
        let mean = total.as_secs_f64() / sorted.len() as f64;
        format!(
            "{},{},{},{},{:.1},{:.1},{:.1},{:.1},{:.1}",
            self.group,
            self.name,
            self.bytes,
            sorted.len(),
            pct(0.50),
            pct(0.95),
            pct(0.99),
            mean * 1e6,
            1.0 / mean
        )
    }
}

fn micros(d: Duration) -> f64 {
    d.as_secs_f64() * 1e6
}

/// Small deterministic generator, so every run uses the same workload.
pub struct XorShift(pub u64);

impl XorShift {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}
