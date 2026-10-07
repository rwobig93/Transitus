//! Shared helpers of the performance review harness (11-2): process memory and CPU readings,
//! percentile summaries and the one-line `PERF` report format the scripts collect.
//!
//! Included by the ignored perf tests with `#[path = ".../perf_support.rs"] mod perf_support;`
//! so nothing in the product crates changes. Workspace policy (`unsafe_code = "deny"`) is
//! relaxed for this file only: Windows needs two kernel32 calls to read the numbers, and the
//! blocks carry their SAFETY justification.
//!
//! Output contract: every measurement ends with one line on stdout,
//! `PERF <metric> key=value key=value ...`, which `scripts/perf-review/*` grep into the raw
//! data folder.

#![allow(unsafe_code, dead_code)]

use std::time::Duration;

/// One reading of this process's memory and CPU time.
#[derive(Clone, Copy, Debug)]
pub struct ProcStats {
    /// Memory only this process owns (Windows PrivateUsage, Linux RssAnon), bytes.
    pub private_bytes: u64,
    /// Resident set (Windows working set, Linux VmRSS), bytes.
    pub resident_bytes: u64,
    /// Highest resident set so far (Windows PeakWorkingSetSize, Linux VmHWM), bytes.
    pub peak_resident_bytes: u64,
    /// User plus kernel CPU time of the whole process.
    pub cpu: Duration,
}

impl ProcStats {
    /// Reads the current numbers.
    pub fn now() -> Self {
        imp::read()
    }

    /// Private bytes in MiB for reports.
    pub fn private_mib(&self) -> f64 {
        self.private_bytes as f64 / (1024.0 * 1024.0)
    }

    /// Signed private-bytes change from `earlier` to `self`.
    pub fn private_delta(&self, earlier: &Self) -> i64 {
        self.private_bytes as i64 - earlier.private_bytes as i64
    }
}

#[cfg(windows)]
mod imp {
    use super::{Duration, ProcStats};
    use std::ffi::c_void;

    #[repr(C)]
    struct MemoryCountersEx {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
        private_usage: usize,
    }

    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    impl FileTime {
        fn ticks(self) -> u64 {
            (u64::from(self.high) << 32) | u64::from(self.low)
        }
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            counters: *mut MemoryCountersEx,
            cb: u32,
        ) -> i32;
        fn GetProcessTimes(
            process: *mut c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
    }

    pub fn read() -> ProcStats {
        let mut memory = MemoryCountersEx {
            cb: size_of::<MemoryCountersEx>() as u32,
            page_fault_count: 0,
            peak_working_set_size: 0,
            working_set_size: 0,
            quota_peak_paged_pool_usage: 0,
            quota_paged_pool_usage: 0,
            quota_peak_non_paged_pool_usage: 0,
            quota_non_paged_pool_usage: 0,
            pagefile_usage: 0,
            peak_pagefile_usage: 0,
            private_usage: 0,
        };
        let (mut creation, mut exit, mut kernel, mut user) = (
            FileTime::default(),
            FileTime::default(),
            FileTime::default(),
            FileTime::default(),
        );
        // SAFETY: GetCurrentProcess returns a pseudo handle that needs no closing; both
        // out-structures are properly sized, initialised, and live for the calls.
        let ok = unsafe {
            let process = GetCurrentProcess();
            let memory_ok =
                K32GetProcessMemoryInfo(process, &mut memory, size_of::<MemoryCountersEx>() as u32);
            let times_ok =
                GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user);
            memory_ok != 0 && times_ok != 0
        };
        assert!(ok, "reading process counters failed");
        // FILETIME ticks are 100 ns.
        let cpu = Duration::from_nanos((kernel.ticks() + user.ticks()) * 100);
        ProcStats {
            private_bytes: memory.private_usage as u64,
            resident_bytes: memory.working_set_size as u64,
            peak_resident_bytes: memory.peak_working_set_size as u64,
            cpu,
        }
    }
}

#[cfg(unix)]
mod imp {
    use super::{Duration, ProcStats};

    fn status_kib(status: &str, key: &str) -> u64 {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
            .unwrap_or(0)
    }

    pub fn read() -> ProcStats {
        let status = std::fs::read_to_string("/proc/self/status").expect("/proc/self/status");
        // Fields 14 and 15 (utime, stime) of /proc/self/stat, after the parenthesised name.
        let stat = std::fs::read_to_string("/proc/self/stat").expect("/proc/self/stat");
        let after_name = stat.rsplit_once(')').map_or("", |(_, rest)| rest);
        let fields: Vec<&str> = after_name.split_whitespace().collect();
        let ticks: u64 = [11, 12]
            .iter()
            .filter_map(|&i| fields.get(i).and_then(|f| f.parse::<u64>().ok()))
            .sum();
        // USER_HZ is 100 on every Linux target this project builds for.
        ProcStats {
            private_bytes: status_kib(&status, "RssAnon:") * 1024,
            resident_bytes: status_kib(&status, "VmRSS:") * 1024,
            peak_resident_bytes: status_kib(&status, "VmHWM:") * 1024,
            cpu: Duration::from_millis(ticks * 10),
        }
    }
}

/// A set of duration samples with the percentiles the thresholds use.
#[derive(Default)]
pub struct Samples {
    values: Vec<Duration>,
}

impl Samples {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, value: Duration) {
        self.values.push(value);
    }

    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// The `p`th percentile (0.0..=1.0), nearest rank.
    pub fn percentile(&self, p: f64) -> Duration {
        assert!(!self.values.is_empty(), "no samples");
        let mut sorted = self.values.clone();
        sorted.sort();
        let rank = ((sorted.len() as f64) * p).ceil() as usize;
        sorted[rank.clamp(1, sorted.len()) - 1]
    }

    pub fn max(&self) -> Duration {
        self.values.iter().copied().max().expect("no samples")
    }

    /// `p50_ms=.. p95_ms=.. p99_ms=.. max_ms=.. n=..` for a PERF line.
    pub fn summary(&self) -> String {
        format!(
            "n={} p50_ms={:.3} p95_ms={:.3} p99_ms={:.3} max_ms={:.3}",
            self.len(),
            ms(self.percentile(0.50)),
            ms(self.percentile(0.95)),
            ms(self.percentile(0.99)),
            ms(self.max()),
        )
    }
}

/// Milliseconds as a float.
pub fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}

/// Prints the one-line report the scripts collect (see the module docs).
pub fn report(metric: &str, fields: &str) {
    println!("PERF {metric} os={} {fields}", std::env::consts::OS);
}

/// Waits until the allocator and background tasks quiesce: a short sleep, then the readings
/// the caller takes are repeatable. Returns the stats afterwards.
pub fn settle(pause: Duration) -> ProcStats {
    std::thread::sleep(pause);
    ProcStats::now()
}
