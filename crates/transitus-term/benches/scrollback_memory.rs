//! Scrollback memory per line at 1 000 000 lines (the Alacritty #3650 / #9049 bloat this
//! design avoids: empty cells stored for every row). A counting global allocator measures
//! the heap bytes actually retained by the history (not the row accounting the scrollback
//! keeps for its own byte cap), and the same numbers are reported next to
//! `Scrollback::byte_size()` so the two can be compared. Criterion additionally times
//! filling 1M lines. No pass/fail threshold; the target is at most 20 bytes per stored
//! character for typical text.
//!
//! Each variant prints one report line to stderr before the timing run:
//! `memory <variant>: <rows> rows, <lines> lines, <chars> chars, heap <bytes> B (<b/line>
//! B/line, <b/char> B/char), accounted <bytes> B`.
//!
//! A cell is 8 bytes and a `Row` struct 64 bytes, so short lines cost more per character
//! because that fixed row overhead is spread over few characters, and trailing blanks are
//! not stored. A CJK character occupies two cells and is the densest case. The scrollback's
//! own accounting (`byte_size`, which the byte cap uses) runs slightly below the measured
//! heap, consistent with unaccounted slack in the row ring buffer.

// The counting allocator needs `unsafe impl GlobalAlloc`; this bench crate is the only
// place in the workspace that does. Workspace policy (`unsafe_code = "deny"`) is relaxed for
// this file only, and the single unsafe block carries its SAFETY justification.
#![allow(unsafe_code)]

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{ascii_line, print_line, typical_len};
use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use transitus_term::grid::Grid;
use transitus_term::scrollback::{Scrollback, ScrollbackConfig};

/// Delegates to the system allocator while tracking live heap bytes.
struct CountingAlloc {
    live: AtomicUsize,
}

impl CountingAlloc {
    fn live(&self) -> usize {
        self.live.load(Ordering::Relaxed)
    }
}

// SAFETY: every method forwards to `System` with the caller's arguments unchanged, so
// `System`'s guarantees carry over; the counter is only bookkeeping.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            self.live.fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        self.live.fetch_sub(layout.size(), Ordering::Relaxed);
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            self.live.fetch_add(layout.size(), Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            self.live.fetch_add(new_size, Ordering::Relaxed);
            self.live.fetch_sub(layout.size(), Ordering::Relaxed);
        }
        new_ptr
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc {
    live: AtomicUsize::new(0),
};

const LINES: usize = 1_000_000;
const ROWS: usize = 24;

/// One content shape: how long each line is and the window it is printed in.
struct Variant {
    name: &'static str,
    cols: usize,
    line: fn(usize) -> String,
}

fn typical(i: usize) -> String {
    ascii_line(i, typical_len(i))
}

fn short(i: usize) -> String {
    ascii_line(i, 4 + i % 9)
}

fn wrapped(i: usize) -> String {
    ascii_line(i, 300)
}

fn cjk(i: usize) -> String {
    let mut line = String::new();
    for k in 0..30 {
        line.push(char::from_u32(0x4e00 + ((i * 31 + k * 17) % 2000) as u32).unwrap_or('?'));
    }
    line
}

fn emoji_clusters(i: usize) -> String {
    let mut line = String::new();
    for k in 0..12 {
        match (i + k) % 3 {
            0 => line.push_str("\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}"),
            1 => line.push_str("e\u{301}"),
            _ => line.push_str("\u{1f1e9}\u{1f1ea}"),
        }
    }
    line
}

const VARIANTS: [Variant; 5] = [
    Variant {
        name: "typical_120col",
        cols: 120,
        line: typical,
    },
    Variant {
        name: "short_200col",
        cols: 200,
        line: short,
    },
    Variant {
        name: "wrapped_80col",
        cols: 80,
        line: wrapped,
    },
    Variant {
        name: "cjk_wide_80col",
        cols: 80,
        line: cjk,
    },
    Variant {
        name: "emoji_clusters_80col",
        cols: 80,
        line: emoji_clusters,
    },
];

fn config() -> ScrollbackConfig {
    ScrollbackConfig {
        max_lines: LINES,
        max_bytes: usize::MAX,
    }
}

/// Prints `lines` lines and returns the terminal plus the number of characters printed.
fn fill(variant: &Variant, lines: usize) -> (Grid, Scrollback, usize) {
    let mut grid = Grid::new(ROWS, variant.cols);
    let mut sb = Scrollback::new(config());
    let mut chars = 0;
    for i in 0..lines {
        let text = (variant.line)(i);
        chars += text.chars().count();
        print_line(&mut grid, &mut sb, &text);
    }
    (grid, sb, chars)
}

fn report_memory() {
    for variant in &VARIANTS {
        let before = ALLOC.live();
        // The 24-row screen is included in `heap`; it is a fixed cost, not per line.
        let (grid, sb, chars) = fill(variant, LINES + ROWS);
        let heap = ALLOC.live().saturating_sub(before);
        let (rows, lines, accounted) = (sb.len(), sb.line_count(), sb.byte_size());
        black_box(&grid);
        eprintln!(
            "memory {}: {rows} rows, {lines} lines, {chars} chars, heap {heap} B ({:.1} B/line, {:.2} B/char), accounted {accounted} B ({:.1} B/line)",
            variant.name,
            heap as f64 / lines as f64,
            heap as f64 / chars as f64,
            accounted as f64 / lines as f64,
        );
        black_box(&sb);
    }
}

fn bench_fill(c: &mut Criterion) {
    report_memory();
    let mut group = c.benchmark_group("scrollback_memory");
    group.sample_size(10);
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(8));
    group.throughput(Throughput::Elements(LINES as u64));
    let variant = &VARIANTS[0];
    group.bench_function("fill_1m_typical_lines", |b| {
        b.iter_batched(
            || (),
            |()| fill(variant, black_box(LINES)),
            BatchSize::PerIteration,
        );
    });
    group.finish();
}

criterion_group!(benches, bench_fill);
criterion_main!(benches);
