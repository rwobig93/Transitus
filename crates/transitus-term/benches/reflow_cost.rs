//! Reflow cost against scrollback size: a terminal with 1 000 to 1 000 000 lines of history
//! printed at 120 columns is re-wrapped to 80 (narrower, rows multiply) and to 200 columns
//! (wider, rows merge). Three things are measured per size, because they answer different
//! questions:
//!
//! - `sync_resize/<lines>`: the `Grid::resize` call alone - the only part that blocks the
//!   caller before the UI can draw; older history is left pending.
//! - `reflow_step/<lines>`: one `reflow_step(REFLOW_STEP_ROWS)` on a terminal with pending
//!   history - the longest stall between two UI frames while the rest re-wraps.
//! - `full_narrow/<lines>` and `full_wide/<lines>`: `resize` plus every step to completion
//!   (`reflow::reflow`) - total work, reported as time and lines per second.
//!
//! No pass/fail threshold; the numbers below are the baseline to compare against.
//!
//! Baseline (2026-09-28, rustc 1.98.1, `cargo bench -p transitus-term --bench reflow_cost --
//! --warm-up-time 1 --measurement-time 5`, Intel Xeon Platinum 8168 2.7 GHz, 32 GB,
//! Windows 11; median of 10 samples; the throughput column only means something for
//! `full_*`, the other two report one call):
//!
//! ```text
//! lines       sync_resize   reflow_step(1024)   full_narrow (120 -> 80)   full_wide (120 -> 200)
//! 1 000       105 us        2.0 ms              2.5 ms                    2.0 ms
//! 10 000      111 us        2.0 ms              23.8 ms                   20.5 ms
//! 100 000     163 us        2.7 ms              278 ms                    268 ms
//! 1 000 000   214 us        4.5 ms              3.03 s                    2.46 s
//! ```
//!
//! Total cost is linear in history (about 330 000 to 410 000 lines per second, so about 3 s
//! for a full 1M line scrollback) while the two figures a UI feels stay flat: the blocking
//! `resize` call is 0.1 to 0.2 ms at every size and the longest stall between frames while
//! the rest re-wraps is one step, 2 to 4.5 ms. A step handles about 1024 rows, so the
//! 1 000 line history (roughly 1 200 rows) is nearly a single step, which is why its
//! `reflow_step` time is close to the larger sizes.

mod common;

use std::hint::black_box;
use std::time::Duration;

use common::{ascii_line, print_line, typical_len};
use criterion::{BatchSize, BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use transitus_term::grid::Grid;
use transitus_term::reflow::{REFLOW_STEP_ROWS, reflow};
use transitus_term::scrollback::{Scrollback, ScrollbackConfig};

const SIZES: [usize; 4] = [1_000, 10_000, 100_000, 1_000_000];
const ROWS: usize = 24;
const START_COLS: usize = 120;

/// A terminal with `lines` lines of history at [`START_COLS`] columns.
fn build(lines: usize) -> (Grid, Scrollback) {
    let mut grid = Grid::new(ROWS, START_COLS);
    let mut sb = Scrollback::new(ScrollbackConfig {
        max_lines: lines + ROWS,
        max_bytes: usize::MAX,
    });
    // Long lines (up to 127 characters at 120 columns) make some lines wrap already; every
    // 16th line is 400 characters so narrowing produces multi-row logical lines.
    for i in 0..lines + ROWS {
        let len = if i % 16 == 0 { 400 } else { typical_len(i) };
        print_line(&mut grid, &mut sb, &ascii_line(i, len));
    }
    (grid, sb)
}

fn bench_reflow(c: &mut Criterion) {
    let mut group = c.benchmark_group("reflow");
    group.sample_size(10);
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(5));

    for lines in SIZES {
        let (grid, sb) = build(lines);
        group.throughput(Throughput::Elements(lines as u64));

        group.bench_with_input(BenchmarkId::new("sync_resize", lines), &lines, |b, _| {
            b.iter_batched(
                || (grid.clone(), sb.clone()),
                |(mut grid, mut sb)| {
                    black_box(grid.resize(&mut sb, ROWS, 80));
                    (grid, sb)
                },
                BatchSize::PerIteration,
            );
        });

        group.bench_with_input(BenchmarkId::new("reflow_step", lines), &lines, |b, _| {
            b.iter_batched(
                || {
                    let (mut grid, mut sb) = (grid.clone(), sb.clone());
                    let _ = grid.resize(&mut sb, ROWS, 80);
                    (grid, sb)
                },
                |(mut grid, mut sb)| {
                    black_box(grid.reflow_step(&mut sb, REFLOW_STEP_ROWS));
                    (grid, sb)
                },
                BatchSize::PerIteration,
            );
        });

        for (name, cols) in [("full_narrow", 80), ("full_wide", 200)] {
            group.bench_with_input(BenchmarkId::new(name, lines), &lines, |b, _| {
                b.iter_batched(
                    || (grid.clone(), sb.clone()),
                    |(mut grid, mut sb)| {
                        reflow(&mut grid, &mut sb, cols);
                        (grid, sb)
                    },
                    BatchSize::PerIteration,
                );
            });
        }
    }
    group.finish();
}

criterion_group!(benches, bench_reflow);
criterion_main!(benches);
