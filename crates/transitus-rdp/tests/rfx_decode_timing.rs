//! RemoteFX tile decode timing harness for the release profile experiment (31-15) and for the
//! ironrdp-graphics upgrade check.
//!
//! Synthetic 64x64 tiles (flat, gradient and gradient plus noise; no recording of real RemoteFX
//! traffic exists) are encoded with the graphics crate and the decode path of
//! `ironrdp-session` is timed on them: RLGR decode, subband reconstruction, dequantisation,
//! inverse DWT, then YCbCr to RGBA.
//!
//! The timing test is ignored and asserts nothing about speed:
//! `cargo test --release -p transitus-rdp --test rfx_decode_timing -- --ignored --nocapture`.
//! The plain round-trip test keeps the harness honest.

use std::hint::black_box;
use std::time::{Duration, Instant};

use ironrdp_graphics::color_conversion::{self, YCbCrBuffer};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_graphics::{dwt, quantization, rlgr, subband_reconstruction};
use ironrdp_pdu::codecs::rfx::{EntropyAlgorithm, Quant};

const SIDE: usize = 64;
const SAMPLES: usize = SIDE * SIDE;
const RGBA_LEN: usize = SAMPLES * 4;
/// Where the LL3 subband starts in a coefficient plane; it is stored as differences.
const LL3_START: usize = 4032;
const ENCODED_CAPACITY: usize = SAMPLES * 4;
/// The entropy coding the timing uses; RLGR1 round-trips since ironrdp-graphics 0.10 (PR 1179).
const ENTROPY: EntropyAlgorithm = EntropyAlgorithm::Rlgr1;
/// The encoder floors instead of rounding, so the default (server) quantisation is too coarse to
/// compare pixels; the round-trip test uses the finest step, the timing the server default.
const FINE_QUANT: Quant = Quant {
    ll3: 6,
    lh3: 6,
    hl3: 6,
    hh3: 6,
    lh2: 6,
    hl2: 6,
    hh2: 6,
    lh1: 6,
    hl1: 6,
    hh1: 6,
};
const SEED: u64 = 0x9E37_79B9_7F4A_7C15;
const TILES_PER_KIND: usize = 32;
const ROUNDS: usize = 30;
const RUNS: usize = 5;

/// xorshift64*, enough to make the tile set deterministic without a dependency.
struct Rng(u64);

impl Rng {
    fn draw(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// A value in `low..=high`.
    fn between(&mut self, low: i32, high: i32) -> i32 {
        let span = u64::try_from(high - low + 1).expect("a non-empty range");
        low + i32::try_from((self.draw() >> 33) % span).expect("a small value")
    }
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Flat,
    Gradient,
    Noisy,
}

impl Kind {
    const ALL: [Kind; 3] = [Kind::Flat, Kind::Gradient, Kind::Noisy];

    /// An opaque RGBA tile of this kind.
    fn pixels(self, rng: &mut Rng) -> Vec<u8> {
        let sloped = !matches!(self, Kind::Flat);
        let noise = if matches!(self, Kind::Noisy) { 16 } else { 0 };
        // Per channel: base value, then the horizontal and vertical slope in quarter steps.
        let channels: [[i32; 3]; 3] = std::array::from_fn(|_| {
            let base = rng.between(0, 255);
            if sloped {
                [base, rng.between(-2, 2), rng.between(-2, 2)]
            } else {
                [base, 0, 0]
            }
        });
        let mut rgba = Vec::with_capacity(RGBA_LEN);
        for y in 0..SIDE as i32 {
            for x in 0..SIDE as i32 {
                for [base, dx, dy] in channels {
                    let jitter = if noise > 0 {
                        rng.between(-noise, noise)
                    } else {
                        0
                    };
                    let value = (base + (dx * x + dy * y) / 4 + jitter).clamp(0, 255);
                    rgba.push(u8::try_from(value).expect("clamped to a byte"));
                }
                rgba.push(255);
            }
        }
        rgba
    }
}

/// Time spent per decode stage.
#[derive(Clone, Copy, Default)]
struct Stages {
    rlgr: Duration,
    reconstruct: Duration,
    dwt: Duration,
    color: Duration,
}

impl Stages {
    fn total(&self) -> Duration {
        self.rlgr + self.reconstruct + self.dwt + self.color
    }
}

/// Scratch planes, reused across tiles like the session's decoding context.
struct Work {
    planes: [Vec<i16>; 3],
    temp: Vec<i16>,
}

impl Work {
    fn new() -> Self {
        Self {
            planes: std::array::from_fn(|_| vec![0; SAMPLES]),
            temp: vec![0; SAMPLES],
        }
    }
}

struct Codec {
    quant: Quant,
    entropy: EntropyAlgorithm,
}

impl Codec {
    fn new(quant: Quant, entropy: EntropyAlgorithm) -> Self {
        Self { quant, entropy }
    }

    /// The three RLGR streams (Y, Cb, Cr) of an RGBA tile.
    fn encode(&self, rgba: &[u8]) -> [Vec<u8>; 3] {
        let (mut y, mut cb, mut cr) = ([0i16; SAMPLES], [0i16; SAMPLES], [0i16; SAMPLES]);
        color_conversion::to_64x64_ycbcr_tile(
            rgba,
            SIDE as u32,
            SIDE as u32,
            (SIDE * 4) as u32,
            PixelFormat::RgbA32,
            &mut y,
            &mut cb,
            &mut cr,
        )
        .expect("RGBA to YCbCr");
        let mut temp = vec![0i16; SAMPLES];
        [y, cb, cr].map(|mut plane| {
            dwt::encode(&mut plane, &mut temp);
            quantization::encode(&mut plane, &self.quant);
            subband_reconstruction::encode(&mut plane[LL3_START..]);
            let mut stream = vec![0u8; ENCODED_CAPACITY];
            let len = rlgr::encode(self.entropy, &plane, &mut stream).expect("RLGR encode");
            stream.truncate(len);
            stream
        })
    }

    /// The decode path of `ironrdp-session`'s `decode_tile`, adding each stage's time to `stages`.
    fn decode(
        &self,
        streams: &[Vec<u8>; 3],
        work: &mut Work,
        rgba: &mut [u8],
        stages: &mut Stages,
    ) {
        for (stream, plane) in streams.iter().zip(work.planes.iter_mut()) {
            let started = Instant::now();
            rlgr::decode(self.entropy, stream, plane).expect("RLGR decode");
            stages.rlgr += started.elapsed();

            let started = Instant::now();
            subband_reconstruction::decode(&mut plane[LL3_START..]);
            quantization::decode(plane, &self.quant);
            stages.reconstruct += started.elapsed();

            let started = Instant::now();
            dwt::decode(plane, &mut work.temp);
            stages.dwt += started.elapsed();
        }
        let started = Instant::now();
        let [y, cb, cr] = &work.planes;
        color_conversion::ycbcr_to_rgba(YCbCrBuffer { y, cb, cr }, rgba).expect("YCbCr to RGBA");
        stages.color += started.elapsed();
    }
}

struct TileSet {
    codec: Codec,
    tiles: Vec<([Vec<u8>; 3], Vec<u8>)>,
}

impl TileSet {
    /// `per_kind` tiles of every kind, as (encoded streams, source RGBA).
    fn new(quant: Quant, entropy: EntropyAlgorithm, per_kind: usize) -> Self {
        let codec = Codec::new(quant, entropy);
        let mut rng = Rng(SEED);
        let mut tiles = Vec::new();
        for kind in Kind::ALL {
            for _ in 0..per_kind {
                let rgba = kind.pixels(&mut rng);
                tiles.push((codec.encode(&rgba), rgba));
            }
        }
        Self { codec, tiles }
    }

    fn decode_all(&self, work: &mut Work, rgba: &mut [u8], stages: &mut Stages) {
        for (streams, _) in &self.tiles {
            self.codec.decode(streams, work, rgba, stages);
            black_box(&*rgba);
        }
    }
}

fn micros_per_tile(total: Duration, tiles: usize) -> f64 {
    total.as_secs_f64() * 1e6 / tiles as f64
}

#[test]
fn decoded_tiles_match_the_source_within_the_quantisation_error() {
    for entropy in [EntropyAlgorithm::Rlgr1, EntropyAlgorithm::Rlgr3] {
        round_trip(entropy);
    }
}

fn round_trip(entropy: EntropyAlgorithm) {
    let set = TileSet::new(FINE_QUANT, entropy, 2);
    let mut work = Work::new();
    let mut stages = Stages::default();
    for (kind, pair) in Kind::ALL.iter().zip(set.tiles.chunks(2)) {
        for (streams, source) in pair {
            assert!(
                streams.iter().all(|stream| !stream.is_empty()),
                "{entropy:?} {kind:?} encoded to nothing"
            );
            // A skipped decode leaves the sentinel, whose alpha is never 255.
            let mut rgba = vec![0xA5; RGBA_LEN];
            set.codec.decode(streams, &mut work, &mut rgba, &mut stages);
            assert!(
                rgba.as_chunks::<4>().0.iter().all(|pixel| pixel[3] == 255),
                "{entropy:?} {kind:?} was not decoded"
            );
            let (mut worst, mut sum) = (0u32, 0u64);
            for (decoded, original) in rgba
                .as_chunks::<4>()
                .0
                .iter()
                .zip(source.as_chunks::<4>().0)
            {
                for (decoded, original) in decoded[..3].iter().zip(&original[..3]) {
                    let error = u32::from(decoded.abs_diff(*original));
                    worst = worst.max(error);
                    sum += u64::from(error);
                }
            }
            let mean = sum as f64 / (SAMPLES * 3) as f64;
            assert!(
                worst <= 24 && mean <= 4.0,
                "{entropy:?} {kind:?}: worst {worst}, mean {mean:.2}"
            );
        }
    }
    assert!(stages.total() > Duration::ZERO);
}

#[test]
#[ignore = "timing harness: cargo test --release -p transitus-rdp --test rfx_decode_timing -- --ignored --nocapture"]
fn rfx_decode_timing() {
    println!("debug_assertions: {}", cfg!(debug_assertions));
    let set = TileSet::new(Quant::default(), ENTROPY, TILES_PER_KIND);
    let tiles = set.tiles.len() * ROUNDS;
    let mut work = Work::new();
    let mut rgba = vec![0u8; RGBA_LEN];
    set.decode_all(&mut work, &mut rgba, &mut Stages::default());

    let mut runs: Vec<Stages> = (0..RUNS)
        .map(|_| {
            let mut stages = Stages::default();
            for _ in 0..ROUNDS {
                set.decode_all(&mut work, &mut rgba, &mut stages);
            }
            stages
        })
        .collect();
    runs.sort_by_key(Stages::total);
    let (best, median) = (runs[0], runs[RUNS / 2]);
    println!(
        "rfx decode: {tiles} tiles/run, best {:.1} us/tile, median {:.1} us/tile \
         (median run: rlgr {:.1}, reconstruct {:.1}, dwt {:.1}, color {:.1} us/tile)",
        micros_per_tile(best.total(), tiles),
        micros_per_tile(median.total(), tiles),
        micros_per_tile(median.rlgr, tiles),
        micros_per_tile(median.reconstruct, tiles),
        micros_per_tile(median.dwt, tiles),
        micros_per_tile(median.color, tiles),
    );
}
