//! Audio output over the static `rdpsnd` channel (MS-RDPEA): the server's sound plays on this
//! computer's default output device through `ironrdp-rdpsnd-native`'s CPAL backend, which
//! keeps a jitter buffer and follows the default device when it changes.
//!
//! Only uncompressed and lightweight codecs are offered: PCM, Microsoft and IMA ADPCM, and
//! G.711 (A-law and mu-law). Opus and AAC stay off (the crate's `opus` and `aac` features are not
//! enabled, and [`AudioOutput`] filters them out anyway), so a server that offers nothing else
//! gets no formats and sends no sound.
//!
//! When the session has audio output off, the channel only appears as the silent companion
//! RDPDR needs (Windows servers only use RDPDR when `rdpsnd` is present too) and advertises no
//! formats at all.

use std::borrow::Cow;
use std::time::{Duration, Instant};

use ironrdp_rdpsnd::client::{NoopRdpsndBackend, Rdpsnd, RdpsndClientHandler};
use ironrdp_rdpsnd::pdu::{AudioFormat, AudioFormatFlags, PitchPdu, VolumePdu, WaveFormat};
use ironrdp_rdpsnd_native::cpal::RdpsndBackend;

/// The wave formats audio output may negotiate.
const PLAYABLE: [WaveFormat; 5] = [
    WaveFormat::PCM,
    WaveFormat::ADPCM,
    WaveFormat::DVI_ADPCM,
    WaveFormat::ALAW,
    WaveFormat::MULAW,
];

/// Whether audio output may negotiate `format`.
pub(crate) fn playable(format: &AudioFormat) -> bool {
    PLAYABLE.contains(&format.format)
}

/// The `rdpsnd` channel of a new connection: playing on the default output device when
/// `audio_output` is on, silent and offering no formats otherwise.
pub(crate) fn rdpsnd_channel(audio_output: bool) -> Rdpsnd {
    if !audio_output {
        return Rdpsnd::new(Box::new(NoopRdpsndBackend));
    }
    let started = Instant::now();
    Rdpsnd::new(Box::new(AudioOutput::new())).with_clock(Box::new(move || started.elapsed()))
}

/// The CPAL playback backend on the default output device, limited to [`PLAYABLE`] formats.
#[derive(Debug)]
pub(crate) struct AudioOutput {
    backend: RdpsndBackend,
    /// The backend's own format list without the formats audio output does not negotiate.
    formats: Vec<AudioFormat>,
}

impl AudioOutput {
    /// Opens no device yet: the playback thread starts with the first wave block.
    pub(crate) fn new() -> Self {
        let backend = RdpsndBackend::new();
        let formats = backend
            .get_formats()
            .iter()
            .filter(|format| playable(format))
            .cloned()
            .collect();
        Self { backend, formats }
    }
}

impl RdpsndClientHandler for AudioOutput {
    fn get_flags(&self) -> AudioFormatFlags {
        self.backend.get_flags()
    }

    fn get_formats(&self) -> &[AudioFormat] {
        &self.formats
    }

    fn choose_formats(&self, server_formats: &[AudioFormat]) -> Vec<AudioFormat> {
        let offered: Vec<AudioFormat> = server_formats
            .iter()
            .filter(|format| playable(format))
            .cloned()
            .collect();
        self.backend
            .choose_formats(&offered)
            .into_iter()
            .filter(playable)
            .collect()
    }

    fn wave(&mut self, format: &AudioFormat, ts: u32, data: Cow<'_, [u8]>) {
        self.backend.wave(format, ts, data);
    }

    fn playback_latency(&self) -> Duration {
        self.backend.playback_latency()
    }

    fn set_volume(&mut self, volume: VolumePdu) {
        self.backend.set_volume(volume);
    }

    fn set_pitch(&mut self, pitch: PitchPdu) {
        self.backend.set_pitch(pitch);
    }

    fn close(&mut self) {
        self.backend.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn format(format: WaveFormat, bits_per_sample: u16) -> AudioFormat {
        AudioFormat {
            format,
            n_channels: 2,
            n_samples_per_sec: 44_100,
            n_avg_bytes_per_sec: 176_400,
            n_block_align: 4,
            bits_per_sample,
            data: None,
        }
    }

    #[test]
    fn only_pcm_adpcm_and_g711_are_playable() {
        for playable_format in PLAYABLE {
            assert!(
                playable(&format(playable_format, 16)),
                "{playable_format:?}"
            );
        }
        for other in [WaveFormat::OPUS, WaveFormat::AAC_MS, WaveFormat::MPEGLAYER3] {
            assert!(!playable(&format(other, 16)), "{other:?}");
        }
    }

    #[test]
    fn audio_output_advertises_only_playable_formats() {
        let output = AudioOutput::new();
        assert!(!output.get_formats().is_empty(), "PCM at least");
        assert!(output.get_formats().iter().all(playable));
    }
}
