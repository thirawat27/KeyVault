//! Short, quiet sound cues. The tones are generated in memory (no audio files), played on a
//! background thread so the UI never waits, and every audio failure is ignored: a machine
//! without a sound device simply stays silent.
#![forbid(unsafe_code)]

use std::num::NonZero;
use std::sync::OnceLock;
use std::sync::mpsc::{self, Sender};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sound {
    /// A value was copied.
    Copy,
    /// The vault opened.
    Unlock,
    /// The vault locked.
    Lock,
    /// Changes were saved.
    Save,
    /// Something was deleted.
    Delete,
    /// Something went wrong (wrong password, failed save).
    Error,
}

const RATE: u32 = 44_100;
const VOLUME: f32 = 0.12;

/// Play a cue. Returns at once.
pub fn play(s: Sound) {
    static TX: OnceLock<Option<Sender<Sound>>> = OnceLock::new();
    let tx = TX.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<Sound>();
        std::thread::Builder::new()
            .name("keyvault-sound".into())
            .spawn(move || {
                // Open the device on first use, here, so a slow driver never blocks the UI.
                let Ok(mut sink) = rodio::DeviceSinkBuilder::open_default_sink() else {
                    // No device: drain and drop requests.
                    for _ in rx {}
                    return;
                };
                sink.log_on_drop(false);
                for s in rx {
                    let data = render(s);
                    let buf = rodio::buffer::SamplesBuffer::new(
                        NonZero::new(1u16).expect("one channel"),
                        NonZero::new(RATE).expect("rate"),
                        data,
                    );
                    sink.mixer().add(buf);
                }
            })
            .ok()
            .map(|_| tx)
    });
    if let Some(tx) = tx {
        let _ = tx.send(s);
    }
}

/// One note: frequency (Hz), start (s), length (s).
type Note = (f32, f32, f32);

fn notes(s: Sound) -> &'static [Note] {
    match s {
        // Two quick rising notes.
        Sound::Copy => &[(880.0, 0.0, 0.06), (1318.5, 0.05, 0.09)],
        // A rising major arpeggio.
        Sound::Unlock => &[
            (523.25, 0.0, 0.10),
            (659.25, 0.07, 0.10),
            (783.99, 0.14, 0.16),
        ],
        // Falling: the reverse.
        Sound::Lock => &[(783.99, 0.0, 0.08), (523.25, 0.07, 0.14)],
        // A gentle fifth.
        Sound::Save => &[(659.25, 0.0, 0.08), (987.77, 0.06, 0.14)],
        // One low, soft note.
        Sound::Delete => &[(392.0, 0.0, 0.08), (293.66, 0.06, 0.14)],
        // Two low repeated notes.
        Sound::Error => &[(220.0, 0.0, 0.09), (220.0, 0.13, 0.12)],
    }
}

/// Render a cue as mono samples: sine notes with a short attack and an exponential decay,
/// so nothing clicks.
fn render(s: Sound) -> Vec<f32> {
    let ns = notes(s);
    let end = ns.iter().map(|(_, t, d)| t + d).fold(0.0f32, f32::max) + 0.02;
    let len = (end * RATE as f32) as usize;
    let mut out = vec![0.0f32; len];
    for &(freq, start, dur) in ns {
        let s0 = (start * RATE as f32) as usize;
        let n = (dur * RATE as f32) as usize;
        let attack = (0.005 * RATE as f32) as usize;
        for i in 0..n {
            let Some(o) = out.get_mut(s0 + i) else { break };
            let t = i as f32 / RATE as f32;
            let env_a = if i < attack {
                i as f32 / attack as f32
            } else {
                1.0
            };
            let env_d = (-t * 5.0 / dur).exp();
            // A little second harmonic makes it rounder than a bare sine.
            let w = std::f32::consts::TAU * freq * t;
            *o += (w.sin() + 0.18 * (2.0 * w).sin()) * env_a * env_d * VOLUME;
        }
    }
    for o in &mut out {
        *o = o.clamp(-1.0, 1.0);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cues_are_short_quiet_and_start_silent() {
        for s in [
            Sound::Copy,
            Sound::Unlock,
            Sound::Lock,
            Sound::Save,
            Sound::Delete,
            Sound::Error,
        ] {
            let d = render(s);
            assert!(!d.is_empty() && d.len() < RATE as usize / 2, "{s:?}");
            assert!(d.iter().all(|x| x.abs() <= 0.3), "{s:?}");
            assert!(d[0].abs() < 1e-3, "{s:?}");
        }
    }
}
