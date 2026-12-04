//! Clipboard with auto-clear: after N seconds, clear it only if it still holds our value.
#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

pub struct Clip {
    board: Option<arboard::Clipboard>,
    pending: Option<(SecretString, Instant)>,
}

impl Clip {
    pub fn new() -> Clip {
        Clip {
            board: arboard::Clipboard::new().ok(),
            pending: None,
        }
    }

    fn board(&mut self) -> Option<&mut arboard::Clipboard> {
        if self.board.is_none() {
            self.board = arboard::Clipboard::new().ok();
        }
        self.board.as_mut()
    }

    /// Copy a secret, marked so clipboard-history tools skip it: Windows clipboard history
    /// (Win+V) and cloud sync, macOS clipboard managers that honour nspasteboard.org, and
    /// Linux managers that honour the KDE password-manager hint.
    pub fn copy_secret(&mut self, value: SecretString, clear_after: Duration) -> bool {
        let Some(board) = self.board() else {
            return false;
        };
        #[cfg(windows)]
        let ok = {
            use arboard::SetExtWindows;
            board
                .set()
                .exclude_from_history()
                .exclude_from_cloud()
                .exclude_from_monitoring()
                .text(value.expose_secret().to_owned())
                .is_ok()
        };
        #[cfg(target_os = "macos")]
        let ok = {
            use arboard::SetExtApple;
            board
                .set()
                .exclude_from_history()
                .text(value.expose_secret().to_owned())
                .is_ok()
        };
        #[cfg(all(
            unix,
            not(any(target_os = "macos", target_os = "android", target_os = "emscripten"))
        ))]
        let ok = {
            use arboard::SetExtLinux;
            board
                .set()
                .exclude_from_history()
                .text(value.expose_secret().to_owned())
                .is_ok()
        };
        #[cfg(not(any(windows, unix)))]
        let ok = board.set_text(value.expose_secret().to_owned()).is_ok();
        if ok {
            self.pending = Some((value, Instant::now() + clear_after));
        }
        ok
    }

    /// Seconds until the clipboard is cleared, if a value is pending.
    pub fn remaining(&self) -> Option<u64> {
        self.pending
            .as_ref()
            .map(|(_, at)| at.saturating_duration_since(Instant::now()).as_secs() + 1)
    }

    /// Call every frame. Clears when the time is up.
    pub fn tick(&mut self) {
        if matches!(&self.pending, Some((_, at)) if Instant::now() >= *at) {
            self.clear_now();
        }
    }

    /// Clear now, but only if the clipboard still holds the copied value.
    pub fn clear_now(&mut self) {
        let Some((value, _)) = self.pending.take() else {
            return;
        };
        let Some(board) = self.board() else { return };
        let current = Zeroizing::new(board.get_text().unwrap_or_default());
        if keyvault::crypto::ct_eq(current.as_bytes(), value.expose_secret().as_bytes()) {
            let _ = board.clear();
        }
    }

    /// Read plain text the user wants to paste into the value box.
    pub fn read_text(&mut self) -> Option<Zeroizing<String>> {
        self.board()?.get_text().ok().map(Zeroizing::new)
    }
}

impl Drop for Clip {
    fn drop(&mut self) {
        self.clear_now();
    }
}
