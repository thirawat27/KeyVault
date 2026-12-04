//! Operating-system hooks.
//!
//! On Windows this is the only module allowed to use `unsafe`, for small Win32 calls the safe
//! crates do not cover:
//! - a hidden window that receives "session locked" (Win+L) and "going to sleep" broadcasts,
//!   so the vault can lock itself;
//! - reading the display language to pick Thai or English on first run.
//!
//! On macOS and Linux there is no lock/sleep hook (the idle auto-lock still applies), and the
//! language comes from the system locale.
#![allow(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Set by the OS watcher; the UI checks and clears it every frame.
#[derive(Clone, Default)]
pub struct LockSignal(Arc<AtomicBool>);

impl LockSignal {
    pub fn take(&self) -> bool {
        self.0.swap(false, Ordering::SeqCst)
    }
}

#[cfg(windows)]
mod imp {
    use super::LockSignal;
    use std::sync::OnceLock;
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::RemoteDesktop::WTSRegisterSessionNotification;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, MSG, RegisterClassW,
        TranslateMessage, WNDCLASSW,
    };

    const WM_WTSSESSION_CHANGE: u32 = 0x02B1;
    const WTS_SESSION_LOCK: usize = 0x7;
    const WM_POWERBROADCAST: u32 = 0x0218;
    const PBT_APMSUSPEND: usize = 0x4;
    const NOTIFY_FOR_THIS_SESSION: u32 = 0;

    static TARGET: OnceLock<(LockSignal, Box<dyn Fn() + Send + Sync>)> = OnceLock::new();

    fn fire() {
        if let Some((sig, wake)) = TARGET.get() {
            sig.0.store(true, Ordering::SeqCst);
            wake();
        }
    }

    unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        match (msg, wp) {
            (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK) | (WM_POWERBROADCAST, PBT_APMSUSPEND) => {
                fire()
            }
            _ => {}
        }
        // SAFETY: forwarding the unchanged arguments of a window procedure call.
        unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn start(signal: LockSignal, wake: Box<dyn Fn() + Send + Sync>) {
        if TARGET.set((signal, wake)).is_err() {
            return; // already running
        }
        std::thread::Builder::new()
            .name("keyvault-lock-watcher".into())
            .spawn(|| {
                let class = wide("KeyVaultLockWatcher");
                // SAFETY: plain Win32 calls with valid, NUL-terminated strings that outlive
                // the calls; the window is never shown and lives as long as this thread.
                unsafe {
                    let hinst = GetModuleHandleW(std::ptr::null());
                    let mut wc: WNDCLASSW = std::mem::zeroed();
                    wc.lpfnWndProc = Some(wndproc);
                    wc.hInstance = hinst;
                    wc.lpszClassName = class.as_ptr();
                    RegisterClassW(&wc);
                    // A hidden top-level window: message-only windows do not get power broadcasts.
                    let hwnd = CreateWindowExW(
                        0,
                        class.as_ptr(),
                        class.as_ptr(),
                        0,
                        0,
                        0,
                        0,
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        hinst,
                        std::ptr::null(),
                    );
                    if hwnd.is_null() {
                        return;
                    }
                    WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
                    let mut msg: MSG = std::mem::zeroed();
                    while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }
            })
            .ok();
    }

    pub fn system_is_thai() -> bool {
        // SAFETY: no arguments, returns a LANGID.
        let lang = unsafe { windows_sys::Win32::Globalization::GetUserDefaultUILanguage() };
        lang & 0x3FF == 0x1E // LANG_THAI
    }
}

#[cfg(not(windows))]
mod imp {
    use super::LockSignal;
    pub fn start(_signal: LockSignal, _wake: Box<dyn Fn() + Send + Sync>) {}
    pub fn system_is_thai() -> bool {
        sys_locale::get_locale()
            .or_else(|| std::env::var("LANG").ok())
            .is_some_and(|l| l.to_lowercase().starts_with("th"))
    }
}

/// Start watching for session lock and sleep (Windows only). `wake` asks the UI to repaint.
pub fn start_lock_watcher(wake: Box<dyn Fn() + Send + Sync>) -> LockSignal {
    let sig = LockSignal::default();
    imp::start(sig.clone(), wake);
    sig
}

pub fn system_is_thai() -> bool {
    imp::system_is_thai()
}
