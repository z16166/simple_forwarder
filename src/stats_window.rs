//! The Traffic Statistics window.
//!
//! The window is drawn with [CUI](https://github.com/yappologistic/CUI), the
//! same immediate-mode C library as the Real-time Traffic window.
//! `csrc/stats_window.c` owns the window and its frame loop; this module owns
//! the data: the counters, the run time and the process memory usage, formatted
//! once a second.

use std::ffi::{CString, c_char, c_int, c_void};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::stats::TrafficStats;

/// Mirrors `SF_STATS_TEXT_MAX` in `csrc/sf_stats_window.h`.
const TEXT_MAX: usize = 128;
/// Mirrors `SF_STATS_COUNTER_MAX` in `csrc/sf_stats_window.h`.
const COUNTER_MAX: usize = 32;
/// How often the window takes new values. CUI draws a frame for every input
/// event as well as the once-a-second wakeup, so this keeps the process memory
/// query (a system call) off the mouse-move frames.
const REFRESH_INTERVAL: Duration = Duration::from_millis(900);

/// The values the window paints, in the order `sf_frame` reads them.
///
/// The strings live in the struct, which the C side owns for the whole window
/// loop: CUI paints the frame after the fill function has returned.
#[repr(C)]
struct SfStatsSnapshot {
    listen_addr: [c_char; TEXT_MAX],
    run_time: [c_char; TEXT_MAX],
    memory_usage: [c_char; TEXT_MAX],
    direct_inbound: [c_char; COUNTER_MAX],
    direct_outbound: [c_char; COUNTER_MAX],
    proxy_inbound: [c_char; COUNTER_MAX],
    proxy_outbound: [c_char; COUNTER_MAX],
    is_admin: i32,
}

/// CUI's per-frame callback into Rust. See `csrc/sf_stats_window.h`.
type FillFn = unsafe extern "C" fn(user: *mut c_void, out: *mut SfStatsSnapshot);

unsafe extern "C" {
    /// Runs the CUI stats window on the calling thread until the user closes it.
    /// Returns 0 on success, a nonzero code when the window could not open.
    fn sf_stats_window_run(fill: FillFn, user: *mut c_void, title: *const c_char) -> c_int;
}

/// Opens the Traffic Statistics window, or does nothing when it is already open.
///
/// The window gets its own thread for the same reason the traffic window does:
/// CUI runs a message loop for its window, while the tray keeps the
/// application's main loop on the main thread.
pub fn open_stats_window(stats: Arc<TrafficStats>, thread_running: Arc<AtomicBool>) {
    if thread_running.swap(true, Ordering::SeqCst) {
        return; // already open
    }

    std::thread::spawn(move || {
        let mut state = StatsState::new(stats);
        let title = CString::new(format!("{} - Traffic Statistics", crate::tray::APP_NAME))
            .unwrap_or_default();
        let code = unsafe {
            sf_stats_window_run(
                fill_snapshot,
                &mut state as *mut StatsState as *mut c_void,
                title.as_ptr(),
            )
        };
        if code != 0 {
            log::error!("Statistics window could not open (CUI error code {})", code);
        }
        thread_running.store(false, Ordering::SeqCst);
    });
}

/// The formatted values, rebuilt when the snapshot grows stale.
#[derive(Default)]
struct FormattedStats {
    listen_addr: String,
    run_time: String,
    memory_usage: String,
    direct_inbound: String,
    direct_outbound: String,
    proxy_inbound: String,
    proxy_outbound: String,
    is_admin: bool,
}

/// The data behind the window: the atomics, and one formatted snapshot.
struct StatsState {
    stats: Arc<TrafficStats>,
    snapshot: FormattedStats,
    refreshed_at: Option<Instant>,
}

impl StatsState {
    fn new(stats: Arc<TrafficStats>) -> Self {
        let mut state = Self {
            stats,
            snapshot: FormattedStats::default(),
            refreshed_at: None,
        };
        state.refresh();
        state
    }

    /// Rebuilds the snapshot when [`REFRESH_INTERVAL`] has passed.
    fn refresh_if_stale(&mut self) {
        if self
            .refreshed_at
            .is_none_or(|taken| taken.elapsed() >= REFRESH_INTERVAL)
        {
            self.refresh();
        }
    }

    fn refresh(&mut self) {
        let stats = &self.stats;
        self.snapshot = FormattedStats {
            listen_addr: stats.listen_addr.clone(),
            run_time: format_duration(stats.start_time.elapsed()),
            memory_usage: memory_usage_text(),
            direct_inbound: TrafficStats::format_bytes(stats.direct_rx.load(Ordering::Relaxed)),
            direct_outbound: TrafficStats::format_bytes(stats.direct_tx.load(Ordering::Relaxed)),
            proxy_inbound: TrafficStats::format_bytes(stats.upstream_rx.load(Ordering::Relaxed)),
            proxy_outbound: TrafficStats::format_bytes(stats.upstream_tx.load(Ordering::Relaxed)),
            is_admin: crate::is_admin(),
        };
        self.refreshed_at = Some(Instant::now());
    }
}

/// CUI's frame callback: write the current snapshot into the C side's struct.
///
/// A panic must never cross the C boundary, so one leaves the (zeroed) struct
/// empty instead of undefined behavior.
unsafe extern "C" fn fill_snapshot(user: *mut c_void, out: *mut SfStatsSnapshot) {
    if user.is_null() || out.is_null() {
        return;
    }

    let filled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let state = unsafe { &mut *(user as *mut StatsState) };
        state.refresh_if_stale();

        let snapshot = &state.snapshot;
        let out = unsafe { &mut *out };
        put_cstr(&mut out.listen_addr, &snapshot.listen_addr);
        put_cstr(&mut out.run_time, &snapshot.run_time);
        put_cstr(&mut out.memory_usage, &snapshot.memory_usage);
        put_cstr(&mut out.direct_inbound, &snapshot.direct_inbound);
        put_cstr(&mut out.direct_outbound, &snapshot.direct_outbound);
        put_cstr(&mut out.proxy_inbound, &snapshot.proxy_inbound);
        put_cstr(&mut out.proxy_outbound, &snapshot.proxy_outbound);
        out.is_admin = i32::from(snapshot.is_admin);
    }));

    if filled.is_err() {
        log::error!("Statistics window data source panicked");
    }
}

/// Copies `text` into a C buffer, truncating on a character boundary and
/// always NUL terminating it.
fn put_cstr(dst: &mut [c_char], text: &str) {
    let capacity = dst.len().saturating_sub(1);
    let mut end = text.len().min(capacity);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    for (slot, byte) in dst.iter_mut().zip(&text.as_bytes()[..end]) {
        *slot = *byte as c_char;
    }
    if let Some(nul) = dst.get_mut(end) {
        *nul = 0;
    }
}

/// The process's private memory usage, as the old dialog reported it.
#[cfg(windows)]
fn memory_usage_text() -> String {
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX};
    use windows::Win32::System::Threading::GetCurrentProcess;

    let mut counters = PROCESS_MEMORY_COUNTERS_EX::default();
    let kb = unsafe {
        let handle = GetCurrentProcess();
        if GetProcessMemoryInfo(
            handle,
            &mut counters as *mut _ as *mut _,
            std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX>() as u32,
        )
        .is_ok()
        {
            counters.PrivateUsage / 1024
        } else {
            0
        }
    };
    format!("{} KB (Private Mapping)", format_with_commas(kb as usize))
}

#[cfg(not(windows))]
fn memory_usage_text() -> String {
    "N/A".to_string()
}

fn format_with_commas(n: usize) -> String {
    let s = n.to_string();
    let mut result = String::new();
    let bytes = s.as_bytes();
    let len = bytes.len();
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (len - i).is_multiple_of(3) {
            result.push(',');
        }
        result.push(b as char);
    }
    result
}

fn format_duration(duration: Duration) -> String {
    let secs = duration.as_secs();
    if secs == 0 {
        return "0 seconds".to_string();
    }

    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let minutes = (secs % 3600) / 60;
    let seconds = secs % 60;

    let mut parts = Vec::new();
    if days > 0 {
        parts.push(format!("{} day{}", days, if days > 1 { "s" } else { "" }));
    }
    if hours > 0 {
        parts.push(format!(
            "{} hour{}",
            hours,
            if hours > 1 { "s" } else { "" }
        ));
    }
    if minutes > 0 {
        parts.push(format!(
            "{} minute{}",
            minutes,
            if minutes > 1 { "s" } else { "" }
        ));
    }
    if seconds > 0 {
        parts.push(format!(
            "{} second{}",
            seconds,
            if seconds > 1 { "s" } else { "" }
        ));
    }

    parts.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duration_uses_the_largest_units() {
        assert_eq!(format_duration(Duration::ZERO), "0 seconds");
        assert_eq!(format_duration(Duration::from_secs(1)), "1 second");
        assert_eq!(
            format_duration(Duration::from_secs(90061)),
            "1 day 1 hour 1 minute 1 second"
        );
        assert_eq!(
            format_duration(Duration::from_secs(2 * 86400 + 2 * 3600)),
            "2 days 2 hours"
        );
    }

    #[test]
    fn memory_is_grouped_thousands() {
        assert_eq!(format_with_commas(0), "0");
        assert_eq!(format_with_commas(999), "999");
        assert_eq!(format_with_commas(1_000), "1,000");
        assert_eq!(format_with_commas(1_234_567), "1,234,567");
    }

    #[test]
    fn c_strings_are_truncated_on_a_character_boundary() {
        let mut buffer = [0 as c_char; 4];
        put_cstr(&mut buffer, "abcdef");
        assert_eq!(
            unsafe { std::ffi::CStr::from_ptr(buffer.as_ptr()) }
                .to_str()
                .unwrap(),
            "abc"
        );

        // "é" is two bytes, so the cut moves back to the start of the character.
        let mut buffer = [0 as c_char; 3];
        put_cstr(&mut buffer, "aéb");
        assert_eq!(
            unsafe { std::ffi::CStr::from_ptr(buffer.as_ptr()) }
                .to_str()
                .unwrap(),
            "a"
        );
    }
}
