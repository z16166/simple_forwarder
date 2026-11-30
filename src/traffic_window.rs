//! The Real-time Traffic window.
//!
//! The window is drawn with [CUI](https://github.com/yappologistic/CUI), an
//! immediate-mode UI library written in C. `csrc/traffic_window.c` owns the
//! window and its frame loop, because CUI's components are C macros built on
//! designated initializers and cannot be called from Rust. This module owns the
//! data behind the table: the tracker snapshot, the byte counts and the
//! highlight for the busiest connections.

use std::collections::HashSet;
use std::ffi::{CString, c_char, c_int, c_void};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::connection_tracker::{ConnectionInfo, ConnectionTracker};
use crate::stats::TrafficStats;

/// Most rows one frame can ask for; matches the tracker's own cap.
const MAX_ROWS: i32 = 5000;
/// How many connections are painted in the highlight color, per direction.
const TOP_N: usize = 5;
/// A connection has to move this many bytes to be highlighted at all (10 MiB).
const HIGHLIGHT_MIN_BYTES: u64 = 10 * 1024 * 1024;
/// How often the table takes a new snapshot. CUI draws a frame for every input
/// event as well as the once-a-second wakeup, and the tracker's periodic
/// cleanup takes its write lock on some snapshots, so this keeps that at about
/// the rate the traffic window always had.
const REFRESH_INTERVAL: Duration = Duration::from_millis(900);

/// One row of the table, in the order `sf_columns` declares the columns.
///
/// Every pointer is owned by `TrafficState::strings` and stays valid until the
/// next frame: CUI paints the frame from these pointers after the fill function
/// has returned.
#[repr(C)]
#[allow(dead_code)] // written for the C side, which paints the frame
struct SfTrafficRow {
    source: *const c_char,
    target: *const c_char,
    exe: *const c_char,
    inbound: *const c_char,
    outbound: *const c_char,
    start: *const c_char,
    status: *const c_char,
    sent: *const c_char,
    received: *const c_char,
    highlight_sent: i32,
    highlight_received: i32,
}

/// CUI's per-frame callback into Rust. See `csrc/sf_traffic_window.h`.
type FillFn = unsafe extern "C" fn(
    user: *mut c_void,
    first: c_int,
    capacity: c_int,
    rows: *mut SfTrafficRow,
) -> c_int;

unsafe extern "C" {
    /// Runs the CUI window on the calling thread until the user closes it.
    /// Returns 0 on success, a nonzero code when the window could not open.
    fn sf_traffic_window_run(fill: FillFn, user: *mut c_void, title: *const c_char) -> c_int;
}

/// Opens the Real-time Traffic window, or does nothing when it is already open.
///
/// The window gets its own thread: CUI runs a message loop for its window, and
/// the tray keeps the application's main loop on the main thread. When the user
/// closes the window the thread ends; the next click on "Real-time Traffic"
/// opens a fresh one.
pub fn open_traffic_window(tracker: Arc<ConnectionTracker>, thread_running: Arc<AtomicBool>) {
    if thread_running.swap(true, Ordering::SeqCst) {
        return; // already open
    }

    std::thread::spawn(move || {
        let mut state = TrafficState::new(tracker);
        let title = CString::new(window_title()).unwrap_or_default();
        let code = unsafe {
            sf_traffic_window_run(
                fill_rows,
                &mut state as *mut TrafficState as *mut c_void,
                title.as_ptr(),
            )
        };
        if code != 0 {
            log::error!("Traffic window could not open (CUI error code {})", code);
        }
        thread_running.store(false, Ordering::SeqCst);
    });
}

fn window_title() -> String {
    let name = if crate::is_admin() {
        "Real-time Traffic (Administrator)"
    } else {
        "Real-time Traffic"
    };
    format!("{} - {}", crate::tray::APP_NAME, name)
}

/// The data behind the window: one snapshot per frame, and the strings CUI is
/// currently drawing from.
struct TrafficState {
    tracker: Arc<ConnectionTracker>,
    /// The rows the current frame draws, taken once per frame so that the row
    /// count and the visible rows describe the same snapshot.
    snapshot: Vec<Arc<ConnectionInfo>>,
    /// When `snapshot` was taken; older than [`REFRESH_INTERVAL`] is stale.
    refreshed_at: Option<Instant>,
    /// Every string handed to CUI during the current frame.
    strings: Vec<CString>,
    /// Connections highlighted in the Sent and Received columns.
    top_sent: HashSet<u64>,
    top_recv: HashSet<u64>,
}

impl TrafficState {
    fn new(tracker: Arc<ConnectionTracker>) -> Self {
        Self {
            tracker,
            snapshot: Vec::new(),
            refreshed_at: None,
            strings: Vec::new(),
            top_sent: HashSet::new(),
            top_recv: HashSet::new(),
        }
    }

    /// Starts a frame: takes the snapshot if it is stale and returns the row
    /// count. `capacity == 0` marks this call in the C side.
    fn begin_frame(&mut self) -> c_int {
        if self
            .refreshed_at
            .is_none_or(|taken| taken.elapsed() >= REFRESH_INTERVAL)
        {
            self.refresh();
        }

        // The previous frame has been painted, so its strings are not needed.
        self.strings.clear();

        self.snapshot.len().min(MAX_ROWS as usize) as c_int
    }

    /// Takes a new snapshot of the tracker.
    fn refresh(&mut self) {
        self.snapshot = self.tracker.snapshot();
        self.top_sent = top_by_bytes(
            self.snapshot
                .iter()
                .map(|c| (c.id, c.bytes_sent.load(Ordering::Relaxed))),
        );
        self.top_recv = top_by_bytes(
            self.snapshot
                .iter()
                .map(|c| (c.id, c.bytes_received.load(Ordering::Relaxed))),
        );

        self.refreshed_at = Some(Instant::now());
    }

    /// Fills the rows in `[first, first + capacity)` of the current snapshot,
    /// which is what CUI's data grid asks for: only the rows in view.
    fn fill_rows(&mut self, first: c_int, capacity: c_int, rows: *mut SfTrafficRow) -> c_int {
        if rows.is_null() || first < 0 || capacity <= 0 {
            return 0;
        }
        let start = first as usize;
        let end = (start + capacity as usize).min(self.snapshot.len());
        if start >= end {
            return 0;
        }

        // Different fields, so the borrows coexist: `snapshot` is read while
        // `strings` grows (a `CString`'s buffer does not move with the vec).
        let snapshot = &self.snapshot[start..end];
        let strings = &mut self.strings;
        let top_sent = &self.top_sent;
        let top_recv = &self.top_recv;

        for (slot, connection) in snapshot.iter().enumerate() {
            let id = connection.id;
            let row = SfTrafficRow {
                source: keep(strings, connection.source_ip.to_string()),
                target: keep(strings, connection.outbound_target.to_string()),
                exe: keep(strings, connection.exe_name.to_string()),
                inbound: keep(strings, connection.proxy_protocol.to_string()),
                outbound: keep(strings, connection.proxy.to_string()),
                start: keep(strings, connection.start_time.to_string()),
                status: keep(strings, connection.status.to_string()),
                sent: keep(
                    strings,
                    TrafficStats::format_bytes(connection.bytes_sent.load(Ordering::Relaxed)),
                ),
                received: keep(
                    strings,
                    TrafficStats::format_bytes(connection.bytes_received.load(Ordering::Relaxed)),
                ),
                highlight_sent: i32::from(top_sent.contains(&id)),
                highlight_received: i32::from(top_recv.contains(&id)),
            };
            unsafe { rows.add(slot).write(row) };
        }

        (end - start) as c_int
    }
}

/// CUI's frame callback, reduced to "give me the rows for this frame".
///
/// A panic must never cross the C boundary, so one becomes an empty frame
/// instead of undefined behavior.
unsafe extern "C" fn fill_rows(
    user: *mut c_void,
    first: c_int,
    capacity: c_int,
    rows: *mut SfTrafficRow,
) -> c_int {
    if user.is_null() {
        return 0;
    }

    let filled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let state = unsafe { &mut *(user as *mut TrafficState) };
        if capacity <= 0 {
            state.begin_frame()
        } else {
            state.fill_rows(first, capacity, rows)
        }
    }));

    match filled {
        Ok(count) => count,
        Err(_) => {
            log::error!("Traffic window data source panicked");
            0
        }
    }
}

/// Moves a string into `strings` and returns a pointer CUI can paint from.
fn keep(strings: &mut Vec<CString>, text: String) -> *const c_char {
    strings.push(c_string(text));
    strings.last().expect("just pushed").as_ptr()
}

/// A C string of `text`. `CString::new` fails only on an interior NUL, which
/// connection data should never contain; drop it rather than lose the row.
fn c_string(text: String) -> CString {
    match CString::new(text) {
        Ok(string) => string,
        Err(error) => {
            let mut bytes = error.into_vec();
            bytes.retain(|byte| *byte != 0);
            CString::new(bytes).unwrap_or_default()
        }
    }
}

/// The ids of the [`TOP_N`] connections with the most bytes in one direction,
/// among those over [`HIGHLIGHT_MIN_BYTES`]. `entries` is `(id, bytes moved)`.
fn top_by_bytes(entries: impl Iterator<Item = (u64, u64)>) -> HashSet<u64> {
    let mut ranked: Vec<(u64, u64)> = entries
        .filter(|&(_, moved)| moved > HIGHLIGHT_MIN_BYTES)
        .collect();
    ranked.sort_unstable_by_key(|&(_, moved)| std::cmp::Reverse(moved));
    ranked.into_iter().take(TOP_N).map(|(id, _)| id).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn highlights_only_the_busiest_connections() {
        let entries = (1..=8).map(|id| (id, HIGHLIGHT_MIN_BYTES + id));
        let top = top_by_bytes(entries);

        // The five largest, and nothing under the threshold.
        assert_eq!(top, HashSet::from([4, 5, 6, 7, 8]));
    }

    #[test]
    fn small_transfers_are_never_highlighted() {
        let top = top_by_bytes(std::iter::once((1, HIGHLIGHT_MIN_BYTES)));
        assert!(top.is_empty());
    }

    #[test]
    fn strings_outlive_the_push_into_the_vec() {
        let mut strings = Vec::new();
        let first = keep(&mut strings, "first".to_string());
        // Growing the vec moves the `CString` headers, not their buffers.
        for index in 0..64 {
            keep(&mut strings, index.to_string());
        }

        let text = unsafe { std::ffi::CStr::from_ptr(first) };
        assert_eq!(text.to_str().unwrap(), "first");
    }

    #[test]
    fn interior_nul_is_dropped_instead_of_losing_the_row() {
        assert_eq!(c_string("a\0b".to_string()).to_str().unwrap(), "ab");
    }

    /// The frame protocol: `capacity == 0` reports the count and the header,
    /// then CUI asks for just the rows in view.
    #[test]
    fn fills_the_rows_before_painting_them() {
        let tracker = ConnectionTracker::new();
        let handle = tracker.clone();
        handle.register("a".to_string(), "b".to_string(), "SOCKS5".to_string());
        handle.register("c".to_string(), "d".to_string(), "HTTP".to_string());

        let mut state = TrafficState::new(tracker);
        assert_eq!(state.begin_frame(), 2);

        let mut rows = [const { std::mem::MaybeUninit::<SfTrafficRow>::uninit() }; 2];
        assert_eq!(
            state.fill_rows(0, 2, rows.as_mut_ptr().cast::<SfTrafficRow>()),
            2
        );
        let first = unsafe { rows[0].assume_init_ref() };
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(first.source) }.to_str().unwrap(), "a");
        assert_eq!(unsafe { std::ffi::CStr::from_ptr(first.target) }.to_str().unwrap(), "b");
    }

    /// Input events draw frames too, but the tracker is only asked for a new
    /// snapshot once per refresh interval, not once per frame.
    #[test]
    fn reuses_the_snapshot_between_refreshes() {
        let tracker = ConnectionTracker::new();
        let handle = tracker.clone();
        handle.register("a".to_string(), "b".to_string(), "SOCKS5".to_string());

        let mut state = TrafficState::new(tracker);
        assert_eq!(state.begin_frame(), 1);

        handle.register("c".to_string(), "d".to_string(), "HTTP".to_string());
        assert_eq!(
            state.begin_frame(),
            1,
            "a second frame inside the interval must reuse the snapshot"
        );
    }
}
