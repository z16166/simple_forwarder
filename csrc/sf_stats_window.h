/* The Traffic Statistics window, as seen by Rust.
 *
 * CUI is a C99 library whose components are macros with designated
 * initializers, so the window itself is described in `stats_window.c`.
 * This header is the whole interface: Rust fills the counters and the
 * window's frame loop paints them.
 */
#ifndef SF_STATS_WINDOW_H
#define SF_STATS_WINDOW_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Longest text a field holds, including the terminating NUL. Run time is the
 * longest ("365 days 23 hours 59 minutes 59 seconds" is 39 bytes). */
#define SF_STATS_TEXT_MAX 128
/* Longest byte count: "1023.99 TB", or "18446744073709551615 B". */
#define SF_STATS_COUNTER_MAX 32

/* Everything the window shows, filled once per frame.
 *
 * The strings live in the struct, which is owned by the window and survives
 * until the next frame: CUI paints the frame after the fill function has
 * returned.
 */
typedef struct sf_stats_snapshot {
    char listen_addr[SF_STATS_TEXT_MAX];
    char run_time[SF_STATS_TEXT_MAX];
    char memory_usage[SF_STATS_TEXT_MAX];
    char direct_inbound[SF_STATS_COUNTER_MAX];
    char direct_outbound[SF_STATS_COUNTER_MAX];
    char proxy_inbound[SF_STATS_COUNTER_MAX];
    char proxy_outbound[SF_STATS_COUNTER_MAX];
    /* Nonzero puts the Administrator badge in the header. */
    int32_t is_admin;
} sf_stats_snapshot;

/* Fills `out` with the values the window is about to show. Called once per
 * frame, before the window is built; every string must be NUL terminated and
 * shorter than its array. */
typedef void (*sf_stats_fill_fn)(void *user, sf_stats_snapshot *out);

/* Shows the window on the calling thread and returns when the user closes it.
 * Returns 0 on success, a nonzero code when the window could not be created. */
int32_t sf_stats_window_run(sf_stats_fill_fn fill, void *user, const char *title);

#ifdef __cplusplus
}
#endif

#endif /* SF_STATS_WINDOW_H */
