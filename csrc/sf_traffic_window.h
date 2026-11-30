/* The Real-time Traffic window, as seen by Rust.
 *
 * CUI is a C99 library whose components are macros with designated
 * initializers, so the window itself is described in `traffic_window.c`.
 * This header is the whole interface: Rust owns the data, the C file owns
 * the window and the frame loop.
 */
#ifndef SF_TRAFFIC_WINDOW_H
#define SF_TRAFFIC_WINDOW_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* One row of the traffic table. Every pointer is owned by the caller and must
 * stay valid until the next call of the fill function: CUI paints the frame
 * from these strings after the function has returned. */
typedef struct sf_traffic_row {
    const char *source;
    const char *target;
    const char *exe;
    const char *inbound;
    const char *outbound;
    const char *start;
    const char *status;
    const char *sent;
    const char *received;
    /* Nonzero paints that byte count in the theme's success color. */
    int32_t highlight_sent;
    int32_t highlight_received;
} sf_traffic_row;

/* Fills the rows the window is about to show.
 *
 * `capacity == 0` starts a frame: take a snapshot of the data and return how
 * many rows there are. `rows` is NULL.
 *
 * `capacity > 0` fills the rows in `[first, first + capacity)` of that same
 * snapshot, returning how many were written. CUI builds only the rows in
 * view, so a tracker with thousands of connections formats a screenful.
 */
typedef int32_t (*sf_traffic_fill_fn)(void *user, int32_t first, int32_t capacity,
                                      sf_traffic_row *rows);

/* Shows the window on the calling thread and returns when the user closes it.
 * Returns 0 on success, a nonzero code when the window could not be created. */
int32_t sf_traffic_window_run(sf_traffic_fill_fn fill, void *user, const char *title);

#ifdef __cplusplus
}
#endif

#endif /* SF_TRAFFIC_WINDOW_H */
