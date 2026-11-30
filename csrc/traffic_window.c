/* The Real-time Traffic window, drawn with CUI.
 *
 * Rust owns the data: it snapshots the connection tracker, formats every cell
 * and decides which byte counts are highlighted. This file owns the window:
 * it creates the CUI app, asks Rust for the rows in view and lets CUI lay them
 * out and paint them.
 *
 * CUI is immediate mode, so there is no table to create or update. The frame
 * function runs once a second (cui_request_wakeup) and on every input event,
 * and rebuilds the visible rows from the latest snapshot; the Rust side takes a
 * new snapshot about once a second. The connection count goes in the title bar,
 * so no summary line takes a row of height from the table.
 */

#include "sf_traffic_window.h"

#include <cui/cui.h>
#include <cui/cui_app.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#endif

/* Upper bound on the rows a frame can ask for; matches the tracker's cap. */
#define SF_TRAFFIC_MAX_ROWS 5000

typedef struct sf_traffic_window {
    cui_app *app;
    sf_traffic_fill_fn fill;
    void *user;
    sf_traffic_row *rows;
    int32_t capacity;
    const char *title;
    /* The connection count the window title shows, or -1 before the first frame. */
    int32_t title_count;
} sf_traffic_window;

static const char *sf_or_empty(const char *text) {
    return text ? text : "";
}

#ifdef _WIN32
/* Open the window over the middle of its monitor's work area. */
static void sf_center_window(cui_app *app) {
    HWND hwnd = (HWND)cui_app_native_window(app);
    if (!hwnd) return;

    RECT window;
    if (!GetWindowRect(hwnd, &window)) return;
    int width = window.right - window.left;
    int height = window.bottom - window.top;

    HMONITOR monitor = MonitorFromWindow(hwnd, MONITOR_DEFAULTTOPRIMARY);
    MONITORINFO info;
    memset(&info, 0, sizeof info);
    info.cbSize = sizeof info;
    if (!monitor || !GetMonitorInfoW(monitor, &info)) return;

    int x = info.rcWork.left + ((info.rcWork.right - info.rcWork.left) - width) / 2;
    int y = info.rcWork.top + ((info.rcWork.bottom - info.rcWork.top) - height) / 2;
    SetWindowPos(hwnd, NULL, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
}
#else
static void sf_center_window(cui_app *app) {
    (void)app;
}
#endif

/* CUI draws the column-resize grip with the BORDER_STRONG token: a 2 point bar
 * that all but disappears on the header's background. Point it at the
 * secondary text color, so the grip (and the grid's frame) can be seen. */
static void sf_style(cui_ctx *ui) {
    cui_theme *theme = cui_theme_get(ui);
    if (!theme) return;
    theme->colors[CUI_TOKEN_BORDER_STRONG] = theme->colors[CUI_TOKEN_TEXT_SECONDARY];
}

/* The table's columns, in the order the Rust side fills a row.
 *
 * Every column but Target has a fixed width that fits its values. Target is the
 * stretched one: it takes whatever width the others leave, and grows when the
 * window does, since a host name or an IP is the value most likely to be long.
 * Its 60 is only its share of what the columns ask for; the real width is the
 * space that is left over.
 *
 * `priority` is how soon a column is dropped when the window is narrower than
 * all of them (the highest number goes first). */
static const cui_grid_column sf_columns[] = {
    { "Source",     150, CUI_TEXT_LEFT,  false, false, 0, false, false },
    { "Target",      60, CUI_TEXT_LEFT,  false, false, 0, false, true  },
    { "EXE",        105, CUI_TEXT_LEFT,  false, false, 2, false, false },
    { "Inbound",     88, CUI_TEXT_LEFT,  false, false, 3, false, false },
    { "Outbound",   185, CUI_TEXT_LEFT,  false, false, 1, false, false },
    { "Start Time", 172, CUI_TEXT_LEFT,  false, false, 2, false, false },
    { "Status",      92, CUI_TEXT_LEFT,  false, false, 1, false, false },
    { "Sent",        98, CUI_TEXT_RIGHT, false, false, 0, false, false },
    { "Received",    98, CUI_TEXT_RIGHT, false, false, 0, false, false },
};

/* The connection count lives in the title bar instead of in a summary line
 * above the table, which would cost a row of height for one number. */
static void sf_update_title(sf_traffic_window *window, int32_t count) {
    if (count == window->title_count) return;
    window->title_count = count;

    char text[320];
    snprintf(text, sizeof text, "%s (%d connection%s)", window->title, (int)count,
             count == 1 ? "" : "s");
    cui_app_set_title(window->app, text);
}

/* A byte count: right aligned, tabular figures, and in the theme's success
 * color when Rust marked it as one of the busiest connections. */
static void sf_number_cell(cui_ctx *ui, const char *text, int32_t highlight) {
    cui_data_grid_cell(ui);
    if (highlight)
        cui_text(ui, text, .align = CUI_TEXT_RIGHT, .width = CUI_FILL,
                 .nowrap = true, .tabular = true, .color = CUI_COLOR_SUCCESS);
    else
        cui_text(ui, text, .align = CUI_TEXT_RIGHT, .width = CUI_FILL,
                 .nowrap = true, .tabular = true);
}

/* Target is a host name or an IP, the one value that can be any length, and it
 * sits in the stretched column. Asking for the cell's width (a percentage)
 * rather than its text width keeps a long name from feeding back into the
 * row: a stretched column's preferred width would otherwise widen the whole
 * table past the window. */
static void sf_target_cell(cui_ctx *ui, const char *text) {
    cui_data_grid_cell(ui);
    cui_text(ui, text, .width = CUI_PCT(100), .nowrap = true);
}

static void sf_frame(cui_ctx *ui, void *user) {
    sf_traffic_window *window = user;

    /* Live numbers: a frame within a second, even when nothing is touched. */
    cui_request_wakeup(ui, 1.0f);

    sf_style(ui);

    /* The row count comes from the snapshot the rows will be filled from. */
    int32_t count = window->fill ? window->fill(window->user, 0, 0, NULL) : 0;
    if (count < 0) count = 0;
    if (count > window->capacity) count = window->capacity;
    sf_update_title(window, count);

    cui_column(ui, .width = CUI_FILL, .height = CUI_FILL, .pad = 16) {
        if (count == 0) {
            cui_box(ui, .width = CUI_FILL, .height = CUI_FILL, .dir = CUI_STACK,
                    .align = CUI_ALIGN_CENTER, .justify = CUI_JUSTIFY_CENTER) {
                cui_empty_state(ui, "No connections yet",
                                .icon = CUI_ICON_ACTIVITY,
                                .description = "Connections show up here as apps use the proxy.");
            }
        } else {
            int first = 0;
            int last = 0;
            if (cui_data_grid_begin(ui, "sf-traffic", sf_columns,
                                    (int)(sizeof sf_columns / sizeof sf_columns[0]), (int)count,
                                    &first, &last, .height = CUI_FILL, .striped = true)) {
                /* Only the rows in view are built, and only those are formatted. */
                int32_t visible = last - first;
                if (visible > window->capacity) visible = window->capacity;
                int32_t filled = visible > 0
                                     ? window->fill(window->user, first, visible, window->rows)
                                     : 0;
                if (filled > visible) filled = visible;
                if (filled < 0) filled = 0;

                for (int32_t i = 0; i < filled; i++) {
                    const sf_traffic_row *row = &window->rows[i];
                    cui_data_grid_row(ui, first + (int)i);
                    cui_data_grid_cell_text(ui, sf_or_empty(row->source));
                    sf_target_cell(ui, sf_or_empty(row->target));
                    cui_data_grid_cell_text(ui, sf_or_empty(row->exe));
                    cui_data_grid_cell_text(ui, sf_or_empty(row->inbound));
                    cui_data_grid_cell_text(ui, sf_or_empty(row->outbound));
                    cui_data_grid_cell_text(ui, sf_or_empty(row->start));
                    cui_data_grid_cell_text(ui, sf_or_empty(row->status));
                    sf_number_cell(ui, sf_or_empty(row->sent), row->highlight_sent);
                    sf_number_cell(ui, sf_or_empty(row->received), row->highlight_received);
                }
                cui_data_grid_end(ui);
            }
        }
    }
}

int32_t sf_traffic_window_run(sf_traffic_fill_fn fill, void *user, const char *title) {
    if (!fill) return 1;

    sf_traffic_window window;
    memset(&window, 0, sizeof window);
    window.fill = fill;
    window.user = user;
    window.capacity = SF_TRAFFIC_MAX_ROWS;
    window.title = title && title[0] ? title : "Real-time Traffic";
    window.title_count = -1;
    window.rows = (sf_traffic_row *)calloc((size_t)window.capacity, sizeof *window.rows);
    if (!window.rows) return 2;

    cui_app_desc desc;
    memset(&desc, 0, sizeof desc);
    desc.title = window.title;
    desc.width = 1200;
    desc.height = 560;
    desc.min_width = 720;
    desc.min_height = 320;
    desc.theme = CUI_THEME_LIGHT;
    desc.follow_system_theme = true;
    desc.accent = CUI_ACCENT_NEUTRAL;

    cui_app *app = cui_app_create(&desc);
    if (!app) {
        free(window.rows);
        return 3;
    }
    window.app = app;

    /* Before the first frame: the window is still hidden, so it opens centered. */
    sf_center_window(app);

    while (cui_app_frame(app)) {
        sf_frame(cui_app_ui(app), &window);
    }

    cui_app_destroy(app);
    free(window.rows);
    return 0;
}
