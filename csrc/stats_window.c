/* The Traffic Statistics window, drawn with CUI.
 *
 * Rust owns the data: it formats the counters, the run time and the memory
 * usage. This file owns the window: it creates the CUI app, asks Rust for a
 * snapshot once per frame and lets CUI lay it out and paint it.
 *
 * The window is a fixed-size panel, the CUI equivalent of the message box it
 * replaces: a header with the privilege badge, one card per traffic direction
 * and a card with the service details. It refreshes once a second, so the run
 * time and the counters stay live while it is open.
 */

#include "sf_stats_window.h"

#include <cui/cui.h>
#include <cui/cui_app.h>

#include <stdint.h>
#include <string.h>

#ifdef _WIN32
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#endif

typedef struct sf_stats_window {
    cui_app *app;
    sf_stats_fill_fn fill;
    void *user;
    /* Kept for the whole loop: CUI paints the frame from these strings after
     * the frame function has returned. */
    sf_stats_snapshot snapshot;
    const char *title;
} sf_stats_window;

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

/* A counter: its name on the left, the byte count on the right in the display
 * face, so the figures line up from row to row. */
static void sf_counter_row(cui_ctx *ui, const char *label, const char *value) {
    cui_row(ui, .width = CUI_FILL, .gap = 12, .align = CUI_ALIGN_CENTER) {
        cui_text(ui, label, .color = CUI_COLOR_TEXT_SECONDARY);
        cui_text(ui, value, .width = CUI_FILL, .align = CUI_TEXT_RIGHT,
                 .font = CUI_FONT_DISPLAY, .size = 22, .nowrap = true, .tabular = true);
    }
}

/* One direction of traffic: a titled card with the inbound and outbound
 * counters. Two of these side by side fill the width. */
static void sf_traffic_card(cui_ctx *ui, const char *title, const char *icon,
                            const char *inbound, const char *outbound) {
    cui_card(ui, .width = CUI_GROW(1), .min_width = 210, .pad = 16, .gap = 10) {
        cui_row(ui, .gap = 8, .align = CUI_ALIGN_CENTER) {
            cui_icon(ui, icon, 16, CUI_COLOR_TEXT_SECONDARY);
            cui_label(ui, title);
        }
        sf_counter_row(ui, "Inbound", inbound);
        sf_counter_row(ui, "Outbound", outbound);
    }
}

/* A service detail: its name on the left, its value on the right. */
static void sf_detail_row(cui_ctx *ui, const char *label, const char *value) {
    cui_row(ui, .width = CUI_FILL, .gap = 16, .align = CUI_ALIGN_CENTER) {
        cui_text(ui, label, .color = CUI_COLOR_TEXT_SECONDARY);
        cui_text(ui, value, .width = CUI_FILL, .align = CUI_TEXT_RIGHT,
                 .nowrap = true, .tabular = true);
    }
}

static void sf_frame(cui_ctx *ui, void *user) {
    sf_stats_window *window = user;

    /* Live numbers: a frame within a second, even when nothing is touched. */
    cui_request_wakeup(ui, 1.0f);

    /* Zero first, so a panic on the Rust side leaves empty strings rather than
     * whatever the previous frame painted from. */
    memset(&window->snapshot, 0, sizeof window->snapshot);
    if (window->fill) window->fill(window->user, &window->snapshot);
    const sf_stats_snapshot *stats = &window->snapshot;

    if (cui_key_pressed(ui, CUI_KEY_ESCAPE))
        cui_app_quit(window->app);

    cui_column(ui, .width = CUI_FILL, .height = CUI_FILL, .pad = 20, .gap = 14) {
        cui_row(ui, .width = CUI_FILL, .gap = 12, .align = CUI_ALIGN_CENTER) {
            cui_column(ui, .width = CUI_FILL, .gap = 2) {
                cui_heading(ui, "Traffic Statistics", 2);
                cui_secondary(ui, "Counters since the forwarder started.");
            }
            cui_badge(ui, stats->is_admin ? "Administrator" : "Standard user",
                      .tone = stats->is_admin ? CUI_TONE_SUCCESS : CUI_TONE_NEUTRAL,
                      .icon = stats->is_admin ? CUI_ICON_SHIELD : CUI_ICON_USER);
        }

        cui_row(ui, .width = CUI_FILL, .gap = 12, .align = CUI_ALIGN_STRETCH) {
            sf_traffic_card(ui, "Direct Traffic", CUI_ICON_ACTIVITY,
                            sf_or_empty(stats->direct_inbound),
                            sf_or_empty(stats->direct_outbound));
            sf_traffic_card(ui, "Proxy Traffic", CUI_ICON_GLOBE,
                            sf_or_empty(stats->proxy_inbound),
                            sf_or_empty(stats->proxy_outbound));
        }

        cui_card(ui, .pad = 16, .gap = 8) {
            sf_detail_row(ui, "Listen address", sf_or_empty(stats->listen_addr));
            cui_separator(ui);
            sf_detail_row(ui, "Run time", sf_or_empty(stats->run_time));
            cui_separator(ui);
            sf_detail_row(ui, "Memory usage", sf_or_empty(stats->memory_usage));
        }

        /* Pushes the footer to the bottom, so the panel keeps its shape if the
         * text above ever grows. */
        cui_spacer(ui);

        cui_row(ui, .width = CUI_FILL, .gap = 10, .align = CUI_ALIGN_CENTER) {
            cui_text(ui, "Refreshes every second.", .size = 12,
                     .color = CUI_COLOR_TEXT_SECONDARY);
            cui_spacer(ui);
            if (cui_button(ui, "Close", .variant = CUI_BUTTON_PRIMARY))
                cui_app_quit(window->app);
        }
    }
}

int32_t sf_stats_window_run(sf_stats_fill_fn fill, void *user, const char *title) {
    if (!fill) return 1;

    sf_stats_window window;
    memset(&window, 0, sizeof window);
    window.fill = fill;
    window.user = user;
    window.title = title && title[0] ? title : "Traffic Statistics";

    cui_app_desc desc;
    memset(&desc, 0, sizeof desc);
    desc.title = window.title;
    desc.width = 560;
    desc.height = 460;
    desc.fixed_size = true;
    desc.theme = CUI_THEME_LIGHT;
    desc.follow_system_theme = true;
    desc.accent = CUI_ACCENT_NEUTRAL;

    cui_app *app = cui_app_create(&desc);
    if (!app) return 2;
    window.app = app;

    /* Before the first frame: the window is still hidden, so it opens centered. */
    sf_center_window(app);

    while (cui_app_frame(app)) {
        sf_frame(cui_app_ui(app), &window);
    }

    cui_app_destroy(app);
    return 0;
}
