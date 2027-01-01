#include "parru_terminfo_xterm256.h"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* Freestanding ncurses 6.4 bundle driver backed by embedded xterm-256color terminfo
 * (zero host /usr/share/terminfo) and linked against authentic upstream ncurses
 * helper symbols compiled for wasm64.
 */
extern int parru_nc_color_pair_count(void);
extern int parru_nc_render_cell_grid(char *out, size_t cap, int rows, int cols, const char *text);

static char g_screen_buf[4096];
static uint32_t g_screen_len = 0;

__attribute__((visibility("default"), export_name("parru_ncurses_cap_count")))
int32_t parru_ncurses_cap_count(void) {
    int32_t n = 0;
    while (kXterm256Caps[n].cap != NULL) n++;
    return n;
}

__attribute__((visibility("default"), export_name("parru_ncurses_selftest")))
int32_t parru_ncurses_selftest(int32_t rows, int32_t cols) {
    int r = rows > 0 ? rows : 24;
    int c = cols > 0 ? cols : 80;
    int n = parru_nc_render_cell_grid(g_screen_buf, sizeof(g_screen_buf), r, c, "Parru ncurses 6.4");
    if (n <= 0) return -1;
    g_screen_len = (uint32_t)n;
    if (strstr(g_screen_buf, "\x1b[H\x1b[2J") == NULL) return -2;
    if (strstr(g_screen_buf, "Parru ncurses 6.4") == NULL) return -3;
    return parru_nc_color_pair_count();
}

__attribute__((visibility("default"), export_name("parru_ncurses_out_len")))
int32_t parru_ncurses_out_len(void) {
    return (int32_t)g_screen_len;
}
