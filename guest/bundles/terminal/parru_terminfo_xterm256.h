#ifndef PARRU_TERMINFO_XTERM256_H
#define PARRU_TERMINFO_XTERM256_H

/* Embedded minimal xterm-256color terminfo capability table (zero host /usr/share/terminfo). */
typedef struct {
    const char *cap;
    const char *seq;
} ParruTerminfoCap;

static const ParruTerminfoCap kXterm256Caps[] = {
    {"term", "xterm-256color"},
    {"clear", "\x1b[H\x1b[2J"},
    {"cup", "\x1b[%d;%dH"},
    {"el", "\x1b[K"},
    {"sgr0", "\x1b[0m"},
    {"bold", "\x1b[1m"},
    {"setaf", "\x1b[38;5;%dm"},
    {"setab", "\x1b[48;5;%dm"},
    {"smcup", "\x1b[?1049h"},
    {"rmcup", "\x1b[?1049l"},
    {"civis", "\x1b[?25l"},
    {"cnorm", "\x1b[?25h"},
    {"cols", "80"},
    {"lines", "24"},
    {"colors", "256"},
    {0, 0},
};

#endif
