#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Thin Parru Tk 9 platform driver emitting exact `parru-tk-protocol`
 * `BrokerMessage::PatchBatch` / `SceneOp` JSON compatible with
 * `tk/crates/parru-tk-protocol/src/lib.rs`.
 *
 * Works both standalone and registered inside real Tcl 9.0.5 interpreters
 * (commands: `wm`, `frame`, `label`, `button`, `entry`, `pack`, `grid`,
 * `update`, `parru::tk_flush_json`).
 */

#define TK_JSON_BUF_CAP 65536
static char g_tk_json[TK_JSON_BUF_CAP];
static size_t g_tk_len = 0;
static uint64_t g_tk_seq = 1;
static int g_tk_ops = 0;

static void tk_append(const char *s) {
    size_t n = strlen(s);
    if (g_tk_len + n + 1 >= TK_JSON_BUF_CAP) return;
    memcpy(g_tk_json + g_tk_len, s, n);
    g_tk_len += n;
    g_tk_json[g_tk_len] = '\0';
}

static void tk_append_json_escaped(const char *s) {
    tk_append("\"");
    for (const char *p = s; *p; p++) {
        if (*p == '"' || *p == '\\') {
            char esc[3] = {'\\', *p, '\0'};
            tk_append(esc);
        } else if ((unsigned char)*p >= 0x20) {
            char ch[2] = {*p, '\0'};
            tk_append(ch);
        }
    }
    tk_append("\"");
}

static void tk_begin_op(void) {
    if (g_tk_ops == 0) {
        char hdr[128];
        snprintf(hdr, sizeof(hdr), "{\"type\":\"patch_batch\",\"seq\":%llu,\"ops\":[", (unsigned long long)g_tk_seq++);
        g_tk_len = 0;
        g_tk_json[0] = '\0';
        tk_append(hdr);
    } else {
        tk_append(",");
    }
    g_tk_ops++;
}

void parru_tk_reset_batch(void) {
    g_tk_len = 0;
    g_tk_json[0] = '\0';
    g_tk_ops = 0;
}

void parru_tk_emit_window(const char *path, const char *title, int width, int height) {
    char buf[512];
    tk_begin_op();
    tk_append("{\"op\":\"upsert_window\",\"path\":");
    tk_append_json_escaped(path ? path : ".");
    tk_append(",\"title\":");
    tk_append_json_escaped(title ? title : "Parru Tk 9");
    snprintf(
        buf,
        sizeof(buf),
        ",\"x\":0,\"y\":0,\"width\":%d,\"height\":%d,\"min_width\":100,\"min_height\":80,"
        "\"max_width\":null,\"max_height\":null,\"resizable_x\":true,\"resizable_y\":true,"
        "\"state\":\"normal\",\"overrideredirect\":false,\"transient_for\":null,"
        "\"topmost\":false,\"alpha\":1.0,\"fullscreen\":false,\"menubar\":null,"
        "\"bg\":\"#f5f5f5\",\"z_index\":0}",
        width > 0 ? width : 640,
        height > 0 ? height : 480
    );
    tk_append(buf);
}

void parru_tk_emit_widget(const char *path, const char *parent, const char *kind, const char *text) {
    tk_begin_op();
    tk_append("{\"op\":\"upsert_widget\",\"path\":");
    tk_append_json_escaped(path ? path : ".w");
    tk_append(",\"parent\":");
    tk_append_json_escaped(parent ? parent : ".");
    tk_append(",\"kind\":");
    tk_append_json_escaped(kind ? kind : "Label");
    tk_append(",\"is_ttk\":false,\"options\":{");
    if (text && text[0]) {
        tk_append("\"text\":");
        tk_append_json_escaped(text);
    }
    tk_append(
        "},\"geometry\":{\"manager\":\"pack\",\"side\":\"top\",\"fill\":\"none\","
        "\"expand\":false,\"anchor\":\"center\",\"padx\":[0,0],\"pady\":[0,0],"
        "\"ipadx\":0,\"ipady\":0,\"row\":0,\"column\":0,\"rowspan\":1,\"columnspan\":1,"
        "\"sticky\":\"\",\"x\":null,\"y\":null,\"relx\":null,\"rely\":null,"
        "\"width\":null,\"height\":null,\"relwidth\":null,\"relheight\":null,"
        "\"bordermode\":\"inside\",\"order\":0},"
        "\"children_manager\":\"pack\",\"children\":[],\"grid_rows\":[],\"grid_cols\":[],"
        "\"bindings\":[],\"state_flags\":[],\"special\":null}"
    );
}

const char *parru_tk_flush_json(size_t *out_len) {
    if (g_tk_ops == 0) {
        char hdr[128];
        snprintf(hdr, sizeof(hdr), "{\"type\":\"patch_batch\",\"seq\":%llu,\"ops\":[]}", (unsigned long long)g_tk_seq++);
        g_tk_len = 0;
        g_tk_json[0] = '\0';
        tk_append(hdr);
    } else {
        tk_append("]}");
    }
    if (out_len) *out_len = g_tk_len;
    g_tk_ops = 0;
    return g_tk_json;
}
