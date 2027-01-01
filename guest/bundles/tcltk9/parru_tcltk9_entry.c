#include "tcl.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void parru_tk_reset_batch(void);
extern void parru_tk_emit_window(const char *path, const char *title, int width, int height);
extern void parru_tk_emit_widget(const char *path, const char *parent, const char *kind, const char *text);
extern const char *parru_tk_flush_json(size_t *out_len);

static int cmd_wm(void *cd, Tcl_Interp *interp, Tcl_Size objc, Tcl_Obj *const objv[]) {
    (void)cd;
    if (objc >= 4 && strcmp(Tcl_GetString(objv[1]), "title") == 0) {
        parru_tk_emit_window(Tcl_GetString(objv[2]), Tcl_GetString(objv[3]), 640, 480);
    } else if (objc >= 4 && strcmp(Tcl_GetString(objv[1]), "geometry") == 0) {
        int w = 640, h = 480;
        (void)sscanf(Tcl_GetString(objv[3]), "%dx%d", &w, &h);
        parru_tk_emit_window(Tcl_GetString(objv[2]), "Parru Tk 9", w, h);
    }
    Tcl_ResetResult(interp);
    return TCL_OK;
}

static int cmd_widget(void *cd, Tcl_Interp *interp, Tcl_Size objc, Tcl_Obj *const objv[]) {
    const char *kind = (const char *)cd;
    if (objc < 2) {
        Tcl_SetObjResult(interp, Tcl_NewStringObj("missing widget path", -1));
        return TCL_ERROR;
    }
    const char *path = Tcl_GetString(objv[1]);
    const char *text = "";
    for (Tcl_Size i = 2; i + 1 < objc; i += 2) {
        if (strcmp(Tcl_GetString(objv[i]), "-text") == 0) {
            text = Tcl_GetString(objv[i + 1]);
        }
    }
    char parent[256] = ".";
    const char *last_dot = strrchr(path, '.');
    if (last_dot && last_dot > path) {
        size_t plen = (size_t)(last_dot - path);
        if (plen >= sizeof(parent)) plen = sizeof(parent) - 1;
        memcpy(parent, path, plen);
        parent[plen] = '\0';
    }
    parru_tk_emit_widget(path, parent, kind, text);
    Tcl_SetObjResult(interp, objv[1]);
    return TCL_OK;
}

static int cmd_noop_ok(void *cd, Tcl_Interp *interp, Tcl_Size objc, Tcl_Obj *const objv[]) {
    (void)cd; (void)objc; (void)objv;
    Tcl_ResetResult(interp);
    return TCL_OK;
}

static int cmd_tk_flush_json(void *cd, Tcl_Interp *interp, Tcl_Size objc, Tcl_Obj *const objv[]) {
    (void)cd; (void)objc; (void)objv;
    size_t n = 0;
    const char *j = parru_tk_flush_json(&n);
    Tcl_SetObjResult(interp, Tcl_NewStringObj(j, (Tcl_Size)n));
    return TCL_OK;
}

static Tcl_Interp *g_interp = NULL;
static char g_last_json[65536];
static uint32_t g_last_json_len = 0;

static void ensure_interp(void) {
    if (g_interp) return;
    g_interp = Tcl_CreateInterp();
    if (!g_interp) return;
    (void)Tcl_Init(g_interp);
    Tcl_CreateObjCommand2(g_interp, "wm", cmd_wm, NULL, NULL);
    Tcl_CreateObjCommand2(g_interp, "frame", cmd_widget, (void *)"Frame", NULL);
    Tcl_CreateObjCommand2(g_interp, "label", cmd_widget, (void *)"Label", NULL);
    Tcl_CreateObjCommand2(g_interp, "button", cmd_widget, (void *)"Button", NULL);
    Tcl_CreateObjCommand2(g_interp, "entry", cmd_widget, (void *)"Entry", NULL);
    Tcl_CreateObjCommand2(g_interp, "pack", cmd_noop_ok, NULL, NULL);
    Tcl_CreateObjCommand2(g_interp, "grid", cmd_noop_ok, NULL, NULL);
    Tcl_CreateObjCommand2(g_interp, "update", cmd_noop_ok, NULL, NULL);
    Tcl_CreateObjCommand2(g_interp, "parru::tk_flush_json", cmd_tk_flush_json, NULL, NULL);
}

__attribute__((visibility("default"), export_name("parru_tcl_version_num")))
int32_t parru_tcl_version_num(void) {
    return (TCL_MAJOR_VERSION * 10000) + (TCL_MINOR_VERSION * 100) + TCL_RELEASE_SERIAL;
}

/* Evaluates a real Tcl 9.0.5 script exercising expr, dict, proc, and Parru Tk 9
 * commands (`wm`, `frame`, `label`, `button`, `pack`, `parru::tk_flush_json`),
 * caching the emitted `parru-tk-protocol` JSON patch for inspection.
 * Returns the Tcl expr result (42) on success, or negative error code. */
__attribute__((visibility("default"), export_name("parru_tcltk9_selftest")))
int64_t parru_tcltk9_selftest(int32_t addend) {
    ensure_interp();
    if (!g_interp) return -1;
    parru_tk_reset_batch();
    const char *script =
        "wm title . {Parru Tk 9 Live}\n"
        "frame .f\n"
        "label .f.lbl -text {Hello from Tcl 9.0.5}\n"
        "button .f.btn -text {Run}\n"
        "pack .f .f.lbl .f.btn\n"
        "update\n"
        "set _patch [parru::tk_flush_json]\n"
        "set _d [dict create a 20 b 22]\n"
        "expr {[dict get $_d a] + [dict get $_d b]}\n";
    if (Tcl_EvalEx(g_interp, script, -1, 0) != TCL_OK) {
        return -2;
    }
    int val = 0;
    if (Tcl_GetIntFromObj(g_interp, Tcl_GetObjResult(g_interp), &val) != TCL_OK) {
        return -3;
    }
    Tcl_Obj *patch = Tcl_GetVar2Ex(g_interp, "_patch", NULL, TCL_GLOBAL_ONLY);
    if (!patch) return -4;
    Tcl_Size plen = 0;
    const char *ps = Tcl_GetStringFromObj(patch, &plen);
    if (!ps || plen <= 0 || (size_t)plen >= sizeof(g_last_json)) return -5;
    memcpy(g_last_json, ps, (size_t)plen);
    g_last_json[plen] = '\0';
    g_last_json_len = (uint32_t)plen;
    if (strstr(g_last_json, "\"patch_batch\"") == NULL ||
        strstr(g_last_json, "\"upsert_widget\"") == NULL) {
        return -6;
    }
    return (int64_t)val + (int64_t)addend;
}

__attribute__((visibility("default"), export_name("parru_tcltk9_patch_json_len")))
int32_t parru_tcltk9_patch_json_len(void) {
    return (int32_t)g_last_json_len;
}

__attribute__((visibility("default"), export_name("parru_tcltk9_patch_json_byte")))
int32_t parru_tcltk9_patch_json_byte(int32_t idx) {
    if (idx < 0 || (uint32_t)idx >= g_last_json_len) return -1;
    return (int32_t)(unsigned char)g_last_json[idx];
}
