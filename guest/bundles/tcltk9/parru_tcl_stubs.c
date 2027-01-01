#include "tclInt.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Freestanding D1-D15 fail-closed stubs for POSIX-only / optional subsystems
 * (sockets, fork/exec, pipelines, dynamic loading, threads, ICU, zipfs, zlib)
 * when linking authentic upstream Tcl 9.0.5 `generic/` + `libtommath/`.
 */

extern uint64_t parru_l4_monotonic_ns(void);

unsigned long long TclpGetClicks(void) { return (unsigned long long)(parru_l4_monotonic_ns() / 1000ULL); }
unsigned long long TclpGetSeconds(void) { return (unsigned long long)(parru_l4_monotonic_ns() / 1000000000ULL); }
void Tcl_GetTime(Tcl_Time *t) {
    uint64_t ns = parru_l4_monotonic_ns();
    t->sec = (long long)(ns / 1000000000ULL);
    t->usec = (long)((ns % 1000000000ULL) / 1000ULL);
}
void Tcl_QueryTimeProc(Tcl_GetTimeProc **getProc, Tcl_ScaleTimeProc **scaleProc, void **cd) {
    if (getProc) *getProc = NULL;
    if (scaleProc) *scaleProc = NULL;
    if (cd) *cd = NULL;
}
void Tcl_SetTimeProc(Tcl_GetTimeProc *getProc, Tcl_ScaleTimeProc *scaleProc, void *cd) {
    (void)getProc; (void)scaleProc; (void)cd;
}
void Tcl_Sleep(int ms) { (void)ms; }
Tcl_ThreadId Tcl_GetCurrentThread(void) { return (Tcl_ThreadId)(intptr_t)1; }
int Tcl_JoinThread(Tcl_ThreadId id, int *res) { (void)id; (void)res; return TCL_ERROR; }
Tcl_Mutex *Tcl_GetAllocMutex(void) { static Tcl_Mutex m = NULL; return &m; }
void TclFinalizeLock(void) {}
void TclpInitUnlock(void) {}
void TclInitThreadStorage(void) {}
void TclFinalizeThreadDataThread(void) {}
int TclFullFinalizationRequested(void) { return 0; }
void *TclpNotifierData(void) { return NULL; }
const char *TclpGetCStackLimit(void) { return NULL; }
const char *Tcl_GetHostName(void) { return "parru-wasm64"; }
const char *Tcl_GetEncodingNameFromEnvironment(Tcl_DString *buf) {
    Tcl_DStringInit(buf);
    return Tcl_DStringAppend(buf, "utf-8", -1);
}
Tcl_Size TclpFindVariable(const char *name, Tcl_Size *lengthPtr) {
    (void)name;
    if (lengthPtr) *lengthPtr = 0;
    return -1;
}
void Tcl_RegisterConfig(Tcl_Interp *interp, const char *pkg, const Tcl_Config *cfg, const char *valEnc) {
    (void)interp; (void)pkg; (void)cfg; (void)valEnc;
}
void TclInitEmbeddedConfigurationInformation(Tcl_Interp *interp) { (void)interp; }
void Tcl_SetMainLoop(Tcl_MainLoopProc *proc) { (void)proc; }
void Tcl_SetStartupScript(Tcl_Obj *path, const char *enc) { (void)path; (void)enc; }
Tcl_Obj *Tcl_GetStartupScript(const char **encPtr) { if (encPtr) *encPtr = NULL; return NULL; }
void Tcl_SourceRCFile(Tcl_Interp *interp) { (void)interp; }
void Tcl_StaticLibrary(Tcl_Interp *interp, const char *pkg, Tcl_LibraryInitProc *init, Tcl_LibraryInitProc *safe) {
    (void)interp; (void)pkg; (void)init; (void)safe;
}
size_t TclReError(int err, char *buf, size_t len) {
    (void)err;
    if (buf && len > 0) {
        static const char kMsg[] = "regex error";
        size_t n = sizeof(kMsg) < len ? sizeof(kMsg) : len;
        memcpy(buf, kMsg, n);
        buf[n - 1] = '\0';
        return n;
    }
    return 0;
}
int TclWinCPUID(int idx, int *regs) { (void)idx; if (regs) memset(regs, 0, 16); return 0; }

/* D1-D4: Process / Pipeline / Exec fail-closed */
int Tcl_CreatePipe(Tcl_Interp *interp, Tcl_Channel *r, Tcl_Channel *w, int flags) {
    (void)r; (void)w; (void)flags;
    if (interp) Tcl_SetObjResult(interp, Tcl_NewStringObj("D1: pipe disabled", -1));
    return TCL_ERROR;
}
Tcl_Size TclCreatePipeline(
    Tcl_Interp *interp, Tcl_Size argc, const char **argv, Tcl_Pid **pids,
    TclFile *inPipePtr, TclFile *outPipePtr, TclFile *errFilePtr
) {
    (void)argc; (void)argv; (void)pids; (void)inPipePtr; (void)outPipePtr; (void)errFilePtr;
    if (interp) Tcl_SetObjResult(interp, Tcl_NewStringObj("D1: pipeline disabled", -1));
    return -1;
}
Tcl_Channel Tcl_OpenCommandChannel(Tcl_Interp *interp, Tcl_Size argc, const char **argv, int flags) {
    (void)argc; (void)argv; (void)flags;
    if (interp) Tcl_SetObjResult(interp, Tcl_NewStringObj("D1: command channel disabled", -1));
    return NULL;
}
Tcl_Channel TclpCreateCommandChannel(TclFile r, TclFile w, TclFile e, size_t numPids, Tcl_Pid *pids) {
    (void)r; (void)w; (void)e; (void)numPids; (void)pids; return NULL;
}
int TclCleanupChildren(Tcl_Interp *interp, Tcl_Size numPids, Tcl_Pid *pids, Tcl_Channel errChan) {
    (void)interp; (void)numPids; (void)pids; (void)errChan;
    return TCL_OK;
}
void Tcl_DetachPids(Tcl_Size numPids, Tcl_Pid *pids) { (void)numPids; (void)pids; }
void TclGetAndDetachPids(Tcl_Interp *interp, Tcl_Channel chan) { (void)interp; (void)chan; }
void Tcl_ReapDetachedProcs(void) {}
Tcl_Pid Tcl_WaitPid(Tcl_Pid pid, int *status, int options) { (void)pid; (void)status; (void)options; return NULL; }
int Tcl_PidObjCmd(void *cd, Tcl_Interp *interp, int objc, Tcl_Obj *const objv[]) {
    (void)cd; (void)objc; (void)objv;
    Tcl_SetObjResult(interp, Tcl_NewStringObj("D1: pid unavailable", -1));
    return TCL_ERROR;
}
void TclpFinalizePipes(void) {}

/* D9: Sockets fail-closed */
Tcl_Channel Tcl_MakeTcpClientChannel(void *sock) { (void)sock; return NULL; }
Tcl_Channel Tcl_OpenTcpClient(Tcl_Interp *interp, int port, const char *addr, const char *myaddr, int myport, int flags) {
    (void)port; (void)addr; (void)myaddr; (void)myport; (void)flags;
    if (interp) Tcl_SetObjResult(interp, Tcl_NewStringObj("D9: TCP sockets disabled", -1));
    return NULL;
}
Tcl_Channel Tcl_OpenTcpServer(Tcl_Interp *interp, int port, const char *addr, Tcl_TcpAcceptProc *proc, void *cd) {
    (void)port; (void)addr; (void)proc; (void)cd;
    if (interp) Tcl_SetObjResult(interp, Tcl_NewStringObj("D9: TCP server disabled", -1));
    return NULL;
}
Tcl_Channel Tcl_OpenTcpServerEx(Tcl_Interp *interp, const char *port, const char *addr, unsigned int flags, int backlog, Tcl_TcpAcceptProc *proc, void *cd) {
    (void)port; (void)addr; (void)flags; (void)backlog; (void)proc; (void)cd;
    if (interp) Tcl_SetObjResult(interp, Tcl_NewStringObj("D9: TCP server disabled", -1));
    return NULL;
}
int TclSockGetPort(Tcl_Interp *interp, const char *str, const char *proto, int *port) {
    (void)interp; (void)str; (void)proto; (void)port; return TCL_ERROR;
}
int TclSockMinimumBuffers(void *sock, Tcl_Size size) { (void)sock; (void)size; return TCL_ERROR; }
void TclpFinalizeSockets(void) {}

/* D15: Dynamic library loading fail-closed */
int TclpDlopen(Tcl_Interp *interp, Tcl_Obj *path, Tcl_LoadHandle *loadHandle, Tcl_FSUnloadFileProc **unloadProc, int flags) {
    (void)path; (void)loadHandle; (void)unloadProc; (void)flags;
    if (interp) Tcl_SetObjResult(interp, Tcl_NewStringObj("D15: dlopen disabled in Tcl wasm64", -1));
    return TCL_ERROR;
}
void TclFinalizeLoad(void) {}
int TclGetLoadedLibraries(Tcl_Interp *interp, const char *target, const char *pkg) {
    (void)target; (void)pkg;
    Tcl_SetObjResult(interp, Tcl_NewListObj(0, NULL));
    return TCL_OK;
}
int Tcl_LoadObjCmd(void *cd, Tcl_Interp *interp, int objc, Tcl_Obj *const objv[]) {
    (void)cd; (void)objc; (void)objv;
    Tcl_SetObjResult(interp, Tcl_NewStringObj("D15: load disabled in Tcl wasm64", -1));
    return TCL_ERROR;
}
int Tcl_UnloadObjCmd(void *cd, Tcl_Interp *interp, int objc, Tcl_Obj *const objv[]) {
    (void)cd; (void)objc; (void)objv;
    Tcl_SetObjResult(interp, Tcl_NewStringObj("D15: unload disabled in Tcl wasm64", -1));
    return TCL_ERROR;
}
int TclLoadIcuObjCmd(void *cd, Tcl_Interp *interp, int objc, Tcl_Obj *const objv[]) {
    (void)cd; (void)objc; (void)objv;
    return TCL_ERROR;
}
Tcl_Obj *TclpTempFileNameForLibrary(Tcl_Interp *interp, Tcl_Obj *path) { (void)interp; (void)path; return NULL; }

/* Filesystem / file-handler / native path stubs (PatchFS routed externally) */
void TclpCreateFileHandler(int fd, int mask, Tcl_FileProc *proc, void *cd) { (void)fd; (void)mask; (void)proc; (void)cd; }
void TclpDeleteFileHandler(int fd) { (void)fd; }
int TclUnixWaitForFile(int fd, int mask, int timeout) { (void)fd; (void)mask; (void)timeout; return 0; }
Tcl_Channel Tcl_MakeFileChannel(void *handle, int mode) { (void)handle; (void)mode; return NULL; }
int Tcl_GetOpenFile(Tcl_Interp *interp, const char *str, int forWriting, int checkUsage, void **filePtr) {
    (void)interp; (void)str; (void)forWriting; (void)checkUsage; (void)filePtr; return TCL_ERROR;
}
TclFile TclpMakeFile(Tcl_Channel chan, int dir) { (void)chan; (void)dir; return NULL; }
TclFile TclpOpenFile(const char *fname, int mode) { (void)fname; (void)mode; return NULL; }
Tcl_Channel TclpOpenFileChannel(Tcl_Interp *interp, Tcl_Obj *path, int mode, int perms) {
    (void)interp; (void)path; (void)mode; (void)perms; return NULL;
}
Tcl_Channel TclpOpenTemporaryFile(Tcl_Obj *dir, Tcl_Obj *base, Tcl_Obj *ext, Tcl_Obj *res) {
    (void)dir; (void)base; (void)ext; (void)res; return NULL;
}
int TclUnixOpenTemporaryFile(Tcl_Obj *dir, Tcl_Obj *base, Tcl_Obj *ext, Tcl_Obj *res) {
    (void)dir; (void)base; (void)ext; (void)res; return -1;
}
Tcl_Obj *TclpCreateTemporaryDirectory(Tcl_Obj *dir, Tcl_Obj *base) { (void)dir; (void)base; return NULL; }
int TclpObjAccess(Tcl_Obj *path, int mode) { (void)path; (void)mode; return -1; }
int TclpObjStat(Tcl_Obj *path, Tcl_StatBuf *buf) { (void)path; (void)buf; return -1; }
int TclpObjLstat(Tcl_Obj *path, Tcl_StatBuf *buf) { (void)path; (void)buf; return -1; }
int TclpObjChdir(Tcl_Obj *path) { (void)path; return 0; }
int TclpObjNormalizePath(Tcl_Interp *interp, Tcl_Obj *path, int next) { (void)interp; (void)path; return next; }
int TclpObjCreateDirectory(Tcl_Obj *path) { (void)path; return -1; }
int TclpObjRemoveDirectory(Tcl_Obj *path, int rec, Tcl_Obj **err) { (void)path; (void)rec; (void)err; return -1; }
int TclpObjDeleteFile(Tcl_Obj *path) { (void)path; return -1; }
int TclpDeleteFile(const void *path) { (void)path; return -1; }
int TclpObjRenameFile(Tcl_Obj *src, Tcl_Obj *dst) { (void)src; (void)dst; return -1; }
int TclpObjCopyFile(Tcl_Obj *src, Tcl_Obj *dst) { (void)src; (void)dst; return -1; }
int TclUnixCopyFile(const char *src, const char *dst, const Tcl_StatBuf *sb, int dontCopy) {
    (void)src; (void)dst; (void)sb; (void)dontCopy; return -1;
}
int TclpObjCopyDirectory(Tcl_Obj *src, Tcl_Obj *dst, Tcl_Obj **err) { (void)src; (void)dst; (void)err; return -1; }
Tcl_Obj *TclpObjLink(Tcl_Obj *path, Tcl_Obj *to, int action) { (void)path; (void)to; (void)action; return NULL; }
int TclpMatchInDirectory(Tcl_Interp *interp, Tcl_Obj *res, Tcl_Obj *path, const char *pat, Tcl_GlobTypeData *types) {
    (void)interp; (void)res; (void)path; (void)pat; (void)types; return TCL_OK;
}
int TclpUtime(Tcl_Obj *path, struct utimbuf *tval) { (void)path; (void)tval; return -1; }
const char *TclpGetCwd(Tcl_Interp *interp, Tcl_DString *buf) {
    (void)interp;
    Tcl_DStringInit(buf);
    return Tcl_DStringAppend(buf, "/work", -1);
}
void *TclpGetNativeCwd(void *cd) { (void)cd; return NULL; }
Tcl_Obj *TclpFilesystemPathType(Tcl_Obj *path) { (void)path; return NULL; }
Tcl_Obj *TclpNativeToNormalized(void *cd) { (void)cd; return NULL; }
void *TclNativeCreateNativeRep(Tcl_Obj *path) { (void)path; return NULL; }
void *TclNativeDupInternalRep(void *rep) { return rep; }
const char *const tclpFileAttrStrings[] = {NULL};
const TclFileAttrProcs tclpFileAttrProcs[] = {{NULL, NULL}};

/* Optional Zipfs & Zlib command stubs */
int TclIsZipfsPath(const char *path) { (void)path; return 0; }
int TclZipfs_Init(Tcl_Interp *interp) { (void)interp; return TCL_OK; }
void TclZipfsFinalize(void) {}
int TclZipfs_Mount(Tcl_Interp *interp, const char *zip, const char *mp, const char *pw) {
    (void)interp; (void)zip; (void)mp; (void)pw; return TCL_ERROR;
}
int TclZipfs_MountBuffer(Tcl_Interp *interp, const void *data, size_t len, const char *mp, int copy) {
    (void)interp; (void)data; (void)len; (void)mp; (void)copy; return TCL_ERROR;
}
int TclZipfs_Unmount(Tcl_Interp *interp, const char *mp) { (void)interp; (void)mp; return TCL_ERROR; }
Tcl_Obj *TclZipfs_TclLibrary(void) { return NULL; }

int TclZlibInit(Tcl_Interp *interp) { (void)interp; return TCL_OK; }
unsigned Tcl_ZlibAdler32(unsigned a, const unsigned char *b, Tcl_Size l) { (void)b; (void)l; return a; }
unsigned Tcl_ZlibCRC32(unsigned a, const unsigned char *b, Tcl_Size l) { (void)b; (void)l; return a; }
int Tcl_ZlibDeflate(Tcl_Interp *i, int f, Tcl_Obj *d, int l, Tcl_Obj *dict) { (void)i;(void)f;(void)d;(void)l;(void)dict; return TCL_ERROR; }
int Tcl_ZlibInflate(Tcl_Interp *i, int f, Tcl_Obj *d, Tcl_Size b, Tcl_Obj *dict) { (void)i;(void)f;(void)d;(void)b;(void)dict; return TCL_ERROR; }
int Tcl_ZlibStreamInit(Tcl_Interp *i, int m, int f, int l, Tcl_Obj *d, Tcl_ZlibStream *h) { (void)i;(void)m;(void)f;(void)l;(void)d;(void)h; return TCL_ERROR; }
int Tcl_ZlibStreamClose(Tcl_ZlibStream h) { (void)h; return TCL_ERROR; }
int Tcl_ZlibStreamReset(Tcl_ZlibStream h) { (void)h; return TCL_ERROR; }
int Tcl_ZlibStreamEof(Tcl_ZlibStream h) { (void)h; return 1; }
int Tcl_ZlibStreamChecksum(Tcl_ZlibStream h) { (void)h; return 0; }
int Tcl_ZlibStreamPut(Tcl_ZlibStream h, Tcl_Obj *d, int f) { (void)h;(void)d;(void)f; return TCL_ERROR; }
int Tcl_ZlibStreamGet(Tcl_ZlibStream h, Tcl_Obj *d, Tcl_Size c) { (void)h;(void)d;(void)c; return TCL_ERROR; }
Tcl_Obj *Tcl_ZlibStreamGetCommandName(Tcl_ZlibStream h) { (void)h; return NULL; }
void Tcl_ZlibStreamSetCompressionDictionary(Tcl_ZlibStream h, Tcl_Obj *d) { (void)h;(void)d; }
