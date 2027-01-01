#include "tclInt.h"
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Freestanding single-threaded Parru platform adapter for authentic upstream
 * Tcl 9.0.5 (`generic/` + `libtommath/`). Zero POSIX sockets, zero fork/exec,
 * zero host filesystem access; clocks route through L4 / sysroot-w64.
 */

extern uint64_t parru_l4_monotonic_ns(void);

void TclpGetTime(Tcl_Time *timePtr) {
    uint64_t ns = parru_l4_monotonic_ns();
    timePtr->sec = (long long)(ns / 1000000000ULL);
    timePtr->usec = (long)((ns % 1000000000ULL) / 1000ULL);
}

void TclpGetMonotonicTime(Tcl_Time *timePtr) {
    uint64_t ns = parru_l4_monotonic_ns();
    timePtr->sec = (long long)(ns / 1000000000ULL);
    timePtr->usec = (long)((ns % 1000000000ULL) / 1000ULL);
}

long long TclpGetMicroseconds(void) {
    return (long long)(parru_l4_monotonic_ns() / 1000ULL);
}

void TclpSetInitialEncodings(void) {
    (void)Tcl_SetSystemEncoding(NULL, "utf-8");
}

void TclpInitLibraryPath(char **valuePtr, TCL_HASH_TYPE *lengthPtr, Tcl_Encoding *encodingPtr) {
    (void)encodingPtr;
    static const char kLib[] = "/lib/tcl9.0";
    char *copy = (char *)malloc(sizeof(kLib));
    if (copy) memcpy(copy, kLib, sizeof(kLib));
    *valuePtr = copy;
    *lengthPtr = (TCL_HASH_TYPE)(sizeof(kLib) - 1);
}

void TclpInitPlatform(void) {}
void TclpFinalizePlatform(void) {}
void TclpInitLock(void) {}
void TclpFinalizeLock(void) {}
void TclpInitMemory(void) {}
void TclpFinalizeMemory(void) {}
void *TclpInitNotifier(void) { return NULL; }
void TclpFinalizeNotifier(void *clientData) { (void)clientData; }
void TclpSetTimer(const Tcl_Time *timePtr) { (void)timePtr; }
int TclpWaitForEvent(const Tcl_Time *timePtr) { (void)timePtr; return 0; }
void TclpAlertNotifier(void *clientData) { (void)clientData; }
void TclpServiceModeHook(int mode) { (void)mode; }
void TclpFindExecutable(const char *argv0) { (void)argv0; }
void TclpExit(int status) { (void)status; __builtin_trap(); }
void TclpThreadExit(int status) { (void)status; __builtin_trap(); }
void TclpSetVariables(Tcl_Interp *interp) {
    Tcl_SetVar2(interp, "tcl_platform", "platform", "parru-wasm64", TCL_GLOBAL_ONLY);
    Tcl_SetVar2(interp, "tcl_platform", "os", "Parru-L4", TCL_GLOBAL_ONLY);
    Tcl_SetVar2(interp, "tcl_platform", "machine", "wasm64", TCL_GLOBAL_ONLY);
}
void TclpGetUserName(Tcl_DString *bufferPtr) {
    Tcl_DStringInit(bufferPtr);
    (void)Tcl_DStringAppend(bufferPtr, "parru", -1);
}
const char *TclpGetUserHome(const char *name, Tcl_DString *bufferPtr) {
    (void)name;
    Tcl_DStringInit(bufferPtr);
    return Tcl_DStringAppend(bufferPtr, "/work", -1);
}
void TclpGlobalLock(void) {}
void TclpGlobalUnlock(void) {}
int TclpHasSockets(Tcl_Interp *interp) {
    if (interp) Tcl_SetObjResult(interp, Tcl_NewStringObj("D9: sockets disabled in Parru wasm64", -1));
    return TCL_ERROR;
}
Tcl_Obj *TclpObjListVolumes(void) { return Tcl_NewListObj(0, NULL); }
Tcl_Channel TclpGetDefaultStdChannel(int type) { (void)type; return NULL; }
int TclpCreateProcess(
    Tcl_Interp *interp,
    size_t argc,
    const char **argv,
    TclFile inputFile,
    TclFile outputFile,
    TclFile errorFile,
    Tcl_Pid *pidPtr
) {
    (void)argc; (void)argv; (void)inputFile; (void)outputFile; (void)errorFile; (void)pidPtr;
    if (interp) Tcl_SetObjResult(interp, Tcl_NewStringObj("D1: exec disabled in Parru wasm64", -1));
    errno = EPERM;
    return TCL_ERROR;
}
int TclpCreatePipe(TclFile *readPipe, TclFile *writePipe) { (void)readPipe; (void)writePipe; return 0; }
void TclpDetachPid(Tcl_Pid pid) { (void)pid; }
int TclpReapDetachedProcs(void) { return 0; }
int TclpCloseFile(TclFile file) { (void)file; return 0; }
TclFile TclpCreateTempFile(const char *contents) { (void)contents; return NULL; }
char **environ = NULL;
