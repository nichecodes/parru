#pragma once
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Canonical memory64 layouts shared by CPython and _parru_l4. */
typedef struct {
    uint64_t ptr;
    uint64_t len;
} CabiSlice;

typedef uint8_t B;
typedef uint16_t H;
typedef uint32_t I;
typedef uint64_t L;
typedef int64_t S;
typedef int32_t J;
typedef CabiSlice Slice;

#define PTR(x) ((L)(uintptr_t)(x))
#define MEM(x) ((void *)(uintptr_t)(x))
#define REQUIRE(x)                                                                                 \
    do {                                                                                           \
        if (!(x)) __builtin_trap();                                                                \
    } while (0)
#define ABI(T, N, A, F, O)                                                                         \
    _Static_assert(sizeof(T) == (N) && _Alignof(T) == (A) && offsetof(T, F) == (O),                \
                   "CM64 layout: " #T)
#define OFF(T, F, O) _Static_assert(offsetof(T, F) == (O), #T "." #F)
#define IMPORT(M, N) __attribute__((import_module(M), import_name(N)))
#define EXPORT(N) __attribute__((visibility("default"), export_name(N)))

_Static_assert(sizeof(void *) == 8 && sizeof(size_t) == 8, "requires wasm64");
ABI(Slice, 16, 8, len, 8);

typedef struct {
    B has;
    Slice value;
} OptSlice;
typedef struct {
    B has;
    L value;
} Opt64;
typedef struct {
    B has;
    I value;
} Opt32;
typedef struct {
    I handle, result;
} ParruWaitablePayload;
typedef struct {
    S seconds;
    I nanoseconds;
} ParruWasiInstant;
typedef struct {
    Slice name, value;
} ParruHeader;
typedef struct {
    B code;
    Slice message;
} ParruNetError;
typedef ParruNetError ParruCallbackError;
typedef ParruNetError ParruSessionError;

typedef struct {
    B method;
    Slice url, headers;
    OptSlice body;
    Opt64 timeout;
    L max_response_bytes;
} ParruHttpRequest;

typedef struct {
    H status;
    Slice reason, headers;
    I body, trailers;
} ParruHttpStreamResponse;

typedef struct {
    I items, completion;
} ParruCallbackStream;
typedef struct {
    I self;
    Slice method, request;
} ParruCallMethodArgs;
typedef struct {
    B tag;
    ParruNetError err;
} ParruTrailersRet;
typedef ParruTrailersRet ParruSessionErrRet;

#define RESULT(T, V, N)                                                                            \
    typedef struct {                                                                               \
        B tag;                                                                                     \
        union {                                                                                    \
            V ok;                                                                                  \
            ParruNetError err;                                                                    \
        } u;                                                                                       \
    } T;                                                                                           \
    ABI(T, N, 8, u, 8);                                                                            \
    OFF(T, tag, 0);                                                                                \
    OFF(T, u.err, 8)

RESULT(ParruHttpOpenRet, ParruHttpStreamResponse, 56);
RESULT(ParruCallbackBytesRet, Slice, 32);
RESULT(ParruCallbackStreamRet, ParruCallbackStream, 32);
RESULT(ParruAcquireRet, I, 32);
RESULT(ParruCancelRet, B, 32);

typedef struct {
    L id;
    Slice code;
    OptSlice filename, channel;
    B history, silent;
} ParruEvalRequest;
typedef struct {
    Slice filename;
    I line;
    Opt32 column;
    Slice function;
    OptSlice source;
} ParruFrame;
typedef struct {
    Slice type, message, frames;
    B interrupted;
} ParruException;
typedef struct {
    B has;
    ParruException value;
} OptException;
typedef struct {
    S value;
    Slice out, err, summary;
    L id, count;
    B succeeded;
    OptSlice repr;
    Slice display;
    OptException exception;
    L elapsed;
    B cancelled;
} ParruEvalResponse;
typedef struct {
    Slice text;
    B kind;
    OptSlice hint, signature;
} ParruCompletionItem;
typedef struct {
    I start, end;
    Slice matches;
} ParruCompletion;
typedef struct {
    B found;
    Slice name;
    OptSlice type, signature, doc, source, shape, module;
} ParruInspection;
typedef struct {
    B clear_namespace, clear_history, gc, unload;
} ResetOptions;
typedef struct {
    Slice name;
    L used, capacity, peak, live;
} ParruArena;
typedef struct {
    L uptime, cells;
    I tasks;
    L memory, limit;
    Slice arenas, bundles;
    L tracked;
} ParruSessionTelemetry;

RESULT(ParruEvalRet, ParruEvalResponse, 208);
RESULT(ParruCompletionRet, ParruCompletion, 32);
RESULT(ParruInspectRet, ParruInspection, 176);

ABI(OptSlice, 24, 8, value, 8);
ABI(Opt64, 16, 8, value, 8);
ABI(Opt32, 8, 4, value, 4);
ABI(ParruWaitablePayload, 8, 4, result, 4);
ABI(ParruWasiInstant, 16, 8, nanoseconds, 8);
ABI(ParruHeader, 32, 8, value, 16);
ABI(ParruNetError, 24, 8, message, 8);
ABI(ParruHttpRequest, 88, 8, max_response_bytes, 80);
OFF(ParruHttpRequest, url, 8);
OFF(ParruHttpRequest, headers, 24);
OFF(ParruHttpRequest, body, 40);
OFF(ParruHttpRequest, timeout, 64);
ABI(ParruHttpStreamResponse, 48, 8, trailers, 44);
OFF(ParruHttpStreamResponse, reason, 8);
OFF(ParruHttpStreamResponse, headers, 24);
OFF(ParruHttpStreamResponse, body, 40);
ABI(ParruTrailersRet, 32, 8, err, 8);
ABI(ParruCallbackStream, 8, 4, completion, 4);
ABI(ParruCallMethodArgs, 40, 8, request, 24);
OFF(ParruCallMethodArgs, method, 8);
ABI(ParruEvalRequest, 80, 8, silent, 73);
OFF(ParruEvalRequest, filename, 24);
OFF(ParruEvalRequest, channel, 48);
ABI(ParruFrame, 72, 8, source, 48);
ABI(ParruException, 56, 8, interrupted, 48);
ABI(OptException, 64, 8, value, 8);
ABI(ParruEvalResponse, 200, 8, cancelled, 192);
OFF(ParruEvalResponse, summary, 40);
OFF(ParruEvalResponse, id, 56);
OFF(ParruEvalResponse, count, 64);
OFF(ParruEvalResponse, succeeded, 72);
OFF(ParruEvalResponse, repr, 80);
OFF(ParruEvalResponse, display, 104);
OFF(ParruEvalResponse, exception, 120);
OFF(ParruEvalResponse, elapsed, 184);
ABI(ParruCompletionItem, 72, 8, signature, 48);
ABI(ParruCompletion, 24, 8, matches, 8);
ABI(ParruInspection, 168, 8, module, 144);
ABI(ResetOptions, 4, 1, unload, 3);
ABI(ParruArena, 48, 8, live, 40);
ABI(ParruSessionTelemetry, 80, 8, tracked, 72);
OFF(ParruSessionTelemetry, memory, 24);
OFF(ParruSessionTelemetry, arenas, 40);
OFF(ParruSessionTelemetry, bundles, 56);

/* Core imports used by the CM64 kernel-world shell. */
#define CM(R, F, N, ...) IMPORT("cm", N) extern R cm_##F(__VA_ARGS__)
#define L4(R, F, N, ...) IMPORT("l4", N) extern R l4_##F(__VA_ARGS__)

L4(void, system_now, "system-now", ParruWasiInstant *);
L4(void, http_policy_json, "http-policy-json", L);
L4(I, http_open, "http-open", L, L);
L4(void, acquire, "acquire", L, L, L);
L4(I, invoke, "invoke", L, L, L, L, L);
L4(I, invoke_stream, "invoke-stream", L, L, L, L, L);
L4(I, call_method, "call-method", L, L);

CM(I, wait, "wait", I, L);
CM(I, poll, "poll", I, L);
CM(I, new, "new", void);
CM(void, join, "join", I, I);
CM(void, drop, "drop", I);
CM(void, sub_drop, "sub-drop", I);
CM(I, sub_cancel, "sub-cancel", I);
CM(void, task_cancel, "task-cancel", void);
CM(void, object_drop, "object-drop", I);

#define ENDPOINT(F, N, R, ...)                                                                     \
    CM(R, F##_read, N "-read", __VA_ARGS__);                                                       \
    CM(I, F##_cancel, N "-cancel-read", I);                                                        \
    CM(void, F##_drop, N "-drop-readable", I)

ENDPOINT(body, "body", L, I, L, L);
ENDPOINT(items, "items", L, I, L, L);
ENDPOINT(trailers, "trailers", I, I, L);
ENDPOINT(completion, "completion", I, I, L);

CM(void, return_init_session, "return-init-session", I, I, L, L);
CM(void, return_eval_cell, "return-eval-cell", L);
CM(void, return_complete, "return-complete", I, I, L, L, L);
CM(void, return_inspect, "return-inspect", L);
CM(void, return_reset_state, "return-reset-state", I, I, L, L);

#ifdef PARRU_DYN_GUEST
L4(J, link_bundle, "link-bundle", L, L);
L4(J, auto_link_enabled, "auto-link-enabled", void);
#endif

extern void parru_cabi_free(L);
extern I parru_set_new(void);
extern void parru_set_drop(I);
extern I parru_wait_subtask(I);
extern L parru_stream_read_u8(I, I, void *, L);
extern L parru_stream_read_list_u8(I, I, Slice *);
extern I parru_future_read(I, I, ParruTrailersRet *, I);
extern I parru_cancel_delivered(void);
extern void parru_drop_pair(I, I, I);
extern void parru_drop_object(I);
#ifdef PARRU_DYN_GUEST
extern J parru_guest_link_bundle(L, L);
#endif
