#include "Python.h"

/* Freestanding CPython 3.15.3 built-in module table for Parru wasm64. */
extern PyObject* PyInit_posix(void);
extern PyObject* PyInit_errno(void);
extern PyObject* PyInit__thread(void);
extern PyObject* PyInit__signal(void);
extern PyObject* PyInit__sre(void);
extern PyObject* PyInit__codecs(void);
extern PyObject* PyInit__multibytecodec(void);
extern PyObject* PyInit__codecs_cn(void);
extern PyObject* PyInit__codecs_hk(void);
extern PyObject* PyInit__codecs_iso2022(void);
extern PyObject* PyInit__codecs_jp(void);
extern PyObject* PyInit__codecs_kr(void);
extern PyObject* PyInit__codecs_tw(void);
extern PyObject* PyInit__weakref(void);
extern PyObject* PyInit__functools(void);
extern PyObject* PyInit__operator(void);
extern PyObject* PyInit__collections(void);
extern PyObject* PyInit__abc(void);
extern PyObject* PyInit_itertools(void);
extern PyObject* PyInit_atexit(void);
extern PyObject* PyInit__stat(void);
extern PyObject* PyInit_time(void);
extern PyObject* PyInit__locale(void);
extern PyObject* PyInit__io(void);
extern PyObject* PyInit__symtable(void);
extern PyObject* PyInit__string(void);
extern PyObject* PyInit__struct(void);
extern PyObject* PyInit__json(void);
extern PyObject* PyInit__csv(void);
extern PyObject* PyInit__datetime(void);
extern PyObject* PyInit__bisect(void);
extern PyObject* PyInit__heapq(void);
extern PyObject* PyInit__random(void);
extern PyObject* PyInit__pickle(void);
extern PyObject* PyInit__sha1(void);
extern PyObject* PyInit__sha2(void);
extern PyObject* PyInit__sha3(void);
extern PyObject* PyInit__md5(void);
extern PyObject* PyInit__blake2(void);
extern PyObject* PyInit__opcode(void);
extern PyObject* PyInit__ast(void);
extern PyObject* PyInit__tokenize(void);
extern PyObject* PyInit__typing(void);
extern PyObject* PyInit__contextvars(void);
extern PyObject* PyMarshal_Init(void);
extern PyObject* _PyWarnings_Init(void);
extern PyObject* PyInit_gc(void);
extern PyObject* PyInit__imp(void);
extern PyObject* PyInit_math(void);
extern PyObject* PyInit__math_integer(void);
extern PyObject* PyInit_cmath(void);
extern PyObject* PyInit__statistics(void);
extern PyObject* PyInit__queue(void);
extern PyObject* PyInit__elementtree(void);
extern PyObject* PyInit_array(void);
extern PyObject* PyInit_binascii(void);
extern PyObject* PyInit_unicodedata(void);
extern PyObject* PyInit_zlib(void);
extern PyObject* PyInit__bz2(void);
extern PyObject* PyInit__lzma(void);
extern PyObject* PyInit__zstd(void);
extern PyObject* PyInit__sqlite3(void);
extern PyObject* PyInit_pyexpat(void);
extern PyObject* PyInit__parru_l4(void);
extern PyObject* PyInit__posixsubprocess(void);
extern PyObject* PyInit__ctypes(void);
extern PyObject* PyInit__ssl(void);
extern PyObject* PyInit_select(void);
extern PyObject* PyInit__tracemalloc(void);
extern PyObject* PyInit__suggestions(void);
extern PyObject* PyInit__types(void);

struct _inittab _PyImport_Inittab[] = {
    {"posix", PyInit_posix},
    {"errno", PyInit_errno},
    {"_thread", PyInit__thread},
    {"_signal", PyInit__signal},
    {"_sre", PyInit__sre},
    {"_codecs", PyInit__codecs},
    {"_multibytecodec", PyInit__multibytecodec},
    {"_codecs_cn", PyInit__codecs_cn},
    {"_codecs_hk", PyInit__codecs_hk},
    {"_codecs_iso2022", PyInit__codecs_iso2022},
    {"_codecs_jp", PyInit__codecs_jp},
    {"_codecs_kr", PyInit__codecs_kr},
    {"_codecs_tw", PyInit__codecs_tw},
    {"_weakref", PyInit__weakref},
    {"_functools", PyInit__functools},
    {"_operator", PyInit__operator},
    {"_collections", PyInit__collections},
    {"_abc", PyInit__abc},
    {"itertools", PyInit_itertools},
    {"atexit", PyInit_atexit},
    {"_stat", PyInit__stat},
    {"time", PyInit_time},
    {"_locale", PyInit__locale},
    {"_io", PyInit__io},
    {"_symtable", PyInit__symtable},
    {"_string", PyInit__string},
    {"_struct", PyInit__struct},
    {"_json", PyInit__json},
    {"_csv", PyInit__csv},
    {"_datetime", PyInit__datetime},
    {"_bisect", PyInit__bisect},
    {"_heapq", PyInit__heapq},
    {"_random", PyInit__random},
    {"_pickle", PyInit__pickle},
    {"_sha1", PyInit__sha1},
    {"_sha2", PyInit__sha2},
    {"_sha3", PyInit__sha3},
    {"_md5", PyInit__md5},
    {"_blake2", PyInit__blake2},
    {"_opcode", PyInit__opcode},
    {"_ast", PyInit__ast},
    {"_tokenize", PyInit__tokenize},
    {"_typing", PyInit__typing},
    {"_contextvars", PyInit__contextvars},
    {"marshal", PyMarshal_Init},
    {"builtins", NULL},
    {"sys", NULL},
    {"_warnings", _PyWarnings_Init},
    {"gc", PyInit_gc},
    {"_imp", PyInit__imp},
    {"math", PyInit_math},
    {"_math_integer", PyInit__math_integer},
    {"cmath", PyInit_cmath},
    {"_statistics", PyInit__statistics},
    {"_queue", PyInit__queue},
    {"_elementtree", PyInit__elementtree},
    {"array", PyInit_array},
    {"binascii", PyInit_binascii},
    {"unicodedata", PyInit_unicodedata},
    {"zlib", PyInit_zlib},
    {"_bz2", PyInit__bz2},
    {"_lzma", PyInit__lzma},
    {"_zstd", PyInit__zstd},
    {"_sqlite3", PyInit__sqlite3},
    {"pyexpat", PyInit_pyexpat},
    {"_parru_l4", PyInit__parru_l4},
    {"_posixsubprocess", PyInit__posixsubprocess},
    {"_ctypes", PyInit__ctypes},
    {"_ssl", PyInit__ssl},
    {"select", PyInit_select},
    {"_tracemalloc", PyInit__tracemalloc},
    {"_suggestions", PyInit__suggestions},
    {"_types", PyInit__types},
    {0, 0}
};
