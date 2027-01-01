//! Free-threading-safe Python bindings for Parru Component Model reflection.
//!
//! Blocking native operations detach from Python. The public Python facade
//! awaits these operations through asyncio.to_thread.
//!
//! Concurrent host callbacks schedule Python coroutines on a bound asyncio
//! loop or a shared background loop. Completion reaches the runtime through
//! await_reflect_callback, which owns the Tokio oneshot channel.

#![forbid(unsafe_code)]

use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use pyo3::{
    IntoPyObjectExt,
    exceptions::{PyOverflowError, PyTypeError, PyValueError},
    prelude::*,
    sync::PyOnceLock,
    types::{
        PyBool, PyByteArray, PyBytes, PyDict, PyFloat, PyInt, PyList, PyMemoryView, PyString,
        PyTuple,
    },
};

use parru_runtime::component_reflect::{
    self as rt, CallbackCode, ComponentReflectError, ReflectExportItem, ReflectExports,
    ReflectFuncType, ReflectResourceType, ReflectResult, ReflectVal as V, ReflectValType as T,
};

use crate::{BytesInput, ComponentError, EngineIsaPolicy, extract_bytes_strict, lock_unpoisoned};

type Object = Py<PyAny>;
type Objects = Vec<Object>;
type NamedTypes = Vec<(String, PyValType)>;
type VariantTypes = Vec<(String, Option<PyValType>)>;

fn component_error(err: ComponentReflectError) -> PyErr {
    ComponentError::new_err(err.to_string())
}

fn callback_error(err: PyErr) -> ComponentReflectError {
    ComponentReflectError::new(err.to_string().chars().take(4096).collect::<String>())
}

fn type_error(message: impl Into<String>) -> PyErr {
    PyTypeError::new_err(message.into())
}

fn check_depth(depth: usize) -> PyResult<()> {
    if depth > rt::MAX_DEPTH {
        return Err(PyValueError::new_err("component nesting depth exceeds 64"));
    }
    Ok(())
}

fn policy(allow_simd: bool) -> EngineIsaPolicy {
    if allow_simd {
        EngineIsaPolicy::scientific_bundle_opt_in()
    } else {
        EngineIsaPolicy::core_strict()
    }
}

fn detached<T, F>(py: Python<'_>, operation: F) -> PyResult<T>
where
    T: Send,
    F: FnOnce() -> ReflectResult<T> + Send,
{
    py.detach(operation).map_err(component_error)
}

fn is_bytes_like(obj: &Bound<'_, PyAny>) -> bool {
    obj.is_instance_of::<PyBytes>()
        || obj.is_instance_of::<PyByteArray>()
        || obj.is_instance_of::<PyMemoryView>()
}

fn bytes_input<'a>(obj: &'a Bound<'_, PyAny>) -> PyResult<BytesInput<'a>> {
    if obj.is_instance_of::<PyMemoryView>() {
        let snapshot = obj.call_method0("tobytes")?;
        return Ok(BytesInput::Owned(
            snapshot.cast::<PyBytes>()?.as_bytes().to_vec(),
        ));
    }
    extract_bytes_strict(obj, "data")
}

fn sequence(obj: &Bound<'_, PyAny>) -> PyResult<()> {
    if obj.is_instance_of::<PyTuple>() || obj.is_instance_of::<PyList>() {
        Ok(())
    } else {
        Err(type_error("expected a tuple or list"))
    }
}

// The Python helper contains Python-specific carrier inspection and asyncio
// scheduling. It deliberately imports the shared codec lazily, allowing the
// native module and the pure-Python component facade to initialize separately.
fn bridge<'py>(py: Python<'py>) -> PyResult<&'py Bound<'py, PyModule>> {
    static MODULE: PyOnceLock<Py<PyModule>> = PyOnceLock::new();
    let module = MODULE.get_or_try_init(py, || {
        PyModule::from_code(
            py,
            cr#"
import asyncio
import atexit
import concurrent.futures
import dataclasses
import enum
import inspect
import threading

_lock = threading.Lock()
_loop = None
_thread = None
_pool = concurrent.futures.ThreadPoolExecutor(
    thread_name_prefix="parru-python-callback"
)
_delivery = concurrent.futures.ThreadPoolExecutor(
    max_workers=2, thread_name_prefix="parru-python-completion"
)

def codec():
    from parru import wit_codec
    return wit_codec

def require_worker():
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return
    raise RuntimeError(
        "blocking component operation on an asyncio event-loop thread; "
        "use the async facade or asyncio.to_thread"
    )

def validate_callback(fn, concurrent):
    if not callable(fn):
        raise TypeError("component callback must be callable")
    if not concurrent and inspect.iscoroutinefunction(fn):
        raise TypeError("coroutine callbacks require add_func_async")

def sync_result(value):
    if inspect.isawaitable(value):
        if inspect.iscoroutine(value):
            value.close()
        raise TypeError("a synchronous callback returned an awaitable")
    return value

def checked_sync(fn):
    validate_callback(fn, False)
    def invoke(*args):
        return sync_result(fn(*args))
    return invoke

def stream_driver(fn):
    validate_callback(fn, True)
    async def drive(name, request, sink):
        from parru.embedded import HostCallbackError
        source = await invoke(fn, (name, request))
        try:
            frames = aiter(source)
        except TypeError:
            raise HostCallbackError("invalid", "expected an async frame iterator") from None
        loop = asyncio.get_running_loop()
        try:
            async for frame in frames:
                if type(frame) is not bytes:
                    raise HostCallbackError("invalid", "expected a binary frame")
                ready = loop.create_future()
                def acknowledged(sent, ready=ready):
                    def resume():
                        if not ready.done():
                            ready.set_result(sent)
                    loop.call_soon_threadsafe(resume)
                if not sink.send(frame, acknowledged):
                    raise HostCallbackError("too-large", "callback frame too large")
                # Only advance the producer after the bounded queue accepted this frame.
                if not await ready:
                    raise asyncio.CancelledError
        finally:
            close = getattr(frames, "aclose", None)
            if close is not None:
                await close()
    return drive

def background_loop():
    global _loop, _thread
    with _lock:
        if _loop is not None and not _loop.is_closed() and _thread.is_alive():
            return _loop
        loop = asyncio.new_event_loop()

        def run():
            asyncio.set_event_loop(loop)
            try:
                loop.run_forever()
            finally:
                pending = asyncio.all_tasks(loop)
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(
                        asyncio.gather(*pending, return_exceptions=True)
                    )
                loop.close()

        thread = threading.Thread(
            target=run, name="parru-asyncio", daemon=True
        )
        _loop, _thread = loop, thread
        thread.start()
        return loop

def shutdown():
    with _lock:
        loop = _loop
    if loop is not None and not loop.is_closed():
        try:
            loop.call_soon_threadsafe(loop.stop)
        except RuntimeError:
            pass
    _pool.shutdown(wait=False, cancel_futures=True)
    _delivery.shutdown(wait=False)

atexit.register(shutdown)

async def invoke(fn, args):
    if inspect.iscoroutinefunction(fn):
        value = fn(*args)
    else:
        loop = asyncio.get_running_loop()
        value = await loop.run_in_executor(_pool, fn, *args)
    if inspect.isawaitable(value):
        value = await value
    return value

_CALLBACK_CODES = frozenset({"denied", "invalid", "too-large", "cancelled", "busy", "failed"})

def _classify_callback_error(exc):
    if isinstance(exc, asyncio.CancelledError):
        return "cancelled"
    for attr in ("code", "parru_callback_code"):
        try:
            code = getattr(exc, attr, None)
        except BaseException:
            continue
        if isinstance(code, str) and code in _CALLBACK_CODES:
            return code
    if isinstance(exc, PermissionError):
        return "denied"
    return "failed"

def deliver(future, done):
    if future.cancelled():
        done(False, "cancelled")
        return
    try:
        value = future.result()
    except BaseException as exc:
        done(False, _classify_callback_error(exc))
    else:
        done(True, value)

def submit(fn, loop, args, done):
    if loop is None:
        loop = background_loop()
    elif loop.is_closed() or not loop.is_running():
        done(False, "busy")
        return None
    coro = invoke(fn, args)
    try:
        future = asyncio.run_coroutine_threadsafe(coro, loop)
    except RuntimeError:
        coro.close()
        done(False, "busy")
        return None
    except BaseException:
        coro.close()
        raise

    def completed(f):
        try:
            # A pending callback may itself depend on this completion.
            _delivery.submit(deliver, f, done)
        except RuntimeError:
            done(False, "busy")

    future.add_done_callback(completed)
    return future

def pairs(value):
    return list(value.items()) if isinstance(value, dict) else list(value)

def stream_byte_chunks(data, limit):
    # Hold a buffer export for the transfer, but snapshot only the packet
    # about to be sent. A strided view must be sliced before tobytes().
    with memoryview(data) as view:
        if not view.nbytes:
            return
        if view.c_contiguous:
            with view.cast("B") as raw:
                for i in range(0, len(raw), limit):
                    yield raw[i:i + limit].tobytes()
        else:
            row_bytes = view.nbytes // len(view)
            step = limit // row_bytes
            if not step:
                raise ValueError("a non-contiguous buffer row exceeds the stream packet limit")
            for i in range(0, len(view), step):
                yield view[i:i + step].tobytes()

def scalar(value, expected):
    if isinstance(value, (int, float, str)):
        return value
    c = codec()
    cls = getattr(c, expected, None)
    if cls is not None and isinstance(value, cls):
        return value.value
    raise TypeError("expected " + expected)

def record_values(value, names):
    c = codec()
    if isinstance(value, c.Record):
        value = value.fields
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        value = {f.name: getattr(value, f.name) for f in dataclasses.fields(value)}
    if not isinstance(value, dict):
        raise TypeError("expected a record, dictionary or dataclass instance")
    aliases = {}
    for name in names:
        for spelling in (name, name.replace("-", "_")):
            if spelling in aliases and aliases[spelling] != name:
                raise ValueError("ambiguous record field " + spelling)
            aliases[spelling] = name
    canonical = {}
    for key, item in value.copy().items():
        if not isinstance(key, str) or key not in aliases:
            raise ValueError("unknown record field " + repr(key))
        name = aliases[key]
        if name in canonical:
            raise ValueError("duplicate record field " + name)
        canonical[name] = item
    missing = [n for n in names if n not in canonical]
    if missing:
        raise ValueError("missing record fields " + repr(missing))
    return [canonical[n] for n in names]

def record_output(fields, record_types):
    if record_types is None:
        return fields
    cls = record_types
    if isinstance(record_types, dict):
        cls = record_types.get(tuple(fields))
        if cls is None:
            return fields
    if not isinstance(cls, type) or not dataclasses.is_dataclass(cls):
        raise TypeError("record target must be a dataclass type")
    mapped = {k.replace("-", "_"): v for k, v in fields.items()}
    expected = {f.name for f in dataclasses.fields(cls) if f.init}
    if len(mapped) != len(fields) or set(mapped) != expected:
        raise ValueError("record fields do not match the target dataclass")
    return cls(**mapped)

def enum_case(value):
    if isinstance(value, str):
        return str(value)
    if isinstance(value, codec().EnumValue):
        return value.case
    raise TypeError("expected str, StrEnum or EnumValue")

def variant_parts(value):
    c = codec()
    if not isinstance(value, c.Variant):
        raise TypeError("expected Variant(case, payload)")
    missing = c.Variant(value.case).payload
    return value.case, value.payload is not missing, value.payload

def option_parts(value):
    if value is None:
        return False, None
    c = codec()
    none_type = c.OptionNone
    if value is none_type or (
        isinstance(none_type, type) and isinstance(value, none_type)
    ):
        return False, None
    if isinstance(value, c.Some):
        return True, value.value
    return True, value

def result_parts(value):
    c = codec()
    if isinstance(value, c.Ok):
        cls, success = c.Ok, True
    elif isinstance(value, c.Err):
        cls, success = c.Err, False
    else:
        raise TypeError("expected Ok or Err")
    missing = cls().value
    return success, value.value is not missing, value.value

def flags_names(value, declared):
    c = codec()
    if isinstance(value, enum.IntFlag):
        remaining = int(value)
        if remaining < 0:
            raise ValueError("negative IntFlag value")
        selected = set()
        for member_name, member in type(value).__members__.items():
            bit = int(member)
            if bit <= 0 or bit & (bit - 1) or not (remaining & bit):
                continue
            name = member_name.lower().replace("_", "-")
            if name not in declared:
                raise ValueError("unknown flag " + name)
            selected.add(name)
            remaining &= ~bit
        if remaining:
            raise ValueError("IntFlag contains undeclared bits")
    else:
        if isinstance(value, c.Flags):
            value = value.names
        if not isinstance(value, (set, frozenset, list, tuple)):
            raise TypeError("expected IntFlag, Flags or a collection of names")
        names = list(value)
        if any(not isinstance(n, str) for n in names):
            raise TypeError("flag names must be strings")
        selected = set(names)
        if len(selected) != len(names):
            raise ValueError("duplicate flag name")
        unknown = selected.difference(declared)
        if unknown:
            raise ValueError("unknown flags " + repr(sorted(unknown)))
    return [n for n in declared if n in selected]

def describe(t):
    kind = t.kind
    out = {"kind": kind}
    if kind == "record":
        out["fields"] = [(n, describe(v)) for n, v in t.fields]
    elif kind == "tuple":
        out["items"] = [describe(v) for v in t.items]
    elif kind == "variant":
        out["cases"] = [
            (n, None if v is None else describe(v)) for n, v in t.cases
        ]
    elif kind in ("enum", "flags"):
        out["names"] = t.names
    elif kind in ("list", "fixed_length_list", "option"):
        out["element"] = describe(t.element)
        if kind == "fixed_length_list":
            out["length"] = t.length
    elif kind == "map":
        out["key"], out["value"] = describe(t.key), describe(t.value)
    elif kind == "result":
        out["ok"] = None if t.ok is None else describe(t.ok)
        out["err"] = None if t.err is None else describe(t.err)
    elif kind in ("stream", "future"):
        out["payload"] = None if t.payload is None else describe(t.payload)
    elif kind in ("own", "borrow"):
        out["resource"] = {
            "name": t.resource_name,
            "type_id": t.resource.type_id,
        }
        out["resource_name"] = t.resource_name
        out["type_id"] = t.resource.type_id
    return out
"#,
            c"_parru_component_bridge.py",
            c"_parru_component_bridge",
        )
        .map(Bound::unbind)
    })?;
    Ok(module.bind(py))
}

pub(crate) fn require_component_worker(py: Python<'_>) -> PyResult<()> {
    bridge(py)?.call_method0("require_worker")?;
    Ok(())
}

fn codec<'py>(py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
    bridge(py)?.call_method0("codec")
}

#[pyclass(frozen, eq, from_py_object)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PyResourceType(ReflectResourceType);

#[pymethods]
impl PyResourceType {
    #[new]
    #[pyo3(signature = (name, type_id=0))]
    fn new(name: String, type_id: u32) -> PyResult<Self> {
        if name.is_empty() || name.contains('\0') {
            return Err(PyValueError::new_err("empty or invalid resource type name"));
        }
        Ok(Self(ReflectResourceType { name, type_id }))
    }

    #[getter]
    fn name(&self) -> &str {
        &self.0.name
    }

    #[getter]
    fn type_id(&self) -> u32 {
        self.0.type_id
    }

    fn __repr__(&self) -> String {
        format!(
            "ResourceType({:?}, type_id={})",
            self.0.name, self.0.type_id
        )
    }
}

#[pyclass(frozen, eq, from_py_object)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PyValType(T);

impl PyValType {
    fn checked(ty: T) -> PyResult<Self> {
        ty.validate()
            .map_err(|err| PyValueError::new_err(err.to_string()))?;
        Ok(Self(ty))
    }

    fn boxed(self) -> Box<T> {
        Box::new(self.0)
    }

    fn optional(ty: Option<&T>) -> Option<Self> {
        ty.cloned().map(Self)
    }
}

#[pymethods]
impl PyValType {
    #[new]
    fn new(kind: &str) -> PyResult<Self> {
        Ok(Self(match kind {
            "bool" => T::Bool,
            "s8" => T::S8,
            "u8" => T::U8,
            "s16" => T::S16,
            "u16" => T::U16,
            "s32" => T::S32,
            "u32" => T::U32,
            "s64" => T::S64,
            "u64" => T::U64,
            "f32" => T::F32,
            "f64" => T::F64,
            "char" => T::Char,
            "string" => T::String,
            "bytes" => T::List(Box::new(T::U8)),
            "error_context" | "error-context" => T::ErrorContext,
            _ => {
                return Err(PyValueError::new_err(format!(
                    "unknown scalar type or missing composite arguments: {kind}"
                )));
            }
        }))
    }

    #[staticmethod]
    fn bool() -> Self {
        Self(T::Bool)
    }
    #[staticmethod]
    fn s8() -> Self {
        Self(T::S8)
    }
    #[staticmethod]
    fn u8() -> Self {
        Self(T::U8)
    }
    #[staticmethod]
    fn s16() -> Self {
        Self(T::S16)
    }
    #[staticmethod]
    fn u16() -> Self {
        Self(T::U16)
    }
    #[staticmethod]
    fn s32() -> Self {
        Self(T::S32)
    }
    #[staticmethod]
    fn u32() -> Self {
        Self(T::U32)
    }
    #[staticmethod]
    fn s64() -> Self {
        Self(T::S64)
    }
    #[staticmethod]
    fn u64() -> Self {
        Self(T::U64)
    }
    #[staticmethod]
    fn f32() -> Self {
        Self(T::F32)
    }
    #[staticmethod]
    fn f64() -> Self {
        Self(T::F64)
    }
    #[staticmethod]
    fn char() -> Self {
        Self(T::Char)
    }
    #[staticmethod]
    fn string() -> Self {
        Self(T::String)
    }
    #[staticmethod]
    fn bytes() -> Self {
        Self(T::List(Box::new(T::U8)))
    }
    #[staticmethod]
    fn error_context() -> Self {
        Self(T::ErrorContext)
    }

    #[staticmethod]
    fn list(element: Self) -> PyResult<Self> {
        Self::checked(T::List(element.boxed()))
    }

    #[staticmethod]
    fn fixed_length_list(element: Self, length: u32) -> PyResult<Self> {
        Self::checked(T::FixedLengthList {
            element: element.boxed(),
            len: length,
        })
    }

    #[staticmethod]
    fn map(key: Self, value: Self) -> PyResult<Self> {
        Self::checked(T::Map {
            key: key.boxed(),
            value: value.boxed(),
        })
    }

    #[staticmethod]
    fn record(fields: &Bound<'_, PyAny>) -> PyResult<Self> {
        let fields: NamedTypes = bridge(fields.py())?
            .call_method1("pairs", (fields,))?
            .extract()?;
        Self::checked(T::Record(
            fields.into_iter().map(|(n, t)| (n, t.0)).collect(),
        ))
    }

    #[staticmethod]
    fn tuple(items: Vec<Self>) -> PyResult<Self> {
        Self::checked(T::Tuple(items.into_iter().map(|t| t.0).collect()))
    }

    #[staticmethod]
    fn variant(cases: &Bound<'_, PyAny>) -> PyResult<Self> {
        let cases: VariantTypes = bridge(cases.py())?
            .call_method1("pairs", (cases,))?
            .extract()?;
        Self::checked(T::Variant(
            cases
                .into_iter()
                .map(|(n, t)| (n, t.map(|v| v.0)))
                .collect(),
        ))
    }

    #[staticmethod]
    #[pyo3(name = "enum")]
    fn enumeration(names: Vec<String>) -> PyResult<Self> {
        Self::checked(T::Enum(names))
    }

    #[staticmethod]
    fn flags(names: Vec<String>) -> PyResult<Self> {
        Self::checked(T::Flags(names))
    }

    #[staticmethod]
    fn option(element: Self) -> PyResult<Self> {
        Self::checked(T::Option(element.boxed()))
    }

    #[staticmethod]
    #[pyo3(signature = (ok=None, err=None))]
    fn result(ok: Option<Self>, err: Option<Self>) -> PyResult<Self> {
        Self::checked(T::Result {
            ok: ok.map(Self::boxed),
            err: err.map(Self::boxed),
        })
    }

    #[staticmethod]
    fn own(resource: PyResourceType) -> Self {
        Self(T::Own(resource.0))
    }

    #[staticmethod]
    fn borrow(resource: PyResourceType) -> Self {
        Self(T::Borrow(resource.0))
    }

    #[staticmethod]
    #[pyo3(signature = (payload=None))]
    fn stream(payload: Option<Self>) -> PyResult<Self> {
        Self::checked(T::Stream(payload.map(Self::boxed)))
    }

    #[staticmethod]
    #[pyo3(signature = (payload=None))]
    fn future(payload: Option<Self>) -> PyResult<Self> {
        Self::checked(T::Future(payload.map(Self::boxed)))
    }

    #[getter]
    fn kind(&self) -> &'static str {
        match &self.0 {
            T::Bool => "bool",
            T::S8 => "s8",
            T::U8 => "u8",
            T::S16 => "s16",
            T::U16 => "u16",
            T::S32 => "s32",
            T::U32 => "u32",
            T::S64 => "s64",
            T::U64 => "u64",
            T::F32 => "f32",
            T::F64 => "f64",
            T::Char => "char",
            T::String => "string",
            T::List(_) => "list",
            T::FixedLengthList { .. } => "fixed_length_list",
            T::Map { .. } => "map",
            T::Record(_) => "record",
            T::Tuple(_) => "tuple",
            T::Variant(_) => "variant",
            T::Enum(_) => "enum",
            T::Option(_) => "option",
            T::Result { .. } => "result",
            T::Flags(_) => "flags",
            T::Own(_) => "own",
            T::Borrow(_) => "borrow",
            T::Stream(_) => "stream",
            T::Future(_) => "future",
            T::ErrorContext => "error_context",
        }
    }

    #[getter]
    fn fields(&self) -> NamedTypes {
        match &self.0 {
            T::Record(fields) => fields
                .iter()
                .map(|(n, t)| (n.clone(), Self(t.clone())))
                .collect(),
            _ => Vec::new(),
        }
    }

    #[getter]
    fn cases(&self) -> VariantTypes {
        match &self.0 {
            T::Variant(cases) => cases
                .iter()
                .map(|(n, t)| (n.clone(), Self::optional(t.as_ref())))
                .collect(),
            _ => Vec::new(),
        }
    }

    #[getter]
    fn items(&self) -> Vec<Self> {
        match &self.0 {
            T::Tuple(items) => items.iter().cloned().map(Self).collect(),
            _ => Vec::new(),
        }
    }

    #[getter]
    fn element(&self) -> Option<Self> {
        match &self.0 {
            T::List(t) | T::Option(t) | T::FixedLengthList { element: t, .. } => {
                Some(Self((**t).clone()))
            }
            _ => None,
        }
    }

    #[getter]
    fn key(&self) -> Option<Self> {
        match &self.0 {
            T::Map { key, .. } => Some(Self((**key).clone())),
            _ => None,
        }
    }

    #[getter]
    fn value(&self) -> Option<Self> {
        match &self.0 {
            T::Map { value, .. } => Some(Self((**value).clone())),
            _ => None,
        }
    }

    #[getter]
    fn ok(&self) -> Option<Self> {
        match &self.0 {
            T::Result { ok, .. } => Self::optional(ok.as_deref()),
            _ => None,
        }
    }

    #[getter]
    fn err(&self) -> Option<Self> {
        match &self.0 {
            T::Result { err, .. } => Self::optional(err.as_deref()),
            _ => None,
        }
    }

    #[getter]
    fn resource(&self) -> Option<PyResourceType> {
        match &self.0 {
            T::Own(t) | T::Borrow(t) => Some(PyResourceType(t.clone())),
            _ => None,
        }
    }

    #[getter]
    fn resource_name(&self) -> Option<&str> {
        match &self.0 {
            T::Own(t) | T::Borrow(t) => Some(&t.name),
            _ => None,
        }
    }

    #[getter]
    fn payload(&self) -> Option<Self> {
        match &self.0 {
            T::Stream(t) | T::Future(t) => Self::optional(t.as_deref()),
            _ => None,
        }
    }

    #[getter]
    fn length(&self) -> Option<u32> {
        match &self.0 {
            T::FixedLengthList { len, .. } => Some(*len),
            _ => None,
        }
    }

    #[getter]
    fn names(&self) -> Vec<String> {
        match &self.0 {
            T::Enum(names) | T::Flags(names) => names.clone(),
            _ => Vec::new(),
        }
    }

    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        Ok(bridge(py)?
            .call_method1("describe", (self.clone(),))?
            .cast_into::<PyDict>()?
            .unbind())
    }

    fn __repr__(&self) -> String {
        format!("ValType({:?})", self.0)
    }
}

fn scalar<'py>(obj: &Bound<'py, PyAny>, name: &str) -> PyResult<Bound<'py, PyAny>> {
    if obj.is_instance_of::<PyBool>() {
        return Err(type_error("bool is not a component integer or float"));
    }
    let value = bridge(obj.py())?.call_method1("scalar", (obj, name))?;
    if value.is_instance_of::<PyBool>() {
        return Err(type_error("bool is not a component integer or float"));
    }
    Ok(value)
}

fn integer<'py>(obj: &Bound<'py, PyAny>, name: &str) -> PyResult<Bound<'py, PyAny>> {
    let value = scalar(obj, name)?;
    if !value.is_instance_of::<PyInt>() {
        return Err(type_error(format!("expected {name} integer")));
    }
    Ok(value)
}

fn floating(obj: &Bound<'_, PyAny>, name: &str) -> PyResult<f64> {
    let value = scalar(obj, name)?;
    if !value.is_instance_of::<PyFloat>() && !value.is_instance_of::<PyInt>() {
        return Err(type_error(format!("expected {name} number")));
    }
    value.extract()
}

fn py_payload(
    obj: &Bound<'_, PyAny>,
    ty: Option<&T>,
    present: bool,
    depth: usize,
) -> PyResult<Option<Box<V>>> {
    match (ty, present) {
        (None, false) => Ok(None),
        (Some(t), true) => py_to_reflect_val(obj, t, depth).map(Box::new).map(Some),
        _ => Err(type_error(
            "payload presence does not match the component type",
        )),
    }
}

fn py_to_reflect_val(obj: &Bound<'_, PyAny>, ty: &T, depth: usize) -> PyResult<V> {
    check_depth(depth)?;
    let py = obj.py();
    let next = depth + 1;
    Ok(match ty {
        T::Bool => {
            if !obj.is_instance_of::<PyBool>() {
                return Err(type_error("expected bool"));
            }
            V::Bool(obj.extract()?)
        }
        T::S8 => V::S8(integer(obj, "S8")?.extract()?),
        T::U8 => V::U8(integer(obj, "U8")?.extract()?),
        T::S16 => V::S16(integer(obj, "S16")?.extract()?),
        T::U16 => V::U16(integer(obj, "U16")?.extract()?),
        T::S32 => V::S32(integer(obj, "S32")?.extract()?),
        T::U32 => V::U32(integer(obj, "U32")?.extract()?),
        T::S64 => V::S64(integer(obj, "S64")?.extract()?),
        T::U64 => V::U64(integer(obj, "U64")?.extract()?),
        T::F32 => {
            let value = floating(obj, "F32")?;
            if value.is_finite() && value.abs() > f64::from(f32::MAX) {
                return Err(PyOverflowError::new_err("number exceeds f32 range"));
            }
            V::F32(value as f32)
        }
        T::F64 => V::F64(floating(obj, "F64")?),
        T::Char => {
            let value: String = scalar(obj, "Char")?.extract()?;
            let mut chars = value.chars();
            match (chars.next(), chars.next()) {
                (Some(c), None) => V::Char(c),
                _ => return Err(type_error("char requires one Unicode scalar value")),
            }
        }
        T::String => V::String(obj.cast::<PyString>()?.to_str()?.to_owned()),
        T::List(element) if **element == T::U8 && is_bytes_like(obj) => {
            check_depth(next)?;
            V::Bytes(bytes_input(obj)?.into_vec())
        }
        T::List(element) | T::FixedLengthList { element, .. } => {
            sequence(obj)?;
            if let T::FixedLengthList { len, .. } = ty
                && obj.len()? != *len as usize
            {
                return Err(PyValueError::new_err(format!("expected {len} elements")));
            }
            let values = obj
                .try_iter()?
                .map(|v| py_to_reflect_val(&v?, element, next))
                .collect::<PyResult<Vec<_>>>()?;
            match ty {
                T::FixedLengthList { .. } => V::FixedLengthList(values),
                _ => V::List(values),
            }
        }
        T::Tuple(types) => {
            sequence(obj)?;
            if obj.len()? != types.len() {
                return Err(type_error("tuple arity mismatch"));
            }
            let values = obj
                .try_iter()?
                .zip(types)
                .map(|(v, t)| py_to_reflect_val(&v?, t, next))
                .collect::<PyResult<_>>()?;
            V::Tuple(values)
        }
        T::Record(fields) => {
            let names: Vec<_> = fields.iter().map(|(n, _)| n.as_str()).collect();
            let values = bridge(py)?.call_method1("record_values", (obj, names))?;
            V::Record(
                values
                    .try_iter()?
                    .zip(fields)
                    .map(|(v, (name, t))| Ok((name.clone(), py_to_reflect_val(&v?, t, next)?)))
                    .collect::<PyResult<_>>()?,
            )
        }
        T::Map { key, value } => {
            let snapshot = obj.cast::<PyDict>()?.call_method0("copy")?;
            let mut entries: Vec<(V, V)> = Vec::new();
            let seen = PyDict::new(py);
            for (k, v) in snapshot.cast::<PyDict>()?.iter() {
                let rk = py_to_reflect_val(&k, key, next)?;
                let canon_k = reflect_val_to_py(py, rk.clone(), next, None)?;
                if seen.contains(&canon_k)? {
                    return Err(PyValueError::new_err(
                        "duplicate map key after component conversion",
                    ));
                }
                seen.set_item(&canon_k, true)?;
                entries.push((rk, py_to_reflect_val(&v, value, next)?));
            }
            V::Map(entries)
        }
        T::Variant(cases) => {
            let (case, present, payload): (String, bool, Object) = bridge(py)?
                .call_method1("variant_parts", (obj,))?
                .extract()?;
            let (_, t) = cases
                .iter()
                .find(|(name, _)| *name == case)
                .ok_or_else(|| PyValueError::new_err(format!("unknown variant case {case}")))?;
            V::Variant(
                case,
                py_payload(payload.bind(py), t.as_ref(), present, next)?,
            )
        }
        T::Enum(names) => {
            let name: String = bridge(py)?.call_method1("enum_case", (obj,))?.extract()?;
            if !names.contains(&name) {
                return Err(PyValueError::new_err(format!("unknown enum case {name}")));
            }
            V::Enum(name)
        }
        T::Option(inner) => {
            let (present, value): (bool, Object) = bridge(py)?
                .call_method1("option_parts", (obj,))?
                .extract()?;
            V::Option(if present {
                Some(Box::new(py_to_reflect_val(value.bind(py), inner, next)?))
            } else {
                None
            })
        }
        T::Result { ok, err } => {
            let (success, present, value): (bool, bool, Object) = bridge(py)?
                .call_method1("result_parts", (obj,))?
                .extract()?;
            let t = if success { ok } else { err };
            let payload = py_payload(value.bind(py), t.as_deref(), present, next)?;
            V::Result(if success { Ok(payload) } else { Err(payload) })
        }
        T::Flags(names) => V::Flags(
            bridge(py)?
                .call_method1("flags_names", (obj, names.clone()))?
                .extract()?,
        ),
        T::Own(resource) | T::Borrow(resource) => {
            let handle = &obj.cast::<PyResourceHandle>()?.get().0;
            if handle.is_dropped() {
                return Err(ComponentError::new_err(
                    "resource is dropped or transferred",
                ));
            }
            if handle.type_id() != resource.type_id || handle.type_name() != resource.name {
                return Err(type_error("resource type mismatch"));
            }
            if matches!(ty, T::Own(_)) && !handle.owned() {
                return Err(type_error("cannot transfer a borrowed resource"));
            }
            V::Resource(handle.clone())
        }
        T::Stream(payload) => {
            let reader = if let Ok(reader) = obj.cast::<PyStreamReader>() {
                reader.get().0.clone()
            } else {
                let producer = obj.cast::<PyStreamProducer>()?;
                lock_unpoisoned(&producer.get().reader)
                    .clone()
                    .ok_or_else(|| {
                        ComponentError::new_err(
                            "paired stream producer transferred reader ownership to caller",
                        )
                    })?
            };
            if reader.element_type() != payload.as_deref() {
                return Err(type_error("stream element type mismatch"));
            }
            V::Stream(reader)
        }
        T::Future(payload) => {
            let reader = if let Ok(reader) = obj.cast::<PyFutureReader>() {
                reader.get().0.clone()
            } else {
                let producer = obj.cast::<PyFutureProducer>()?;
                lock_unpoisoned(&producer.get().reader)
                    .clone()
                    .ok_or_else(|| {
                        ComponentError::new_err(
                            "paired future producer transferred reader ownership to caller",
                        )
                    })?
            };
            if reader.payload_type() != payload.as_deref() {
                return Err(type_error("future payload type mismatch"));
            }
            V::Future(reader)
        }
        T::ErrorContext => {
            return Err(ComponentError::new_err(
                "error-context value construction is unavailable in Wasmtime 53",
            ));
        }
    })
}

fn reflect_val_to_py(
    py: Python<'_>,
    value: V,
    depth: usize,
    record_types: Option<&Bound<'_, PyAny>>,
) -> PyResult<Object> {
    check_depth(depth)?;
    let child = |v| reflect_val_to_py(py, v, depth + 1, record_types);
    Ok(match value {
        V::Unit | V::Option(None) => py.None(),
        V::Bool(v) => v.into_py_any(py)?,
        V::S8(v) => v.into_py_any(py)?,
        V::U8(v) => v.into_py_any(py)?,
        V::S16(v) => v.into_py_any(py)?,
        V::U16(v) => v.into_py_any(py)?,
        V::S32(v) => v.into_py_any(py)?,
        V::U32(v) => v.into_py_any(py)?,
        V::S64(v) => v.into_py_any(py)?,
        V::U64(v) => v.into_py_any(py)?,
        V::F32(v) => v.into_py_any(py)?,
        V::F64(v) => v.into_py_any(py)?,
        V::Char(v) => v.to_string().into_py_any(py)?,
        V::String(v) | V::Enum(v) => v.into_py_any(py)?,
        V::Bytes(bytes) => PyBytes::new(py, &bytes).into_any().unbind(),
        V::List(items) | V::FixedLengthList(items) => {
            let objects = items
                .into_iter()
                .map(child)
                .collect::<PyResult<Objects>>()?;
            PyList::new(py, objects)?.into_any().unbind()
        }
        V::Tuple(items) => {
            let objects = items
                .into_iter()
                .map(child)
                .collect::<PyResult<Objects>>()?;
            PyTuple::new(py, objects)?.into_any().unbind()
        }
        V::Record(fields) => {
            let result = PyDict::new(py);
            for (name, value) in fields {
                result.set_item(name, child(value)?)?;
            }
            match record_types {
                Some(targets) => bridge(py)?
                    .call_method1("record_output", (result, targets))?
                    .unbind(),
                None => result.into_any().unbind(),
            }
        }
        V::Map(entries) => {
            let result = PyDict::new(py);
            for (key, value) in entries {
                let py_key = child(key)?;
                if result.contains(&py_key)? {
                    return Err(PyValueError::new_err(
                        "duplicate map key in component result",
                    ));
                }
                result.set_item(py_key, child(value)?)?;
            }
            result.into_any().unbind()
        }
        V::Variant(case, payload) => {
            let variant = codec(py)?.getattr("Variant")?;
            match payload {
                Some(v) => variant.call1((case, child(*v)?))?.unbind(),
                None => variant.call1((case,))?.unbind(),
            }
        }
        V::Option(Some(v)) => codec(py)?.getattr("Some")?.call1((child(*v)?,))?.unbind(),
        V::Result(result) => {
            let (name, payload) = match result {
                Ok(v) => ("Ok", v),
                Err(v) => ("Err", v),
            };
            let constructor = codec(py)?.getattr(name)?;
            match payload {
                Some(v) => constructor.call1((child(*v)?,))?.unbind(),
                None => constructor.call0()?.unbind(),
            }
        }
        V::Flags(names) => py
            .import("builtins")?
            .getattr("set")?
            .call1((names,))?
            .unbind(),
        V::Resource(handle) => Py::new(py, PyResourceHandle(handle))?.into_any(),
        V::Stream(reader) => Py::new(py, PyStreamReader(reader))?.into_any(),
        V::Future(reader) => Py::new(py, PyFutureReader(reader))?.into_any(),
        V::ErrorContext(_) => {
            return Err(ComponentError::new_err(
                "error-context value inspection is unavailable in Wasmtime 53",
            ));
        }
    })
}

fn arguments_to_py(py: Python<'_>, values: Vec<V>) -> PyResult<Objects> {
    values
        .into_iter()
        .map(|v| reflect_val_to_py(py, v, 0, None))
        .collect()
}

fn callback_results(value: &Bound<'_, PyAny>, types: &[T]) -> PyResult<Vec<V>> {
    match types {
        [] if value.is_none() => Ok(Vec::new()),
        [] => Err(type_error(
            "a component callback without results must return None",
        )),
        [ty] => Ok(vec![py_to_reflect_val(value, ty, 0)?]),
        _ => {
            sequence(value)?;
            if value.len()? != types.len() {
                return Err(type_error("component callback result count mismatch"));
            }
            value
                .try_iter()?
                .zip(types)
                .map(|(v, t)| py_to_reflect_val(&v?, t, 0))
                .collect()
        }
    }
}

fn results_to_py(
    py: Python<'_>,
    mut values: Vec<V>,
    record_types: Option<&Bound<'_, PyAny>>,
) -> PyResult<Object> {
    match values.len() {
        0 => Ok(py.None()),
        1 => reflect_val_to_py(py, values.remove(0), 0, record_types),
        _ => {
            let objects = values
                .into_iter()
                .map(|v| reflect_val_to_py(py, v, 0, record_types))
                .collect::<PyResult<Objects>>()?;
            Ok(PyTuple::new(py, objects)?.into_any().unbind())
        }
    }
}

// The callback completion object owns a one-shot Rust continuation. Python
// may invoke it from any attached thread. Duplicate delivery is harmless.
type FinishCallback = Box<dyn for<'py> FnOnce(bool, &Bound<'py, PyAny>) + Send>;

#[pyclass(frozen)]
struct CallbackCompletion {
    finish: Mutex<Option<FinishCallback>>,
    completed: Arc<AtomicBool>,
}

#[pymethods]
impl CallbackCompletion {
    fn __call__(&self, success: bool, value: &Bound<'_, PyAny>) {
        let finish = lock_unpoisoned(&self.finish).take();
        if let Some(finish) = finish {
            self.completed.store(true, Ordering::Release);
            finish(success, value);
        }
    }
}

struct CallbackGuard {
    future: Object,
    completed: Arc<AtomicBool>,
}

impl Drop for CallbackGuard {
    fn drop(&mut self) {
        if !self.completed.load(Ordering::Acquire) {
            let _ = Python::try_attach(|py| {
                let _ = self.future.bind(py).call_method0("cancel");
            });
        }
    }
}

/// Shared bridge for reflected imports and binary WIT guest callbacks.
#[derive(Clone)]
pub(crate) struct AsyncCallback {
    callback: Arc<Object>,
    event_loop: Option<Arc<Object>>,
}

impl AsyncCallback {
    pub(crate) fn stream(
        py: Python<'_>,
        callback: Object,
        event_loop: Option<Object>,
    ) -> PyResult<Self> {
        let driver = bridge(py)?.call_method1("stream_driver", (callback,))?;
        Self::new(py, driver.unbind(), event_loop)
    }

    pub(crate) fn new(
        py: Python<'_>,
        callback: Object,
        event_loop: Option<Object>,
    ) -> PyResult<Self> {
        bridge(py)?.call_method1("validate_callback", (callback.bind(py), true))?;
        if let Some(event_loop) = &event_loop {
            let event_loop = event_loop.bind(py);
            if event_loop.call_method0("is_closed")?.extract::<bool>()?
                || !event_loop.call_method0("is_running")?.extract::<bool>()?
            {
                return Err(PyValueError::new_err("asyncio event loop must be running"));
            }
        }
        Ok(Self {
            callback: Arc::new(callback),
            event_loop: event_loop.map(Arc::new),
        })
    }

    pub(crate) async fn invoke<R, A, C>(&self, arguments: A, convert: C) -> ReflectResult<R>
    where
        R: Send + 'static,
        A: for<'py> FnOnce(Python<'py>) -> PyResult<Objects> + Send + 'static,
        C: for<'py> FnOnce(&Bound<'py, PyAny>) -> PyResult<R> + Send + 'static,
    {
        let callback = self.callback.clone();
        let event_loop = self.event_loop.clone();
        rt::await_reflect_callback(move |send| {
            Python::attach(|py| -> PyResult<CallbackGuard> {
                let args = PyTuple::new(py, arguments(py)?)?;
                let completed = Arc::new(AtomicBool::new(false));
                let finish: FinishCallback = Box::new(move |success, value| {
                    let result = if success {
                        convert(value).map_err(|err| {
                            callback_error(err).with_callback_code(CallbackCode::Invalid)
                        })
                    } else {
                        let code = value
                            .extract::<String>()
                            .map_or(CallbackCode::Failed, |s| CallbackCode::from_token(&s));
                        Err(ComponentReflectError::new(code.token()).with_callback_code(code))
                    };
                    send(result);
                });
                let done = Py::new(
                    py,
                    CallbackCompletion {
                        finish: Mutex::new(Some(finish)),
                        completed: completed.clone(),
                    },
                )?;
                let future = bridge(py)?
                    .call_method1(
                        "submit",
                        (
                            callback.bind(py),
                            event_loop.as_ref().map(|event_loop| event_loop.bind(py)),
                            args,
                            done,
                        ),
                    )?
                    .unbind();
                Ok(CallbackGuard { future, completed })
            })
            .map_err(callback_error)
        })
        .await
    }

    fn component_handler(self) -> rt::TypedReflectAsyncHandler {
        Arc::new(move |signature, args| {
            let callback = self.clone();
            Box::pin(async move {
                callback
                    .invoke(
                        move |py| arguments_to_py(py, args),
                        move |result| callback_results(result, &signature.results),
                    )
                    .await
            })
        })
    }
}

#[pyclass(frozen)]
pub struct PyResourceHandle(rt::ReflectResourceHandle);

#[pymethods]
impl PyResourceHandle {
    #[getter]
    fn type_name(&self) -> &str {
        self.0.type_name()
    }
    #[getter]
    fn type_id(&self) -> u32 {
        self.0.type_id()
    }
    #[getter]
    fn resource_type(&self) -> PyResourceType {
        PyResourceType(ReflectResourceType {
            name: self.0.type_name().to_owned(),
            type_id: self.0.type_id(),
        })
    }
    #[getter]
    fn rep(&self) -> u32 {
        self.0.rep()
    }
    #[getter]
    fn generation(&self) -> u64 {
        self.0.generation()
    }
    #[getter]
    fn owned(&self) -> bool {
        self.0.owned()
    }
    #[getter]
    fn is_dropped(&self) -> bool {
        self.0.is_dropped()
    }

    #[pyo3(name = "drop")]
    fn drop_resource(&self, py: Python<'_>) -> PyResult<()> {
        require_component_worker(py)?;
        detached(py, || self.0.drop_resource())
    }

    fn __enter__(slf: Py<Self>) -> PyResult<Py<Self>> {
        if slf.get().0.is_dropped() {
            return Err(ComponentError::new_err(
                "resource is dropped or transferred",
            ));
        }
        Ok(slf)
    }

    fn __exit__(
        &self,
        py: Python<'_>,
        _exc_type: &Bound<'_, PyAny>,
        _exc_value: &Bound<'_, PyAny>,
        _traceback: &Bound<'_, PyAny>,
    ) -> PyResult<bool> {
        if self.owned() && !self.is_dropped() {
            self.drop_resource(py)?;
        }
        Ok(false)
    }

    fn __repr__(&self) -> String {
        format!("{:?}", self.0)
    }
}

#[pyclass(frozen)]
pub struct PyStreamReader(rt::ReflectStreamReader);

#[pymethods]
impl PyStreamReader {
    #[getter]
    fn element_type(&self) -> Option<PyValType> {
        PyValType::optional(self.0.element_type())
    }
    #[getter]
    fn is_bytes(&self) -> bool {
        self.0.is_bytes()
    }
    #[getter]
    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    #[pyo3(signature = (max_items=64))]
    fn read(&self, py: Python<'_>, max_items: usize) -> PyResult<Object> {
        require_component_worker(py)?;
        if self.is_bytes() {
            let data = detached(py, || self.0.read_bytes(max_items))?;
            return Ok(PyBytes::new(py, &data).into_any().unbind());
        }
        let values = detached(py, || self.0.read(max_items))?;
        Ok(PyList::new(py, arguments_to_py(py, values)?)?
            .into_any()
            .unbind())
    }

    #[pyo3(signature = (max_bytes=65536))]
    fn read_bytes(&self, py: Python<'_>, max_bytes: usize) -> PyResult<Py<PyBytes>> {
        require_component_worker(py)?;
        let data = detached(py, || self.0.read_bytes(max_bytes))?;
        Ok(PyBytes::new(py, &data).unbind())
    }

    fn close(&self, py: Python<'_>) {
        py.detach(|| self.0.close());
    }
}

fn transmit_value(obj: &Bound<'_, PyAny>, payload: Option<&T>) -> PyResult<V> {
    match payload {
        Some(ty) => py_to_reflect_val(obj, ty, 0),
        None if obj.is_none() => Ok(V::Unit),
        None => Err(type_error("a unit payload must be None")),
    }
}

fn validate_stream_capacity(capacity: Option<usize>) -> PyResult<()> {
    if let Some(cap) = capacity
        && cap != rt::STREAM_QUEUE_CAPACITY
    {
        return Err(PyValueError::new_err(format!(
            "native stream capacity is fixed at {}",
            rt::STREAM_QUEUE_CAPACITY
        )));
    }
    Ok(())
}

#[pyclass(frozen)]
pub struct PyStreamProducer {
    writer: rt::ReflectStreamProducer,
    reader: Mutex<Option<rt::ReflectStreamReader>>,
}

#[pymethods]
impl PyStreamProducer {
    #[new]
    #[pyo3(signature = (element_type=None, capacity=None))]
    fn new(element_type: Option<PyValType>, capacity: Option<usize>) -> PyResult<Self> {
        validate_stream_capacity(capacity)?;
        let (writer, reader) = rt::ReflectStreamProducer::pair(element_type.map(|t| t.0));
        Ok(Self {
            writer,
            reader: Mutex::new(Some(reader)),
        })
    }

    #[staticmethod]
    #[pyo3(signature = (element_type=None, capacity=None))]
    fn pair(
        element_type: Option<PyValType>,
        capacity: Option<usize>,
    ) -> PyResult<(Self, PyStreamReader)> {
        validate_stream_capacity(capacity)?;
        let (writer, reader) = rt::ReflectStreamProducer::pair(element_type.map(|t| t.0));
        Ok((
            Self {
                writer,
                reader: Mutex::new(None),
            },
            PyStreamReader(reader),
        ))
    }

    fn reader(&self) -> PyResult<PyStreamReader> {
        lock_unpoisoned(&self.reader)
            .clone()
            .map(PyStreamReader)
            .ok_or_else(|| {
                ComponentError::new_err("paired producer transferred reader ownership to caller")
            })
    }

    #[getter]
    fn element_type(&self) -> Option<PyValType> {
        PyValType::optional(self.writer.element_type())
    }
    #[getter]
    fn is_bytes(&self) -> bool {
        self.writer.is_bytes()
    }
    #[getter]
    fn is_closed(&self) -> bool {
        self.writer.is_closed()
    }

    fn write(&self, py: Python<'_>, items: &Bound<'_, PyAny>) -> PyResult<()> {
        if self.is_bytes() && is_bytes_like(items) {
            return self.write_bytes(py, items);
        }
        require_component_worker(py)?;
        let mut items = items.try_iter()?;
        if self.is_bytes() {
            loop {
                let bytes = items
                    .by_ref()
                    .take(rt::MAX_STREAM_CHUNK_BYTES)
                    .map(|item| integer(&item?, "U8")?.extract::<u8>())
                    .collect::<PyResult<Vec<_>>>()?;
                if bytes.is_empty() {
                    return Ok(());
                }
                detached(py, || self.writer.write_bytes(bytes))?;
            }
        }
        let payload = self.writer.element_type();
        loop {
            let values = items
                .by_ref()
                .take(rt::MAX_STREAM_CHUNK_ITEMS)
                .map(|item| transmit_value(&item?, payload))
                .collect::<PyResult<Vec<_>>>()?;
            if values.is_empty() {
                return Ok(());
            }
            detached(py, || self.writer.write(values))?;
        }
    }

    fn write_bytes(&self, py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<()> {
        require_component_worker(py)?;
        if !self.is_bytes() {
            return Err(ComponentError::new_err("write_bytes requires stream<u8>"));
        }
        if let Ok(bytes) = data.cast::<PyBytes>() {
            for packet in bytes.as_bytes().chunks(rt::MAX_STREAM_CHUNK_BYTES) {
                detached(py, || self.writer.write_bytes(packet.to_vec()))?;
            }
        } else if is_bytes_like(data) {
            let chunks = bridge(py)?
                .call_method1("stream_byte_chunks", (data, rt::MAX_STREAM_CHUNK_BYTES))?;
            for packet in chunks.try_iter()? {
                let packet = packet?;
                let bytes = packet.cast::<PyBytes>()?.as_bytes();
                detached(py, || self.writer.write_bytes(bytes.to_vec()))?;
            }
        } else {
            return Err(type_error("expected bytes, bytearray or memoryview"));
        }
        Ok(())
    }

    fn close(&self, py: Python<'_>) {
        py.detach(|| self.writer.close());
    }
}

#[pyclass(frozen)]
pub struct PyFutureReader(rt::ReflectFutureReader);

#[pymethods]
impl PyFutureReader {
    #[getter]
    fn payload_type(&self) -> Option<PyValType> {
        PyValType::optional(self.0.payload_type())
    }
    #[getter]
    fn is_ready(&self) -> bool {
        self.0.is_ready()
    }

    #[pyo3(signature = (timeout_ms=None))]
    fn read(&self, py: Python<'_>, timeout_ms: Option<u64>) -> PyResult<Object> {
        require_component_worker(py)?;
        let value = detached(py, || self.0.read(timeout_ms))?;
        reflect_val_to_py(py, value, 0, None)
    }

    fn cancel(&self, py: Python<'_>) {
        py.detach(|| self.0.cancel());
    }
}

#[pyclass(frozen)]
pub struct PyFutureProducer {
    writer: rt::ReflectFutureProducer,
    reader: Mutex<Option<rt::ReflectFutureReader>>,
}

#[pymethods]
impl PyFutureProducer {
    #[new]
    #[pyo3(signature = (payload_type=None))]
    fn new(payload_type: Option<PyValType>) -> Self {
        let (writer, reader) = rt::ReflectFutureProducer::pair(payload_type.map(|t| t.0));
        Self {
            writer,
            reader: Mutex::new(Some(reader)),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (payload_type=None))]
    fn pair(payload_type: Option<PyValType>) -> (Self, PyFutureReader) {
        let (writer, reader) = rt::ReflectFutureProducer::pair(payload_type.map(|t| t.0));
        (
            Self {
                writer,
                reader: Mutex::new(None),
            },
            PyFutureReader(reader),
        )
    }

    fn reader(&self) -> PyResult<PyFutureReader> {
        lock_unpoisoned(&self.reader)
            .clone()
            .map(PyFutureReader)
            .ok_or_else(|| {
                ComponentError::new_err(
                    "paired future producer transferred reader ownership to caller",
                )
            })
    }

    #[getter]
    fn payload_type(&self) -> Option<PyValType> {
        PyValType::optional(self.writer.payload_type())
    }
    #[getter]
    fn is_closed(&self) -> bool {
        self.writer.is_closed()
    }

    fn write(&self, py: Python<'_>, value: &Bound<'_, PyAny>) -> PyResult<()> {
        let value = transmit_value(value, self.writer.payload_type())?;
        detached(py, || self.writer.write(value))
    }

    fn close(&self, py: Python<'_>) {
        py.detach(|| self.writer.close());
    }
}

fn signature_params(signature: &ReflectFuncType) -> NamedTypes {
    signature
        .params
        .iter()
        .map(|(n, t)| (n.clone(), PyValType(t.clone())))
        .collect()
}

fn signature_results(signature: &ReflectFuncType) -> Vec<PyValType> {
    signature.results.iter().cloned().map(PyValType).collect()
}

fn exports_to_py(py: Python<'_>, exports: &ReflectExports, depth: usize) -> PyResult<Py<PyDict>> {
    check_depth(depth)?;
    let result = PyDict::new(py);
    for (name, item) in exports {
        let entry = PyDict::new(py);
        let kind = match item {
            ReflectExportItem::Func(signature) => {
                entry.set_item("params", signature_params(signature))?;
                entry.set_item("results", signature_results(signature))?;
                entry.set_item("is_async", signature.is_async)?;
                "func"
            }
            ReflectExportItem::Instance(children) => {
                entry.set_item("exports", exports_to_py(py, children, depth + 1)?)?;
                "instance"
            }
            ReflectExportItem::Component { imports, exports } => {
                entry.set_item("imports", exports_to_py(py, imports, depth + 1)?)?;
                entry.set_item("exports", exports_to_py(py, exports, depth + 1)?)?;
                "component"
            }
            ReflectExportItem::Type(ty) => {
                entry.set_item("type", PyValType(ty.clone()))?;
                "type"
            }
            ReflectExportItem::Resource(ty) => {
                entry.set_item("type", PyResourceType(ty.clone()))?;
                entry.set_item("name", &ty.name)?;
                entry.set_item("type_id", ty.type_id)?;
                "resource"
            }
            ReflectExportItem::CoreFunc => "core_func",
            ReflectExportItem::Module => "module",
        };
        entry.set_item("kind", kind)?;
        result.set_item(name, entry)?;
    }
    Ok(result.unbind())
}

#[pyclass(frozen)]
pub struct PyComponent(rt::ReflectComponent);

#[pymethods]
impl PyComponent {
    #[staticmethod]
    #[pyo3(signature = (data, allow_simd=false))]
    fn from_bytes(py: Python<'_>, data: &Bound<'_, PyAny>, allow_simd: bool) -> PyResult<Self> {
        let bytes = bytes_input(data)?;
        detached(py, || {
            rt::ReflectComponent::from_bytes(bytes.as_bytes(), policy(allow_simd))
        })
        .map(Self)
    }

    #[staticmethod]
    #[pyo3(signature = (path, allow_simd=false))]
    fn from_file(py: Python<'_>, path: PathBuf, allow_simd: bool) -> PyResult<Self> {
        detached(py, || {
            rt::ReflectComponent::from_file(path, policy(allow_simd))
        })
        .map(Self)
    }

    fn exports(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        exports_to_py(py, self.0.exports(), 0)
    }

    fn imports(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        exports_to_py(py, self.0.imports(), 0)
    }
}

#[pyclass(frozen)]
#[derive(Default)]
pub struct PyComponentLinker {
    inner: Mutex<rt::ReflectLinker>,
}

#[pymethods]
impl PyComponentLinker {
    #[new]
    fn create() -> Self {
        Self::default()
    }

    #[staticmethod]
    fn new() -> Self {
        Self::default()
    }

    #[pyo3(signature = (interface, name, callback))]
    fn add_func(
        &self,
        py: Python<'_>,
        interface: Option<&str>,
        name: &str,
        callback: Object,
    ) -> PyResult<()> {
        // A synchronously lowered WIT import can still suspend on the host.
        // Keep the sync Python contract while releasing the store driver.
        let checked = bridge(py)?.call_method1("checked_sync", (callback,))?;
        let handler = AsyncCallback::new(py, checked.unbind(), None)?.component_handler();
        lock_unpoisoned(&self.inner)
            .add_typed_func_blocking(interface, name, handler)
            .map_err(component_error)
    }

    #[pyo3(signature = (interface, name, callback, event_loop=None))]
    fn add_func_async(
        &self,
        py: Python<'_>,
        interface: Option<&str>,
        name: &str,
        callback: Object,
        event_loop: Option<Object>,
    ) -> PyResult<()> {
        let callback = AsyncCallback::new(py, callback, event_loop)?;
        lock_unpoisoned(&self.inner)
            .add_typed_func_async(interface, name, callback.component_handler())
            .map_err(component_error)
    }

    #[pyo3(signature = (interface, name, destructor=None, methods=None))]
    fn add_resource(
        &self,
        py: Python<'_>,
        interface: Option<&str>,
        name: &str,
        destructor: Option<Object>,
        methods: Option<Vec<String>>,
    ) -> PyResult<()> {
        let destructor = match destructor {
            Some(callback) => {
                bridge(py)?.call_method1("validate_callback", (callback.bind(py), false))?;
                let destructor: rt::ResourceDestructor = Arc::new(move |rep| {
                    Python::try_attach(|py| -> PyResult<()> {
                        let result = callback.bind(py).call1((rep,))?;
                        bridge(py)?.call_method1("sync_result", (result,))?;
                        Ok(())
                    })
                    .ok_or_else(|| ComponentReflectError::new("Python interpreter unavailable"))?
                    .map_err(callback_error)
                });
                Some(destructor)
            }
            None => None,
        };
        let mut linker = lock_unpoisoned(&self.inner);
        match methods {
            Some(allowlist) => linker
                .add_resource_with_methods(interface, name, allowlist, destructor)
                .map_err(component_error),
            None => linker
                .add_resource(interface, name, destructor)
                .map_err(component_error),
        }
    }

    fn define_unknown_imports_as_traps(&self) {
        lock_unpoisoned(&self.inner).define_unknown_imports_as_traps();
    }

    fn instantiate(
        &self,
        py: Python<'_>,
        component: &PyComponent,
    ) -> PyResult<PyComponentInstance> {
        require_component_worker(py)?;
        let linker = lock_unpoisoned(&self.inner).clone();
        let component = component.0.clone();
        detached(py, || linker.instantiate(&component)).map(PyComponentInstance)
    }

    fn instantiate_async(
        &self,
        py: Python<'_>,
        component: &PyComponent,
    ) -> PyResult<PyComponentInstance> {
        require_component_worker(py)?;
        let linker = lock_unpoisoned(&self.inner).clone();
        let component = component.0.clone();
        detached(py, || {
            rt::reflect_block_on(linker.instantiate_async(&component))
        })
        .map(PyComponentInstance)
    }
}

#[pyclass(frozen)]
pub struct PyComponentInstance(rt::ReflectInstance);

#[pymethods]
impl PyComponentInstance {
    #[getter]
    fn generation(&self) -> u64 {
        self.0.generation()
    }

    #[getter]
    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    fn request_close(&self) {
        self.0.request_close();
    }

    fn close(&self, py: Python<'_>) {
        py.detach(|| self.0.close());
    }

    fn exports(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        exports_to_py(py, self.0.exports(), 0)
    }

    #[pyo3(signature = (interface, name))]
    fn get_func(&self, interface: Option<&str>, name: &str) -> PyResult<PyComponentFunc> {
        self.0
            .get_func(interface, name)
            .map(PyComponentFunc)
            .map_err(component_error)
    }

    #[pyo3(signature = (interface, name))]
    fn new_resource(
        &self,
        py: Python<'_>,
        interface: Option<&str>,
        name: &str,
    ) -> PyResult<PyResourceHandle> {
        detached(py, || self.0.new_resource(interface, name)).map(PyResourceHandle)
    }

    #[pyo3(signature = (type_id, rep, generation, expected_owned_by_host=None, method=None))]
    fn authorize_resource(
        &self,
        type_id: u32,
        rep: u32,
        generation: u64,
        expected_owned_by_host: Option<bool>,
        method: Option<&str>,
    ) -> PyResult<()> {
        self.0
            .authorize_resource(type_id, rep, generation, expected_owned_by_host, method)
            .map_err(component_error)
    }
}

#[pyclass(frozen)]
pub struct PyComponentFunc(rt::ReflectFunc);

impl PyComponentFunc {
    fn invoke(
        &self,
        py: Python<'_>,
        args: &Bound<'_, PyTuple>,
        record_types: Option<&Bound<'_, PyAny>>,
        asynchronous: bool,
    ) -> PyResult<Object> {
        require_component_worker(py)?;
        let signature = self.0.ty();
        if args.len() != signature.params.len() {
            return Err(type_error(format!(
                "{} expects {} arguments, received {}",
                self.0.name(),
                signature.params.len(),
                args.len()
            )));
        }
        let values = args
            .iter()
            .zip(&signature.params)
            .map(|(value, (_, ty))| py_to_reflect_val(&value, ty, 0))
            .collect::<PyResult<Vec<_>>>()?;
        let func = self.0.clone();
        let results = detached(py, move || {
            if asynchronous {
                rt::reflect_block_on(func.call_async(values))
            } else {
                func.call(values)
            }
        })?;
        results_to_py(py, results, record_types)
    }
}

#[pymethods]
impl PyComponentFunc {
    #[getter]
    fn name(&self) -> &str {
        self.0.name()
    }

    #[getter]
    fn is_async(&self) -> bool {
        self.0.ty().is_async
    }

    fn params(&self) -> NamedTypes {
        signature_params(self.0.ty())
    }

    fn results(&self) -> Vec<PyValType> {
        signature_results(self.0.ty())
    }

    #[pyo3(signature = (*args, record_types=None))]
    fn call(
        &self,
        py: Python<'_>,
        args: &Bound<'_, PyTuple>,
        record_types: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Object> {
        self.invoke(py, args, record_types, false)
    }

    #[pyo3(signature = (*args, record_types=None))]
    fn call_async(
        &self,
        py: Python<'_>,
        args: &Bound<'_, PyTuple>,
        record_types: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Object> {
        self.invoke(py, args, record_types, true)
    }

    fn __repr__(&self) -> String {
        format!(
            "ComponentFunc({:?}, params={}, results={}, is_async={})",
            self.name(),
            self.0.ty().params.len(),
            self.0.ty().results.len(),
            self.is_async()
        )
    }
}
