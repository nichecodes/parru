//! Parru host CLI (`run`, `--help`, `info`, `pfs-audit`, `pfs`, `pfs-bench`, `venv`, `env`, `cdn`).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use parru_os::patchfs::{
    ChangeId, DuckDbPatchGraph, PatchFsConfig, PatchFsDurability, PatchFsEngine, PatchFsPathAcl,
};
use parru_vm_alloc::MemoryBackingConfig;

use crate::EngineIsaPolicy;
use crate::cpython_guest::{GuestSessionLimits, restore_snapshot_uuid_on_engine};
use crate::dylink_guest::DylinkBundleCatalog;
use crate::parrud::{
    DaemonExit, DaemonFailure, DaemonMode, DaemonStatusSnapshot, KillRequest, KillResult,
    actors::SessionPsEntry, lifecycle::resolve_daemon_mode,
};
use crate::secrets::SecretVault;
use crate::uv_env::ParruEnvToml;
use crate::warm_pool::WarmEnginePool;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const HELP: &str = concat!(
    "parru ",
    env!("CARGO_PKG_VERSION"),
    " — non-POSIX Wasm64 / WASI 0.3.3 host runtime\n\n\
Usage:\n\
  parru status [--json] [--runtime-dir <dir>]            Inspect running parrud PQC QUIC daemon status\n\
  parru ps [--json] [--runtime-dir <dir>]                List active daemon sessions and tasks\n\
  parru kill (<session-id>|all|--daemon) [--force] [--timeout-ms <ms>] [--json] [--runtime-dir <dir>]\n\
                                                          Terminate a session, all sessions, or the daemon\n\
  parru mcp [--no-daemon|--daemon] [--runtime-dir <dir>] Run strictly 2026-07-28+ MCP stdio bridge\n\
  parru run [--no-daemon|--daemon] [--session <id>] [--runtime-dir <dir>] [SCRIPT] [-c CODE] [--dynamic|--sealed] [--memory <MiB>] [--timeout <ms>] [--fuel <n>] [--durability strict|ephemeral] [--env-toml <path>] [--workspace <path>]\n\
                                                          Execute Python inside a live Wasm64 CPython guest\n\
  parru info                                             Print runtime version and active ISA policy\n\
  parru pfs-audit [--json]                               Print ruthless uutils POSIX-tech-debt disposition matrix\n\
  parru pfs [--db <path>] [--channel <name>] [--cwd <dir>] -- <cmd> [args...]\n\
                                                          Execute a PatchFS-native virtual CLI command\n\
  parru pfs [--db <path>] restore-snapshot <snapshot_uuid> [--channel <name>] [--include-inputs]\n\
                                                          Non-destructively restore a PatchFS snapshot by UUID\n\
  parru pfs [--db <path>] unapply-change <change_id> [--channel <name>]\n\
                                                          Algebraically unapply a recorded PatchFS change\n\
  parru pfs-bench [--files <N>]                          Benchmark PatchFS-native find/grep/diff/wc (default 500)\n\
  parru venv [--path <dir>] [--prompt <name>] [--python <exe>] [--clear] [--allow-existing] [--system-site-packages] [--relocatable] [--seed] [--inspect]\n\
                                                          Configure or inspect a host uv virtualenv\n\
  parru env plan --toml <path> [--env <name>] [--script <path>] [--json]\n\
                                                          Plan Tier-1 runtime supply or Tier-2 env subset\n\
  parru cdn fetch --index <url-or-path> [--cache-dir <dir>] [--bundles <csv>] [--variant scalar|simd128] [--allow-scientific-v128] [--offline] [--allow-http]\n\
                                                          Fetch verified Wasm64 core and optional bundle subset\n\
  parru --help                                           Show this help message"
);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KillTarget {
    Session(String),
    All,
    Daemon,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Action {
    Help,
    Info,
    Status {
        json: bool,
        runtime_dir: Option<PathBuf>,
    },
    Ps {
        json: bool,
        runtime_dir: Option<PathBuf>,
    },
    Kill {
        target: KillTarget,
        force: bool,
        timeout_ms: Option<u64>,
        json: bool,
        runtime_dir: Option<PathBuf>,
    },
    Mcp {
        daemon_mode: Option<bool>,
        runtime_dir: Option<PathBuf>,
    },
    Run {
        script: Option<PathBuf>,
        code: Option<String>,
        dynamic: Option<bool>,
        memory_mib: Option<usize>,
        timeout_ms: Option<u64>,
        fuel: Option<u64>,
        durability: Option<String>,
        env_toml: Option<PathBuf>,
        workspace: Option<PathBuf>,
        guest_wasm: Option<PathBuf>,
        stdlib_zip: Option<PathBuf>,
        daemon_mode: Option<bool>,
        session: Option<String>,
        runtime_dir: Option<PathBuf>,
    },
    PfsAudit {
        json: bool,
    },
    Pfs {
        db: Option<PathBuf>,
        channel: String,
        cwd: String,
        argv: Vec<String>,
    },
    PfsRestoreSnapshot {
        db: Option<PathBuf>,
        channel: String,
        snapshot_uuid: String,
        include_inputs: bool,
    },
    PfsUnapplyChange {
        db: Option<PathBuf>,
        channel: String,
        change_id: String,
    },
    PfsBench {
        files: usize,
    },
    Venv {
        path: PathBuf,
        prompt: Option<String>,
        python: Option<PathBuf>,
        clear: bool,
        allow_existing: bool,
        system_site_packages: bool,
        relocatable: bool,
        seed: bool,
        inspect: bool,
    },
    EnvPlan {
        toml: PathBuf,
        env: Option<String>,
        script: Option<PathBuf>,
        json: bool,
    },
    CdnFetch {
        index: String,
        cache_dir: Option<PathBuf>,
        bundles: Vec<String>,
        variant: String,
        allow_scientific_v128: bool,
        offline: bool,
        allow_http: bool,
    },
}

fn daemon_value<'a>(
    args: &'a [OsString],
    i: &mut usize,
    flag: &str,
) -> Result<&'a std::ffi::OsStr, String> {
    *i += 1;
    let value = args
        .get(*i)
        .ok_or_else(|| format!("missing value for {flag}"))?;
    if value.is_empty() || value.as_encoded_bytes().starts_with(b"--") {
        return Err(format!("missing value for {flag}"));
    }
    Ok(value.as_os_str())
}

fn daemon_text(args: &[OsString], i: &mut usize, flag: &str) -> Result<String, String> {
    daemon_value(args, i, flag)?
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("{flag} requires UTF-8"))
}

fn set_once<T>(slot: &mut Option<T>, value: T, name: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate or conflicting {name}"));
    }
    *slot = Some(value);
    Ok(())
}

#[derive(Default)]
struct DaemonCliOptions {
    daemon_mode: Option<bool>,
    session: Option<String>,
    runtime_dir: Option<PathBuf>,
}

impl DaemonCliOptions {
    fn consume(
        &mut self,
        args: &[OsString],
        i: &mut usize,
        allow_session: bool,
    ) -> Result<bool, String> {
        match args[*i].to_str() {
            Some("--daemon") => {
                set_once(&mut self.daemon_mode, true, "--daemon/--no-daemon")?;
            }
            Some("--no-daemon") => {
                set_once(&mut self.daemon_mode, false, "--daemon/--no-daemon")?;
            }
            Some("--session") if allow_session => {
                let id = daemon_text(args, i, "--session")?;
                if id.trim().is_empty() {
                    return Err("--session requires a nonempty ID".to_owned());
                }
                set_once(&mut self.session, id, "--session")?;
            }
            Some("--runtime-dir") => {
                let path = PathBuf::from(daemon_value(args, i, "--runtime-dir")?);
                set_once(&mut self.runtime_dir, path, "--runtime-dir")?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn validate(&self) -> Result<(), String> {
        if self.daemon_mode == Some(false) {
            if self.session.is_some() {
                return Err("--session conflicts with --no-daemon".to_owned());
            }
            if self.runtime_dir.is_some() {
                return Err("--runtime-dir conflicts with --no-daemon".to_owned());
            }
        }
        Ok(())
    }
}

fn parse_daemon_action(args: &[OsString]) -> Result<Action, String> {
    let command = args[0].to_str().ok_or("invalid command")?;
    let mut options = DaemonCliOptions::default();
    let mut target = None;
    let mut force = false;
    let mut timeout_ms = None;
    let mut json = false;
    let mut i = 1usize;

    while i < args.len() {
        if command == "mcp" {
            if !options.consume(args, &mut i, false)? {
                return Err(format!("unknown mcp argument {:?}", args[i]));
            }
            i += 1;
            continue;
        }
        let arg = args[i].to_str().ok_or("argument must be UTF-8")?;
        match arg {
            "--json" if !json => json = true,
            "--runtime-dir" => {
                let path = PathBuf::from(daemon_value(args, &mut i, arg)?);
                set_once(&mut options.runtime_dir, path, arg)?;
            }
            "--daemon" if command == "kill" => {
                set_once(&mut target, KillTarget::Daemon, "kill target")?;
            }
            "--all" | "all" if command == "kill" => {
                set_once(&mut target, KillTarget::All, "kill target")?;
            }
            "--force" if command == "kill" && !force => force = true,
            "--timeout-ms" if command == "kill" => {
                let ms = daemon_text(args, &mut i, arg)?
                    .parse::<u64>()
                    .map_err(|e| format!("invalid --timeout-ms: {e}"))?;
                set_once(&mut timeout_ms, ms, arg)?;
            }
            id if command == "kill" && !id.starts_with('-') && !id.trim().is_empty() => {
                set_once(
                    &mut target,
                    KillTarget::Session(id.to_owned()),
                    "kill target",
                )?;
            }
            _ => return Err(format!("unknown or duplicate {command} argument {arg:?}")),
        }
        i += 1;
    }

    options.validate()?;
    let runtime_dir = options.runtime_dir;
    match command {
        "status" => Ok(Action::Status { json, runtime_dir }),
        "ps" => Ok(Action::Ps { json, runtime_dir }),
        "mcp" => Ok(Action::Mcp {
            daemon_mode: options.daemon_mode,
            runtime_dir,
        }),
        "kill" => {
            let target = target.ok_or("kill requires <session-id>, all or --daemon")?;
            if !matches!(target, KillTarget::Daemon) && (force || timeout_ms.is_some()) {
                return Err("--force and --timeout-ms require kill --daemon".to_owned());
            }
            Ok(Action::Kill {
                target,
                force,
                timeout_ms,
                json,
                runtime_dir,
            })
        }
        _ => Err(format!("unknown command {command:?}")),
    }
}

pub fn action_mode(action: &Action) -> Result<DaemonMode, DaemonFailure> {
    let (mode, requires_daemon) = match action {
        Action::Run {
            daemon_mode,
            session,
            runtime_dir,
            ..
        } => (*daemon_mode, session.is_some() || runtime_dir.is_some()),
        Action::Mcp {
            daemon_mode,
            runtime_dir,
        } => (*daemon_mode, runtime_dir.is_some()),
        Action::Status { .. } | Action::Ps { .. } | Action::Kill { .. } => {
            return Ok(DaemonMode::Daemon);
        }
        _ => return Ok(DaemonMode::InProcess),
    };
    let env_val = std::env::var("PARRU_NO_DAEMON").ok();
    resolve_daemon_mode(
        mode == Some(true) || (mode.is_none() && requires_daemon),
        mode == Some(false),
        env_val.as_deref(),
        cfg!(target_os = "macos"),
    )
    .map_err(|e| (DaemonExit::Usage, e.to_string()))
}

pub fn kill_request(target: &KillTarget, force: bool) -> KillRequest {
    KillRequest {
        session_id: match target {
            KillTarget::Session(id) => Some(id.clone()),
            KillTarget::All | KillTarget::Daemon => None,
        },
        all: matches!(target, KillTarget::All),
        daemon: matches!(target, KillTarget::Daemon),
        force,
        reason: None,
    }
}

pub fn format_status(status: &DaemonStatusSnapshot, json: bool) -> Result<String, DaemonFailure> {
    if json {
        return serde_json::to_string(status).map_err(|e| (DaemonExit::Failure, e.to_string()));
    }
    Ok(format!(
        "STATE\tPID\tADDR\tUPTIME_S\tSESSIONS\tTASKS\tCONTROL\tLEASES\tIDLE_S\tMAX\tSIG\n{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        status.state,
        status.pid,
        status.addr,
        status.uptime_secs,
        status.active_sessions,
        status.active_tasks,
        status.open_control_streams,
        status.open_secret_leases,
        status.idle_secs,
        status.max_sessions,
        status.pqc_sig_alg,
    ))
}

pub fn format_ps(entries: &[SessionPsEntry], json: bool) -> Result<String, DaemonFailure> {
    if json {
        return serde_json::to_string(entries).map_err(|e| (DaemonExit::Failure, e.to_string()));
    }
    let mut out =
        String::from("SESSION\tKIND\tENV\tSTATE\tCELL\tAGE_S\tIDLE_S\tEVALS\tMEMORY_B\tBUNDLES");
    for e in entries {
        use std::fmt::Write;
        let _ = write!(
            out,
            "\n{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            e.session_id,
            e.kind,
            e.env.as_deref().unwrap_or("-"),
            e.state,
            e.active_cell_id
                .map_or_else(|| "-".to_owned(), |id| id.to_string()),
            e.age_secs,
            e.idle_secs,
            e.eval_count,
            e.memory_bytes,
            if e.loaded_bundles.is_empty() {
                "-".to_owned()
            } else {
                e.loaded_bundles.join(",")
            },
        );
    }
    Ok(out)
}

pub fn format_kill(result: &KillResult, json: bool) -> Result<String, DaemonFailure> {
    if json {
        return serde_json::to_string(result).map_err(|e| (DaemonExit::Failure, e.to_string()));
    }
    Ok(format!(
        "TARGET\tRESULT\tCLOSED\tFORCED\n{}\t{}\t{}\t{}",
        result.target, result.result, result.closed_sessions, result.forced
    ))
}

/// Wave C3 wires `ParrudH3Client` and `mcp_stdio_bridge::run_stdio_bridge()` behind this trait.
pub trait DaemonCliBackend {
    fn status(&self, dir: Option<&Path>) -> Result<DaemonStatusSnapshot, DaemonFailure>;
    fn ps(&self, dir: Option<&Path>) -> Result<Vec<SessionPsEntry>, DaemonFailure>;
    fn kill(
        &self,
        dir: Option<&Path>,
        request: KillRequest,
        timeout_ms: Option<u64>,
    ) -> Result<KillResult, DaemonFailure>;
    fn run(&self, action: &Action) -> Result<DaemonExit, DaemonFailure>;
    fn mcp(&self, mode: DaemonMode, dir: Option<&Path>) -> Result<DaemonExit, DaemonFailure>;
}

pub fn dispatch_daemon_cli(
    action: &Action,
    mode: DaemonMode,
    backend: Option<&dyn DaemonCliBackend>,
) -> Result<DaemonExit, DaemonFailure> {
    let backend = backend.ok_or_else(|| {
        (
            DaemonExit::Unsupported,
            "daemon client backend is not wired".to_owned(),
        )
    })?;
    match action {
        Action::Status { json, runtime_dir } => {
            let status = backend.status(runtime_dir.as_deref())?;
            println!("{}", format_status(&status, *json)?);
            if status.state == "stopped" {
                return Ok(DaemonExit::Unavailable);
            }
        }
        Action::Ps { json, runtime_dir } => {
            let entries = backend.ps(runtime_dir.as_deref())?;
            println!("{}", format_ps(&entries, *json)?);
        }
        Action::Kill {
            target,
            force,
            timeout_ms,
            json,
            runtime_dir,
        } => {
            let result = backend.kill(
                runtime_dir.as_deref(),
                kill_request(target, *force),
                *timeout_ms,
            )?;
            println!("{}", format_kill(&result, *json)?);
        }
        Action::Mcp { runtime_dir, .. } => return backend.mcp(mode, runtime_dir.as_deref()),
        Action::Run { .. } => return backend.run(action),
        _ => return Err((DaemonExit::Usage, "expected a daemon action".to_owned())),
    }
    Ok(DaemonExit::Success)
}

pub fn daemon_exit_code(
    result: Result<DaemonExit, DaemonFailure>,
    json: bool,
) -> std::process::ExitCode {
    match result {
        Ok(code) => std::process::ExitCode::from(code as u8),
        Err((code, message)) => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "error": message,
                        "exit_code": code as u8,
                    })
                );
            } else {
                eprintln!("parru: {message}");
            }
            std::process::ExitCode::from(code as u8)
        }
    }
}

pub fn parse_action(arguments: impl IntoIterator<Item = OsString>) -> Result<Action, String> {
    let args: Vec<OsString> = arguments.into_iter().collect();
    let Some(command) = args.first() else {
        return Err(format!("missing command\n\n{HELP}"));
    };
    if command == "--help" || command == "-h" {
        if args.len() > 1 {
            return Err(format!("help accepts no arguments\n\n{HELP}"));
        }
        return Ok(Action::Help);
    }
    if command == "info" {
        if args.len() > 1 {
            return Err(format!("info accepts no arguments\n\n{HELP}"));
        }
        return Ok(Action::Info);
    }
    if matches!(command.to_str(), Some("status" | "ps" | "kill" | "mcp")) {
        return parse_daemon_action(&args);
    }
    if command == "run" {
        let mut script: Option<PathBuf> = None;
        let mut code: Option<String> = None;
        let mut dynamic: Option<bool> = None;
        let mut memory_mib: Option<usize> = None;
        let mut timeout_ms: Option<u64> = None;
        let mut fuel: Option<u64> = None;
        let mut durability: Option<String> = None;
        let mut env_toml: Option<PathBuf> = None;
        let mut workspace: Option<PathBuf> = None;
        let mut guest_wasm: Option<PathBuf> = None;
        let mut stdlib_zip: Option<PathBuf> = None;
        let mut daemon_opts = DaemonCliOptions::default();
        let mut i = 1usize;
        while i < args.len() {
            if daemon_opts.consume(&args, &mut i, true)? {
                i += 1;
                continue;
            }
            let cur = args[i].to_string_lossy();
            match cur.as_ref() {
                "-c" | "--code" => {
                    let val = args
                        .get(i + 1)
                        .ok_or_else(|| "run: -c requires a Python code string".to_owned())?;
                    code = Some(val.to_string_lossy().into_owned());
                    i += 2;
                }
                "--dynamic" => {
                    if dynamic == Some(false) {
                        return Err("run: cannot combine --dynamic and --sealed".to_owned());
                    }
                    dynamic = Some(true);
                    i += 1;
                }
                "--sealed" => {
                    if dynamic == Some(true) {
                        return Err("run: cannot combine --dynamic and --sealed".to_owned());
                    }
                    dynamic = Some(false);
                    i += 1;
                }
                "--memory" => {
                    let val = args.get(i + 1).ok_or_else(|| {
                        "run: --memory requires a positive MiB integer".to_owned()
                    })?;
                    let parsed = val
                        .to_string_lossy()
                        .parse::<usize>()
                        .map_err(|_| format!("run: invalid --memory value {val:?}"))?;
                    if parsed == 0 || parsed.checked_mul(1024 * 1024).is_none() {
                        return Err(format!("run: invalid --memory value {val:?}"));
                    }
                    memory_mib = Some(parsed);
                    i += 2;
                }
                "--timeout" => {
                    let val = args
                        .get(i + 1)
                        .ok_or_else(|| "run: --timeout requires milliseconds".to_owned())?;
                    let parsed = val
                        .to_string_lossy()
                        .parse::<u64>()
                        .map_err(|_| format!("run: invalid --timeout value {val:?}"))?;
                    timeout_ms = Some(parsed);
                    i += 2;
                }
                "--fuel" => {
                    let val = args
                        .get(i + 1)
                        .ok_or_else(|| "run: --fuel requires a positive integer".to_owned())?;
                    let parsed = val
                        .to_string_lossy()
                        .parse::<u64>()
                        .map_err(|_| format!("run: invalid --fuel value {val:?}"))?;
                    if parsed == 0 {
                        return Err("run: --fuel must be >= 1".to_owned());
                    }
                    fuel = Some(parsed);
                    i += 2;
                }
                "--durability" => {
                    let val = args
                        .get(i + 1)
                        .ok_or_else(|| "run: --durability requires strict|ephemeral".to_owned())?;
                    let norm = val.to_string_lossy().trim().to_ascii_lowercase();
                    if norm != "strict" && norm != "ephemeral" {
                        return Err(format!(
                            "run: invalid --durability {val:?} (expected 'strict' or 'ephemeral')"
                        ));
                    }
                    durability = Some(norm);
                    i += 2;
                }
                "--env-toml" => {
                    let val = args
                        .get(i + 1)
                        .ok_or_else(|| "run: --env-toml requires a path".to_owned())?;
                    env_toml = Some(PathBuf::from(val));
                    i += 2;
                }
                "--workspace" => {
                    let val = args
                        .get(i + 1)
                        .ok_or_else(|| "run: --workspace requires a path".to_owned())?;
                    workspace = Some(PathBuf::from(val));
                    i += 2;
                }
                "--guest-wasm" => {
                    let val = args
                        .get(i + 1)
                        .ok_or_else(|| "run: --guest-wasm requires a path".to_owned())?;
                    guest_wasm = Some(PathBuf::from(val));
                    i += 2;
                }
                "--stdlib-zip" => {
                    let val = args
                        .get(i + 1)
                        .ok_or_else(|| "run: --stdlib-zip requires a path".to_owned())?;
                    stdlib_zip = Some(PathBuf::from(val));
                    i += 2;
                }
                other if other.starts_with('-') => {
                    return Err(format!("run: unknown flag {other:?}\n\n{HELP}"));
                }
                _ => {
                    if script.is_some() {
                        return Err(format!(
                            "run: unexpected extra positional argument {cur:?}\n\n{HELP}"
                        ));
                    }
                    script = Some(PathBuf::from(&args[i]));
                    i += 1;
                }
            }
        }
        daemon_opts.validate()?;
        if script.is_none() && code.is_none() {
            return Err(format!("run: provide either SCRIPT or -c CODE\n\n{HELP}"));
        }
        if script.is_some() && code.is_some() {
            return Err("run: specify either SCRIPT or -c CODE, not both".to_owned());
        }
        return Ok(Action::Run {
            script,
            code,
            dynamic,
            memory_mib,
            timeout_ms,
            fuel,
            durability,
            env_toml,
            workspace,
            guest_wasm,
            stdlib_zip,
            daemon_mode: daemon_opts.daemon_mode,
            session: daemon_opts.session,
            runtime_dir: daemon_opts.runtime_dir,
        });
    }
    if command == "pfs-audit" {
        let mut json = false;
        for extra in &args[1..] {
            if extra == "--json" {
                json = true;
            } else {
                return Err(format!(
                    "unknown pfs-audit flag {:?}\n\n{HELP}",
                    extra.to_string_lossy()
                ));
            }
        }
        return Ok(Action::PfsAudit { json });
    }
    if command == "pfs-bench" {
        let mut files = 500usize;
        let mut i = 1usize;
        while i < args.len() {
            if args[i] == "--files" {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "pfs-bench: --files requires a positive integer".to_owned())?;
                files = val
                    .to_string_lossy()
                    .parse::<usize>()
                    .map_err(|_| format!("pfs-bench: invalid --files value {val:?}"))?
                    .max(1);
                i += 2;
            } else {
                return Err(format!(
                    "unknown pfs-bench flag {:?}\n\n{HELP}",
                    args[i].to_string_lossy()
                ));
            }
        }
        return Ok(Action::PfsBench { files });
    }
    if command == "pfs" {
        let mut db: Option<PathBuf> = None;
        let mut channel = String::from("main");
        let mut cwd = String::from("/");
        let mut explicit_separator = false;
        let mut i = 1usize;
        while i < args.len() {
            let cur = args[i].to_string_lossy();
            if cur == "--" {
                explicit_separator = true;
                i += 1;
                break;
            }
            if cur == "--db" {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "pfs: --db requires a path".to_owned())?;
                db = Some(PathBuf::from(val));
                i += 2;
            } else if cur == "--channel" {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "pfs: --channel requires a name".to_owned())?;
                channel = val.to_string_lossy().into_owned();
                i += 2;
            } else if cur == "--cwd" {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "pfs: --cwd requires a directory".to_owned())?;
                cwd = val.to_string_lossy().into_owned();
                i += 2;
            } else if cur.starts_with('-') {
                return Err(format!("pfs: unknown flag {cur:?}\n\n{HELP}"));
            } else {
                break;
            }
        }
        let argv: Vec<String> = args[i..]
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        if argv.is_empty() {
            return Err(format!("pfs: missing command after --\n\n{HELP}"));
        }
        if !explicit_separator && argv[0] == "restore-snapshot" {
            let mut snapshot_uuid: Option<String> = None;
            let mut include_inputs = false;
            let mut j = 1usize;
            while j < argv.len() {
                match argv[j].as_str() {
                    "--db" => {
                        let val = argv.get(j + 1).ok_or_else(|| {
                            "pfs restore-snapshot: --db requires a path".to_owned()
                        })?;
                        db = Some(PathBuf::from(val));
                        j += 2;
                    }
                    "--channel" => {
                        let val = argv.get(j + 1).ok_or_else(|| {
                            "pfs restore-snapshot: --channel requires a name".to_owned()
                        })?;
                        channel = val.clone();
                        j += 2;
                    }
                    "--include-inputs" => {
                        include_inputs = true;
                        j += 1;
                    }
                    other if other.starts_with('-') => {
                        return Err(format!(
                            "pfs restore-snapshot: unknown flag {other:?}\n\n{HELP}"
                        ));
                    }
                    val => {
                        if snapshot_uuid.is_some() {
                            return Err(format!(
                                "pfs restore-snapshot: unexpected argument {val:?}"
                            ));
                        }
                        snapshot_uuid = Some(val.to_owned());
                        j += 1;
                    }
                }
            }
            let snapshot_uuid = snapshot_uuid.ok_or_else(|| {
                "pfs restore-snapshot: missing <snapshot_uuid> argument".to_owned()
            })?;
            return Ok(Action::PfsRestoreSnapshot {
                db,
                channel,
                snapshot_uuid,
                include_inputs,
            });
        }
        if !explicit_separator && argv[0] == "unapply-change" {
            let mut change_id: Option<String> = None;
            let mut j = 1usize;
            while j < argv.len() {
                match argv[j].as_str() {
                    "--db" => {
                        let val = argv
                            .get(j + 1)
                            .ok_or_else(|| "pfs unapply-change: --db requires a path".to_owned())?;
                        db = Some(PathBuf::from(val));
                        j += 2;
                    }
                    "--channel" => {
                        let val = argv.get(j + 1).ok_or_else(|| {
                            "pfs unapply-change: --channel requires a name".to_owned()
                        })?;
                        channel = val.clone();
                        j += 2;
                    }
                    other if other.starts_with('-') => {
                        return Err(format!(
                            "pfs unapply-change: unknown flag {other:?}\n\n{HELP}"
                        ));
                    }
                    val => {
                        if change_id.is_some() {
                            return Err(format!("pfs unapply-change: unexpected argument {val:?}"));
                        }
                        change_id = Some(val.to_owned());
                        j += 1;
                    }
                }
            }
            let change_id = change_id
                .ok_or_else(|| "pfs unapply-change: missing <change_id> argument".to_owned())?;
            return Ok(Action::PfsUnapplyChange {
                db,
                channel,
                change_id,
            });
        }
        return Ok(Action::Pfs {
            db,
            channel,
            cwd,
            argv,
        });
    }
    if command == "venv" {
        let mut path = PathBuf::from(".venv");
        let mut prompt = None;
        let mut python = None;
        let mut clear = false;
        let mut allow_existing = false;
        let mut system_site_packages = false;
        let mut relocatable = false;
        let mut seed = false;
        let mut inspect = false;
        let mut i = 1usize;
        while i < args.len() {
            let cur = args[i].to_string_lossy();
            match cur.as_ref() {
                "--path" => {
                    path = PathBuf::from(args.get(i + 1).ok_or("venv: --path requires a path")?);
                    i += 2;
                }
                "--prompt" => {
                    prompt = Some(
                        args.get(i + 1)
                            .ok_or("venv: --prompt requires a value")?
                            .to_string_lossy()
                            .into_owned(),
                    );
                    i += 2;
                }
                "--python" => {
                    python = Some(PathBuf::from(
                        args.get(i + 1).ok_or("venv: --python requires a path")?,
                    ));
                    i += 2;
                }
                "--clear" => {
                    clear = true;
                    i += 1;
                }
                "--allow-existing" => {
                    allow_existing = true;
                    i += 1;
                }
                "--system-site-packages" => {
                    system_site_packages = true;
                    i += 1;
                }
                "--relocatable" => {
                    relocatable = true;
                    i += 1;
                }
                "--seed" => {
                    seed = true;
                    i += 1;
                }
                "--inspect" => {
                    inspect = true;
                    i += 1;
                }
                other => return Err(format!("venv: unknown flag {other:?}\n\n{HELP}")),
            }
        }
        return Ok(Action::Venv {
            path,
            prompt,
            python,
            clear,
            allow_existing,
            system_site_packages,
            relocatable,
            seed,
            inspect,
        });
    }
    if command == "env" {
        let Some(sub) = args.get(1) else {
            return Err(format!(
                "env: missing subcommand (expected `plan`)\n\n{HELP}"
            ));
        };
        if sub != "plan" {
            return Err(format!(
                "env: unknown subcommand {:?} (expected `plan`)\n\n{HELP}",
                sub.to_string_lossy()
            ));
        }
        let mut toml: Option<PathBuf> = None;
        let mut env: Option<String> = None;
        let mut script: Option<PathBuf> = None;
        let mut json = false;
        let mut i = 2usize;
        while i < args.len() {
            let cur = args[i].to_string_lossy();
            match cur.as_ref() {
                "--toml" => {
                    toml = Some(PathBuf::from(
                        args.get(i + 1).ok_or("env plan: --toml requires a path")?,
                    ));
                    i += 2;
                }
                "--env" => {
                    env = Some(
                        args.get(i + 1)
                            .ok_or("env plan: --env requires a name")?
                            .to_string_lossy()
                            .into_owned(),
                    );
                    i += 2;
                }
                "--script" => {
                    script = Some(PathBuf::from(
                        args.get(i + 1)
                            .ok_or("env plan: --script requires a path")?,
                    ));
                    i += 2;
                }
                "--json" => {
                    json = true;
                    i += 1;
                }
                other => return Err(format!("env plan: unknown flag {other:?}\n\n{HELP}")),
            }
        }
        let toml = toml.ok_or_else(|| format!("env plan: --toml is required\n\n{HELP}"))?;
        return Ok(Action::EnvPlan {
            toml,
            env,
            script,
            json,
        });
    }
    if command == "cdn" {
        let Some(sub) = args.get(1) else {
            return Err(format!(
                "cdn: missing subcommand (expected `fetch`)\n\n{HELP}"
            ));
        };
        if sub != "fetch" {
            return Err(format!(
                "cdn: unknown subcommand {:?} (expected `fetch`)\n\n{HELP}",
                sub.to_string_lossy()
            ));
        }
        let mut index: Option<String> = None;
        let mut cache_dir: Option<PathBuf> = None;
        let mut bundles: Vec<String> = Vec::new();
        let mut variant = String::from("scalar");
        let mut allow_scientific_v128 = false;
        let mut offline = false;
        let mut allow_http = false;
        let mut i = 2usize;
        while i < args.len() {
            let cur = args[i].to_string_lossy();
            match cur.as_ref() {
                "--index" => {
                    index = Some(
                        args.get(i + 1)
                            .ok_or("cdn fetch: --index requires a URL or path")?
                            .to_string_lossy()
                            .into_owned(),
                    );
                    i += 2;
                }
                "--cache-dir" => {
                    cache_dir = Some(PathBuf::from(
                        args.get(i + 1)
                            .ok_or("cdn fetch: --cache-dir requires a path")?,
                    ));
                    i += 2;
                }
                "--bundles" => {
                    let raw = args
                        .get(i + 1)
                        .ok_or("cdn fetch: --bundles requires a CSV list")?
                        .to_string_lossy();
                    for item in raw.split(',') {
                        let t = item.trim();
                        if !t.is_empty() {
                            bundles.push(t.to_owned());
                        }
                    }
                    i += 2;
                }
                "--variant" => {
                    variant = args
                        .get(i + 1)
                        .ok_or("cdn fetch: --variant requires scalar or simd128")?
                        .to_string_lossy()
                        .into_owned();
                    i += 2;
                }
                "--allow-scientific-v128" => {
                    allow_scientific_v128 = true;
                    i += 1;
                }
                "--offline" => {
                    offline = true;
                    i += 1;
                }
                "--allow-http" => {
                    allow_http = true;
                    i += 1;
                }
                other => return Err(format!("cdn fetch: unknown flag {other:?}\n\n{HELP}")),
            }
        }
        let index = index.ok_or_else(|| format!("cdn fetch: --index is required\n\n{HELP}"))?;
        return Ok(Action::CdnFetch {
            index,
            cache_dir,
            bundles,
            variant,
            allow_scientific_v128,
            offline,
            allow_http,
        });
    }
    Err(format!(
        "unknown command {:?}\n\n{HELP}",
        command.to_string_lossy()
    ))
}

/// Captured output and exit code from executing a `parru` CLI command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CliRunResult {
    pub exit_code: u8,
    pub stdout: String,
    pub stderr: String,
}

impl CliRunResult {
    fn ok(stdout: String, stderr: String) -> Self {
        Self {
            exit_code: 0,
            stdout,
            stderr,
        }
    }

    fn fail(exit_code: u8, stdout: String, stderr: String) -> Self {
        Self {
            exit_code: exit_code.max(1),
            stdout,
            stderr,
        }
    }
}

/// Discovered Wasm64 guest artifact paths for `parru run`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiscoveredGuestArtifacts {
    pub guest_wasm: PathBuf,
    pub stdlib_zip: PathBuf,
    pub dylink_manifest: Option<PathBuf>,
    pub is_dynamic: bool,
}

fn candidate_artifact_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().skip(1).take(6) {
            roots.push(anc.to_path_buf());
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        for anc in cwd.ancestors().take(6) {
            if !roots.iter().any(|r| r == anc) {
                roots.push(anc.to_path_buf());
            }
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for anc in manifest_dir.ancestors().take(4) {
        if !roots.iter().any(|r| r == anc) {
            roots.push(anc.to_path_buf());
        }
    }
    let cache_dir = crate::artifact_cdn::ArtifactRegistryConfig::default_cache_dir();
    if !roots.iter().any(|r| r == &cache_dir) {
        roots.push(cache_dir);
    }
    roots
}

fn find_artifact(filename: &str, env_var: &str, roots: &[PathBuf]) -> Option<PathBuf> {
    if let Ok(v) = std::env::var(env_var) {
        let p = PathBuf::from(v);
        if p.is_file() {
            return Some(p);
        }
    }
    for root in roots {
        for rel in [
            PathBuf::from("target/wasm64-guest").join(filename),
            PathBuf::from("guest/cpython/provenance").join(filename),
            PathBuf::from("core").join(filename),
            PathBuf::from(filename),
        ] {
            let cand = root.join(rel);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

/// Build a [`crate::parrud::ParrudConfig`] pre-populated with any discovered
/// local Wasm64 CPython guest, stdlib zip, and dylink bundle manifest (`H12`).
pub fn default_in_process_parrud_config() -> crate::parrud::ParrudConfig {
    let roots = candidate_artifact_roots();
    crate::parrud::ParrudConfig {
        cpython_wasm: find_artifact("parru-cpython-guest.wasm", "PARRU_GUEST_WASM", &roots),
        cpython_dyn_wasm: find_artifact("parru-cpython-dyn.wasm", "PARRU_DYN_WASM", &roots),
        stdlib_zip: find_artifact("parru-stdlib-3.15.3.zip", "PARRU_STDLIB_ZIP", &roots),
        dylink_manifest: find_artifact(
            "dylink-scientific-bundles.json",
            "PARRU_DYLINK_MANIFEST",
            &roots,
        ),
        composed_wasm: find_artifact("parru-guest.wasm", "PARRU_COMPOSED_WASM", &roots),
        ..Default::default()
    }
}

/// Auto-discover live Wasm64 CPython guest + stdlib zip (+ optional dylink manifest).
///
/// When `dynamic == None`, prefers `parru-cpython-dyn.wasm` when present and falls back
/// to `parru-cpython-guest.wasm`.
pub fn discover_guest_artifacts(
    dynamic: Option<bool>,
    guest_wasm_override: Option<&Path>,
    stdlib_zip_override: Option<&Path>,
) -> Result<DiscoveredGuestArtifacts, String> {
    let roots = candidate_artifact_roots();
    let (guest_wasm, is_dynamic) = if let Some(explicit) = guest_wasm_override {
        if !explicit.is_file() {
            return Err(format!("guest wasm not found at {}", explicit.display()));
        }
        let is_dyn = explicit
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.contains("dyn"));
        (explicit.to_path_buf(), is_dyn)
    } else {
        match dynamic {
            Some(true) => {
                let p = find_artifact("parru-cpython-dyn.wasm", "PARRU_GUEST_WASM", &roots)
                    .ok_or_else(|| {
                        "dynamic Wasm64 guest `parru-cpython-dyn.wasm` not found (set PARRU_GUEST_WASM or build target/wasm64-guest/parru-cpython-dyn.wasm)".to_owned()
                    })?;
                (p, true)
            }
            Some(false) => {
                let p = find_artifact("parru-cpython-guest.wasm", "PARRU_GUEST_WASM", &roots)
                    .ok_or_else(|| {
                        "sealed Wasm64 guest `parru-cpython-guest.wasm` not found (set PARRU_GUEST_WASM or build target/wasm64-guest/parru-cpython-guest.wasm)".to_owned()
                    })?;
                (p, false)
            }
            None => {
                if let Some(p) = find_artifact("parru-cpython-dyn.wasm", "PARRU_GUEST_WASM", &roots)
                {
                    (p, true)
                } else if let Some(p) =
                    find_artifact("parru-cpython-guest.wasm", "PARRU_GUEST_WASM", &roots)
                {
                    (p, false)
                } else {
                    return Err(
                        "no Wasm64 CPython guest found (`parru-cpython-dyn.wasm` or `parru-cpython-guest.wasm`); build guest artifacts or pass --guest-wasm <path>"
                            .to_owned(),
                    );
                }
            }
        }
    };
    let stdlib_zip = if let Some(explicit) = stdlib_zip_override {
        if !explicit.is_file() {
            return Err(format!("stdlib zip not found at {}", explicit.display()));
        }
        explicit.to_path_buf()
    } else {
        find_artifact("parru-stdlib-3.15.3.zip", "PARRU_STDLIB_ZIP", &roots).ok_or_else(|| {
            "stdlib zip `parru-stdlib-3.15.3.zip` not found (set PARRU_STDLIB_ZIP or pass --stdlib-zip <path>)".to_owned()
        })?
    };
    let dylink_manifest = find_artifact(
        "dylink-scientific-bundles.json",
        "PARRU_DYLINK_MANIFEST",
        &roots,
    );
    Ok(DiscoveredGuestArtifacts {
        guest_wasm,
        stdlib_zip,
        dylink_manifest,
        is_dynamic,
    })
}

fn shared_cli_pool(
    policy: EngineIsaPolicy,
    consume_fuel: bool,
    backing_capacity_bytes: Option<usize>,
) -> Result<WarmEnginePool, String> {
    use std::collections::HashMap;
    use std::sync::OnceLock;

    type CliPoolMap = Mutex<HashMap<(bool, bool, usize), WarmEnginePool>>;
    static POOLS: OnceLock<CliPoolMap> = OnceLock::new();
    let cap =
        backing_capacity_bytes.unwrap_or_else(|| MemoryBackingConfig::default().capacity_bytes);
    let key = (policy.allow_scientific_v128, consume_fuel, cap);
    let map = POOLS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(pool) = guard.get(&key) {
        return Ok(pool.clone());
    }
    let pool = WarmEnginePool::new_with_backing(policy, consume_fuel, Some(cap))?;
    guard.insert(key, pool.clone());
    Ok(pool)
}

/// Execute `parru run ...` inside a live Wasm64 CPython guest and capture stdout,
/// stderr, and exit status.
#[allow(clippy::too_many_arguments)]
pub fn execute_run_action(
    script: Option<&Path>,
    code: Option<&str>,
    dynamic: Option<bool>,
    memory_mib: Option<usize>,
    timeout_ms: Option<u64>,
    fuel: Option<u64>,
    durability: Option<&str>,
    env_toml: Option<&Path>,
    workspace: Option<&Path>,
    guest_wasm: Option<&Path>,
    stdlib_zip: Option<&Path>,
) -> CliRunResult {
    let source = match (script, code) {
        (Some(path), None) => match std::fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                return CliRunResult::fail(
                    1,
                    String::new(),
                    format!("parru run: failed to read {}: {e}\n", path.display()),
                );
            }
        },
        (None, Some(c)) => c.to_owned(),
        _ => {
            return CliRunResult::fail(
                2,
                String::new(),
                "parru run: specify either SCRIPT or -c CODE\n".to_owned(),
            );
        }
    };

    let loaded_env_toml = match env_toml {
        Some(path) => match ParruEnvToml::load_from_path(path) {
            Ok(cfg) => Some(cfg),
            Err(e) => {
                return CliRunResult::fail(
                    1,
                    String::new(),
                    format!(
                        "parru run: failed to load --env-toml {}: {e}\n",
                        path.display()
                    ),
                );
            }
        },
        None => None,
    };

    let artifacts = match discover_guest_artifacts(dynamic, guest_wasm, stdlib_zip) {
        Ok(a) => a,
        Err(e) => {
            return CliRunResult::fail(1, String::new(), format!("parru run: {e}\n"));
        }
    };

    let isa_policy = if loaded_env_toml
        .as_ref()
        .is_some_and(|cfg| cfg.runtime.allow_scientific_v128)
    {
        EngineIsaPolicy::scientific_bundle_opt_in()
    } else {
        EngineIsaPolicy::core_strict()
    };

    let mut limits = GuestSessionLimits::default();
    let mut backing_cap: Option<usize> = None;
    if let Some(mib) = memory_mib {
        let Some(bytes) = mib.checked_mul(1024 * 1024) else {
            return CliRunResult::fail(
                2,
                String::new(),
                format!("parru run: --memory {mib} MiB overflows usize\n"),
            );
        };
        limits = limits.with_memory_limit_bytes(bytes);
        if bytes > MemoryBackingConfig::default().capacity_bytes {
            backing_cap = Some(bytes);
        }
    }
    if let Some(ms) = timeout_ms {
        limits = limits.with_turn_timeout_ms(if ms == 0 { None } else { Some(ms) });
    }

    let consume_fuel = fuel.is_some();
    let pool = match shared_cli_pool(isa_policy, consume_fuel, backing_cap) {
        Ok(p) => p,
        Err(e) => {
            return CliRunResult::fail(1, String::new(), format!("parru run: {e}\n"));
        }
    };

    let image = match pool.read_cached_blob(&artifacts.guest_wasm) {
        Ok(v) => v,
        Err(e) => {
            return CliRunResult::fail(1, String::new(), format!("parru run: {e}\n"));
        }
    };
    let (_, stdlib_bytes) = match pool.read_cached_file(&artifacts.stdlib_zip) {
        Ok(v) => v,
        Err(e) => {
            return CliRunResult::fail(1, String::new(), format!("parru run: {e}\n"));
        }
    };

    let durability_mode = match durability {
        Some("strict") => PatchFsDurability::Strict,
        Some("ephemeral") => PatchFsDurability::Ephemeral,
        Some(other) => {
            return CliRunResult::fail(
                2,
                String::new(),
                format!("parru run: invalid --durability {other:?}\n"),
            );
        }
        None => {
            if workspace.is_some() {
                PatchFsDurability::Strict
            } else {
                PatchFsDurability::Ephemeral
            }
        }
    };

    let _tmp_ws = if workspace.is_none() {
        match tempfile::TempDir::new() {
            Ok(d) => Some(d),
            Err(e) => {
                return CliRunResult::fail(
                    1,
                    String::new(),
                    format!("parru run: failed to create temporary workspace: {e}\n"),
                );
            }
        }
    } else {
        None
    };
    let ws_root = match (workspace, &_tmp_ws) {
        (Some(p), _) => p.to_path_buf(),
        (None, Some(d)) => d.path().to_path_buf(),
        (None, None) => unreachable!(),
    };
    let mut pfs_cfg = PatchFsConfig::new(ws_root);
    pfs_cfg.durability_mode = durability_mode;
    let (pfs_engine, main_ch) =
        match PatchFsEngine::<DuckDbPatchGraph>::open_duckdb_with_channel(pfs_cfg, "main") {
            Ok(v) => v,
            Err(e) => {
                return CliRunResult::fail(
                    1,
                    String::new(),
                    format!("parru run: failed to open PatchFS workspace: {e}\n"),
                );
            }
        };

    let vault = match SecretVault::empty("default") {
        Ok(v) => v,
        Err(e) => {
            return CliRunResult::fail(
                1,
                String::new(),
                format!("parru run: failed to init secret vault: {e}\n"),
            );
        }
    };

    let guest = match pool.instantiate_cached_cpython(
        image,
        Arc::new(Mutex::new(pfs_engine)),
        Some(main_ch.id),
        "main",
        vault.redactor(),
        limits,
    ) {
        Ok(g) => g,
        Err(e) => {
            return CliRunResult::fail(1, String::new(), format!("parru run: {e}\n"));
        }
    };

    if let Err(e) = guest.mount_stdlib_zip_arc(stdlib_bytes) {
        return CliRunResult::fail(
            1,
            String::new(),
            format!("parru run: failed to mount stdlib: {e}\n"),
        );
    }

    if guest.supports_dynamic_linking()
        && let Some(manifest_path) = &artifacts.dylink_manifest
    {
        let catalog = match DylinkBundleCatalog::load_from_file(manifest_path) {
            Ok(catalog) => catalog,
            Err(e) => {
                return CliRunResult::fail(1, String::new(), format!("parru run: {e}\n"));
            }
        };
        let auto_link = loaded_env_toml
            .as_ref()
            .map(|cfg| cfg.runtime.auto_link_bundles)
            .unwrap_or(true);
        if let Err(e) = guest.configure_dylink_bundles(catalog, None, auto_link) {
            return CliRunResult::fail(1, String::new(), format!("parru run: {e}\n"));
        }
    }
    if let Some(ref cfg) = loaded_env_toml
        && let Err(e) = guest.apply_env_toml(cfg)
    {
        return CliRunResult::fail(1, String::new(), format!("parru run: {e}\n"));
    }

    if let Some(f) = fuel
        && let Err(e) = guest.set_turn_fuel(f)
    {
        return CliRunResult::fail(1, String::new(), format!("parru run: {e}\n"));
    }

    // Keep setup out of the script so source positions and future imports
    // retain their normal Python semantics. Only copy the source into Wasm.
    let filename = script.map_or_else(
        || "<string>".to_owned(),
        |p| p.to_string_lossy().into_owned(),
    );
    if script.is_some() {
        let quoted = serde_json::Value::String(filename.clone());
        let setup = format!("__file__ = {quoted}\n__import__('sys').argv = [__file__]");
        match guest.eval_cell_named(1, &setup, "<parru setup>") {
            Ok(out) if out.ok => {}
            Ok(out) => {
                return CliRunResult::fail(1, out.stdout, format!("parru run: {}\n", out.summary));
            }
            Err(e) => return CliRunResult::fail(1, String::new(), format!("parru run: {e}\n")),
        }
    }
    match guest.eval_cell_named(if script.is_some() { 2 } else { 1 }, &source, &filename) {
        Ok(outcome) => {
            let mut stderr = outcome.stderr;
            if outcome.truncated {
                stderr.push_str("parru run: output truncated at the session limit\n");
                return CliRunResult::fail(1, outcome.stdout, stderr);
            }
            if !outcome.ok && stderr.is_empty() && !outcome.summary.is_empty() {
                stderr = format!("{}\n", outcome.summary);
            }
            if outcome.ok {
                CliRunResult::ok(outcome.stdout, stderr)
            } else {
                CliRunResult::fail(1, outcome.stdout, stderr)
            }
        }
        Err(e) => CliRunResult::fail(1, String::new(), format!("parru run: {e}\n")),
    }
}

/// Execute `parru pfs restore-snapshot <snapshot_uuid> [--db <path>] [--channel <ch>] [--include-inputs]`.
pub fn execute_pfs_restore_snapshot(
    db: Option<&Path>,
    channel: &str,
    snapshot_uuid: &str,
    include_inputs: bool,
) -> CliRunResult {
    let Some(db_path) = db else {
        return CliRunResult::fail(
            2,
            String::new(),
            "parru pfs restore-snapshot: --db <path> is required\n".to_owned(),
        );
    };
    let mut pfs = match PatchFsEngine::<DuckDbPatchGraph>::open_duckdb(PatchFsConfig::new(db_path))
    {
        Ok(e) => e,
        Err(e) => {
            return CliRunResult::fail(
                1,
                String::new(),
                format!("parru pfs restore-snapshot: failed to open PatchFS: {e}\n"),
            );
        }
    };
    let acl = PatchFsPathAcl::default_session();
    match restore_snapshot_uuid_on_engine(
        &mut pfs,
        channel,
        snapshot_uuid,
        Some(&acl),
        include_inputs,
    ) {
        Ok(report) => {
            let mut rendered = serde_json::to_string_pretty(&report.to_json_value())
                .unwrap_or_else(|_| "{}".to_owned());
            rendered.push('\n');
            CliRunResult::ok(rendered, String::new())
        }
        Err(e) => CliRunResult::fail(
            1,
            String::new(),
            format!("parru pfs restore-snapshot: {e}\n"),
        ),
    }
}

/// Execute `parru pfs unapply-change <change_id> [--db <path>] [--channel <ch>]`.
pub fn execute_pfs_unapply_change(
    db: Option<&Path>,
    channel: &str,
    change_id: &str,
) -> CliRunResult {
    let Some(db_path) = db else {
        return CliRunResult::fail(
            2,
            String::new(),
            "parru pfs unapply-change: --db <path> is required\n".to_owned(),
        );
    };
    let cid = match ChangeId::from_hex(change_id) {
        Ok(id) => id,
        Err(e) => {
            return CliRunResult::fail(
                2,
                String::new(),
                format!("parru pfs unapply-change: invalid change_id {change_id:?}: {e}\n"),
            );
        }
    };
    let mut pfs = match PatchFsEngine::<DuckDbPatchGraph>::open_duckdb(PatchFsConfig::new(db_path))
    {
        Ok(e) => e,
        Err(e) => {
            return CliRunResult::fail(
                1,
                String::new(),
                format!("parru pfs unapply-change: failed to open PatchFS: {e}\n"),
            );
        }
    };
    match pfs.unapply_change_on_channel(channel, cid) {
        Ok(outcome) => {
            let mut rendered = serde_json::to_string_pretty(&outcome.to_json_value())
                .unwrap_or_else(|_| "{}".to_owned());
            rendered.push('\n');
            CliRunResult::ok(rendered, String::new())
        }
        Err(e) => CliRunResult::fail(1, String::new(), format!("parru pfs unapply-change: {e}\n")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_help_and_info() {
        assert_eq!(
            parse_action([OsString::from("--help")]).unwrap(),
            Action::Help
        );
        assert_eq!(parse_action([OsString::from("-h")]).unwrap(), Action::Help);
        assert_eq!(
            parse_action([OsString::from("info")]).unwrap(),
            Action::Info
        );
    }

    #[test]
    fn parses_pfs_subcommands() {
        assert_eq!(
            parse_action([OsString::from("pfs-audit"), OsString::from("--json")]).unwrap(),
            Action::PfsAudit { json: true }
        );
        assert_eq!(
            parse_action([
                OsString::from("pfs-bench"),
                OsString::from("--files"),
                OsString::from("100"),
            ])
            .unwrap(),
            Action::PfsBench { files: 100 }
        );
        assert_eq!(
            parse_action([
                OsString::from("pfs"),
                OsString::from("--channel"),
                OsString::from("feat"),
                OsString::from("--"),
                OsString::from("diff"),
                OsString::from("-u"),
                OsString::from("a"),
                OsString::from("b"),
            ])
            .unwrap(),
            Action::Pfs {
                db: None,
                channel: String::from("feat"),
                cwd: String::from("/"),
                argv: vec![
                    String::from("diff"),
                    String::from("-u"),
                    String::from("a"),
                    String::from("b"),
                ],
            }
        );
    }

    #[test]
    fn rejects_unknown_and_extra_args() {
        assert!(parse_action([]).is_err());
        assert!(parse_action([OsString::from("run")]).is_err());
        assert!(parse_action([OsString::from("info"), OsString::from("extra")]).is_err());
        assert!(parse_action([OsString::from("pfs")]).is_err());
    }

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn help_rejects_extra_args_and_pfs_audit_defaults_and_errors() {
        assert!(parse_action(os_args(&["--help", "extra"])).is_err());
        assert!(parse_action(os_args(&["-h", "extra"])).is_err());
        assert_eq!(
            parse_action(os_args(&["pfs-audit"])).unwrap(),
            Action::PfsAudit { json: false }
        );
        assert!(parse_action(os_args(&["pfs-audit", "--yaml"])).is_err());
    }

    #[test]
    fn pfs_bench_defaults_clamping_and_validation() {
        assert_eq!(
            parse_action(os_args(&["pfs-bench"])).unwrap(),
            Action::PfsBench { files: 500 }
        );
        assert_eq!(
            parse_action(os_args(&["pfs-bench", "--files", "0"])).unwrap(),
            Action::PfsBench { files: 1 }
        );
        assert!(parse_action(os_args(&["pfs-bench", "--files"])).is_err());
        assert!(parse_action(os_args(&["pfs-bench", "--files", "abc"])).is_err());
        assert!(parse_action(os_args(&["pfs-bench", "--files", "-5"])).is_err());
        assert!(parse_action(os_args(&["pfs-bench", "--unknown"])).is_err());
    }

    #[test]
    fn pfs_all_flags_positional_without_separator_and_errors() {
        assert_eq!(
            parse_action(os_args(&[
                "pfs",
                "--db",
                "/tmp/pfs.db",
                "--channel",
                "dev",
                "--cwd",
                "/work",
                "--",
                "ls",
                "-la",
            ]))
            .unwrap(),
            Action::Pfs {
                db: Some(PathBuf::from("/tmp/pfs.db")),
                channel: String::from("dev"),
                cwd: String::from("/work"),
                argv: vec![String::from("ls"), String::from("-la")],
            }
        );
        // Without explicit `--`, first positional starts argv.
        assert_eq!(
            parse_action(os_args(&["pfs", "wc", "-l", "file.txt"])).unwrap(),
            Action::Pfs {
                db: None,
                channel: String::from("main"),
                cwd: String::from("/"),
                argv: vec![
                    String::from("wc"),
                    String::from("-l"),
                    String::from("file.txt"),
                ],
            }
        );
        assert!(parse_action(os_args(&["pfs", "--"])).is_err());
        assert!(parse_action(os_args(&["pfs", "--db"])).is_err());
        assert!(parse_action(os_args(&["pfs", "--channel"])).is_err());
        assert!(parse_action(os_args(&["pfs", "--cwd"])).is_err());
        assert!(parse_action(os_args(&["pfs", "--bogus", "--", "ls"])).is_err());
    }

    #[test]
    fn venv_defaults_and_all_flags() {
        assert_eq!(
            parse_action(os_args(&["venv"])).unwrap(),
            Action::Venv {
                path: PathBuf::from(".venv"),
                prompt: None,
                python: None,
                clear: false,
                allow_existing: false,
                system_site_packages: false,
                relocatable: false,
                seed: false,
                inspect: false,
            }
        );
        assert_eq!(
            parse_action(os_args(&[
                "venv",
                "--path",
                "/opt/v",
                "--prompt",
                "parru-env",
                "--python",
                "/usr/bin/python3.15",
                "--clear",
                "--allow-existing",
                "--system-site-packages",
                "--relocatable",
                "--seed",
                "--inspect",
            ]))
            .unwrap(),
            Action::Venv {
                path: PathBuf::from("/opt/v"),
                prompt: Some(String::from("parru-env")),
                python: Some(PathBuf::from("/usr/bin/python3.15")),
                clear: true,
                allow_existing: true,
                system_site_packages: true,
                relocatable: true,
                seed: true,
                inspect: true,
            }
        );
    }

    #[test]
    fn venv_rejects_missing_values_and_unknown_flags() {
        assert!(parse_action(os_args(&["venv", "--path"])).is_err());
        assert!(parse_action(os_args(&["venv", "--prompt"])).is_err());
        assert!(parse_action(os_args(&["venv", "--python"])).is_err());
        assert!(parse_action(os_args(&["venv", "--nope"])).is_err());
    }

    #[test]
    fn env_plan_minimal_and_full_flags() {
        assert_eq!(
            parse_action(os_args(&["env", "plan", "--toml", "parru.toml"])).unwrap(),
            Action::EnvPlan {
                toml: PathBuf::from("parru.toml"),
                env: None,
                script: None,
                json: false,
            }
        );
        assert_eq!(
            parse_action(os_args(&[
                "env",
                "plan",
                "--toml",
                "/cfg/parru.toml",
                "--env",
                "sci",
                "--script",
                "analysis.py",
                "--json",
            ]))
            .unwrap(),
            Action::EnvPlan {
                toml: PathBuf::from("/cfg/parru.toml"),
                env: Some(String::from("sci")),
                script: Some(PathBuf::from("analysis.py")),
                json: true,
            }
        );
    }

    #[test]
    fn env_plan_rejects_bad_subcommands_missing_toml_and_bad_flags() {
        assert!(parse_action(os_args(&["env"])).is_err());
        assert!(parse_action(os_args(&["env", "apply"])).is_err());
        assert!(parse_action(os_args(&["env", "plan"])).is_err());
        assert!(parse_action(os_args(&["env", "plan", "--toml"])).is_err());
        assert!(parse_action(os_args(&["env", "plan", "--toml", "a.toml", "--env"])).is_err());
        assert!(parse_action(os_args(&["env", "plan", "--toml", "a.toml", "--script"])).is_err());
        assert!(parse_action(os_args(&["env", "plan", "--toml", "a.toml", "--extra"])).is_err());
    }

    #[test]
    fn cdn_fetch_defaults_full_flags_and_csv_trimming() {
        assert_eq!(
            parse_action(os_args(&[
                "cdn",
                "fetch",
                "--index",
                "https://cdn.example/index.json",
            ]))
            .unwrap(),
            Action::CdnFetch {
                index: String::from("https://cdn.example/index.json"),
                cache_dir: None,
                bundles: Vec::new(),
                variant: String::from("scalar"),
                allow_scientific_v128: false,
                offline: false,
                allow_http: false,
            }
        );
        assert_eq!(
            parse_action(os_args(&[
                "cdn",
                "fetch",
                "--index",
                "/local/index.json",
                "--cache-dir",
                "/tmp/cache",
                "--bundles",
                " numpy , , scipy ",
                "--bundles",
                "blas_lapack",
                "--variant",
                "simd128",
                "--allow-scientific-v128",
                "--offline",
                "--allow-http",
            ]))
            .unwrap(),
            Action::CdnFetch {
                index: String::from("/local/index.json"),
                cache_dir: Some(PathBuf::from("/tmp/cache")),
                bundles: vec![
                    String::from("numpy"),
                    String::from("scipy"),
                    String::from("blas_lapack"),
                ],
                variant: String::from("simd128"),
                allow_scientific_v128: true,
                offline: true,
                allow_http: true,
            }
        );
    }

    #[test]
    fn cdn_fetch_rejects_bad_subcommands_missing_index_and_bad_flags() {
        assert!(parse_action(os_args(&["cdn"])).is_err());
        assert!(parse_action(os_args(&["cdn", "publish"])).is_err());
        assert!(parse_action(os_args(&["cdn", "fetch"])).is_err());
        assert!(parse_action(os_args(&["cdn", "fetch", "--index"])).is_err());
        assert!(parse_action(os_args(&["cdn", "fetch", "--index", "i", "--cache-dir"])).is_err());
        assert!(parse_action(os_args(&["cdn", "fetch", "--index", "i", "--bundles"])).is_err());
        assert!(parse_action(os_args(&["cdn", "fetch", "--index", "i", "--variant"])).is_err());
        assert!(parse_action(os_args(&["cdn", "fetch", "--index", "i", "--bogus"])).is_err());
    }

    #[test]
    fn run_and_pfs_snapshot_unapply_cli_parsing_and_validation() {
        assert_eq!(
            parse_action(os_args(&[
                "run",
                "-c",
                "print(1)",
                "--dynamic",
                "--memory",
                "256",
                "--timeout",
                "5000",
                "--fuel",
                "1000000",
                "--durability",
                "strict",
                "--env-toml",
                "/tmp/parru.toml",
                "--workspace",
                "/tmp/ws",
            ]))
            .unwrap(),
            Action::Run {
                script: None,
                code: Some("print(1)".to_owned()),
                dynamic: Some(true),
                memory_mib: Some(256),
                timeout_ms: Some(5000),
                fuel: Some(1_000_000),
                durability: Some("strict".to_owned()),
                env_toml: Some(PathBuf::from("/tmp/parru.toml")),
                workspace: Some(PathBuf::from("/tmp/ws")),
                guest_wasm: None,
                stdlib_zip: None,
                daemon_mode: None,
                session: None,
                runtime_dir: None,
            }
        );

        assert_eq!(
            parse_action(os_args(&[
                "run",
                "script.py",
                "--sealed",
                "--durability",
                "ephemeral"
            ]))
            .unwrap(),
            Action::Run {
                script: Some(PathBuf::from("script.py")),
                code: None,
                dynamic: Some(false),
                memory_mib: None,
                timeout_ms: None,
                fuel: None,
                durability: Some("ephemeral".to_owned()),
                env_toml: None,
                workspace: None,
                guest_wasm: None,
                stdlib_zip: None,
                daemon_mode: None,
                session: None,
                runtime_dir: None,
            }
        );

        // Gate 2C daemon CLI parsing: status, ps, kill, mcp, and run daemon flags.
        assert_eq!(
            parse_action(os_args(&["status", "--runtime-dir", "/tmp/rt", "--json"])).unwrap(),
            Action::Status {
                json: true,
                runtime_dir: Some(PathBuf::from("/tmp/rt")),
            }
        );
        assert_eq!(
            parse_action(os_args(&["ps", "--json"])).unwrap(),
            Action::Ps {
                json: true,
                runtime_dir: None,
            }
        );
        assert_eq!(
            parse_action(os_args(&[
                "kill",
                "--daemon",
                "--force",
                "--timeout-ms",
                "2500",
                "--json"
            ]))
            .unwrap(),
            Action::Kill {
                target: KillTarget::Daemon,
                force: true,
                timeout_ms: Some(2500),
                json: true,
                runtime_dir: None,
            }
        );
        assert_eq!(
            parse_action(os_args(&["kill", "all"])).unwrap(),
            Action::Kill {
                target: KillTarget::All,
                force: false,
                timeout_ms: None,
                json: false,
                runtime_dir: None,
            }
        );
        assert_eq!(
            parse_action(os_args(&["mcp", "--no-daemon"])).unwrap(),
            Action::Mcp {
                daemon_mode: Some(false),
                runtime_dir: None,
            }
        );
        assert!(parse_action(os_args(&["kill", "sid-1", "--force"])).is_err());
        assert!(parse_action(os_args(&["mcp", "--daemon", "--no-daemon"])).is_err());
        assert!(
            parse_action(os_args(&[
                "run",
                "--no-daemon",
                "--session",
                "s1",
                "-c",
                "1"
            ]))
            .is_err()
        );
        assert!(
            parse_action(os_args(&[
                "run",
                "--no-daemon",
                "--runtime-dir",
                "/tmp/d",
                "-c",
                "1"
            ]))
            .is_err()
        );

        // Validation errors on `run`.
        assert!(parse_action(os_args(&["run"])).is_err());
        assert!(parse_action(os_args(&["run", "a.py", "-c", "1"])).is_err());
        assert!(parse_action(os_args(&["run", "-c", "1", "--dynamic", "--sealed"])).is_err());
        assert!(parse_action(os_args(&["run", "-c", "1", "--memory", "0"])).is_err());
        assert!(parse_action(os_args(&["run", "-c", "1", "--fuel", "0"])).is_err());
        assert!(parse_action(os_args(&["run", "-c", "1", "--durability", "bogus"])).is_err());

        // `parru pfs restore-snapshot` & `unapply-change` parsing (flags before & after subcommand).
        assert_eq!(
            parse_action(os_args(&[
                "pfs",
                "--db",
                "/tmp/pfs",
                "restore-snapshot",
                "01960000-0000-7000-8000-000000000001",
                "--channel",
                "dev",
                "--include-inputs",
            ]))
            .unwrap(),
            Action::PfsRestoreSnapshot {
                db: Some(PathBuf::from("/tmp/pfs")),
                channel: "dev".to_owned(),
                snapshot_uuid: "01960000-0000-7000-8000-000000000001".to_owned(),
                include_inputs: true,
            }
        );
        assert_eq!(
            parse_action(os_args(&[
                "pfs",
                "unapply-change",
                "abcd1234",
                "--db",
                "/tmp/pfs",
                "--channel",
                "main",
            ]))
            .unwrap(),
            Action::PfsUnapplyChange {
                db: Some(PathBuf::from("/tmp/pfs")),
                channel: "main".to_owned(),
                change_id: "abcd1234".to_owned(),
            }
        );
        assert!(parse_action(os_args(&["pfs", "restore-snapshot"])).is_err());
        assert!(parse_action(os_args(&["pfs", "unapply-change"])).is_err());
    }

    #[test]
    fn live_cli_pfs_restore_snapshot_and_unapply_change_roundtrip() {
        use parru_os::CancellationToken;
        use parru_os::patchfs::{ChangeMetadata, decode_byte_path};

        let tmp = tempfile::tempdir().expect("tempdir");
        let db_path = tmp.path().join("pfs");
        let cancel = CancellationToken::default();
        let in_bp = decode_byte_path(b"inputs/seed.csv").unwrap();
        let work_bp = decode_byte_path(b"work/out.txt").unwrap();

        let (snap_uuid, c_work_v2_hex) = {
            let (mut pfs, ch) = PatchFsEngine::<DuckDbPatchGraph>::open_duckdb_with_channel(
                PatchFsConfig::new(&db_path),
                "main",
            )
            .unwrap();
            pfs.upsert_path(ch.id, &in_bp, b"in-v1", ChangeMetadata::default(), &cancel)
                .unwrap();
            pfs.upsert_path(
                ch.id,
                &work_bp,
                b"work-v1",
                ChangeMetadata::default(),
                &cancel,
            )
            .unwrap();
            let snap = pfs.create_snapshot(ch.id, Some("s0".to_owned())).unwrap();
            pfs.upsert_path(ch.id, &in_bp, b"in-v2", ChangeMetadata::default(), &cancel)
                .unwrap();
            let c2 = pfs
                .upsert_path(
                    ch.id,
                    &work_bp,
                    b"work-v2",
                    ChangeMetadata::default(),
                    &cancel,
                )
                .unwrap();
            (snap.snapshot_uuid.to_string(), c2.id.to_hex())
        };

        // 1. `parru pfs unapply-change` reverts work-v2 -> work-v1 while keeping in-v2!
        let unapply_res = execute_pfs_unapply_change(Some(&db_path), "main", &c_work_v2_hex);
        assert_eq!(unapply_res.exit_code, 0, "stderr={}", unapply_res.stderr);
        let unapply_json: serde_json::Value = serde_json::from_str(&unapply_res.stdout).unwrap();
        assert_eq!(unapply_json["change_id"], c_work_v2_hex);

        // Mutate work again to work-v3, then test `restore-snapshot` without and with `--include-inputs`!
        {
            let (mut pfs, ch) = PatchFsEngine::<DuckDbPatchGraph>::open_duckdb_with_channel(
                PatchFsConfig::new(&db_path),
                "main",
            )
            .unwrap();
            assert_eq!(
                pfs.read_bytes(ch.id, &work_bp, &cancel).unwrap(),
                b"work-v1"
            );
            pfs.upsert_path(
                ch.id,
                &work_bp,
                b"work-v3",
                ChangeMetadata::default(),
                &cancel,
            )
            .unwrap();
        }

        let rest_no_in = execute_pfs_restore_snapshot(Some(&db_path), "main", &snap_uuid, false);
        assert_eq!(rest_no_in.exit_code, 0, "stderr={}", rest_no_in.stderr);
        let rest_no_in_json: serde_json::Value = serde_json::from_str(&rest_no_in.stdout).unwrap();
        assert_eq!(rest_no_in_json["include_inputs"], false);
        {
            let (pfs, ch) = PatchFsEngine::<DuckDbPatchGraph>::open_duckdb_with_channel(
                PatchFsConfig::new(&db_path),
                "main",
            )
            .unwrap();
            assert_eq!(
                pfs.read_bytes(ch.id, &work_bp, &cancel).unwrap(),
                b"work-v1"
            );
            assert_eq!(pfs.read_bytes(ch.id, &in_bp, &cancel).unwrap(), b"in-v2");
        }

        let rest_in = execute_pfs_restore_snapshot(Some(&db_path), "main", &snap_uuid, true);
        assert_eq!(rest_in.exit_code, 0, "stderr={}", rest_in.stderr);
        let rest_in_json: serde_json::Value = serde_json::from_str(&rest_in.stdout).unwrap();
        assert_eq!(rest_in_json["include_inputs"], true);
        {
            let (pfs, ch) = PatchFsEngine::<DuckDbPatchGraph>::open_duckdb_with_channel(
                PatchFsConfig::new(&db_path),
                "main",
            )
            .unwrap();
            assert_eq!(pfs.read_bytes(ch.id, &in_bp, &cancel).unwrap(), b"in-v1");
        }
    }

    #[test]
    fn live_cli_parru_run_code_script_memory_timeout_fuel_and_workspace() {
        let Ok(_artifacts) = discover_guest_artifacts(None, None, None) else {
            if std::env::var("PARRU_REQUIRE_LIVE_WASM").as_deref() == Ok("1") {
                panic!("PARRU_REQUIRE_LIVE_WASM=1 but Wasm64 CPython guest artifacts missing");
            }
            return;
        };
        let tmp = tempfile::tempdir().expect("tempdir");

        // 1. `parru run -c` success & non-zero exit on exception!
        let ok = execute_run_action(
            None,
            Some("print('HELLO_RUN', 6 * 7)"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        assert_eq!(ok.exit_code, 0, "stderr={}", ok.stderr);
        assert!(ok.stdout.contains("HELLO_RUN 42"), "stdout={}", ok.stdout);

        let fail = execute_run_action(
            None,
            Some("raise ValueError('cli-boom')"),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        assert_ne!(fail.exit_code, 0);
        assert!(
            fail.stderr.contains("ValueError") && fail.stderr.contains("cli-boom"),
            "stderr={}",
            fail.stderr
        );

        // 2. `parru run script.py`
        let script_path = tmp.path().join("hello.py");
        std::fs::write(&script_path, "x = sum(range(10))\nprint('SCRIPT_SUM', x)\n").unwrap();
        let sc = execute_run_action(
            Some(&script_path),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        assert_eq!(sc.exit_code, 0, "stderr={}", sc.stderr);
        assert!(sc.stdout.contains("SCRIPT_SUM 45"), "stdout={}", sc.stdout);

        // 3. `--memory` tight limit raises MemoryError and exits non-zero!
        let oom = execute_run_action(
            None,
            Some("b = bytearray(128 * 1024 * 1024); print(len(b))"),
            None,
            Some(96),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        assert_ne!(oom.exit_code, 0);
        assert!(oom.stderr.contains("MemoryError"), "stderr={}", oom.stderr);

        // 4. `--timeout` stops infinite loop with TimeoutError and exits non-zero!
        let timed_out = execute_run_action(
            None,
            Some("while True:\n    pass\n"),
            None,
            None,
            Some(150),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        assert_ne!(timed_out.exit_code, 0);
        assert!(
            timed_out.stderr.contains("TimeoutError"),
            "stderr={}",
            timed_out.stderr
        );

        // 5. `--fuel` tight budget triggers FuelExhausted and exits non-zero!
        let fuel_out = execute_run_action(
            None,
            Some("s = 0\nfor i in range(500000):\n    s += i\nprint(s)\n"),
            None,
            None,
            None,
            Some(100_000),
            None,
            None,
            None,
            None,
            None,
        );
        assert_ne!(fuel_out.exit_code, 0);
        assert!(
            fuel_out.stderr.contains("FuelExhausted"),
            "stderr={}",
            fuel_out.stderr
        );

        // 6. `--workspace` + `--durability strict` persists /work/persisted.txt across two CLI runs!
        let ws_dir = tmp.path().join("strict-ws");
        let w1 = execute_run_action(
            None,
            Some("open('/work/persisted.txt', 'w').write('SAVED_STRICT')"),
            None,
            None,
            None,
            None,
            Some("strict"),
            None,
            Some(&ws_dir),
            None,
            None,
        );
        assert_eq!(w1.exit_code, 0, "stderr={}", w1.stderr);
        let w2 = execute_run_action(
            None,
            Some("print(open('/work/persisted.txt').read())"),
            None,
            None,
            None,
            None,
            Some("strict"),
            None,
            Some(&ws_dir),
            None,
            None,
        );
        assert_eq!(w2.exit_code, 0, "stderr={}", w2.stderr);
        assert!(w2.stdout.contains("SAVED_STRICT"), "stdout={}", w2.stdout);
    }
}
