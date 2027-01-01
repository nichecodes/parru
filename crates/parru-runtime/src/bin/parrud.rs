//! `parrud` — zero-UDS dual-stack loopback PQC QUIC (`h3` + isolated `moqt`),
//! lock-free actor, and dedicated async DuckDB audit writer daemon
//! (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]
#![recursion_limit = "256"]

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use parru_runtime::parrud::{
    DaemonExit, KeyProviderMode, ParrudConfig, pqc_tls::PqcSigAlg, run_server_with_status,
};

const HELP: &str = concat!(
    "parrud ",
    env!("CARGO_PKG_VERSION"),
    " — PQC QUIC (h3 + moqt) warm-pool daemon\n\n\
Usage: parrud [OPTIONS]\n\n\
  --runtime-dir <path>\n\
  --max-sessions <n>\n\
  --key-provider <file-lease|in-memory>\n\
  --ml-dsa-level <65|87>\n\
  --bind-v6\n\
  --audit-db <path|:memory:>\n\
  --idle-timeout-secs <n>       0 disables automatic idle exit (default: 600)\n\
  --cpython-wasm <path>\n\
  --cpython-dyn-wasm <path>\n\
  --dylink-manifest <path>\n\
  --env-toml <path>\n\
  --cdn-index <spec>\n\
  --cdn-cache-dir <path>\n\
  --supply-bundles <csv>\n\
  --cdn-offline\n\
  --cdn-allow-http\n\
  --scientific-wasm <path>\n\
  --scientific-simd128-wasm <path>\n\
  --scientific-site-zip <path>\n\
  --allow-scientific-v128\n\
  --stdlib-zip <path>\n\
  --composed-wasm <path>\n\
  --help, -h"
);

fn value(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<OsString, String> {
    let val = args
        .next()
        .ok_or_else(|| format!("missing value for {flag}"))?;
    if val.is_empty() || val.as_encoded_bytes().starts_with(b"--") {
        return Err(format!("missing value for {flag}"));
    }
    Ok(val)
}

fn text(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<String, String> {
    value(args, flag)?
        .into_string()
        .map_err(|_| format!("{flag} requires UTF-8"))
}

fn parse_args(
    arguments: impl IntoIterator<Item = OsString>,
) -> Result<Option<ParrudConfig>, String> {
    let mut cfg = ParrudConfig::default();
    let mut args = arguments.into_iter();
    let mut help = false;

    while let Some(arg) = args.next() {
        let flag = arg.to_str().ok_or("argument name must be UTF-8")?;
        match flag {
            "--socket" | "--token-file" => {
                return Err(format!(
                    "{flag} was removed in Gate 2C (zero UDS); use --runtime-dir"
                ));
            }
            "--runtime-dir" => cfg.runtime_dir = Some(value(&mut args, flag)?.into()),
            "--max-sessions" => {
                let n = text(&mut args, flag)?
                    .parse::<usize>()
                    .map_err(|e| format!("invalid {flag}: {e}"))?;
                if !(1..=tokio::sync::Semaphore::MAX_PERMITS).contains(&n) {
                    return Err(format!("{flag} must be >= 1"));
                }
                cfg.max_sessions = n;
            }
            "--key-provider" => {
                cfg.key_provider = match text(&mut args, flag)?.as_str() {
                    "file-lease" => KeyProviderMode::FileLease,
                    "in-memory" => KeyProviderMode::InMemory,
                    other => {
                        return Err(format!(
                            "invalid --key-provider {other:?} (expected file-lease or in-memory)"
                        ));
                    }
                };
            }
            "--ml-dsa-level" => {
                cfg.sig_alg = match text(&mut args, flag)?.as_str() {
                    "65" => PqcSigAlg::MlDsa65,
                    "87" => PqcSigAlg::MlDsa87,
                    "44" => return Err("ML-DSA-44 is forbidden; use 65 or 87".to_owned()),
                    other => {
                        return Err(format!(
                            "invalid --ml-dsa-level {other:?} (expected 65 or 87)"
                        ));
                    }
                };
            }
            "--bind-v6" => cfg.bind_v6 = true,
            "--audit-db" => cfg.audit_db = Some(PathBuf::from(value(&mut args, flag)?)),
            "--idle-timeout-secs" => {
                let secs = text(&mut args, flag)?
                    .parse::<u64>()
                    .map_err(|e| format!("invalid {flag}: {e}"))?;
                let dur = Duration::from_secs(secs);
                if secs > 0 && std::time::Instant::now().checked_add(dur).is_none() {
                    return Err(format!("{flag} exceeds representable timer range"));
                }
                // 0 disables idle exit (no `.max(1)` clamp!).
                cfg.idle_timeout = dur;
            }
            "--cpython-wasm" => cfg.cpython_wasm = Some(value(&mut args, flag)?.into()),
            "--cpython-dyn-wasm" => cfg.cpython_dyn_wasm = Some(value(&mut args, flag)?.into()),
            "--dylink-manifest" => cfg.dylink_manifest = Some(value(&mut args, flag)?.into()),
            "--env-toml" => cfg.env_toml = Some(value(&mut args, flag)?.into()),
            "--cdn-index" => cfg.cdn_index = Some(text(&mut args, flag)?),
            "--cdn-cache-dir" => cfg.cdn_cache_dir = Some(value(&mut args, flag)?.into()),
            "--supply-bundles" => {
                cfg.supply_bundles = Some(
                    text(&mut args, flag)?
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect(),
                );
            }
            "--cdn-offline" => cfg.cdn_offline = true,
            "--cdn-allow-http" => cfg.cdn_allow_http = true,
            "--scientific-wasm" => cfg.scientific_wasm = Some(value(&mut args, flag)?.into()),
            "--scientific-simd128-wasm" => {
                cfg.scientific_simd128_wasm = Some(value(&mut args, flag)?.into());
            }
            "--scientific-site-zip" => {
                cfg.scientific_site_zip = Some(value(&mut args, flag)?.into());
            }
            "--allow-scientific-v128" => cfg.allow_scientific_v128 = true,
            "--stdlib-zip" => cfg.stdlib_zip = Some(value(&mut args, flag)?.into()),
            "--composed-wasm" => cfg.composed_wasm = Some(value(&mut args, flag)?.into()),
            "--help" | "-h" => help = true,
            other => return Err(format!("unknown argument {other:?}")),
        }
    }

    Ok((!help).then_some(cfg))
}

fn main() -> ExitCode {
    // Line 1: embedded `file-lease` RAM-disk helper mode (macOS zero-disk keys).
    if let Some(code) = file_lease::maybe_run_helper() {
        return ExitCode::from(u8::try_from(code).unwrap_or(1));
    }

    // Safe child-side session detachment BEFORE initializing Tokio multi-thread workers.
    if std::env::var_os("PARRU_DAEMON_DETACH").as_deref() == Some(OsStr::new("1")) {
        #[cfg(unix)]
        if let Err(e) = rustix::process::setsid() {
            eprintln!("parrud: setsid failed: {e}");
            return ExitCode::FAILURE;
        }
    }

    let config = match parse_args(std::env::args_os().skip(1)) {
        Ok(Some(c)) => c,
        Ok(None) => {
            println!("{HELP}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("parrud: error: {e}");
            return ExitCode::from(DaemonExit::Usage as u8);
        }
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("parrud: tokio init error: {e}");
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(run_server_with_status(config)) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("parrud: {msg}");
            ExitCode::from(code as u8)
        }
    }
}
