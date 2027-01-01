//! Parru host CLI binary (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use std::io::{Read as _, Write as _};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use parru_os::patchfs::{
    ChangeMetadata, ChannelId, DuckDbPatchGraph, PatchFsConfig, PatchFsEngine,
};
use parru_os::{AccessMode, CancellationToken};
use parru_runtime::cli::{Action, HELP, VERSION, parse_action};
use parru_runtime::patchfs_cli::{
    MAX_CLI_STDIN_BYTES, UUTILS_AUDIT, execute_patchfs_cli, resolve_patchfs_path,
};

fn emit(stdout: &[u8], stderr: &[u8], status: u8) -> ExitCode {
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    if let Err(e) = out.write_all(stdout).and_then(|()| out.flush()) {
        let _ = writeln!(err, "parru: write stdout failed: {e}");
        return ExitCode::FAILURE;
    }
    if err.write_all(stderr).and_then(|()| err.flush()).is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::from(status)
}

fn run_pfs_audit(json: bool) -> ExitCode {
    if json {
        let out = serde_json::to_string_pretty(UUTILS_AUDIT).unwrap_or_else(|_| "[]".to_owned());
        println!("{out}");
    } else {
        for entry in UUTILS_AUDIT {
            println!(
                "[{}] {}\n  reason: {}\n  parru: {}",
                entry.decision, entry.upstream, entry.reason, entry.parru_replacement
            );
        }
    }
    ExitCode::SUCCESS
}

fn run_pfs(
    db: Option<std::path::PathBuf>,
    channel_name: String,
    cwd: String,
    argv: Vec<String>,
) -> ExitCode {
    let _tmp = if db.is_none() {
        tempfile::TempDir::new().ok()
    } else {
        None
    };
    let (pfs_res, is_temp) = match (&db, &_tmp) {
        (Some(path), _) => (
            PatchFsEngine::<DuckDbPatchGraph>::open_duckdb(PatchFsConfig::new(path)),
            false,
        ),
        (None, Some(dir)) => (
            PatchFsEngine::<DuckDbPatchGraph>::open_duckdb_in_memory(PatchFsConfig::new(
                dir.path(),
            )),
            true,
        ),
        (None, None) => {
            eprintln!("parru pfs: failed to create temporary directory");
            return ExitCode::FAILURE;
        }
    };
    let mut pfs = match pfs_res {
        Ok(e) => e,
        Err(err) => {
            eprintln!("parru pfs: failed to open PatchFS: {err}");
            return ExitCode::FAILURE;
        }
    };
    let ch_id = match pfs.list_channels() {
        Ok(chs) => {
            if let Some(found) = chs.iter().find(|c| c.name == channel_name) {
                found.id
            } else if is_temp || chs.is_empty() {
                match pfs.create_channel(&channel_name, AccessMode::ReadWrite) {
                    Ok(c) => c.id,
                    Err(e) => {
                        eprintln!("parru pfs: failed to create channel {channel_name}: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                eprintln!("parru pfs: unknown channel {channel_name}");
                return ExitCode::from(2);
            }
        }
        Err(e) => {
            eprintln!("parru pfs: list_channels failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut stdin_bytes = Vec::new();
    if !std::io::IsTerminal::is_terminal(&std::io::stdin())
        && let Err(e) = std::io::stdin()
            .lock()
            .take(MAX_CLI_STDIN_BYTES as u64 + 1)
            .read_to_end(&mut stdin_bytes)
    {
        eprintln!("parru pfs: read stdin failed: {e}");
        return ExitCode::FAILURE;
    }
    let shared = Arc::new(Mutex::new(pfs));
    let out = execute_patchfs_cli(&shared, ch_id, &argv, &cwd, &stdin_bytes);
    emit(
        &out.stdout,
        &out.stderr,
        u8::try_from(out.exit_code).unwrap_or(1),
    )
}

fn run_pfs_bench(files: usize) -> ExitCode {
    let Ok(dir) = tempfile::TempDir::new() else {
        eprintln!("parru pfs-bench: tempdir failed");
        return ExitCode::FAILURE;
    };
    let Ok(mut pfs) =
        PatchFsEngine::<DuckDbPatchGraph>::open_duckdb_in_memory(PatchFsConfig::new(dir.path()))
    else {
        eprintln!("parru pfs-bench: open_duckdb_in_memory failed");
        return ExitCode::FAILURE;
    };
    let Ok(main_ch) = pfs.create_channel("main", AccessMode::ReadWrite) else {
        eprintln!("parru pfs-bench: create_channel failed");
        return ExitCode::FAILURE;
    };
    let cancel = CancellationToken::default();
    let meta = |msg: &str| ChangeMetadata {
        author: String::from("bench"),
        run_id: String::from("pfs-bench"),
        commit_message: Some(msg.to_owned()),
        metadata_json: None,
        timestamp_unix_ns: 0,
    };
    let t_seed = Instant::now();
    let Ok(src_dir) = resolve_patchfs_path("/", "/src") else {
        return ExitCode::FAILURE;
    };
    if let Err(e) = pfs.create_directory(main_ch.id, &src_dir, meta("seed-dir"), &cancel) {
        eprintln!("parru pfs-bench: {e}");
        return ExitCode::FAILURE;
    }
    for i in 0..files {
        let Ok(bp) = resolve_patchfs_path("/", &format!("/src/mod_{i:04}.py")) else {
            return ExitCode::FAILURE;
        };
        let marker = if i % 25 == 0 {
            "TARGET_TOKEN"
        } else {
            "normal_line"
        };
        let body = format!(
            "def fn_{i}(x):\n    return x + {i}  # {marker}\n# trailing metadata for module {i}\n"
        );
        if let Err(e) = pfs.upsert_path(main_ch.id, &bp, body.as_bytes(), meta("seed"), &cancel) {
            eprintln!("parru pfs-bench: seed failed at {i}: {e}");
            return ExitCode::FAILURE;
        }
    }
    let seed_ms = t_seed.elapsed().as_secs_f64() * 1000.0;

    let t_fork = Instant::now();
    let Ok(feat_ch) = pfs.fork_channel(main_ch.id, "feat", AccessMode::ReadWrite) else {
        eprintln!("parru pfs-bench: fork failed");
        return ExitCode::FAILURE;
    };
    let fork_ms = t_fork.elapsed().as_secs_f64() * 1000.0;

    for i in 0..5.min(files) {
        let Ok(bp) = resolve_patchfs_path("/", &format!("/src/mod_{i:04}.py")) else {
            return ExitCode::FAILURE;
        };
        let body =
            format!("def fn_{i}(x):\n    return (x * 2) + {i}  # PATCHED\n# updated module {i}\n");
        if let Err(e) = pfs.upsert_path(feat_ch.id, &bp, body.as_bytes(), meta("patch"), &cancel) {
            eprintln!("parru pfs-bench: {e}");
            return ExitCode::FAILURE;
        }
    }

    let shared = Arc::new(Mutex::new(pfs));
    let bench_cmd = |ch: ChannelId, argv: &[&str]| -> (f64, i32, usize) {
        let owned: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
        let t = Instant::now();
        let out = execute_patchfs_cli(&shared, ch, &owned, "/", &[]);
        (
            t.elapsed().as_secs_f64() * 1000.0,
            out.exit_code,
            out.stdout.len(),
        )
    };

    let (find_ms, find_rc, find_bytes) =
        bench_cmd(main_ch.id, &["find", "/src", "-type", "f", "-name", "*.py"]);
    let (grep_ms, grep_rc, grep_bytes) =
        bench_cmd(main_ch.id, &["grep", "-rl", "TARGET_TOKEN", "/src"]);
    let (pdiff_ms, pdiff_rc, pdiff_bytes) = bench_cmd(main_ch.id, &["patchfs", "diff", "feat"]);
    let (udiff_ms, udiff_rc, udiff_bytes) =
        bench_cmd(main_ch.id, &["diff", "-u", "--channel", "feat"]);
    let (wc_ms, wc_rc, wc_bytes) = bench_cmd(main_ch.id, &["wc", "-l", "/src/mod_0000.py"]);

    let seed_batch_ms = {
        let Ok(bdir) = tempfile::TempDir::new() else {
            eprintln!("parru pfs-bench: batch tempdir failed");
            return ExitCode::FAILURE;
        };
        let Ok(mut bpfs) = PatchFsEngine::<DuckDbPatchGraph>::open_duckdb_in_memory(
            PatchFsConfig::new(bdir.path()),
        ) else {
            eprintln!("parru pfs-bench: batch open_duckdb_in_memory failed");
            return ExitCode::FAILURE;
        };
        let Ok(bch) = bpfs.create_channel("main", AccessMode::ReadWrite) else {
            eprintln!("parru pfs-bench: batch create_channel failed");
            return ExitCode::FAILURE;
        };
        let owned: Vec<_> = (0..files)
            .filter_map(|i| {
                let bp = resolve_patchfs_path("/", &format!("/src/mod_{i:04}.py")).ok()?;
                let marker = if i % 25 == 0 {
                    "TARGET_TOKEN"
                } else {
                    "normal_line"
                };
                let body = format!(
                    "def fn_{i}(x):\n    return x + {i}  # {marker}\n# trailing metadata for module {i}\n"
                );
                Some((bp, body))
            })
            .collect();
        let refs: Vec<_> = owned
            .iter()
            .map(|(p, b)| (p.clone(), b.as_bytes()))
            .collect();
        let t_batch = Instant::now();
        if let Err(e) = bpfs.ensure_directories_batch(bch.id, &[src_dir], meta("seed-dir"), &cancel)
        {
            eprintln!("parru pfs-bench: {e}");
            return ExitCode::FAILURE;
        }
        if let Err(e) = bpfs.upsert_paths_batch(bch.id, &refs, meta("seed-batch"), &cancel) {
            eprintln!("parru pfs-bench: batch seed failed: {e}");
            return ExitCode::FAILURE;
        }
        t_batch.elapsed().as_secs_f64() * 1000.0
    };

    let report = serde_json::json!({
        "files": files,
        "seed_ms": (seed_ms * 1000.0).round() / 1000.0,
        "seed_batch_ms": (seed_batch_ms * 1000.0).round() / 1000.0,
        "fork_cow_ms": (fork_ms * 1000.0).round() / 1000.0,
        "find_py": { "ms": (find_ms * 1000.0).round() / 1000.0, "rc": find_rc, "stdout_bytes": find_bytes },
        "grep_rl": { "ms": (grep_ms * 1000.0).round() / 1000.0, "rc": grep_rc, "stdout_bytes": grep_bytes },
        "patchfs_diff": { "ms": (pdiff_ms * 1000.0).round() / 1000.0, "rc": pdiff_rc, "stdout_bytes": pdiff_bytes },
        "diff_u_channel": { "ms": (udiff_ms * 1000.0).round() / 1000.0, "rc": udiff_rc, "stdout_bytes": udiff_bytes },
        "wc_l": { "ms": (wc_ms * 1000.0).round() / 1000.0, "rc": wc_rc, "stdout_bytes": wc_bytes },
    });
    println!(
        "{}",
        serde_json::to_string_pretty(&report).unwrap_or_default()
    );
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let parsed = match parse_action(std::env::args_os().skip(1)) {
        Ok(action) => action,
        Err(msg) => {
            eprintln!("parru: {msg}");
            return ExitCode::from(parru_runtime::parrud::DaemonExit::Usage as u8);
        }
    };
    let mode = match parru_runtime::cli::action_mode(&parsed) {
        Ok(m) => m,
        Err(err) => return parru_runtime::cli::daemon_exit_code(Err(err), false),
    };
    let cli_backend = PqcDaemonCliBackend;
    let daemon_backend: Option<&dyn parru_runtime::cli::DaemonCliBackend> = Some(&cli_backend);

    match parsed {
        Action::Help => {
            println!("{HELP}");
            ExitCode::SUCCESS
        }
        Action::Info => {
            println!("parru {VERSION}");
            println!("abi: wasm64-wasi-0.3.3-non-posix");
            println!("wasmgc: forbidden");
            println!("relaxed_simd: forbidden");
            println!("default_v128: forbidden (dual-gate opt-in only)");
            println!("patchfs_cli: enabled (selective uutils/diffutils pure-slice only)");
            ExitCode::SUCCESS
        }
        ref action @ (Action::Status { json, .. }
        | Action::Ps { json, .. }
        | Action::Kill { json, .. }) => parru_runtime::cli::daemon_exit_code(
            parru_runtime::cli::dispatch_daemon_cli(action, mode, daemon_backend),
            json,
        ),
        ref action @ Action::Mcp { .. } => parru_runtime::cli::daemon_exit_code(
            parru_runtime::cli::dispatch_daemon_cli(action, mode, daemon_backend),
            false,
        ),
        ref action @ Action::Run { .. }
            if matches!(mode, parru_runtime::parrud::DaemonMode::Daemon) =>
        {
            parru_runtime::cli::daemon_exit_code(
                parru_runtime::cli::dispatch_daemon_cli(action, mode, daemon_backend),
                false,
            )
        }
        Action::Run {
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
            daemon_mode: _,
            session: _,
            runtime_dir: _,
        } => {
            let res = parru_runtime::cli::execute_run_action(
                script.as_deref(),
                code.as_deref(),
                dynamic,
                memory_mib,
                timeout_ms,
                fuel,
                durability.as_deref(),
                env_toml.as_deref(),
                workspace.as_deref(),
                guest_wasm.as_deref(),
                stdlib_zip.as_deref(),
            );
            emit(res.stdout.as_bytes(), res.stderr.as_bytes(), res.exit_code)
        }
        Action::PfsAudit { json } => run_pfs_audit(json),
        Action::Pfs {
            db,
            channel,
            cwd,
            argv,
        } => run_pfs(db, channel, cwd, argv),
        Action::PfsRestoreSnapshot {
            db,
            channel,
            snapshot_uuid,
            include_inputs,
        } => {
            let res = parru_runtime::cli::execute_pfs_restore_snapshot(
                db.as_deref(),
                &channel,
                &snapshot_uuid,
                include_inputs,
            );
            emit(res.stdout.as_bytes(), res.stderr.as_bytes(), res.exit_code)
        }
        Action::PfsUnapplyChange {
            db,
            channel,
            change_id,
        } => {
            let res =
                parru_runtime::cli::execute_pfs_unapply_change(db.as_deref(), &channel, &change_id);
            emit(res.stdout.as_bytes(), res.stderr.as_bytes(), res.exit_code)
        }
        Action::PfsBench { files } => run_pfs_bench(files),
        Action::Venv {
            path,
            prompt,
            python,
            clear,
            allow_existing,
            system_site_packages,
            relocatable,
            seed,
            inspect,
        } => {
            let res = if inspect {
                parru_runtime::uv_env::inspect_uv_venv(&path)
            } else {
                parru_runtime::uv_env::configure_uv_venv(&parru_runtime::uv_env::UvVenvConfig {
                    path,
                    prompt,
                    python_executable: python,
                    system_site_packages,
                    relocatable,
                    seed,
                    clear,
                    allow_existing,
                    parru_env: None,
                    parru_supply_sha256: None,
                })
            };
            match res {
                Ok(summary) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&summary).unwrap_or_default()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("parru venv: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Action::EnvPlan {
            toml,
            env,
            script,
            json,
        } => {
            let cfg = match parru_runtime::uv_env::ParruEnvToml::load_from_path(&toml) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("parru env plan: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let policy = if cfg.runtime.allow_scientific_v128 {
                parru_runtime::EngineIsaPolicy::scientific_bundle_opt_in()
            } else {
                parru_runtime::EngineIsaPolicy::core_strict()
            };
            let out = if env.is_some() || script.is_some() {
                let script_src = match &script {
                    Some(sp) => match std::fs::read_to_string(sp) {
                        Ok(s) => Some(s),
                        Err(e) => {
                            eprintln!("parru env plan: read {}: {e}", sp.display());
                            return ExitCode::FAILURE;
                        }
                    },
                    None => None,
                };
                let supply = match parru_runtime::uv_env::plan_runtime_supply(&cfg, policy) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("parru env plan: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let lock_graph = match cfg.resolve_uv_lock_path() {
                    Some(lp) if lp.is_file() => {
                        match parru_runtime::uv_env::UvLockGraph::load_from_path(&lp) {
                            Ok(g) => Some(g),
                            Err(e) => {
                                eprintln!("parru env plan: {e}");
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    _ => None,
                };
                let mut dist_map: std::collections::BTreeMap<
                    String,
                    parru_runtime::uv_env::DistributionGraphNode,
                > = std::collections::BTreeMap::new();
                if let Some(ref g) = lock_graph {
                    for pkg in g.packages.values() {
                        dist_map.insert(
                            pkg.name.clone(),
                            parru_runtime::uv_env::DistributionGraphNode {
                                name: pkg.name.clone(),
                                version: pkg.version.clone(),
                                requires_dist: pkg.dependencies.clone(),
                            },
                        );
                    }
                }
                for n in &supply.package_names {
                    dist_map.entry(n.clone()).or_insert_with(|| {
                        parru_runtime::uv_env::DistributionGraphNode {
                            name: n.clone(),
                            version: String::new(),
                            requires_dist: Vec::new(),
                        }
                    });
                }
                let dists: Vec<parru_runtime::uv_env::DistributionGraphNode> =
                    dist_map.into_values().collect();
                let bundles: std::collections::BTreeSet<String> =
                    supply.bundles.iter().cloned().collect();
                parru_runtime::uv_env::plan_env_subset(
                    &cfg,
                    env.as_deref().unwrap_or("script"),
                    &dists,
                    &bundles,
                    &[],
                    &[],
                    &[],
                    script_src.as_deref(),
                    policy,
                )
                .and_then(|p| serde_json::to_string_pretty(&p).map_err(|e| e.to_string()))
            } else {
                parru_runtime::uv_env::plan_runtime_supply(&cfg, policy)
                    .and_then(|p| serde_json::to_string_pretty(&p).map_err(|e| e.to_string()))
            };
            match out {
                Ok(rendered) => {
                    let _ = json;
                    println!("{rendered}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("parru env plan: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Action::CdnFetch {
            index,
            cache_dir,
            bundles,
            variant,
            allow_scientific_v128,
            offline,
            allow_http,
        } => {
            let mirror = match parru_runtime::artifact_cdn::CdnMirror::from_index_spec(&index) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("parru cdn fetch: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let cache = cache_dir.unwrap_or_else(
                parru_runtime::artifact_cdn::ArtifactRegistryConfig::default_cache_dir,
            );
            let reg = parru_runtime::artifact_cdn::ArtifactRegistry::new(
                parru_runtime::artifact_cdn::ArtifactRegistryConfig {
                    mirrors: vec![mirror],
                    cache_dir: cache,
                    release_tag: None,
                    offline,
                    allow_http_plaintext: allow_http,
                    connect_timeout_ms: 10_000,
                    read_timeout_ms: 60_000,
                },
            );
            let core = match reg.fetch_core() {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("parru cdn fetch: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let policy = if allow_scientific_v128 {
                parru_runtime::EngineIsaPolicy::scientific_bundle_opt_in()
            } else {
                parru_runtime::EngineIsaPolicy::core_strict()
            };
            let requested: std::collections::BTreeSet<String> = bundles.into_iter().collect();
            let bundle_report =
                match reg.materialize_dylink_catalog(Some(&requested), &variant, policy) {
                    Ok((_, _, r)) => r,
                    Err(e) => {
                        eprintln!("parru cdn fetch: {e}");
                        return ExitCode::FAILURE;
                    }
                };
            let report = serde_json::json!({
                "core": core,
                "bundles": bundle_report,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
            ExitCode::SUCCESS
        }
    }
}

struct PqcDaemonCliBackend;

impl PqcDaemonCliBackend {
    fn map_lifecycle_err(
        err: parru_runtime::parrud::LifecycleError,
    ) -> parru_runtime::parrud::DaemonFailure {
        use parru_runtime::parrud::DaemonExit;
        let exit = match err.exit_code() {
            2 => DaemonExit::Usage,
            3 => DaemonExit::Unavailable,
            4 => DaemonExit::SessionNotFound,
            5 => DaemonExit::Denied,
            6 => DaemonExit::Timeout,
            7 => DaemonExit::Unsupported,
            _ => DaemonExit::Failure,
        };
        (exit, err.to_string())
    }

    fn map_client_err(
        err: parru_runtime::parrud::ClientFacadeError,
    ) -> parru_runtime::parrud::DaemonFailure {
        use parru_runtime::parrud::{ClientFacadeError, DaemonExit};
        match err {
            ClientFacadeError::Timeout(m) => (DaemonExit::Timeout, m),
            ClientFacadeError::Auth(m) => (DaemonExit::Denied, m),
            ClientFacadeError::Transport(m) => (DaemonExit::Unavailable, m),
            other => {
                let msg = other.to_string();
                let code = if msg.contains("session_not_found")
                    || msg.contains("not_found")
                    || msg.contains("404")
                {
                    DaemonExit::SessionNotFound
                } else {
                    DaemonExit::Failure
                };
                (code, msg)
            }
        }
    }

    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    fn build_auto_spawn_args() -> Vec<String> {
        let cfg = parru_runtime::cli::default_in_process_parrud_config();
        let mut args = Vec::new();
        let mut push_path = |flag: &str, path: Option<&std::path::Path>| {
            if let Some(p) = path
                && let Some(s) = p.to_str()
            {
                args.push(flag.to_owned());
                args.push(s.to_owned());
            }
        };
        push_path("--cpython-wasm", cfg.cpython_wasm.as_deref());
        push_path("--cpython-dyn-wasm", cfg.cpython_dyn_wasm.as_deref());
        push_path("--stdlib-zip", cfg.stdlib_zip.as_deref());
        push_path("--dylink-manifest", cfg.dylink_manifest.as_deref());
        push_path("--composed-wasm", cfg.composed_wasm.as_deref());
        args
    }

    #[cfg(target_os = "macos")]
    fn ensure_or_discover_macos(
        dir: Option<&std::path::Path>,
        timeout: std::time::Duration,
    ) -> Result<
        (
            std::path::PathBuf,
            parru_runtime::parrud::keys::DaemonDiscovery,
        ),
        parru_runtime::parrud::DaemonFailure,
    > {
        use parru_runtime::parrud::{
            DaemonRuntimeDir, KillRequest, PARRU_BUILD_ID, ParrudClientHandle,
            ensure_daemon_running_with_hooks, pqc_tls::AlpnProtocol, resolve_parrud_binary,
        };
        let rt_path = DaemonRuntimeDir::resolve_default(dir).map_err(Self::map_lifecycle_err)?;
        let parrud_exe = resolve_parrud_binary(None).map_err(Self::map_lifecycle_err)?;
        let extra_args = Self::build_auto_spawn_args();
        let disc_path = rt_path.join("daemon.json");
        let probe_path = disc_path.clone();
        let kill_path = disc_path.clone();
        let discovery = ensure_daemon_running_with_hooks(
            &rt_path,
            &parrud_exe,
            &extra_args,
            PARRU_BUILD_ID,
            std::time::Duration::from_secs(10),
            timeout,
            move |disc| {
                let client = ParrudClientHandle::connect_from_discovery(
                    &probe_path,
                    AlpnProtocol::H3,
                    std::time::Duration::from_secs(5),
                    Some(&disc.server_cert_sha256),
                )
                .ok()?;
                let pong = client.rpc("ping", serde_json::json!({})).ok()?;
                pong.get("build_id")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned)
            },
            move |disc| {
                let client = ParrudClientHandle::connect_from_discovery(
                    &kill_path,
                    AlpnProtocol::H3,
                    std::time::Duration::from_secs(5),
                    Some(&disc.server_cert_sha256),
                )
                .map_err(|e| e.to_string())?;
                client
                    .kill(KillRequest {
                        daemon: true,
                        ..Default::default()
                    })
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            },
        )
        .map_err(Self::map_lifecycle_err)?;
        Ok((disc_path, discovery))
    }

    fn connect_for_run(
        dir: Option<&std::path::Path>,
        timeout: std::time::Duration,
    ) -> Result<parru_runtime::parrud::ParrudClientHandle, parru_runtime::parrud::DaemonFailure>
    {
        #[cfg(target_os = "macos")]
        {
            use parru_runtime::parrud::{ParrudClientHandle, pqc_tls::AlpnProtocol};
            let (disc_path, disc) = Self::ensure_or_discover_macos(dir, timeout)?;
            ParrudClientHandle::connect_from_discovery(
                &disc_path,
                AlpnProtocol::H3,
                timeout,
                Some(&disc.server_cert_sha256),
            )
            .map_err(Self::map_client_err)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self::connect_existing(dir, timeout)
        }
    }

    fn connect_existing(
        dir: Option<&std::path::Path>,
        timeout: std::time::Duration,
    ) -> Result<parru_runtime::parrud::ParrudClientHandle, parru_runtime::parrud::DaemonFailure>
    {
        use parru_runtime::parrud::{
            DaemonExit, DaemonRuntimeDir, ParrudClientHandle, pqc_tls::AlpnProtocol,
        };
        let rt_path = DaemonRuntimeDir::resolve_default(dir).map_err(Self::map_lifecycle_err)?;
        let rt_dir =
            DaemonRuntimeDir::open_existing_secure(&rt_path).map_err(Self::map_lifecycle_err)?;
        let daemon_json = rt_dir.daemon_json_path();
        if !daemon_json.is_file() {
            return Err((
                DaemonExit::Unavailable,
                format!("parrud not running (missing {})", daemon_json.display()),
            ));
        }
        ParrudClientHandle::connect_from_discovery(&daemon_json, AlpnProtocol::H3, timeout, None)
            .map_err(Self::map_client_err)
    }
}

impl parru_runtime::cli::DaemonCliBackend for PqcDaemonCliBackend {
    fn status(
        &self,
        dir: Option<&std::path::Path>,
    ) -> Result<parru_runtime::parrud::DaemonStatusSnapshot, parru_runtime::parrud::DaemonFailure>
    {
        let client = Self::connect_existing(dir, std::time::Duration::from_secs(10))?;
        client.status().map_err(Self::map_client_err)
    }

    fn ps(
        &self,
        dir: Option<&std::path::Path>,
    ) -> Result<Vec<parru_runtime::parrud::SessionPsEntry>, parru_runtime::parrud::DaemonFailure>
    {
        let client = Self::connect_existing(dir, std::time::Duration::from_secs(10))?;
        let val = client.ps().map_err(Self::map_client_err)?;
        let arr = val
            .get("sessions")
            .cloned()
            .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
        serde_json::from_value(arr)
            .map_err(|e| (parru_runtime::parrud::DaemonExit::Failure, e.to_string()))
    }

    fn kill(
        &self,
        dir: Option<&std::path::Path>,
        request: parru_runtime::parrud::KillRequest,
        timeout_ms: Option<u64>,
    ) -> Result<parru_runtime::parrud::KillResult, parru_runtime::parrud::DaemonFailure> {
        let timeout = std::time::Duration::from_millis(timeout_ms.unwrap_or(10_000));
        let client = Self::connect_existing(dir, timeout)?;
        let val = client.kill(request).map_err(Self::map_client_err)?;
        serde_json::from_value(val)
            .map_err(|e| (parru_runtime::parrud::DaemonExit::Failure, e.to_string()))
    }

    fn run(
        &self,
        action: &Action,
    ) -> Result<parru_runtime::parrud::DaemonExit, parru_runtime::parrud::DaemonFailure> {
        use parru_runtime::parrud::DaemonExit;
        let Action::Run {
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
            session,
            runtime_dir,
            ..
        } = action
        else {
            return Err((DaemonExit::Usage, "expected run action".to_owned()));
        };
        // H11: Fail closed before creating any session if caller passed per-run
        // constraints that the daemon RPC path does not enforce.
        if memory_mib.is_some()
            || timeout_ms.is_some()
            || fuel.is_some()
            || durability.is_some()
            || env_toml.is_some()
            || workspace.is_some()
            || guest_wasm.is_some()
            || stdlib_zip.is_some()
        {
            return Err((
                DaemonExit::Usage,
                "per-run --memory/--timeout/--fuel/--durability/--env-toml/--workspace/--guest-wasm/--stdlib-zip require --no-daemon (or daemon startup flags)"
                    .to_owned(),
            ));
        }
        let source = match (script, code) {
            (Some(p), None) => std::fs::read_to_string(p)
                .map_err(|e| (DaemonExit::Failure, format!("read {}: {e}", p.display())))?,
            (None, Some(c)) => c.clone(),
            _ => {
                return Err((
                    DaemonExit::Usage,
                    "parru run requires either a script path or -c CODE".to_owned(),
                ));
            }
        };
        // RF-01: Auto-spawn/auto-restart on macOS; keep Linux strictly non-spawning.
        let client =
            Self::connect_for_run(runtime_dir.as_deref(), std::time::Duration::from_secs(30))?;
        let (sid, ephemeral) = if let Some(existing) = session {
            (existing.clone(), false)
        } else {
            let mut create_params = serde_json::json!({ "kind": "cpython" });
            if let Some(d) = dynamic {
                create_params["dynamic"] = serde_json::Value::Bool(*d);
            }
            let created = client
                .rpc("create_session", create_params)
                .map_err(Self::map_client_err)?;
            let id = created
                .get("session_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| (DaemonExit::Failure, "missing session_id".to_owned()))?
                .to_owned();
            (id, true)
        };
        // H13: Always close ephemeral session even if eval RPC fails or times out!
        let eval_res = client
            .rpc(
                "eval",
                serde_json::json!({ "session_id": sid, "code": source }),
            )
            .map_err(Self::map_client_err);
        if ephemeral {
            let _ = client.rpc("close_session", serde_json::json!({ "session_id": sid }));
        }
        let res = eval_res?;
        if let Some(out) = res.get("stdout").and_then(serde_json::Value::as_str) {
            print!("{out}");
        }
        if let Some(err) = res.get("stderr").and_then(serde_json::Value::as_str) {
            eprint!("{err}");
        }
        let ok = res
            .get("succeeded")
            .or_else(|| res.get("ok"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        Ok(if ok {
            DaemonExit::Success
        } else {
            DaemonExit::Failure
        })
    }

    fn mcp(
        &self,
        mode: parru_runtime::parrud::DaemonMode,
        dir: Option<&std::path::Path>,
    ) -> Result<parru_runtime::parrud::DaemonExit, parru_runtime::parrud::DaemonFailure> {
        #[cfg(not(target_os = "macos"))]
        use parru_runtime::parrud::DaemonRuntimeDir;
        use parru_runtime::parrud::{
            DEFAULT_AUDIT_QUEUE_CAPACITY, DaemonExit, DaemonMode, DuckDbAuditWriter, IdleTracker,
            McpCoreOptions, McpServiceBackend, ParrudH3Client, SessionRegistry, StdioBridgeOptions,
            load_shared_config, run_stdio_bridge,
        };
        use std::sync::Arc;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| (DaemonExit::Failure, format!("tokio runtime: {e}")))?;

        let core_opts = McpCoreOptions::from_env();
        let exit_u8 = match mode {
            DaemonMode::InProcess => {
                let instance_id = uuid::Uuid::now_v7().to_string();
                // H12: Auto-populate installed Wasm64 guest + stdlib paths for in-process MCP.
                let cfg = parru_runtime::cli::default_in_process_parrud_config();
                let shared = Arc::new(load_shared_config(&cfg, instance_id.clone())?);
                let idle = Arc::new(IdleTracker::new(std::time::Duration::ZERO));
                let (audit, audit_thread) =
                    DuckDbAuditWriter::spawn(None, instance_id, DEFAULT_AUDIT_QUEUE_CAPACITY)
                        .map_err(|e| (DaemonExit::Failure, e.to_string()))?;
                let registry = SessionRegistry::new(shared, idle, audit.clone());
                let backend: Arc<dyn McpServiceBackend> = registry.clone();
                let opts = StdioBridgeOptions {
                    no_daemon: true,
                    allow_host_cython: core_opts.allow_host_cython,
                    allow_host_venv_mutation: core_opts.allow_host_venv_mutation,
                    in_process_backend: Some(backend),
                    ..Default::default()
                };
                // H9: Propagate audit shutdown and writer-thread join errors cleanly.
                let (res, audit_res) = rt.block_on(async {
                    let out = run_stdio_bridge(opts).await;
                    let _ = registry.close_all_and_drain().await;
                    let audit_sd = audit.shutdown().await;
                    (out, audit_sd)
                });
                let join_res = audit_thread.join().map_err(|_| {
                    (
                        DaemonExit::Failure,
                        "parrud-audit thread panicked".to_owned(),
                    )
                });
                let code = res.map_err(|e| (DaemonExit::Failure, e))?;
                audit_res.map_err(|e| (DaemonExit::Failure, e.to_string()))?;
                join_res?;
                code
            }
            DaemonMode::Daemon => {
                #[cfg(target_os = "macos")]
                let h3_client = {
                    // RF-01: Cold Apple Silicon macOS `parru mcp` transparently auto-spawns
                    // or build-id restarts `parrud` via the two-lock lifecycle helper.
                    let (_disc_path, discovery) =
                        Self::ensure_or_discover_macos(dir, std::time::Duration::from_secs(30))?;
                    rt.block_on(async {
                        let loader = parru_runtime::parrud::keys::MacOsFileLeaseClientLoader;
                        ParrudH3Client::connect(
                            &discovery,
                            &loader,
                            std::time::Duration::from_secs(30),
                        )
                        .await
                    })
                    .map_err(|e| (DaemonExit::Denied, e.to_string()))?
                };
                #[cfg(not(target_os = "macos"))]
                let h3_client: ParrudH3Client = {
                    let rt_path =
                        DaemonRuntimeDir::resolve_default(dir).map_err(Self::map_lifecycle_err)?;
                    let rt_dir = DaemonRuntimeDir::open_existing_secure(&rt_path)
                        .map_err(Self::map_lifecycle_err)?;
                    let daemon_json = rt_dir.daemon_json_path();
                    let _discovery = parru_runtime::parrud::keys::read_discovery_0600(&daemon_json)
                        .map_err(|e| (DaemonExit::Unavailable, e.to_string()))?;
                    return Err((
                        DaemonExit::Unsupported,
                        "parru mcp --daemon on Linux requires in-memory test harness or --no-daemon (zero disk keys)".to_owned(),
                    ));
                };
                #[allow(unreachable_code)]
                let opts = StdioBridgeOptions {
                    force_daemon: true,
                    allow_host_cython: core_opts.allow_host_cython,
                    allow_host_venv_mutation: core_opts.allow_host_venv_mutation,
                    preconnected_h3: Some(Arc::new(h3_client)),
                    ..Default::default()
                };
                rt.block_on(run_stdio_bridge(opts))
                    .map_err(|e| (DaemonExit::Failure, e))?
            }
        };
        Ok(if exit_u8 == 0 {
            DaemonExit::Success
        } else {
            DaemonExit::Failure
        })
    }
}

#[cfg(test)]
mod tests {
    use super::PqcDaemonCliBackend;

    #[test]
    fn rf01_auto_spawn_args_are_well_formed_and_exclude_legacy_uds_flags() {
        let args = PqcDaemonCliBackend::build_auto_spawn_args();
        let (pairs, rem) = args.as_chunks::<2>();
        assert!(rem.is_empty(), "auto-spawn flags must be paired");
        for pair in pairs {
            assert!(
                matches!(
                    pair[0].as_str(),
                    "--cpython-wasm"
                        | "--cpython-dyn-wasm"
                        | "--stdlib-zip"
                        | "--dylink-manifest"
                        | "--composed-wasm"
                ),
                "unexpected auto-spawn flag: {}",
                pair[0]
            );
            assert!(!pair[1].is_empty(), "empty value for {}", pair[0]);
            assert_ne!(pair[0], "--socket");
            assert_ne!(pair[0], "--token-file");
        }
    }
}
