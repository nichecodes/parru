//! Complete `impl McpServiceBackend for SessionRegistry` bridging Lane 3's
//! transport-agnostic [`McpCore`] + `H3Server` + `MoqtSupervisor` directly onto
//! Lane 2's lock-free [`SessionRegistry`] (`#![forbid(unsafe_code)]`).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;

use super::{
    BackendError, BackendErrorKind, BoxFuture, BytesReadReceipt, ChannelBranchRequest,
    ChannelReceipt, CloseSessionReceipt, CompileCythonReceipt, CompileCythonRequest,
    ConflictReceipt, CreateSessionRequest, DiffEntryReceipt, EnvActivateRequest, EnvPlanRequest,
    EvalCellRequest, EvalReceipt, InstallPackagesReceipt, InstallPackagesRequest,
    LinkBundleReceipt, LinkDylinkBytesRequest, ListBundlesReceipt, ListDirReceipt,
    MCP_MIN_PROTOCOL_VERSION, McpCoreOptions, McpServiceBackend, MutationReceipt,
    PatchFsConflictsRequest, PatchFsDeleteRequest, PatchFsDiffRequest, PatchFsListDirRequest,
    PatchFsMoveRequest, PatchFsReadRequest, PatchFsUpsertRequest, ResetSessionRequest,
    SessionReceipt, SnapshotCreateRequest, SnapshotRestoreRequest, TaskLogSink, TelemetryReceipt,
    UnapplyChangeRequest, VenvConfigureRequest,
};
use crate::parrud::actors::{CancelReceipt, DaemonError, SessionPsEntry, SessionRegistry};
use crate::parrud::lifecycle::{DaemonStatusSnapshot, KillRequest, KillResult};
use crate::parrud_pqc::secrets_overlay::SessionRedactor;

fn map_daemon_err(err: DaemonError) -> BackendError {
    let kind = match err.code() {
        "invalid_input" => BackendErrorKind::InvalidInput,
        "not_found" | "session_not_found" => BackendErrorKind::NotFound,
        "permission_denied" | "denied" => BackendErrorKind::PermissionDenied,
        "busy" | "session_queue_full" | "session_closing" => BackendErrorKind::Busy,
        "capacity_exhausted" => BackendErrorKind::CapacityExhausted,
        "cancelled" => BackendErrorKind::Cancelled,
        "memory_exhausted" => BackendErrorKind::MemoryExhausted,
        "unsupported" => BackendErrorKind::Unsupported,
        _ => BackendErrorKind::Internal,
    };
    BackendError::new(kind, err.to_string())
}

fn decode_receipt<T: serde::de::DeserializeOwned>(
    val: Value,
    label: &str,
) -> Result<T, BackendError> {
    serde_json::from_value(val)
        .map_err(|e| BackendError::internal(format!("decode {label} receipt: {e}")))
}

impl McpServiceBackend for SessionRegistry {
    fn server_capabilities_json(&self) -> BoxFuture<'_, Value> {
        Box::pin(async move {
            let status = self.status_snapshot();
            let opts = McpCoreOptions::from_env();
            let sessions: Vec<String> = self
                .ps_entries()
                .into_iter()
                .map(|s| s.session_id)
                .collect();
            json!({
                "schema_version": 2,
                "version": env!("CARGO_PKG_VERSION"),
                "mcp_protocol_version": MCP_MIN_PROTOCOL_VERSION,
                "sandbox_only": true,
                "host_exec_eval": false,
                "host_cython_enabled": opts.allow_host_cython,
                "host_venv_mutation_enabled": opts.allow_host_venv_mutation,
                "min_python_version": "3.15.3",
                "host_path_exposed": false,
                "pqc_enabled": true,
                "transports": status.alpn,
                "pqc_kex_groups": status.pqc_kex_groups,
                "pqc_sig_alg": status.pqc_sig_alg,
                "dynamic_linking": {
                    "supported": true,
                    "dylink_format": "dylink.0",
                    "default_lean": true
                },
                "active_sessions": sessions
            })
        })
    }

    fn daemon_status(&self) -> BoxFuture<'_, DaemonStatusSnapshot> {
        Box::pin(async move { self.status_snapshot() })
    }

    fn list_ps(&self) -> BoxFuture<'_, Vec<SessionPsEntry>> {
        Box::pin(async move { self.ps_entries() })
    }

    fn kill_target(&self, req: KillRequest) -> BoxFuture<'_, Result<KillResult, BackendError>> {
        Box::pin(async move { self.kill(req).await.map_err(map_daemon_err) })
    }

    fn create_session(
        &self,
        req: CreateSessionRequest,
    ) -> BoxFuture<'_, Result<SessionReceipt, BackendError>> {
        Box::pin(async move {
            let params = json!({
                "session_id": req.session_id,
                "kind": req.kind.unwrap_or_else(|| "cpython".to_owned()),
                "channel": req.channel,
                "allowed_bundles": req.allowed_bundles,
                "packages": req.packages,
                "scientific": req.scientific,
                "allow_scientific_v128": req.allow_scientific_v128,
                "dynamic": req.dynamic,
                "bundles": req.bundles,
                "auto_link_bundles": req.auto_link_bundles,
                "env": req.env,
                "redacted_values": req.redacted_values
            });
            let val = self
                .dispatch_rpc("create_session", params)
                .await
                .map_err(map_daemon_err)?;
            let sid = val
                .get("session_id")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let channel = match val.get("channel").cloned() {
                Some(ch_val) if ch_val.is_object() => decode_receipt(ch_val, "ChannelReceipt")?,
                _ => ChannelReceipt {
                    channel_id: 1,
                    token: "main".to_owned(),
                    name: "main".to_owned(),
                    read_only: false,
                    head_state: String::new(),
                    parent_channel_id: None,
                },
            };
            let allowed_bundles = val
                .get("allowed_bundles")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let loaded_bundles = val
                .get("loaded_bundles")
                .or_else(|| val.get("linked_bundles"))
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let supports_dynamic_linking = val
                .get("supports_dynamic_linking")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Ok(SessionReceipt {
                session_id: sid,
                channel,
                allowed_bundles,
                loaded_bundles,
                supports_dynamic_linking,
            })
        })
    }

    fn close_session(
        &self,
        session_id: String,
        missing_ok: bool,
    ) -> BoxFuture<'_, Result<CloseSessionReceipt, BackendError>> {
        Box::pin(async move {
            let closed = self.close_session(&session_id).await;
            if !closed && !missing_ok {
                return Err(BackendError::not_found(format!(
                    "unknown session '{session_id}'"
                )));
            }
            Ok(CloseSessionReceipt { session_id, closed })
        })
    }

    fn eval_cell(
        &self,
        req: EvalCellRequest,
        cancel: CancellationToken,
        log_sink: Option<TaskLogSink>,
    ) -> BoxFuture<'_, Result<EvalReceipt, BackendError>> {
        Box::pin(async move {
            let rpc_params = json!({
                "session_id": req.session_id,
                "code": req.code,
                "cell_id": req.cell_id,
                "store_history": req.store_history,
                "silent": req.silent,
                "filename": req.filename
            });
            // H1: Route through `dispatch_rpc_cancellable` so Lane 2's H6 binds `cancel`
            // strictly to THIS turn's `SessionOp::Eval` rather than cancelling a newer cell!
            let val = match self
                .dispatch_rpc_cancellable("eval", rpc_params, cancel)
                .await
            {
                Ok(v) => v,
                Err(err) if err.code() == "cancelled" => {
                    return Ok(EvalReceipt {
                        session_id: req.session_id,
                        cell_id: req.cell_id.unwrap_or(0),
                        execution_count: 0,
                        succeeded: false,
                        result_repr: None,
                        stdout: String::new(),
                        stderr: String::new(),
                        cancelled: true,
                        truncated: false,
                        store_generation: 0,
                        interpreter_reset: false,
                        elapsed_ns: 0,
                        exception_type: Some("CancelledError".to_owned()),
                        exception_message: Some("cell execution cancelled".to_owned()),
                        input_required: None,
                    });
                }
                Err(err) => return Err(map_daemon_err(err)),
            };

            let stdout = val
                .get("stdout")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let stderr = val
                .get("stderr")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            if let Some(ref sink) = log_sink {
                if !stdout.is_empty() {
                    sink.emit_stdout(stdout.as_bytes());
                }
                if !stderr.is_empty() {
                    sink.emit_stderr(stderr.as_bytes());
                }
            }

            let succeeded = val
                .get("succeeded")
                .or_else(|| val.get("ok"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let cancelled = val
                .get("cancelled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            Ok(EvalReceipt {
                session_id: val
                    .get("session_id")
                    .and_then(Value::as_str)
                    .unwrap_or(&req.session_id)
                    .to_owned(),
                cell_id: val.get("cell_id").and_then(Value::as_u64).unwrap_or(0),
                execution_count: val
                    .get("execution_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                succeeded,
                result_repr: val
                    .get("result_repr")
                    .or_else(|| val.get("value"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                stdout,
                stderr,
                cancelled,
                truncated: val
                    .get("truncated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                store_generation: val
                    .get("store_generation")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                interpreter_reset: val
                    .get("interpreter_reset")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                elapsed_ns: val.get("elapsed_ns").and_then(Value::as_u64).unwrap_or(0),
                exception_type: val
                    .get("exception_type")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                exception_message: val
                    .get("exception_message")
                    .or_else(|| (!succeeded).then(|| val.get("summary")).flatten())
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                input_required: val
                    .get("input_required")
                    .and_then(Value::as_object)
                    .cloned(),
            })
        })
    }

    fn cancel_cell(
        &self,
        session_id: String,
        cell_id: Option<u64>,
    ) -> BoxFuture<'_, Result<CancelReceipt, BackendError>> {
        Box::pin(async move { Ok(self.cancel_session(&session_id, cell_id)) })
    }

    fn active_cell_id(
        &self,
        session_id: String,
    ) -> BoxFuture<'_, Result<Option<u64>, BackendError>> {
        Box::pin(async move {
            let val = self
                .dispatch_rpc("active_cell_id", json!({ "session_id": session_id }))
                .await
                .map_err(map_daemon_err)?;
            Ok(val.get("cell_id").and_then(Value::as_u64))
        })
    }

    fn reset_session(
        &self,
        req: ResetSessionRequest,
    ) -> BoxFuture<'_, Result<TelemetryReceipt, BackendError>> {
        Box::pin(async move {
            let _ = self
                .dispatch_rpc(
                    "reset_session",
                    json!({
                        "session_id": req.session_id,
                        "clear_namespace": true,
                        "hard": req.hard,
                        "clear_history": req.clear_history,
                        "unload_dynamic_bundles": req.unload_dynamic_bundles
                    }),
                )
                .await
                .map_err(map_daemon_err)?;
            self.session_telemetry(req.session_id).await
        })
    }

    fn session_telemetry(
        &self,
        session_id: String,
    ) -> BoxFuture<'_, Result<TelemetryReceipt, BackendError>> {
        Box::pin(async move {
            let val = self
                .dispatch_rpc("telemetry", json!({ "session_id": session_id }))
                .await
                .map_err(map_daemon_err)?;
            Ok(TelemetryReceipt {
                session_id,
                channel: val
                    .get("channel")
                    .and_then(Value::as_str)
                    .unwrap_or("main")
                    .to_owned(),
                warm_store_uptime_ns: val
                    .get("warm_store_uptime_ns")
                    .or_else(|| val.get("uptime_ns"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                cells_executed: val
                    .get("cells_executed")
                    .or_else(|| val.get("eval_count"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                turns_cancelled: val
                    .get("turns_cancelled")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                output_truncated: val
                    .get("output_truncated")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                truncated_cell_count: val
                    .get("truncated_cell_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                store_generation: val
                    .get("store_generation")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                reset_count: val.get("reset_count").and_then(Value::as_u64).unwrap_or(0),
                total_fuel_consumed: val
                    .get("total_fuel_consumed")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                total_output_bytes: val
                    .get("total_output_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                linear_memory_bytes: val
                    .get("linear_memory_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                linear_memory_limit_bytes: val
                    .get("linear_memory_limit_bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                allowed_bundles: val
                    .get("allowed_bundles")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
                loaded_bundles: val
                    .get("loaded_bundles")
                    .or_else(|| val.get("linked_bundles"))
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
            })
        })
    }

    fn describe_permissions(
        &self,
        session_id: String,
    ) -> BoxFuture<'_, Result<Value, BackendError>> {
        Box::pin(async move {
            self.dispatch_rpc("describe_permissions", json!({ "session_id": session_id }))
                .await
                .map_err(map_daemon_err)
        })
    }

    fn http_audit_log(
        &self,
        session_id: String,
    ) -> BoxFuture<'_, Result<Vec<Value>, BackendError>> {
        Box::pin(async move {
            let val = self
                .dispatch_rpc("http_audit_log", json!({ "session_id": session_id }))
                .await
                .map_err(map_daemon_err)?;
            Ok(val
                .get("entries")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default())
        })
    }

    fn link_bundle(
        &self,
        session_id: String,
        bundle: String,
    ) -> BoxFuture<'_, Result<LinkBundleReceipt, BackendError>> {
        Box::pin(async move {
            let val = self
                .dispatch_rpc(
                    "link_bundle",
                    json!({ "session_id": session_id, "bundle": bundle }),
                )
                .await
                .map_err(map_daemon_err)?;
            decode_receipt(val, "LinkBundleReceipt")
        })
    }

    fn link_dylink_bytes(
        &self,
        req: LinkDylinkBytesRequest,
    ) -> BoxFuture<'_, Result<Value, BackendError>> {
        Box::pin(async move {
            self.dispatch_rpc(
                "link_dylink_bytes",
                json!({
                    "session_id": req.session_id,
                    "name": req.name,
                    "wasm_base64": STANDARD.encode(&req.wasm_bytes),
                    "extensions": req.extensions
                }),
            )
            .await
            .map_err(map_daemon_err)
        })
    }

    fn list_bundles(
        &self,
        session_id: Option<String>,
    ) -> BoxFuture<'_, Result<ListBundlesReceipt, BackendError>> {
        Box::pin(async move {
            let params = match &session_id {
                Some(s) => json!({ "session_id": s }),
                None => json!({}),
            };
            let val = self
                .dispatch_rpc("list_bundles", params)
                .await
                .map_err(map_daemon_err)?;
            Ok(ListBundlesReceipt {
                session_id: session_id.unwrap_or_default(),
                available: val
                    .get("available")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
                linked: val
                    .get("linked")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
                allowed: val
                    .get("allowed")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(ToOwned::to_owned)
                            .collect()
                    })
                    .unwrap_or_default(),
                supports_dynamic_linking: val
                    .get("supports_dynamic_linking")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                auto_link_enabled: val
                    .get("auto_link_enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            })
        })
    }

    fn install_packages(
        &self,
        req: InstallPackagesRequest,
        cancel: CancellationToken,
    ) -> BoxFuture<'_, Result<InstallPackagesReceipt, BackendError>> {
        Box::pin(async move {
            let val = self
                .dispatch_rpc_cancellable(
                    "install_packages",
                    json!({
                        "session_id": req.session_id,
                        "packages": req.packages,
                        "layout": req.layout,
                        "offline": req.offline,
                        "precompile_pyc": req.precompile_pyc
                    }),
                    cancel,
                )
                .await
                .map_err(map_daemon_err)?;
            decode_receipt(val, "InstallPackagesReceipt")
        })
    }

    fn env_list(&self, session_id: Option<String>) -> BoxFuture<'_, Result<Value, BackendError>> {
        Box::pin(async move {
            let params = match session_id {
                Some(s) => json!({ "session_id": s }),
                None => json!({}),
            };
            self.dispatch_rpc("list_envs", params)
                .await
                .map_err(map_daemon_err)
        })
    }

    fn env_plan(&self, req: EnvPlanRequest) -> BoxFuture<'_, Result<Value, BackendError>> {
        Box::pin(async move {
            self.dispatch_rpc("env_plan", json!(req))
                .await
                .map_err(map_daemon_err)
        })
    }

    fn env_activate(&self, req: EnvActivateRequest) -> BoxFuture<'_, Result<Value, BackendError>> {
        Box::pin(async move {
            self.dispatch_rpc("env_activate", json!(req))
                .await
                .map_err(map_daemon_err)
        })
    }

    fn channel_list(
        &self,
        session_id: Option<String>,
    ) -> BoxFuture<'_, Result<Vec<ChannelReceipt>, BackendError>> {
        Box::pin(async move {
            let val = self
                .dispatch_rpc("channel_list", json!({ "session_id": session_id }))
                .await
                .map_err(map_daemon_err)?;
            decode_receipt(val, "Vec<ChannelReceipt>")
        })
    }

    fn channel_branch(
        &self,
        req: ChannelBranchRequest,
    ) -> BoxFuture<'_, Result<ChannelReceipt, BackendError>> {
        Box::pin(async move {
            let val = self
                .dispatch_rpc("channel_branch", json!(req))
                .await
                .map_err(map_daemon_err)?;
            decode_receipt(val, "ChannelReceipt")
        })
    }

    fn channel_switch(
        &self,
        session_id: String,
        channel: String,
    ) -> BoxFuture<'_, Result<ChannelReceipt, BackendError>> {
        Box::pin(async move {
            let val = self
                .dispatch_rpc(
                    "channel_switch",
                    json!({ "session_id": session_id, "channel": channel }),
                )
                .await
                .map_err(map_daemon_err)?;
            decode_receipt(val, "ChannelReceipt")
        })
    }

    fn patchfs_list_dir(
        &self,
        req: PatchFsListDirRequest,
    ) -> BoxFuture<'_, Result<ListDirReceipt, BackendError>> {
        Box::pin(async move {
            let val = self
                .dispatch_rpc("patchfs_list_dir", json!(req))
                .await
                .map_err(map_daemon_err)?;
            decode_receipt(val, "ListDirReceipt")
        })
    }

    fn patchfs_read_bytes(
        &self,
        req: PatchFsReadRequest,
    ) -> BoxFuture<'_, Result<BytesReadReceipt, BackendError>> {
        Box::pin(async move {
            let val = self
                .dispatch_rpc("patchfs_read_bytes", json!(req))
                .await
                .map_err(map_daemon_err)?;
            decode_receipt(val, "BytesReadReceipt")
        })
    }

    fn patchfs_upsert_bytes(
        &self,
        req: PatchFsUpsertRequest,
    ) -> BoxFuture<'_, Result<MutationReceipt, BackendError>> {
        Box::pin(async move {
            let val = self
                .dispatch_rpc(
                    "patchfs_upsert_bytes",
                    json!({
                        "session_id": req.session_id,
                        "channel": req.channel,
                        "path": req.path,
                        "content_base64": STANDARD.encode(&req.payload)
                    }),
                )
                .await
                .map_err(map_daemon_err)?;
            decode_receipt(val, "MutationReceipt")
        })
    }

    fn patchfs_delete(
        &self,
        req: PatchFsDeleteRequest,
    ) -> BoxFuture<'_, Result<MutationReceipt, BackendError>> {
        Box::pin(async move {
            let val = self
                .dispatch_rpc(
                    "patchfs_delete",
                    json!({
                        "session_id": req.session_id,
                        "channel": req.channel,
                        "path": req.path
                    }),
                )
                .await
                .map_err(map_daemon_err)?;
            decode_receipt(val, "MutationReceipt")
        })
    }

    fn patchfs_move_path(
        &self,
        req: PatchFsMoveRequest,
    ) -> BoxFuture<'_, Result<MutationReceipt, BackendError>> {
        Box::pin(async move {
            let val = self
                .dispatch_rpc("patchfs_move_path", json!(req))
                .await
                .map_err(map_daemon_err)?;
            decode_receipt(val, "MutationReceipt")
        })
    }

    fn patchfs_diff(
        &self,
        req: PatchFsDiffRequest,
    ) -> BoxFuture<'_, Result<Vec<DiffEntryReceipt>, BackendError>> {
        Box::pin(async move {
            let val = self
                .dispatch_rpc("patchfs_diff", json!(req))
                .await
                .map_err(map_daemon_err)?;
            decode_receipt(val, "Vec<DiffEntryReceipt>")
        })
    }

    fn patchfs_conflicts(
        &self,
        req: PatchFsConflictsRequest,
    ) -> BoxFuture<'_, Result<Vec<ConflictReceipt>, BackendError>> {
        Box::pin(async move {
            let val = self
                .dispatch_rpc("patchfs_conflicts", json!(req))
                .await
                .map_err(map_daemon_err)?;
            decode_receipt(val, "Vec<ConflictReceipt>")
        })
    }

    fn patchfs_create_snapshot(
        &self,
        req: SnapshotCreateRequest,
    ) -> BoxFuture<'_, Result<Value, BackendError>> {
        Box::pin(async move {
            self.dispatch_rpc("patchfs.create_snapshot", json!(req))
                .await
                .map_err(map_daemon_err)
        })
    }

    fn patchfs_list_snapshots(
        &self,
        session_id: String,
        channel: Option<String>,
    ) -> BoxFuture<'_, Result<Vec<Value>, BackendError>> {
        Box::pin(async move {
            let val = self
                .dispatch_rpc(
                    "patchfs.list_snapshots",
                    json!({ "session_id": session_id, "channel": channel }),
                )
                .await
                .map_err(map_daemon_err)?;
            Ok(val
                .get("snapshots")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default())
        })
    }

    fn patchfs_restore_snapshot(
        &self,
        req: SnapshotRestoreRequest,
    ) -> BoxFuture<'_, Result<Value, BackendError>> {
        Box::pin(async move {
            self.dispatch_rpc("patchfs.restore_snapshot", json!(req))
                .await
                .map_err(map_daemon_err)
        })
    }

    fn patchfs_unapply_change(
        &self,
        req: UnapplyChangeRequest,
    ) -> BoxFuture<'_, Result<Value, BackendError>> {
        Box::pin(async move {
            self.dispatch_rpc("patchfs.unapply_change", json!(req))
                .await
                .map_err(map_daemon_err)
        })
    }

    fn compile_cython(
        &self,
        req: CompileCythonRequest,
    ) -> BoxFuture<'_, Result<CompileCythonReceipt, BackendError>> {
        Box::pin(async move {
            let val = self
                .dispatch_rpc("compile_cython", json!(req))
                .await
                .map_err(map_daemon_err)?;
            decode_receipt(val, "CompileCythonReceipt")
        })
    }

    fn venv_configure(
        &self,
        req: VenvConfigureRequest,
    ) -> BoxFuture<'_, Result<Value, BackendError>> {
        Box::pin(async move {
            self.dispatch_rpc("venv_configure", json!(req))
                .await
                .map_err(map_daemon_err)
        })
    }

    fn dispatch_v1_rpc(
        &self,
        method: String,
        params: Value,
        cancel: CancellationToken,
    ) -> BoxFuture<'_, Result<Value, BackendError>> {
        Box::pin(async move {
            self.dispatch_rpc_cancellable(&method, params, cancel)
                .await
                .map_err(map_daemon_err)
        })
    }

    fn session_redactor(&self, session_id: Option<&str>) -> SessionRedactor {
        SessionRegistry::session_redactor(self, session_id)
    }
}
