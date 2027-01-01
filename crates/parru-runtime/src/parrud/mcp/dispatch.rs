//! Transport-agnostic MCP `2026-07-28+` RPC & tool dispatcher with mandatory
//! `SessionRedactor` scrubbing across all structured results, errors, and task outputs.
//!
//! Inherits `#![forbid(unsafe_code)]` from crate root.

use std::collections::BTreeSet;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::catalog::{
    CAPABILITIES_RESOURCE_URI, build_discover_result, build_resources_list, build_tools_list,
};
use super::protocol::{
    ValidatedMcpMessage, invalid_params_error, method_not_found_error, missing_capability_error,
    parse_and_validate_envelope,
};
use super::{
    BackendError, ChannelBranchRequest, CompileCythonRequest, CreateSessionRequest,
    EnvActivateRequest, EnvPlanRequest, EvalCellRequest, InstallPackagesRequest,
    JsonRpcErrorObject, JsonRpcResponse, MAX_CODE_BYTES, MAX_LIST_LIMIT, MAX_PATH_LEN,
    MAX_PAYLOAD_BYTES, MCP_TASKS_EXTENSION_ID, McpCore, McpDispatchOutcome, McpRequestEnvelope,
    McpStreamEvent, PatchFsConflictsRequest, PatchFsDeleteRequest, PatchFsDiffRequest,
    PatchFsListDirRequest, PatchFsMoveRequest, PatchFsReadRequest, PatchFsUpsertRequest,
    ResetSessionRequest, SnapshotCreateRequest, SnapshotRestoreRequest, UnapplyChangeRequest,
    VenvConfigureRequest,
};
use crate::parrud_pqc::secrets_overlay::SessionRedactor;

pub async fn dispatch_request(
    core: &McpCore,
    envelope: McpRequestEnvelope,
    cancel: CancellationToken,
) -> McpDispatchOutcome {
    let validated = match parse_and_validate_envelope(&envelope) {
        Ok(v) => v,
        Err((http_status, response)) => {
            return McpDispatchOutcome::Single {
                http_status,
                response,
            };
        }
    };

    match validated {
        ValidatedMcpMessage::Notification { .. } => McpDispatchOutcome::AcceptedNotification,
        ValidatedMcpMessage::Request {
            id,
            method,
            params,
            meta,
            principal_id,
            accepts_sse,
            ..
        } => match method.as_str() {
            "server/discover" => McpDispatchOutcome::Single {
                http_status: 200,
                response: JsonRpcResponse::ok(id, build_discover_result(core.options())),
            },
            "ping" => McpDispatchOutcome::Single {
                http_status: 200,
                response: JsonRpcResponse::ok(id, json!({ "resultType": "complete" })),
            },
            "tools/list" => McpDispatchOutcome::Single {
                http_status: 200,
                response: JsonRpcResponse::ok(
                    id,
                    json!({
                        "resultType": "complete",
                        "tools": build_tools_list(core.options())
                    }),
                ),
            },
            "resources/list" => McpDispatchOutcome::Single {
                http_status: 200,
                response: JsonRpcResponse::ok(
                    id,
                    json!({
                        "resultType": "complete",
                        "resources": build_resources_list()
                    }),
                ),
            },
            "resources/templates/list" => McpDispatchOutcome::Single {
                http_status: 200,
                response: JsonRpcResponse::ok(
                    id,
                    json!({
                        "resultType": "complete",
                        "resourceTemplates": []
                    }),
                ),
            },
            "prompts/list" => McpDispatchOutcome::Single {
                http_status: 200,
                response: JsonRpcResponse::ok(
                    id,
                    json!({
                        "resultType": "complete",
                        "prompts": []
                    }),
                ),
            },
            "resources/read" => {
                let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                    return McpDispatchOutcome::Single {
                        http_status: 400,
                        response: invalid_params_error(id, "missing string params.uri"),
                    };
                };
                if uri != CAPABILITIES_RESOURCE_URI {
                    return McpDispatchOutcome::Single {
                        http_status: 400,
                        response: invalid_params_error(id, format!("unknown resource URI '{uri}'")),
                    };
                }
                let caps = core.backend().server_capabilities_json().await;
                let text = serde_json::to_string(&caps).unwrap_or_else(|_| "{}".to_owned());
                let (redacted_text, _) = core.backend().session_redactor(None).redact_str(&text);
                McpDispatchOutcome::Single {
                    http_status: 200,
                    response: JsonRpcResponse::ok(
                        id,
                        json!({
                            "resultType": "complete",
                            "contents": [{
                                "uri": CAPABILITIES_RESOURCE_URI,
                                "mimeType": "application/json",
                                "text": redacted_text
                            }]
                        }),
                    ),
                }
            }
            "tools/call" => {
                dispatch_tools_call(core, id, &params, &meta, principal_id, cancel).await
            }
            "tasks/get" => {
                if !meta.supports_tasks_extension() {
                    return McpDispatchOutcome::Single {
                        http_status: 400,
                        response: missing_capability_error(id, MCP_TASKS_EXTENSION_ID),
                    };
                }
                let Some(task_id) = params.get("taskId").and_then(Value::as_str) else {
                    return McpDispatchOutcome::Single {
                        http_status: 400,
                        response: invalid_params_error(id, "missing string params.taskId"),
                    };
                };
                match core.tasks().get_task(task_id, &principal_id).await {
                    Ok(res) => McpDispatchOutcome::Single {
                        http_status: 200,
                        response: JsonRpcResponse::ok(id, res),
                    },
                    Err(err) => McpDispatchOutcome::Single {
                        http_status: 400,
                        response: JsonRpcResponse::from_error_object(id, err),
                    },
                }
            }
            "tasks/update" => {
                if !meta.supports_tasks_extension() {
                    return McpDispatchOutcome::Single {
                        http_status: 400,
                        response: missing_capability_error(id, MCP_TASKS_EXTENSION_ID),
                    };
                }
                let Some(task_id) = params.get("taskId").and_then(Value::as_str) else {
                    return McpDispatchOutcome::Single {
                        http_status: 400,
                        response: invalid_params_error(id, "missing string params.taskId"),
                    };
                };
                let Some(responses) = params.get("inputResponses").and_then(Value::as_object)
                else {
                    return McpDispatchOutcome::Single {
                        http_status: 400,
                        response: invalid_params_error(id, "missing object params.inputResponses"),
                    };
                };
                match core
                    .tasks()
                    .update_task(task_id, &principal_id, responses.clone())
                    .await
                {
                    Ok(res) => McpDispatchOutcome::Single {
                        http_status: 200,
                        response: JsonRpcResponse::ok(id, res),
                    },
                    Err(err) => McpDispatchOutcome::Single {
                        http_status: 400,
                        response: JsonRpcResponse::from_error_object(id, err),
                    },
                }
            }
            "tasks/cancel" => {
                if !meta.supports_tasks_extension() {
                    return McpDispatchOutcome::Single {
                        http_status: 400,
                        response: missing_capability_error(id, MCP_TASKS_EXTENSION_ID),
                    };
                }
                let Some(task_id) = params.get("taskId").and_then(Value::as_str) else {
                    return McpDispatchOutcome::Single {
                        http_status: 400,
                        response: invalid_params_error(id, "missing string params.taskId"),
                    };
                };
                match core
                    .tasks()
                    .cancel_task(task_id, Some(&principal_id), core.backend())
                    .await
                {
                    Ok(res) => McpDispatchOutcome::Single {
                        http_status: 200,
                        response: JsonRpcResponse::ok(id, res),
                    },
                    Err(err) => McpDispatchOutcome::Single {
                        http_status: 400,
                        response: JsonRpcResponse::from_error_object(id, err),
                    },
                }
            }
            "tasks/result" => {
                if !meta.supports_tasks_extension() {
                    return McpDispatchOutcome::Single {
                        http_status: 400,
                        response: missing_capability_error(id, MCP_TASKS_EXTENSION_ID),
                    };
                }
                let Some(task_id) = params.get("taskId").and_then(Value::as_str) else {
                    return McpDispatchOutcome::Single {
                        http_status: 400,
                        response: invalid_params_error(id, "missing string params.taskId"),
                    };
                };
                let wait_ms = params.get("waitMs").and_then(Value::as_u64).unwrap_or(0);
                match core
                    .tasks()
                    .task_result(task_id, &principal_id, wait_ms)
                    .await
                {
                    Ok(res) => McpDispatchOutcome::Single {
                        http_status: 200,
                        response: JsonRpcResponse::ok(id, res),
                    },
                    Err(err) => McpDispatchOutcome::Single {
                        http_status: 400,
                        response: JsonRpcResponse::from_error_object(id, err),
                    },
                }
            }
            "tasks/list" => {
                if !meta.supports_tasks_extension() {
                    return McpDispatchOutcome::Single {
                        http_status: 400,
                        response: missing_capability_error(id, MCP_TASKS_EXTENSION_ID),
                    };
                }
                let cursor = params.get("cursor").and_then(Value::as_str);
                let limit = params
                    .get("limit")
                    .and_then(Value::as_u64)
                    .map_or(100, |v| v as usize);
                let res = core.tasks().list_tasks(&principal_id, cursor, limit).await;
                McpDispatchOutcome::Single {
                    http_status: 200,
                    response: JsonRpcResponse::ok(id, res),
                }
            }
            "subscriptions/listen" => {
                // M4: Task notifications ALWAYS require the tasks capability and strictly typed string taskIds!
                if !meta.supports_tasks_extension() {
                    return McpDispatchOutcome::Single {
                        http_status: 400,
                        response: missing_capability_error(id, MCP_TASKS_EXTENSION_ID),
                    };
                }
                let mut task_ids: Vec<String> = Vec::new();
                if let Some(raw_ids) = params.pointer("/notifications/taskIds") {
                    let Some(arr) = raw_ids.as_array() else {
                        return McpDispatchOutcome::Single {
                            http_status: 400,
                            response: invalid_params_error(
                                id,
                                "params.notifications.taskIds must be an array of strings",
                            ),
                        };
                    };
                    for item in arr {
                        let Some(s) = item.as_str().filter(|v| !v.is_empty()) else {
                            return McpDispatchOutcome::Single {
                                http_status: 400,
                                response: invalid_params_error(
                                    id,
                                    "params.notifications.taskIds elements must be non-empty strings",
                                ),
                            };
                        };
                        task_ids.push(s.to_owned());
                    }
                }
                if !accepts_sse {
                    return McpDispatchOutcome::Single {
                        http_status: 200,
                        response: JsonRpcResponse::ok(
                            id,
                            json!({
                                "resultType": "complete",
                                "notifications": { "taskIds": task_ids }
                            }),
                        ),
                    };
                }
                let filter: BTreeSet<String> = task_ids.iter().cloned().collect();
                let mut rx_broadcast = core.tasks().subscribe_notifications();
                let (tx, rx) = mpsc::channel(64);
                let ack = json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/subscriptions/acknowledged",
                    "params": { "notifications": { "taskIds": task_ids } }
                });
                let _ = tx.try_send(McpStreamEvent::Notification(ack));
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            item = rx_broadcast.recv() => {
                                match item {
                                    Ok(n) if n.principal_id == principal_id && (filter.is_empty() || filter.contains(&n.task_id)) => {
                                        let msg = json!({
                                            "jsonrpc": "2.0",
                                            "method": "notifications/tasks",
                                            "params": n.payload
                                        });
                                        if tx.send(McpStreamEvent::Notification(msg)).await.is_err() {
                                            break;
                                        }
                                    }
                                    Ok(_) => {}
                                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                                }
                            }
                        }
                    }
                    let _ = tx
                        .send(McpStreamEvent::Final(JsonRpcResponse::ok(
                            id,
                            json!({ "resultType": "complete" }),
                        )))
                        .await;
                });
                McpDispatchOutcome::Stream { rx }
            }
            _ => McpDispatchOutcome::Single {
                http_status: 404,
                response: method_not_found_error(id, &method),
            },
        },
    }
}

/// RAII guard guaranteeing `TaskLogSink::finish()` (`on_log_eof`) runs even on
/// task cancellation or panic (`M11`).
struct TaskLogDropGuard(Option<super::TaskLogSink>);

impl TaskLogDropGuard {
    fn new(sink: Option<super::TaskLogSink>) -> Self {
        Self(sink)
    }

    fn clone_sink(&self) -> Option<super::TaskLogSink> {
        self.0.clone()
    }
}

impl Drop for TaskLogDropGuard {
    fn drop(&mut self) {
        if let Some(sink) = self.0.take() {
            sink.finish();
        }
    }
}

/// Enforce `additionalProperties: false` advertised in `catalog.rs` BEFORE tool
/// execution or durable task creation (`M2`).
fn validate_tool_allowed_keys(name: &str, args: &Map<String, Value>) -> Result<(), String> {
    let allowed: &[&str] = match name {
        "parru_session_create" => &[
            "session_id",
            "channel",
            "allowed_bundles",
            "packages",
            "scientific",
            "allow_scientific_v128",
            "dynamic",
            "bundles",
            "auto_link_bundles",
            "env",
        ],
        "parru_close_session" => &["session_id", "missing_ok"],
        "parru_link_bundle" => &["session_id", "bundle"],
        "parru_list_bundles" => &["session_id"],
        "parru_eval_cell" => &[
            "session_id",
            "code",
            "store_history",
            "silent",
            "filename",
            "as_task",
        ],
        "parru_session_cancel" => &["session_id", "cell_id"],
        "parru_session_active_cell" => &["session_id"],
        "parru_describe_permissions" => &["session_id"],
        "parru_http_audit_log" => &["session_id"],
        "parru_patchfs_create_snapshot" => &["session_id", "label"],
        "parru_patchfs_list_snapshots" => &["session_id"],
        "parru_patchfs_restore_snapshot" => &["session_id", "snapshot_id", "include_inputs"],
        "parru_patchfs_unapply_change" => &["session_id", "change_id"],
        "parru_session_reset" => &[
            "session_id",
            "hard",
            "clear_history",
            "unload_dynamic_bundles",
        ],
        "parru_session_telemetry" => &["session_id"],
        "parru_channel_list" => &["session_id"],
        "parru_channel_branch" => &["source_channel", "new_name", "read_only", "session_id"],
        "parru_channel_switch" => &["session_id", "channel"],
        "parru_patchfs_list_dir" => &["channel", "dir_path", "cursor", "limit", "session_id"],
        "parru_patchfs_read_bytes" => &["channel", "path", "session_id"],
        "parru_patchfs_upsert_bytes" => &[
            "channel",
            "path",
            "content_utf8",
            "content_base64",
            "session_id",
        ],
        "parru_patchfs_delete" => &["channel", "path", "session_id"],
        "parru_patchfs_move_path" => &["channel", "from_path", "to_path", "session_id"],
        "parru_patchfs_diff" => &["base_channel", "branch_channel", "session_id"],
        "parru_patchfs_conflicts" => &["channel", "path_prefix", "session_id"],
        "parru_install_packages" => &[
            "session_id",
            "packages",
            "layout",
            "offline",
            "precompile_pyc",
            "as_task",
        ],
        "parru_env_list" => &["session_id"],
        "parru_env_plan" => &["session_id", "env_name", "packages", "bundles", "exclude"],
        "parru_env_activate" => &[
            "session_id",
            "env_name",
            "packages",
            "bundles",
            "exclude",
            "link_now",
        ],
        "parru_compile_cython" => &[
            "session_id",
            "source",
            "module_name",
            "language",
            "simd128",
            "load",
        ],
        "parru_venv_configure" => &[
            "venv_name",
            "prompt",
            "clear",
            "allow_existing",
            "system_site_packages",
            "relocatable",
        ],
        _ => return Ok(()),
    };
    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown argument '{key}' for tool '{name}'"));
        }
    }
    Ok(())
}

async fn dispatch_tools_call(
    core: &McpCore,
    id: Value,
    params: &Value,
    meta: &super::McpMeta,
    principal_id: String,
    cancel: CancellationToken,
) -> McpDispatchOutcome {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return McpDispatchOutcome::Single {
            http_status: 400,
            response: invalid_params_error(id, "missing string params.name"),
        };
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()));
    let Some(args_obj) = args.as_object() else {
        return McpDispatchOutcome::Single {
            http_status: 400,
            response: invalid_params_error(id, "params.arguments must be an object"),
        };
    };

    // Enforce explicit host-developer opt-in gates BEFORE any dispatch.
    if name == "parru_compile_cython" && !core.options().allow_host_cython {
        return McpDispatchOutcome::Single {
            http_status: 200,
            response: JsonRpcResponse::ok(
                id,
                tool_error_result(
                    "permission_denied: parru_compile_cython requires explicit PARRU_ALLOW_HOST_CYTHON=1 opt-in",
                ),
            ),
        };
    }
    if name == "parru_venv_configure" && !core.options().allow_host_venv_mutation {
        return McpDispatchOutcome::Single {
            http_status: 200,
            response: JsonRpcResponse::ok(
                id,
                tool_error_result(
                    "permission_denied: parru_venv_configure requires explicit PARRU_ALLOW_HOST_VENV_MUTATION=1 opt-in",
                ),
            ),
        };
    }

    // M2: Enforce advertised `additionalProperties: false` before dispatch OR task creation!
    if let Err(detail) = validate_tool_allowed_keys(name, args_obj) {
        return McpDispatchOutcome::Single {
            http_status: 400,
            response: invalid_params_error(id, detail),
        };
    }

    // H2: Validate & consume single-use MRTR continuation `requestState` when supplied!
    if let Some(raw_state) = params.get("requestState") {
        let Some(token) = raw_state.as_str() else {
            return McpDispatchOutcome::Single {
                http_status: 400,
                response: invalid_params_error(id, "params.requestState must be a string"),
            };
        };
        if let Err(err_msg) = core.tasks().open_request_state(token, &principal_id, name) {
            return McpDispatchOutcome::Single {
                http_status: 400,
                response: invalid_params_error(id, err_msg),
            };
        }
    }

    // Check optional durable task execution (`io.modelcontextprotocol/tasks`).
    let want_task = match args_obj.get("as_task") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return McpDispatchOutcome::Single {
                http_status: 400,
                response: invalid_params_error(id, "arguments.as_task must be a boolean"),
            };
        }
    };
    if want_task && matches!(name, "parru_eval_cell" | "parru_install_packages") {
        if !meta.supports_tasks_extension() {
            return McpDispatchOutcome::Single {
                http_status: 400,
                response: missing_capability_error(id, MCP_TASKS_EXTENSION_ID),
            };
        }
        return spawn_tool_as_task(core, id, name.to_owned(), args_obj.clone(), principal_id).await;
    }

    let session_hint = args_obj
        .get("session_id")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let redactor = core.backend().session_redactor(session_hint.as_deref());

    match execute_tool(core, name, args_obj, cancel, None).await {
        Ok(ToolExecutionOutput::Complete(mut val)) => {
            redact_json_value(&mut val, &redactor);
            McpDispatchOutcome::Single {
                http_status: 200,
                response: JsonRpcResponse::ok(id, tool_ok_result(val)),
            }
        }
        Ok(ToolExecutionOutput::InputRequired {
            mut input_requests,
            state_payload,
        }) => {
            let mut req_val = Value::Object(input_requests);
            redact_json_value(&mut req_val, &redactor);
            input_requests = match req_val {
                Value::Object(m) => m,
                _ => Map::new(),
            };
            match core.tasks().build_input_required_result(
                &principal_id,
                name,
                input_requests,
                &state_payload,
            ) {
                Ok(res) => McpDispatchOutcome::Single {
                    http_status: 200,
                    response: JsonRpcResponse::ok(id, res),
                },
                Err(msg) => McpDispatchOutcome::Single {
                    http_status: 200,
                    response: JsonRpcResponse::ok(id, tool_error_result(&msg)),
                },
            }
        }
        Err(ToolExecError::UnknownTool(t)) => McpDispatchOutcome::Single {
            http_status: 400,
            response: invalid_params_error(id, format!("unknown tool '{t}'")),
        },
        Err(ToolExecError::ToolError(msg)) => {
            let (scrubbed, _) = redactor.redact_str(&msg);
            McpDispatchOutcome::Single {
                http_status: 200,
                response: JsonRpcResponse::ok(id, tool_error_result(&scrubbed)),
            }
        }
    }
}

async fn spawn_tool_as_task(
    core: &McpCore,
    id: Value,
    name: String,
    args_obj: Map<String, Value>,
    principal_id: String,
) -> McpDispatchOutcome {
    let session_id = args_obj
        .get("session_id")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let redactor = core.backend().session_redactor(session_id.as_deref());
    let created = match core
        .tasks()
        .create_task(
            principal_id,
            session_id,
            name.clone(),
            Some(format!("Running {name}")),
            redactor.inner(),
        )
        .await
    {
        Ok(c) => c,
        Err(err) => {
            return McpDispatchOutcome::Single {
                http_status: 500,
                response: JsonRpcResponse::from_error_object(id, err),
            };
        }
    };

    let backend = Arc::clone(core.backend());
    let tasks = Arc::clone(core.tasks());
    let opts = core.options().clone();
    let task_id = created.task_id.clone();
    let task_cancel = created.cancel_token.clone();
    let task_ttl = created.ttl;
    let log_guard = TaskLogDropGuard::new(created.log_sink);

    tokio::spawn(async move {
        let mut args_obj = args_obj;
        let _log_guard = log_guard;
        let ephemeral_core = McpCore {
            backend: Arc::clone(&backend),
            opts,
            tasks: Arc::clone(&tasks),
        };
        let session_hint = args_obj
            .get("session_id")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        loop {
            let res = execute_tool(
                &ephemeral_core,
                &name,
                &args_obj,
                task_cancel.clone(),
                _log_guard.clone_sink(),
            )
            .await;
            let redactor = backend.session_redactor(session_hint.as_deref());
            match res {
                Ok(ToolExecutionOutput::Complete(mut val)) => {
                    redact_json_value(&mut val, &redactor);
                    tasks.complete_task(&task_id, tool_ok_result(val)).await;
                    break;
                }
                Ok(ToolExecutionOutput::InputRequired {
                    mut input_requests, ..
                }) => {
                    let expected_keys: BTreeSet<String> = input_requests.keys().cloned().collect();
                    let mut req_val = Value::Object(input_requests);
                    redact_json_value(&mut req_val, &redactor);
                    input_requests = match req_val {
                        Value::Object(m) => m,
                        _ => Map::new(),
                    };
                    let (in_tx, mut in_rx) = mpsc::channel(8);
                    if let Err(e) = tasks
                        .set_input_required(
                            &task_id,
                            "Awaiting client input via tasks/update",
                            input_requests,
                            in_tx,
                        )
                        .await
                    {
                        tasks
                            .fail_task(
                                &task_id,
                                JsonRpcErrorObject {
                                    code: super::ERR_INTERNAL_ERROR,
                                    message: e,
                                    data: None,
                                },
                            )
                            .await;
                        break;
                    }
                    // H3 / RF-02: Accumulate ALL required input keys (bounded by task TTL & cancel),
                    // forward validated inputResponses into `args_obj`, then resume backend execution!
                    let mut received_keys = BTreeSet::new();
                    let mut collected_responses = Map::new();
                    let deadline = tokio::time::Instant::now() + task_ttl;
                    let mut should_resume = false;
                    while received_keys.len() < expected_keys.len() {
                        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        tokio::select! {
                            _ = task_cancel.cancelled() => break,
                            _ = tokio::time::sleep(rem) => break,
                            maybe_resp = in_rx.recv() => {
                                match maybe_resp {
                                    Some(responses) => {
                                        for (k, v) in responses {
                                            if expected_keys.contains(&k) {
                                                received_keys.insert(k.clone());
                                                collected_responses.insert(k, v);
                                            }
                                        }
                                        if received_keys.len() >= expected_keys.len() {
                                            should_resume = true;
                                        }
                                    }
                                    None => break,
                                }
                            }
                        }
                    }
                    if !should_resume {
                        break;
                    }
                    merge_task_input_responses(&mut args_obj, collected_responses);
                }
                Err(ToolExecError::ToolError(msg)) => {
                    let (scrubbed, _) = redactor.redact_str(&msg);
                    tasks
                        .complete_task(&task_id, tool_error_result(&scrubbed))
                        .await;
                    break;
                }
                Err(ToolExecError::UnknownTool(t)) => {
                    tasks
                        .fail_task(
                            &task_id,
                            JsonRpcErrorObject {
                                code: super::ERR_INVALID_PARAMS,
                                message: format!("unknown tool '{t}'"),
                                data: None,
                            },
                        )
                        .await;
                    break;
                }
            }
        }
    });

    McpDispatchOutcome::Single {
        http_status: 200,
        response: JsonRpcResponse::ok(id, created.create_result),
    }
}

enum ToolExecutionOutput {
    Complete(Value),
    InputRequired {
        input_requests: Map<String, Value>,
        state_payload: Value,
    },
}

enum ToolExecError {
    UnknownTool(String),
    ToolError(String),
}

impl From<BackendError> for ToolExecError {
    fn from(e: BackendError) -> Self {
        Self::ToolError(e.to_string())
    }
}

async fn execute_tool(
    core: &McpCore,
    name: &str,
    args: &Map<String, Value>,
    cancel: CancellationToken,
    log_sink: Option<super::TaskLogSink>,
) -> Result<ToolExecutionOutput, ToolExecError> {
    let backend = core.backend();
    match name {
        "parru_session_create" => {
            let req = CreateSessionRequest {
                session_id: opt_str(args, "session_id", 128)?,
                kind: None,
                channel: opt_str(args, "channel", 128)?.unwrap_or_else(|| "main".to_owned()),
                allowed_bundles: opt_str_vec(args, "allowed_bundles", 32)?,
                packages: opt_str_vec(args, "packages", 64)?.unwrap_or_default(),
                scientific: opt_bool(args, "scientific", false)?,
                allow_scientific_v128: opt_bool(args, "allow_scientific_v128", false)?,
                dynamic: opt_opt_bool(args, "dynamic")?,
                bundles: opt_str_vec(args, "bundles", 16)?.unwrap_or_default(),
                auto_link_bundles: opt_bool(args, "auto_link_bundles", false)?,
                env: opt_str(args, "env", 128)?,
                redacted_values: Vec::new(),
            };
            let receipt = backend.create_session(req).await?;
            Ok(ToolExecutionOutput::Complete(json!(receipt)))
        }
        "parru_close_session" => {
            let session_id = req_str(args, "session_id", 128)?;
            let missing_ok = opt_bool(args, "missing_ok", true)?;
            let receipt = backend.close_session(session_id, missing_ok).await?;
            Ok(ToolExecutionOutput::Complete(json!(receipt)))
        }
        "parru_link_bundle" => {
            let session_id = req_str(args, "session_id", 128)?;
            let bundle = req_str(args, "bundle", 64)?;
            let receipt = backend.link_bundle(session_id, bundle).await?;
            Ok(ToolExecutionOutput::Complete(json!(receipt)))
        }
        "parru_list_bundles" => {
            let session_id = req_str(args, "session_id", 128)?;
            let receipt = backend.list_bundles(Some(session_id)).await?;
            Ok(ToolExecutionOutput::Complete(json!(receipt)))
        }
        "parru_eval_cell" => {
            let session_id = req_str(args, "session_id", 128)?;
            let code = req_str_unbounded(args, "code")?;
            if code.len() > MAX_CODE_BYTES {
                return Err(ToolExecError::ToolError(
                    "invalid_input: code exceeds MAX_CODE_BYTES".to_owned(),
                ));
            }
            let req = EvalCellRequest {
                session_id: session_id.clone(),
                code,
                cell_id: None,
                store_history: opt_bool(args, "store_history", true)?,
                silent: opt_bool(args, "silent", false)?,
                filename: opt_str(args, "filename", MAX_PATH_LEN)?,
            };
            let mut receipt = backend.eval_cell(req, cancel, log_sink).await?;
            if let Some(input_reqs) = receipt.input_required.take() {
                return Ok(ToolExecutionOutput::InputRequired {
                    input_requests: input_reqs,
                    state_payload: json!({
                        "session_id": session_id,
                        "cell_id": receipt.cell_id
                    }),
                });
            }
            Ok(ToolExecutionOutput::Complete(json!(receipt)))
        }
        "parru_session_cancel" => {
            let session_id = req_str(args, "session_id", 128)?;
            let cell_id = req_u64(args, "cell_id", 1)?;
            let receipt = backend.cancel_cell(session_id, Some(cell_id)).await?;
            Ok(ToolExecutionOutput::Complete(json!({
                "disposition": receipt.disposition,
                "cancelled": receipt.cancelled,
                "status": receipt.status,
                "cell_id": receipt.cell_id
            })))
        }
        "parru_session_active_cell" => {
            let session_id = req_str(args, "session_id", 128)?;
            let cell_id = backend.active_cell_id(session_id).await?;
            Ok(ToolExecutionOutput::Complete(json!({ "cell_id": cell_id })))
        }
        "parru_describe_permissions" => {
            let session_id = req_str(args, "session_id", 128)?;
            let perms = backend.describe_permissions(session_id).await?;
            Ok(ToolExecutionOutput::Complete(perms))
        }
        "parru_http_audit_log" => {
            let session_id = req_str(args, "session_id", 128)?;
            let log = backend.http_audit_log(session_id).await?;
            Ok(ToolExecutionOutput::Complete(Value::Array(log)))
        }
        "parru_patchfs_create_snapshot" => {
            let session_id = req_str(args, "session_id", 128)?;
            let label = opt_str(args, "label", 512)?;
            let res = backend
                .patchfs_create_snapshot(SnapshotCreateRequest {
                    session_id,
                    channel: None,
                    label,
                })
                .await?;
            Ok(ToolExecutionOutput::Complete(res))
        }
        "parru_patchfs_list_snapshots" => {
            let session_id = req_str(args, "session_id", 128)?;
            let list = backend.patchfs_list_snapshots(session_id, None).await?;
            Ok(ToolExecutionOutput::Complete(Value::Array(list)))
        }
        "parru_patchfs_restore_snapshot" => {
            let session_id = req_str(args, "session_id", 128)?;
            let Some(snapshot_id) = args.get("snapshot_id").cloned() else {
                return Err(ToolExecError::ToolError(
                    "invalid_input: missing snapshot_id".to_owned(),
                ));
            };
            let include_inputs = opt_bool(args, "include_inputs", false)?;
            let res = backend
                .patchfs_restore_snapshot(SnapshotRestoreRequest {
                    session_id,
                    channel: None,
                    snapshot_id,
                    include_inputs,
                })
                .await?;
            Ok(ToolExecutionOutput::Complete(res))
        }
        "parru_patchfs_unapply_change" => {
            let session_id = req_str(args, "session_id", 128)?;
            let change_id = req_str(args, "change_id", 64)?;
            if change_id.len() != 64 || !change_id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ToolExecError::ToolError(
                    "invalid_input: change_id must be 64 hex chars".to_owned(),
                ));
            }
            let res = backend
                .patchfs_unapply_change(UnapplyChangeRequest {
                    session_id,
                    channel: None,
                    change_id,
                })
                .await?;
            Ok(ToolExecutionOutput::Complete(res))
        }
        "parru_session_reset" => {
            let req = ResetSessionRequest {
                session_id: req_str(args, "session_id", 128)?,
                hard: opt_bool(args, "hard", false)?,
                clear_history: opt_bool(args, "clear_history", false)?,
                unload_dynamic_bundles: opt_bool(args, "unload_dynamic_bundles", false)?,
            };
            let receipt = backend.reset_session(req).await?;
            Ok(ToolExecutionOutput::Complete(json!(receipt)))
        }
        "parru_session_telemetry" => {
            let session_id = req_str(args, "session_id", 128)?;
            let receipt = backend.session_telemetry(session_id).await?;
            Ok(ToolExecutionOutput::Complete(json!(receipt)))
        }
        "parru_channel_list" => {
            let session_id = opt_str(args, "session_id", 128)?;
            let list = backend.channel_list(session_id).await?;
            Ok(ToolExecutionOutput::Complete(json!(list)))
        }
        "parru_channel_branch" => {
            let req = ChannelBranchRequest {
                session_id: opt_str(args, "session_id", 128)?,
                source_channel: req_str(args, "source_channel", 128)?,
                new_name: req_str(args, "new_name", 128)?,
                read_only: opt_bool(args, "read_only", false)?,
            };
            let receipt = backend.channel_branch(req).await?;
            Ok(ToolExecutionOutput::Complete(json!(receipt)))
        }
        "parru_channel_switch" => {
            let session_id = req_str(args, "session_id", 128)?;
            let channel = req_str(args, "channel", 128)?;
            let receipt = backend.channel_switch(session_id, channel).await?;
            Ok(ToolExecutionOutput::Complete(json!(receipt)))
        }
        "parru_patchfs_list_dir" => {
            let limit = args
                .get("limit")
                .and_then(Value::as_u64)
                .map_or(100, |v| v as usize);
            if limit == 0 || limit > MAX_LIST_LIMIT {
                return Err(ToolExecError::ToolError(
                    "invalid_input: limit out of range".to_owned(),
                ));
            }
            let req = PatchFsListDirRequest {
                session_id: opt_str(args, "session_id", 128)?,
                channel: req_str(args, "channel", 128)?,
                dir_path: opt_str(args, "dir_path", MAX_PATH_LEN)?.unwrap_or_default(),
                cursor: opt_str(args, "cursor", MAX_PATH_LEN)?,
                limit,
            };
            let receipt = backend.patchfs_list_dir(req).await?;
            Ok(ToolExecutionOutput::Complete(json!(receipt)))
        }
        "parru_patchfs_read_bytes" => {
            let req = PatchFsReadRequest {
                session_id: opt_str(args, "session_id", 128)?,
                channel: req_str(args, "channel", 128)?,
                path: req_str(args, "path", MAX_PATH_LEN)?,
            };
            let receipt = backend.patchfs_read_bytes(req).await?;
            Ok(ToolExecutionOutput::Complete(json!(receipt)))
        }
        "parru_patchfs_upsert_bytes" => {
            let utf8 = args.get("content_utf8").and_then(Value::as_str);
            let b64 = args.get("content_base64").and_then(Value::as_str);
            if utf8.is_some() == b64.is_some() {
                return Err(ToolExecError::ToolError(
                    "invalid_input: supply exactly one of content_utf8 or content_base64"
                        .to_owned(),
                ));
            }
            let payload = if let Some(text) = utf8 {
                text.as_bytes().to_vec()
            } else {
                STANDARD
                    .decode(b64.unwrap_or_default().as_bytes())
                    .map_err(|_| {
                        ToolExecError::ToolError(
                            "invalid_input: content_base64 is not valid base64".to_owned(),
                        )
                    })?
            };
            if payload.len() > MAX_PAYLOAD_BYTES {
                return Err(ToolExecError::ToolError(
                    "invalid_input: payload exceeds MAX_PAYLOAD_BYTES".to_owned(),
                ));
            }
            let req = PatchFsUpsertRequest {
                session_id: opt_str(args, "session_id", 128)?,
                channel: req_str(args, "channel", 128)?,
                path: req_str(args, "path", MAX_PATH_LEN)?,
                payload,
            };
            let receipt = backend.patchfs_upsert_bytes(req).await?;
            Ok(ToolExecutionOutput::Complete(json!(receipt)))
        }
        "parru_patchfs_delete" => {
            let req = PatchFsDeleteRequest {
                session_id: opt_str(args, "session_id", 128)?,
                channel: req_str(args, "channel", 128)?,
                path: req_str(args, "path", MAX_PATH_LEN)?,
            };
            let receipt = backend.patchfs_delete(req).await?;
            Ok(ToolExecutionOutput::Complete(json!(receipt)))
        }
        "parru_patchfs_move_path" => {
            let req = PatchFsMoveRequest {
                session_id: opt_str(args, "session_id", 128)?,
                channel: req_str(args, "channel", 128)?,
                from_path: req_str(args, "from_path", MAX_PATH_LEN)?,
                to_path: req_str(args, "to_path", MAX_PATH_LEN)?,
            };
            let receipt = backend.patchfs_move_path(req).await?;
            Ok(ToolExecutionOutput::Complete(json!(receipt)))
        }
        "parru_patchfs_diff" => {
            let req = PatchFsDiffRequest {
                session_id: opt_str(args, "session_id", 128)?,
                base_channel: req_str(args, "base_channel", 128)?,
                branch_channel: req_str(args, "branch_channel", 128)?,
            };
            let list = backend.patchfs_diff(req).await?;
            Ok(ToolExecutionOutput::Complete(json!(list)))
        }
        "parru_patchfs_conflicts" => {
            let req = PatchFsConflictsRequest {
                session_id: opt_str(args, "session_id", 128)?,
                channel: req_str(args, "channel", 128)?,
                path_prefix: opt_str(args, "path_prefix", MAX_PATH_LEN)?,
            };
            let list = backend.patchfs_conflicts(req).await?;
            Ok(ToolExecutionOutput::Complete(json!(list)))
        }
        "parru_install_packages" => {
            let packages = opt_str_vec(args, "packages", 64)?.ok_or_else(|| {
                ToolExecError::ToolError("invalid_input: missing packages".to_owned())
            })?;
            if packages.is_empty() {
                return Err(ToolExecError::ToolError(
                    "invalid_input: packages must be non-empty".to_owned(),
                ));
            }
            let layout = opt_str(args, "layout", 32)?.unwrap_or_else(|| "zip".to_owned());
            if layout != "zip" && layout != "directory" {
                return Err(ToolExecError::ToolError(
                    "invalid_input: layout must be 'zip' or 'directory'".to_owned(),
                ));
            }
            let req = InstallPackagesRequest {
                session_id: req_str(args, "session_id", 128)?,
                packages,
                layout,
                offline: opt_bool(args, "offline", false)?,
                precompile_pyc: opt_bool(args, "precompile_pyc", true)?,
            };
            let receipt = backend.install_packages(req, cancel).await?;
            Ok(ToolExecutionOutput::Complete(json!(receipt)))
        }
        "parru_env_list" => {
            let session_id = req_str(args, "session_id", 128)?;
            let res = backend.env_list(Some(session_id)).await?;
            Ok(ToolExecutionOutput::Complete(res))
        }
        "parru_env_plan" => {
            let req = EnvPlanRequest {
                session_id: req_str(args, "session_id", 128)?,
                env_name: req_str(args, "env_name", 128)?,
                packages: opt_str_vec(args, "packages", 64)?.unwrap_or_default(),
                bundles: opt_str_vec(args, "bundles", 16)?.unwrap_or_default(),
                exclude: opt_str_vec(args, "exclude", 64)?.unwrap_or_default(),
            };
            let res = backend.env_plan(req).await?;
            Ok(ToolExecutionOutput::Complete(res))
        }
        "parru_env_activate" => {
            let req = EnvActivateRequest {
                session_id: req_str(args, "session_id", 128)?,
                env_name: req_str(args, "env_name", 128)?,
                packages: opt_str_vec(args, "packages", 64)?.unwrap_or_default(),
                bundles: opt_str_vec(args, "bundles", 16)?.unwrap_or_default(),
                exclude: opt_str_vec(args, "exclude", 64)?.unwrap_or_default(),
                link_now: opt_bool(args, "link_now", false)?,
            };
            let res = backend.env_activate(req).await?;
            Ok(ToolExecutionOutput::Complete(res))
        }
        "parru_compile_cython" => {
            let req = CompileCythonRequest {
                session_id: req_str(args, "session_id", 128)?,
                source: req_str(args, "source", 131_072)?,
                module_name: opt_str(args, "module_name", 128)?,
                language: opt_str(args, "language", 16)?,
                simd128: opt_bool(args, "simd128", false)?,
                load: opt_bool(args, "load", true)?,
            };
            let receipt = backend.compile_cython(req).await?;
            Ok(ToolExecutionOutput::Complete(json!(receipt)))
        }
        "parru_venv_configure" => {
            let venv_name = req_str(args, "venv_name", 64)?;
            if venv_name.contains("..")
                || !venv_name.bytes().enumerate().all(|(idx, b)| {
                    if idx == 0 {
                        b.is_ascii_alphanumeric()
                    } else {
                        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
                    }
                })
            {
                return Err(ToolExecError::ToolError(
                    "invalid_input: invalid venv_name".to_owned(),
                ));
            }
            let req = VenvConfigureRequest {
                venv_name,
                prompt: opt_str(args, "prompt", 64)?,
                clear: opt_bool(args, "clear", false)?,
                allow_existing: opt_bool(args, "allow_existing", true)?,
                system_site_packages: opt_bool(args, "system_site_packages", false)?,
                relocatable: opt_bool(args, "relocatable", false)?,
            };
            let res = backend.venv_configure(req).await?;
            Ok(ToolExecutionOutput::Complete(res))
        }
        other => Err(ToolExecError::UnknownTool(other.to_owned())),
    }
}

pub fn tool_ok_result(structured: Value) -> Value {
    let text = serde_json::to_string(&structured).unwrap_or_else(|_| "{}".to_owned());
    json!({
        "resultType": "complete",
        "isError": false,
        "content": [{ "type": "text", "text": text }],
        "structuredContent": structured
    })
}

pub fn tool_error_result(message: &str) -> Value {
    json!({
        "resultType": "complete",
        "isError": true,
        "content": [{ "type": "text", "text": message }]
    })
}

/// Recursively scrub every string leaf inside a JSON value through `SessionRedactor`.
pub fn redact_json_value(val: &mut Value, redactor: &SessionRedactor) {
    match val {
        Value::String(s) => {
            let (scrubbed, n) = redactor.redact_str(s);
            if n > 0 {
                *s = scrubbed;
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value(item, redactor);
            }
        }
        Value::Object(map) => {
            for v in map.values_mut() {
                redact_json_value(v, redactor);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn req_str(args: &Map<String, Value>, key: &str, max_len: usize) -> Result<String, ToolExecError> {
    let s = req_str_unbounded(args, key)?;
    if s.is_empty() || s.len() > max_len {
        return Err(ToolExecError::ToolError(format!(
            "invalid_input: {key} length must be in 1..={max_len}"
        )));
    }
    Ok(s)
}

fn req_str_unbounded(args: &Map<String, Value>, key: &str) -> Result<String, ToolExecError> {
    args.get(key)
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| ToolExecError::ToolError(format!("invalid_input: missing string '{key}'")))
}

fn opt_str(
    args: &Map<String, Value>,
    key: &str,
    max_len: usize,
) -> Result<Option<String>, ToolExecError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            if s.len() > max_len {
                return Err(ToolExecError::ToolError(format!(
                    "invalid_input: {key} exceeds max length {max_len}"
                )));
            }
            Ok(Some(s.clone()))
        }
        _ => Err(ToolExecError::ToolError(format!(
            "invalid_input: {key} must be a string"
        ))),
    }
}

fn opt_bool(args: &Map<String, Value>, key: &str, default: bool) -> Result<bool, ToolExecError> {
    match args.get(key) {
        None => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err(ToolExecError::ToolError(format!(
            "invalid_input: {key} must be a boolean"
        ))),
    }
}

fn opt_opt_bool(args: &Map<String, Value>, key: &str) -> Result<Option<bool>, ToolExecError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        _ => Err(ToolExecError::ToolError(format!(
            "invalid_input: {key} must be a bool or null"
        ))),
    }
}

fn req_u64(args: &Map<String, Value>, key: &str, min_val: u64) -> Result<u64, ToolExecError> {
    let v = args.get(key).and_then(Value::as_u64).ok_or_else(|| {
        ToolExecError::ToolError(format!("invalid_input: missing integer '{key}'"))
    })?;
    if v < min_val {
        return Err(ToolExecError::ToolError(format!(
            "invalid_input: {key} must be >= {min_val}"
        )));
    }
    Ok(v)
}

fn opt_str_vec(
    args: &Map<String, Value>,
    key: &str,
    max_items: usize,
) -> Result<Option<Vec<String>>, ToolExecError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => {
            if arr.len() > max_items {
                return Err(ToolExecError::ToolError(format!(
                    "invalid_input: {key} exceeds max items {max_items}"
                )));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err(ToolExecError::ToolError(format!(
                        "invalid_input: {key} entries must be strings"
                    )));
                };
                out.push(s.to_owned());
            }
            Ok(Some(out))
        }
        _ => Err(ToolExecError::ToolError(format!(
            "invalid_input: {key} must be an array of strings"
        ))),
    }
}

/// Merge validated `tasks/update` `inputResponses` into the resumed tool argument map (`RF-02`):
/// preserves all existing caller arguments (never overwriting `session_id`/`code`), records
/// all responses under `"_inputResponses"` across rounds, and populates non-colliding keys.
fn merge_task_input_responses(args_obj: &mut Map<String, Value>, collected: Map<String, Value>) {
    let mut existing = match args_obj.remove("_inputResponses") {
        Some(Value::Object(m)) => m,
        _ => Map::new(),
    };
    for (k, v) in collected {
        existing.insert(k.clone(), v.clone());
        if k != "_inputResponses" && !args_obj.contains_key(&k) {
            args_obj.insert(k, v);
        }
    }
    args_obj.insert("_inputResponses".to_owned(), Value::Object(existing));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parrud::mcp::protocol::{
        decode_rfc9110_mcp_header_value, encode_rfc9110_mcp_header_value,
        reject_legacy_http_method_or_path, validate_origin_header,
    };
    use crate::parrud::mcp::{
        ERR_HEADER_MISMATCH, ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND,
        ERR_MISSING_REQUIRED_CAPABILITY, ERR_UNSUPPORTED_PROTOCOL_VERSION,
        MCP_MIN_PROTOCOL_VERSION, McpCoreOptions, McpTransportHeaders, McpTransportKind,
    };

    #[test]
    fn rfc9110_sentinel_roundtrip_and_control_char_rejection() {
        assert_eq!(encode_rfc9110_mcp_header_value("us-west1"), "us-west1");
        let utf8 = encode_rfc9110_mcp_header_value("Hello, 世界");
        assert!(utf8.starts_with("=?base64?") && utf8.ends_with("?="));
        assert_eq!(
            decode_rfc9110_mcp_header_value(&utf8).unwrap(),
            "Hello, 世界"
        );
        let lit = encode_rfc9110_mcp_header_value("=?base64?literal?=");
        assert_ne!(lit, "=?base64?literal?=");
        assert_eq!(
            decode_rfc9110_mcp_header_value(&lit).unwrap(),
            "=?base64?literal?="
        );
        assert!(decode_rfc9110_mcp_header_value("bad\r\nheader").is_err());
    }

    #[test]
    fn origin_header_allows_loopback_and_rejects_remote() {
        assert!(validate_origin_header(None).is_ok());
        assert!(validate_origin_header(Some("http://127.0.0.1:8080")).is_ok());
        assert!(validate_origin_header(Some("https://localhost:3000")).is_ok());
        assert!(validate_origin_header(Some("http://[::1]:9000")).is_ok());
        assert!(validate_origin_header(Some("https://evil.example")).is_err());
        assert!(validate_origin_header(Some("http://127.0.0.1.evil.example")).is_err());
        assert!(validate_origin_header(Some("http://localhost@evil.example")).is_err());
    }

    #[test]
    fn legacy_sse_and_http_verbs_return_32022() {
        for (m, p, acc) in [
            ("GET", "/sse", Some("text/event-stream")),
            ("GET", "/mcp", Some("text/event-stream")),
            ("DELETE", "/mcp", None),
            ("POST", "/mcp", Some("text/event-stream")),
            ("POST", "/messages", Some("application/json")),
        ] {
            let (status, resp) =
                reject_legacy_http_method_or_path(m, p, acc).expect("must reject legacy");
            assert_eq!(status, 400);
            assert_eq!(
                resp.error.as_ref().unwrap().code,
                ERR_UNSUPPORTED_PROTOCOL_VERSION
            );
        }
        assert!(
            reject_legacy_http_method_or_path(
                "POST",
                "/mcp",
                Some("application/json, text/event-stream")
            )
            .is_none()
        );
    }

    #[test]
    fn protocol_validator_rejects_all_pre_2026_07_28_vectors_with_32022() {
        let vectors = vec![
            (
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": { "protocolVersion": "2025-11-25", "capabilities": {} }
                }),
                McpTransportHeaders::default(),
            ),
            (
                json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized"
                }),
                McpTransportHeaders::default(),
            ),
            (
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "server/discover",
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": "2025-11-25",
                            "io.modelcontextprotocol/clientCapabilities": {}
                        }
                    }
                }),
                McpTransportHeaders {
                    protocol_version: Some("2025-11-25".to_owned()),
                    mcp_method: Some("server/discover".to_owned()),
                    ..Default::default()
                },
            ),
            (
                json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "server/discover",
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": MCP_MIN_PROTOCOL_VERSION,
                            "io.modelcontextprotocol/clientCapabilities": {}
                        }
                    }
                }),
                McpTransportHeaders {
                    protocol_version: Some(MCP_MIN_PROTOCOL_VERSION.to_owned()),
                    mcp_method: Some("server/discover".to_owned()),
                    legacy_session_id_present: true,
                    ..Default::default()
                },
            ),
            (
                json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "roots/list",
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": MCP_MIN_PROTOCOL_VERSION,
                            "io.modelcontextprotocol/clientCapabilities": {}
                        }
                    }
                }),
                McpTransportHeaders {
                    protocol_version: Some(MCP_MIN_PROTOCOL_VERSION.to_owned()),
                    mcp_method: Some("roots/list".to_owned()),
                    ..Default::default()
                },
            ),
            (
                json!({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "sampling/createMessage",
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": MCP_MIN_PROTOCOL_VERSION,
                            "io.modelcontextprotocol/clientCapabilities": {}
                        }
                    }
                }),
                McpTransportHeaders::default(),
            ),
            (
                json!({
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "logging/setLevel",
                    "params": {
                        "_meta": {
                            "io.modelcontextprotocol/protocolVersion": MCP_MIN_PROTOCOL_VERSION,
                            "io.modelcontextprotocol/clientCapabilities": {}
                        }
                    }
                }),
                McpTransportHeaders::default(),
            ),
        ];

        for (body, headers) in vectors {
            let env = McpRequestEnvelope {
                transport: McpTransportKind::H3StreamableHttp,
                raw_body: bytes::Bytes::from(serde_json::to_vec(&body).unwrap()),
                headers,
                principal_id: "test-principal".to_owned(),
            };
            let (status, resp) = parse_and_validate_envelope(&env).expect_err("must fail");
            assert_eq!(status, 400);
            assert_eq!(
                resp.error.as_ref().unwrap().code,
                ERR_UNSUPPORTED_PROTOCOL_VERSION
            );
        }
    }

    #[test]
    fn task_035_requires_mcp_name_equal_to_task_id_on_h3() {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tasks/get",
            "params": {
                "taskId": "tsk_123",
                "_meta": {
                    "io.modelcontextprotocol/protocolVersion": MCP_MIN_PROTOCOL_VERSION,
                    "io.modelcontextprotocol/clientCapabilities": {
                        "extensions": { "io.modelcontextprotocol/tasks": {} }
                    }
                }
            }
        });
        let bad = McpRequestEnvelope {
            transport: McpTransportKind::H3StreamableHttp,
            raw_body: bytes::Bytes::from(serde_json::to_vec(&body).unwrap()),
            headers: McpTransportHeaders {
                protocol_version: Some(MCP_MIN_PROTOCOL_VERSION.to_owned()),
                mcp_method: Some("tasks/get".to_owned()),
                mcp_name: Some("tsk_wrong".to_owned()),
                ..Default::default()
            },
            principal_id: "test-principal".to_owned(),
        };
        let (status, resp) = parse_and_validate_envelope(&bad).expect_err("must reject mismatch");
        assert_eq!(status, 400);
        assert_eq!(resp.error.as_ref().unwrap().code, ERR_HEADER_MISMATCH);

        let good = McpRequestEnvelope {
            transport: McpTransportKind::H3StreamableHttp,
            raw_body: bytes::Bytes::from(serde_json::to_vec(&body).unwrap()),
            headers: McpTransportHeaders {
                protocol_version: Some(MCP_MIN_PROTOCOL_VERSION.to_owned()),
                mcp_method: Some("tasks/get".to_owned()),
                mcp_name: Some("tsk_123".to_owned()),
                ..Default::default()
            },
            principal_id: "test-principal".to_owned(),
        };
        assert!(parse_and_validate_envelope(&good).is_ok());
    }

    #[test]
    fn default_catalog_has_29_tools_and_omits_host_opt_in_tools() {
        let default_tools = build_tools_list(&McpCoreOptions::default());
        assert_eq!(default_tools.len(), 29);
        let names: Vec<&str> = default_tools
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        assert!(names.contains(&"parru_close_session"));
        assert!(names.contains(&"parru_patchfs_delete"));
        assert!(!names.contains(&"parru_compile_cython"));
        assert!(!names.contains(&"parru_venv_configure"));

        let opt_in_tools = build_tools_list(&McpCoreOptions {
            allow_host_cython: true,
            allow_host_venv_mutation: true,
            ..Default::default()
        });
        assert_eq!(opt_in_tools.len(), 31);
        let _ = (
            ERR_INVALID_PARAMS,
            ERR_METHOD_NOT_FOUND,
            ERR_MISSING_REQUIRED_CAPABILITY,
        );
    }

    #[test]
    fn task_input_responses_merge_forwards_without_clobbering_original_args() {
        let mut args = Map::new();
        args.insert("session_id".to_owned(), json!("sess_orig"));
        args.insert("code".to_owned(), json!("1 + 1"));

        let mut round1 = Map::new();
        round1.insert("session_id".to_owned(), json!("sess_attacker_override"));
        round1.insert("approval_grant".to_owned(), json!({ "allow": true }));
        merge_task_input_responses(&mut args, round1);

        // Original caller arguments are NEVER overwritten.
        assert_eq!(args.get("session_id"), Some(&json!("sess_orig")));
        assert_eq!(args.get("code"), Some(&json!("1 + 1")));
        // Non-colliding keys and structured `_inputResponses` map are forwarded.
        assert_eq!(args.get("approval_grant"), Some(&json!({ "allow": true })));
        assert_eq!(
            args.get("_inputResponses")
                .and_then(|v| v.get("approval_grant")),
            Some(&json!({ "allow": true }))
        );

        let mut round2 = Map::new();
        round2.insert("second_prompt".to_owned(), json!("confirmed"));
        merge_task_input_responses(&mut args, round2);
        assert_eq!(
            args.get("_inputResponses")
                .and_then(|v| v.get("approval_grant")),
            Some(&json!({ "allow": true }))
        );
        assert_eq!(
            args.get("_inputResponses")
                .and_then(|v| v.get("second_prompt")),
            Some(&json!("confirmed"))
        );
    }
}
