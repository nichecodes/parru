//! MCP `2026-07-28` `server/discover`, full 29-default + 2-opt-in JSON Schema
//! 2020-12 tool catalog, `parru://capabilities` resource, and MoQT catalog builder.
//!
//! Inherits `#![forbid(unsafe_code)]` from crate root.

use serde_json::{Value, json};

use super::{
    MAX_CODE_BYTES, MAX_LIST_LIMIT, MAX_PATH_LEN, MAX_PAYLOAD_BYTES, MCP_SUPPORTED_VERSIONS,
    MCP_TASKS_EXTENSION_ID, META_SERVER_INFO, McpCoreOptions,
};

pub const CAPABILITIES_RESOURCE_URI: &str = "parru://capabilities";

pub const SERVER_INSTRUCTIONS: &str = "\
Parru stateless Wasm64 CPython 3.15.3 warm-session and DuckDB PatchFS control plane. \
Pass explicit session_id and channel identifiers on every call. \
Host filesystem paths and raw secret values are never exposed.";

fn build_capabilities_object() -> Value {
    json!({
        "tools": {},
        "resources": {},
        "extensions": {
            MCP_TASKS_EXTENSION_ID: {}
        }
    })
}

/// Build the normative MCP `2026-07-28` `server/discover` result object.
pub fn build_discover_result(opts: &McpCoreOptions) -> Value {
    json!({
        "resultType": "complete",
        "supportedVersions": MCP_SUPPORTED_VERSIONS,
        "capabilities": build_capabilities_object(),
        "_meta": {
            META_SERVER_INFO: {
                "name": "parrud",
                "version": opts.server_version
            }
        },
        "instructions": SERVER_INSTRUCTIONS,
        "ttlMs": 300_000,
        "cacheScope": "public"
    })
}

/// Build the authoritative server-scope MoQT catalog object (`draft-jennings` §4.1).
pub fn build_moqt_catalog(opts: &McpCoreOptions) -> Value {
    json!({
        "supportedVersions": MCP_SUPPORTED_VERSIONS,
        "capabilities": build_capabilities_object(),
        "_meta": {
            META_SERVER_INFO: {
                "name": "parrud",
                "version": opts.server_version
            }
        },
        "instructions": SERVER_INSTRUCTIONS,
        "tools": build_tools_list(opts),
        "resources": build_resources_list(),
        "resourceTemplates": [],
        "prompts": [],
        "ttlMs": 300_000,
        "cacheScope": "public"
    })
}

pub fn build_resources_list() -> Vec<Value> {
    vec![json!({
        "uri": CAPABILITIES_RESOURCE_URI,
        "name": "parru_capabilities",
        "description": "Parru warm-session, PatchFS backend, PQC transport, and secret-boundary capabilities.",
        "mimeType": "application/json"
    })]
}

fn ro_annotations() -> Value {
    json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true
    })
}

fn tool_def(
    name: &str,
    description: &str,
    input_schema: Value,
    annotations: Option<Value>,
) -> Value {
    let mut map = serde_json::Map::new();
    map.insert("name".to_owned(), json!(name));
    map.insert("description".to_owned(), json!(description));
    map.insert("inputSchema".to_owned(), input_schema);
    if let Some(ann) = annotations {
        map.insert("annotations".to_owned(), ann);
    }
    Value::Object(map)
}

/// Complete Gate 2C tool catalog:
/// - **29 default tools** (27 existing `mcp_server.py` defaults + `parru_close_session` + `parru_patchfs_delete`)
/// - **2 explicit host-developer opt-in tools** (`parru_compile_cython`, `parru_venv_configure`),
///   STRICTLY omitted by default unless explicitly opted in.
pub fn build_tools_list(opts: &McpCoreOptions) -> Vec<Value> {
    let mut tools = vec![
        // 1. session_create
        tool_def(
            "parru_session_create",
            "Create a warm Parru REPL session bound to a PatchFS channel.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "session_id": { "type": ["string", "null"], "maxLength": 128 },
                    "channel": { "type": "string", "minLength": 1, "maxLength": 128, "default": "main" },
                    "allowed_bundles": { "type": ["array", "null"], "items": { "type": "string" }, "maxItems": 32 },
                    "packages": { "type": ["array", "null"], "items": { "type": "string" }, "maxItems": 64 },
                    "scientific": { "type": "boolean", "default": false },
                    "allow_scientific_v128": { "type": "boolean", "default": false },
                    "dynamic": { "type": ["boolean", "null"] },
                    "bundles": { "type": ["array", "null"], "items": { "type": "string" }, "maxItems": 16 },
                    "auto_link_bundles": { "type": "boolean", "default": false },
                    "env": { "type": ["string", "null"], "maxLength": 128 }
                }
            }),
            None,
        ),
        // 2. close_session (NEW Gate 2C / D06-20)
        tool_def(
            "parru_close_session",
            "Close a warm Parru session, release all SecretSpec leases, and reclaim Wasm/PatchFS resources.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "missing_ok": { "type": "boolean", "default": true }
                }
            }),
            Some(json!({ "destructiveHint": true, "idempotentHint": true })),
        ),
        // 3. link_bundle
        tool_def(
            "parru_link_bundle",
            "Dynamically link a Wasm64 dylink.0 bundle (e.g. numpy, scipy) into a live session.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id", "bundle"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "bundle": { "type": "string", "minLength": 1, "maxLength": 64 }
                }
            }),
            None,
        ),
        // 4. list_bundles
        tool_def(
            "parru_list_bundles",
            "List allowed, linked, and dynamically linkable bundles for a session.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 }
                }
            }),
            Some(ro_annotations()),
        ),
        // 5. eval_cell
        tool_def(
            "parru_eval_cell",
            "Evaluate Python source inside an existing warm Parru session.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id", "code"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "code": { "type": "string", "maxLength": MAX_CODE_BYTES },
                    "store_history": { "type": "boolean", "default": true },
                    "silent": { "type": "boolean", "default": false },
                    "filename": { "type": ["string", "null"], "maxLength": MAX_PATH_LEN },
                    "as_task": { "type": "boolean", "default": false }
                }
            }),
            None,
        ),
        // 6. session_cancel
        tool_def(
            "parru_session_cancel",
            "Signal a running cell out-of-band only if the supplied ID is current.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id", "cell_id"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "cell_id": { "type": "integer", "minimum": 1 }
                }
            }),
            None,
        ),
        // 7. session_active_cell
        tool_def(
            "parru_session_active_cell",
            "Read the cancellable cell ID without waiting for evaluation.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 }
                }
            }),
            Some(json!({ "readOnlyHint": true, "destructiveHint": false })),
        ),
        // 8. describe_permissions
        tool_def(
            "parru_describe_permissions",
            "Show effective file access, HTTP routes and host function names.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 }
                }
            }),
            Some(json!({ "readOnlyHint": true, "destructiveHint": false })),
        ),
        // 9. http_audit_log
        tool_def(
            "parru_http_audit_log",
            "Read the session's redacted HTTP egress decisions.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 }
                }
            }),
            Some(json!({ "readOnlyHint": true, "destructiveHint": false })),
        ),
        // 10. patchfs_create_snapshot
        tool_def(
            "parru_patchfs_create_snapshot",
            "Capture a copy-on-write snapshot of the current channel.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "label": { "type": ["string", "null"], "maxLength": 512 }
                }
            }),
            Some(json!({ "destructiveHint": false })),
        ),
        // 11. patchfs_list_snapshots
        tool_def(
            "parru_patchfs_list_snapshots",
            "List immutable snapshot receipts for the current channel.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 }
                }
            }),
            Some(json!({ "readOnlyHint": true, "destructiveHint": false })),
        ),
        // 12. patchfs_restore_snapshot
        tool_def(
            "parru_patchfs_restore_snapshot",
            "Restore writable files on the current channel and record the change.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id", "snapshot_id"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "snapshot_id": { "type": ["string", "integer"] },
                    "include_inputs": { "type": "boolean", "default": false }
                }
            }),
            Some(json!({ "destructiveHint": true })),
        ),
        // 13. patchfs_unapply_change
        tool_def(
            "parru_patchfs_unapply_change",
            "Reverse one PatchFS change in the session's current channel.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id", "change_id"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "change_id": { "type": "string", "pattern": "^[a-fA-F0-9]{64}$" }
                }
            }),
            Some(json!({ "destructiveHint": true })),
        ),
        // 14. session_reset
        tool_def(
            "parru_session_reset",
            "Reset a warm Parru session namespace (soft or hard).",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "hard": { "type": "boolean", "default": false },
                    "clear_history": { "type": "boolean", "default": false },
                    "unload_dynamic_bundles": { "type": "boolean", "default": false }
                }
            }),
            None,
        ),
        // 15. session_telemetry
        tool_def(
            "parru_session_telemetry",
            "Inspect telemetry, loaded bundles, and memory usage for a warm session.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 }
                }
            }),
            Some(ro_annotations()),
        ),
        // 16. channel_list
        tool_def(
            "parru_channel_list",
            "List all branchable PatchFS channels in a session or shared workspace.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "session_id": { "type": ["string", "null"], "minLength": 1, "maxLength": 128 }
                }
            }),
            Some(ro_annotations()),
        ),
        // 17. channel_branch
        tool_def(
            "parru_channel_branch",
            "Fork an existing PatchFS channel into a new branch in O(1) logical time.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["source_channel", "new_name"],
                "properties": {
                    "source_channel": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "new_name": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "read_only": { "type": "boolean", "default": false },
                    "session_id": { "type": ["string", "null"], "minLength": 1, "maxLength": 128 }
                }
            }),
            None,
        ),
        // 18. channel_switch
        tool_def(
            "parru_channel_switch",
            "Rebind a warm session to another PatchFS channel by name or opaque token.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id", "channel"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "channel": { "type": "string", "minLength": 1, "maxLength": 128 }
                }
            }),
            None,
        ),
        // 19. patchfs_list_dir
        tool_def(
            "parru_patchfs_list_dir",
            "Cursor-paginated immediate directory listing on a PatchFS channel.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["channel"],
                "properties": {
                    "channel": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "dir_path": { "type": "string", "maxLength": MAX_PATH_LEN, "default": "" },
                    "cursor": { "type": ["string", "null"], "maxLength": MAX_PATH_LEN },
                    "limit": { "type": "integer", "minimum": 1, "maximum": MAX_LIST_LIMIT, "default": 100 },
                    "session_id": { "type": ["string", "null"], "minLength": 1, "maxLength": 128 }
                }
            }),
            Some(ro_annotations()),
        ),
        // 20. patchfs_read_bytes
        tool_def(
            "parru_patchfs_read_bytes",
            "Read a uniform byte stream from a PatchFS channel.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["channel", "path"],
                "properties": {
                    "channel": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "path": { "type": "string", "minLength": 1, "maxLength": MAX_PATH_LEN },
                    "session_id": { "type": ["string", "null"], "minLength": 1, "maxLength": 128 }
                }
            }),
            Some(ro_annotations()),
        ),
        // 21. patchfs_upsert_bytes
        tool_def(
            "parru_patchfs_upsert_bytes",
            "Create or replace a uniform byte stream on a writable PatchFS channel.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["channel", "path"],
                "properties": {
                    "channel": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "path": { "type": "string", "minLength": 1, "maxLength": MAX_PATH_LEN },
                    "content_utf8": { "type": ["string", "null"], "maxLength": MAX_PAYLOAD_BYTES },
                    "content_base64": { "type": ["string", "null"], "maxLength": MAX_PAYLOAD_BYTES * 2 },
                    "session_id": { "type": ["string", "null"], "minLength": 1, "maxLength": 128 }
                }
            }),
            None,
        ),
        // 22. patchfs_delete (NEW Gate 2C)
        tool_def(
            "parru_patchfs_delete",
            "Delete a byte stream or directory on a writable PatchFS channel (ACL-enforced; denies /lib/**, /inputs/**, /secrets/**).",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["channel", "path"],
                "properties": {
                    "channel": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "path": { "type": "string", "minLength": 1, "maxLength": MAX_PATH_LEN },
                    "session_id": { "type": ["string", "null"], "minLength": 1, "maxLength": 128 }
                }
            }),
            Some(json!({ "destructiveHint": true })),
        ),
        // 23. patchfs_move_path
        tool_def(
            "parru_patchfs_move_path",
            "Atomically move or rename a byte stream or directory on a PatchFS channel.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["channel", "from_path", "to_path"],
                "properties": {
                    "channel": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "from_path": { "type": "string", "minLength": 1, "maxLength": MAX_PATH_LEN },
                    "to_path": { "type": "string", "minLength": 1, "maxLength": MAX_PATH_LEN },
                    "session_id": { "type": ["string", "null"], "minLength": 1, "maxLength": 128 }
                }
            }),
            None,
        ),
        // 24. patchfs_diff
        tool_def(
            "parru_patchfs_diff",
            "Compute metadata-only cross-channel diff without touching payload chunks.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["base_channel", "branch_channel"],
                "properties": {
                    "base_channel": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "branch_channel": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "session_id": { "type": ["string", "null"], "minLength": 1, "maxLength": 128 }
                }
            }),
            Some(ro_annotations()),
        ),
        // 25. patchfs_conflicts
        tool_def(
            "parru_patchfs_conflicts",
            "List unresolved structured PatchFS conflicts (zero inline conflict markers).",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["channel"],
                "properties": {
                    "channel": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "path_prefix": { "type": ["string", "null"], "maxLength": MAX_PATH_LEN },
                    "session_id": { "type": ["string", "null"], "minLength": 1, "maxLength": 128 }
                }
            }),
            Some(ro_annotations()),
        ),
        // 26. install_packages
        tool_def(
            "parru_install_packages",
            "Resolve, SHA-256 verify, and install pure-Python packages into a warm session's PatchFS /lib/site-packages.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id", "packages"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "packages": { "type": "array", "items": { "type": "string" }, "minItems": 1, "maxItems": 64 },
                    "layout": { "type": "string", "enum": ["zip", "directory"], "default": "zip" },
                    "offline": { "type": "boolean", "default": false },
                    "precompile_pyc": { "type": "boolean", "default": true },
                    "as_task": { "type": "boolean", "default": false }
                }
            }),
            None,
        ),
        // 27. env_list
        tool_def(
            "parru_env_list",
            "List Tier-2 Python environments and the active env for a warm session.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 }
                }
            }),
            Some(ro_annotations()),
        ),
        // 28. env_plan
        tool_def(
            "parru_env_plan",
            "Compute and validate a Tier-2 environment subset against Tier-1 supply.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id", "env_name"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "env_name": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "packages": { "type": ["array", "null"], "items": { "type": "string" }, "maxItems": 64 },
                    "bundles": { "type": ["array", "null"], "items": { "type": "string" }, "maxItems": 16 },
                    "exclude": { "type": ["array", "null"], "items": { "type": "string" }, "maxItems": 64 }
                }
            }),
            Some(ro_annotations()),
        ),
        // 29. env_activate
        tool_def(
            "parru_env_activate",
            "Activate a validated Tier-2 Python environment inside a live warm session.",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id", "env_name"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "env_name": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "packages": { "type": ["array", "null"], "items": { "type": "string" }, "maxItems": 64 },
                    "bundles": { "type": ["array", "null"], "items": { "type": "string" }, "maxItems": 16 },
                    "exclude": { "type": ["array", "null"], "items": { "type": "string" }, "maxItems": 64 },
                    "link_now": { "type": "boolean", "default": false }
                }
            }),
            None,
        ),
    ];

    // 30. Explicit opt-in ONLY: compile_cython
    if opts.allow_host_cython {
        tools.push(tool_def(
            "parru_compile_cython",
            "Compile Cython .pyx source for freestanding Wasm64 dylink.0 and load it into a live session (explicit host-developer opt-in only).",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["session_id", "source"],
                "properties": {
                    "session_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "source": { "type": "string", "minLength": 1, "maxLength": 131072 },
                    "module_name": { "type": ["string", "null"] },
                    "language": { "type": ["string", "null"], "enum": ["c", "c++", null] },
                    "simd128": { "type": "boolean", "default": false },
                    "load": { "type": "boolean", "default": true }
                }
            }),
            None,
        ));
    }

    // 31. Explicit opt-in ONLY: venv_configure
    if opts.allow_host_venv_mutation {
        tools.push(tool_def(
            "parru_venv_configure",
            "Create or update a host uv virtualenv under the private managed venv root using a single safe venv_name identifier (explicit host-developer opt-in only).",
            json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["venv_name"],
                "properties": {
                    "venv_name": { "type": "string", "minLength": 1, "maxLength": 64, "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$" },
                    "prompt": { "type": ["string", "null"], "maxLength": 64 },
                    "clear": { "type": "boolean", "default": false },
                    "allow_existing": { "type": "boolean", "default": true },
                    "system_site_packages": { "type": "boolean", "default": false },
                    "relocatable": { "type": "boolean", "default": false }
                }
            }),
            None,
        ));
    }

    tools
}
