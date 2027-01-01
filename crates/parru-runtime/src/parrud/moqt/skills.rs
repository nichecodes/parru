//! Progressive Agent Skills publisher for experimental ALPN `"moqt"`
//! (`draft-jennings-agentproto-mcp-over-moqt-01` §6).
//!
//! All skills are immutable, statically compiled definitions (zero host filesystem
//! scanning, zero ambient secret leakage). Clients discover the compact index/registry
//! first, fetch lightweight per-skill `metadata` (with base64url SHA-256
//! `instructionsHash`), and fetch full `instructions` lazily ONLY when selected.
//!
//! Inherits `#![forbid(unsafe_code)]` from crate root.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};

use super::broker::{FullTrackName, MoqtBroker};

const PRIORITY_SKILLS_REGISTRY: u8 = 45;
const PRIORITY_SKILLS_INSTRUCTIONS: u8 = 50;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillSummary {
    pub id: String,
    pub version: String,
    pub description: String,
    pub triggers: Vec<String>,
    pub server_execution: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkillMetadata {
    pub id: String,
    pub version: String,
    pub description: String,
    pub triggers: Vec<String>,
    pub required_tools: Vec<String>,
    /// Base64url (no pad) SHA-256 of the UTF-8 instructions object.
    pub instructions_hash: String,
    pub server_execution: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedSkillInstructions {
    pub id: String,
    pub version: String,
    pub instructions_hash: String,
    pub instructions: String,
    pub hash_verified: bool,
}

struct BuiltinSkill {
    id: &'static str,
    version: &'static str,
    description: &'static str,
    triggers: &'static [&'static str],
    required_tools: &'static [&'static str],
    instructions: &'static str,
}

const BUILTIN_SKILLS: &[BuiltinSkill] = &[
    BuiltinSkill {
        id: "sandbox-python-analysis",
        version: "1.0.0",
        description: "Run stateful CPython 3.15.3 scientific analysis inside a Wasm64 sandbox with explicit memory/time caps.",
        triggers: &["/analyze", "python sandbox", "numpy", "scipy", "polars"],
        required_tools: &[
            "parru_session_create",
            "parru_link_bundle",
            "parru_eval_cell",
            "parru_session_telemetry",
            "parru_close_session",
        ],
        instructions: "\
# Skill: sandbox-python-analysis\n\n\
1. Create a dynamic session via `parru_session_create` (explicit `session_id` returned).\n\
2. Link only the needed scientific bundles via `parru_link_bundle` (e.g. `numpy`, `scipy`, `polars`).\n\
3. Write outputs exclusively under `/work/**`; `/lib/**` and `/inputs/**` are read-only.\n\
4. Inspect `parru_session_telemetry` for memory usage and `output_truncated` / `truncated_cell_count`.\n\
5. Always release resources with `parru_close_session` when finished.\n",
    },
    BuiltinSkill {
        id: "patchfs-cow-workflow",
        version: "1.0.0",
        description: "Branch DuckDB PatchFS channels, snapshot before risky edits, inspect structured conflicts, and roll back cleanly.",
        triggers: &["/snapshot", "patchfs", "branch", "rollback", "restore"],
        required_tools: &[
            "parru_channel_branch",
            "parru_patchfs_create_snapshot",
            "parru_patchfs_diff",
            "parru_patchfs_restore_snapshot",
            "parru_patchfs_unapply_change",
            "parru_patchfs_delete",
        ],
        instructions: "\
# Skill: patchfs-cow-workflow\n\n\
1. Capture a baseline with `parru_patchfs_create_snapshot` before mutating `/work/**`.\n\
2. Use `parru_channel_branch` for speculative edits and compare via `parru_patchfs_diff`.\n\
3. Inspect conflicts via `parru_patchfs_conflicts` (PatchFS never writes inline conflict markers).\n\
4. Roll back writable `/work/**` state with `parru_patchfs_restore_snapshot` (preserves `/inputs/**`), \
or reverse a single change with `parru_patchfs_unapply_change`.\n",
    },
    BuiltinSkill {
        id: "http-rule-broker",
        version: "1.0.0",
        description: "Inspect declarative HttpRule egress policies, handle MRTR approval prompts, and audit redacted egress decisions.",
        triggers: &["/egress", "http policy", "audit log", "permissions"],
        required_tools: &[
            "parru_describe_permissions",
            "parru_http_audit_log",
            "parru_eval_cell",
        ],
        instructions: "\
# Skill: http-rule-broker\n\n\
1. Call `parru_describe_permissions` first to inspect allowed hosts, path prefixes, methods, and PatchFS RO/RW ACLs.\n\
2. Never pass raw credentials in Python source; rely on host-brokered `HttpRule` placeholder substitution.\n\
3. If `parru_eval_cell` returns `resultType: \"input_required\"`, review `inputRequests` and submit client approval via MRTR retry or `tasks/update`.\n\
4. Verify egress behavior with `parru_http_audit_log`.\n",
    },
];

pub fn compute_instructions_hash(instructions: &str) -> String {
    let digest = Sha256::digest(instructions.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

pub fn verify_skill_instructions_hash(metadata: &SkillMetadata, instructions: &str) -> bool {
    compute_instructions_hash(instructions) == metadata.instructions_hash
}

#[derive(Clone, Default)]
pub struct MoqtSkillsPublisher;

impl MoqtSkillsPublisher {
    pub fn new() -> Self {
        Self
    }

    /// Seed both canonical `draft-jennings` (`("mcp", "parru", "skills", ...)`)
    /// and concise Parru (`("parru", "skills", ...)`) progressive tracks into `broker`.
    pub fn seed_broker(&self, broker: &MoqtBroker) {
        let mut summaries = Vec::with_capacity(BUILTIN_SKILLS.len());

        for skill in BUILTIN_SKILLS {
            let hash = compute_instructions_hash(skill.instructions);
            let summary = SkillSummary {
                id: skill.id.to_owned(),
                version: skill.version.to_owned(),
                description: skill.description.to_owned(),
                triggers: skill.triggers.iter().map(|s| (*s).to_owned()).collect(),
                server_execution: false,
            };
            summaries.push(summary);

            let meta = SkillMetadata {
                id: skill.id.to_owned(),
                version: skill.version.to_owned(),
                description: skill.description.to_owned(),
                triggers: skill.triggers.iter().map(|s| (*s).to_owned()).collect(),
                required_tools: skill
                    .required_tools
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
                instructions_hash: hash,
                server_execution: false,
            };
            let meta_bytes = Bytes::from(serde_json::to_vec(&meta).unwrap_or_default());
            let instr_bytes = Bytes::from(skill.instructions.as_bytes().to_vec());

            // Canonical `draft-jennings` §6.1 tracks.
            let canon_meta = FullTrackName::new(["mcp", "parru", "skills", skill.id], "metadata");
            let canon_instr =
                FullTrackName::new(["mcp", "parru", "skills", skill.id], "instructions");
            broker.publish_object(
                &canon_meta,
                meta_bytes.clone(),
                PRIORITY_SKILLS_REGISTRY,
                true,
                true,
                true,
            );
            broker.publish_object(
                &canon_instr,
                instr_bytes.clone(),
                PRIORITY_SKILLS_INSTRUCTIONS,
                true,
                true,
                true,
            );

            // Concise Parru direct alias tracks (`parru/skills/<name>`).
            let alias_meta = FullTrackName::new(["parru", "skills", skill.id], "metadata");
            let alias_instr = FullTrackName::new(["parru", "skills", skill.id], "instructions");
            broker.publish_object(
                &alias_meta,
                meta_bytes,
                PRIORITY_SKILLS_REGISTRY,
                true,
                true,
                true,
            );
            broker.publish_object(
                &alias_instr,
                instr_bytes,
                PRIORITY_SKILLS_INSTRUCTIONS,
                true,
                true,
                true,
            );
        }

        let registry_doc = json!({
            "schemaVersion": 1,
            "cacheScope": "public",
            "ttlMs": 300_000,
            "skills": summaries
        });
        let reg_bytes = Bytes::from(serde_json::to_vec(&registry_doc).unwrap_or_default());

        let canon_reg = FullTrackName::new(["mcp", "parru", "skills"], "registry");
        broker.publish_object(
            &canon_reg,
            reg_bytes.clone(),
            PRIORITY_SKILLS_REGISTRY,
            true,
            true,
            true,
        );

        let alias_idx = FullTrackName::new(["parru", "skills"], "index");
        broker.publish_object(
            &alias_idx,
            reg_bytes,
            PRIORITY_SKILLS_REGISTRY,
            true,
            true,
            true,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parrud::moqt::broker::{
        DEFAULT_GLOBAL_BROKER_MAX_BYTES, DEFAULT_SUBSCRIBER_QUEUE_CAP,
    };

    #[test]
    fn progressive_skills_seed_and_sha256_verify() {
        let broker = MoqtBroker::new(
            DEFAULT_GLOBAL_BROKER_MAX_BYTES,
            DEFAULT_SUBSCRIBER_QUEUE_CAP,
        );
        MoqtSkillsPublisher::new().seed_broker(&broker);

        let idx_objs = broker.fetch_latest(&FullTrackName::new(["parru", "skills"], "index"));
        assert_eq!(idx_objs.len(), 1);
        let idx: serde_json::Value = serde_json::from_slice(&idx_objs[0].payload).unwrap();
        let skills = idx["skills"].as_array().unwrap();
        assert_eq!(skills.len(), 3);

        for s in skills {
            let id = s["id"].as_str().unwrap();
            let meta_objs =
                broker.fetch_latest(&FullTrackName::new(["parru", "skills", id], "metadata"));
            let instr_objs =
                broker.fetch_latest(&FullTrackName::new(["parru", "skills", id], "instructions"));
            assert_eq!(meta_objs.len(), 1);
            assert_eq!(instr_objs.len(), 1);
            let meta: SkillMetadata = serde_json::from_slice(&meta_objs[0].payload).unwrap();
            let instr = std::str::from_utf8(&instr_objs[0].payload).unwrap();
            assert!(verify_skill_instructions_hash(&meta, instr));
        }
    }
}
