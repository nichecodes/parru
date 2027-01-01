//! Strictly isolated experimental QUIC ALPN `"moqt"` subsystem implementing
//! `draft-jennings-agentproto-mcp-over-moqt-01` over a self-contained IETF MOQT
//! wire layer (`#![forbid(unsafe_code)]`, zero external MoQT crates).
//!
//! Isolation guarantees:
//! - Independent connection semaphore (`MAX_MOQT_CONNS = 16`), stream & rate limits
//! - Every spawned connection & stream task wrapped in `FutureExt::catch_unwind`
//! - Bounded `16 MiB` global broker RAM cap + `64`-item non-blocking subscriber queues
//!   (`try_send` ONLY -> slow subscribers evicted with `PUBLISH_DONE(TooFarBehind)`)
//! - ONE persistent stateful `RedactionStream` per task log channel (`write_chunk` per
//!   chunk, `end_region` ONLY at EOF -> zero cross-chunk secret leakage!)
//! - Independent child `CancellationToken` subtree & ZERO increment of
//!   `IdleTracker::open_control_streams` (experimental `moqt` can never DoS `h3`,
//!   CLI, running Wasm actors, or `600 s` idle exit).

pub mod broker;
pub mod client;
pub mod isolation;
pub mod mcp_adapter;
pub mod session;
pub mod skills;
pub mod wire;

pub use broker::{
    BrokerDelivery, FullTrackName, MoqtBroker, MoqtStoredObject, MoqtTaskEventSink, SubscriberId,
};
pub use client::{MoqtClientError, MoqtReceivedObject, ParrudMoqtClient};
pub use isolation::{MoqtLimits, MoqtMetricsSnapshot, MoqtSupervisor};
pub use mcp_adapter::MoqtMcpAdapter;
pub use skills::{
    MoqtSkillsPublisher, SkillMetadata, SkillSummary, VerifiedSkillInstructions,
    verify_skill_instructions_hash,
};
pub use wire::{
    ControlMessage, FetchHeader, FetchObject, MOQT_VERSION_DRAFT_14, MoqtWireProfile,
    PublishDoneReason, SubgroupHeader, SubgroupObject, WireError,
};
