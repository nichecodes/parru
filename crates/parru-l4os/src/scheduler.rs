//! Cooperative task scheduler designed specifically for **WASI `0.3.3`
//! cooperative threading**.
//!
//! Aligns with `parru:l4/os@0.3.0` (`current-task`, `yield-now`, `park`,
//! `wake`, `check-interrupt`, `set-interrupt`, `active-task-count`) and
//! `parru:repl/session@0.3.0` non-destructive cell cancellation:
//!
//! - **Zero POSIX `pthread` kernel semantics**: all switching occurs at
//!   explicit cooperative yield/park checkpoints driven by fuel quanta,
//!   waitable readiness, or monotonic clock deadlines (`wasi:clocks/monotonic-clock@0.3.3`).
//! - **O(1) intrusive FIFO priority & waitable queues**: 4 priority bands with
//!   strict FIFO round-robin, bounded anti-starvation aging, O(1) bitmask band
//!   selection, and O(1) middle-removal on cancel/wake without per-waitable heap
//!   allocations.
//! - **Indexed monotonic deadline wheel (`BTreeSet<(u64, TaskId)>`)**: O(1)
//!   zero-allocation timer checks on every `dispatch_next` / `yield_current`
//!   when no deadline is due, and O(K log T) expiration.
//! - **Non-destructive cancellation**: `request_interrupt` and `cancel_task`
//!   signal an active REPL cell task (waking it immediately with
//!   [`WakeReason::Interrupted`] if parked) so user-space CPython raises
//!   `KeyboardInterrupt` without tearing down the warm OS or sibling tasks.

use std::collections::BTreeSet;
use std::error::Error as StdError;
use std::fmt;

use crate::hash::FastHashMap;
use crate::pareto_policy::McsPolicyMode;

const PRIORITY_COUNT: usize = 4;

/// Number of cooperative fiber stack slots in [`CoopStackPool`].
pub const COOP_STACK_SLOTS: usize = 16;

/// Logical per-slot stack size (16 KiB, matching Apple Silicon hardware page).
pub const COOP_STACK_SIZE_BYTES: usize = 16 * 1024;

const STACK_CANARY_BASE: u64 = 0xCAFE_0000_BABE_0000;

/// Telemetry snapshot for [`CoopStackPool`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CoopStackStats {
    pub capacity_slots: usize,
    pub stack_size_bytes: usize,
    pub active_slots: usize,
    pub peak_slots: usize,
    pub canary_errors: u64,
    pub total_acquires: u64,
    pub total_releases: u64,
}

/// 16-stack cooperative slot pool with 64-bit per-slot canary verification
/// (transplanted from `wasmos-bench`'s `os_w64_coop_p3`). Zero `unsafe`.
#[derive(Clone, Debug)]
pub struct CoopStackPool {
    occupied_mask: u16,
    owners: [Option<TaskId>; COOP_STACK_SLOTS],
    canaries: [u64; COOP_STACK_SLOTS],
    peak_slots: usize,
    canary_errors: u64,
    total_acquires: u64,
    total_releases: u64,
}

impl Default for CoopStackPool {
    fn default() -> Self {
        Self::new()
    }
}

impl CoopStackPool {
    pub const fn new() -> Self {
        Self {
            occupied_mask: 0,
            owners: [None; COOP_STACK_SLOTS],
            canaries: [0; COOP_STACK_SLOTS],
            peak_slots: 0,
            canary_errors: 0,
            total_acquires: 0,
            total_releases: 0,
        }
    }

    #[inline]
    fn expected_canary(slot: usize, task_id: TaskId) -> u64 {
        STACK_CANARY_BASE ^ ((slot as u64) << 16) ^ task_id.raw()
    }

    /// Acquire a free stack slot for `task_id` in O(1) via `trailing_ones()`.
    pub fn acquire_slot(&mut self, task_id: TaskId) -> Option<usize> {
        if self.occupied_mask == u16::MAX {
            return None;
        }
        let slot = (!self.occupied_mask).trailing_zeros() as usize;
        if slot >= COOP_STACK_SLOTS {
            return None;
        }
        self.occupied_mask |= 1u16 << slot;
        self.owners[slot] = Some(task_id);
        self.canaries[slot] = Self::expected_canary(slot, task_id);
        let active = self.active_slots();
        if active > self.peak_slots {
            self.peak_slots = active;
        }
        self.total_acquires = self.total_acquires.saturating_add(1);
        Some(slot)
    }

    /// Verify the 64-bit canary word for `slot`.
    pub fn verify_canary(&mut self, slot: usize) -> bool {
        if slot >= COOP_STACK_SLOTS {
            self.canary_errors = self.canary_errors.saturating_add(1);
            return false;
        }
        let Some(owner) = self.owners[slot] else {
            return false;
        };
        let ok = self.canaries[slot] == Self::expected_canary(slot, owner);
        if !ok {
            self.canary_errors = self.canary_errors.saturating_add(1);
        }
        ok
    }

    /// Corrupt a canary word strictly for unit testing integrity detection.
    #[cfg(test)]
    pub fn corrupt_canary_for_test(&mut self, slot: usize) {
        if slot < COOP_STACK_SLOTS {
            self.canaries[slot] ^= 1;
        }
    }

    /// Release an occupied stack slot after verifying its canary.
    pub fn release_slot(&mut self, slot: usize) -> bool {
        if slot >= COOP_STACK_SLOTS || (self.occupied_mask & (1u16 << slot)) == 0 {
            return false;
        }
        let intact = self.verify_canary(slot);
        self.occupied_mask &= !(1u16 << slot);
        self.owners[slot] = None;
        self.canaries[slot] = 0;
        self.total_releases = self.total_releases.saturating_add(1);
        intact
    }

    #[inline]
    pub fn active_slots(&self) -> usize {
        self.occupied_mask.count_ones() as usize
    }

    #[inline]
    pub fn canary_errors(&self) -> u64 {
        self.canary_errors
    }

    pub fn stats(&self) -> CoopStackStats {
        CoopStackStats {
            capacity_slots: COOP_STACK_SLOTS,
            stack_size_bytes: COOP_STACK_SIZE_BYTES,
            active_slots: self.active_slots(),
            peak_slots: self.peak_slots,
            canary_errors: self.canary_errors,
            total_acquires: self.total_acquires,
            total_releases: self.total_releases,
        }
    }
}

/// Default maximum live cooperative tasks (`Ready | Running | Parked`).
pub const DEFAULT_MAX_LIVE_TASKS: usize = 256;

/// Default number of higher-priority dispatches before a waiting lower-priority
/// queue receives a guaranteed anti-starvation turn.
pub const DEFAULT_FAIRNESS_STREAK_LIMIT: u32 = 4;

/// Default per-slice cooperative fuel quantum.
pub const DEFAULT_QUANTUM_FUEL: u64 = 10_000;

/// Cooperative task identifier matching `parru:l4/os.task-id`.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct TaskId(u64);

impl TaskId {
    /// Construct a [`TaskId`] from a non-zero raw identifier.
    pub const fn new(raw: u64) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    /// Return the underlying WIT `u64` identifier.
    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl fmt::Display for TaskId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "task-{}", self.0)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
enum WaitableInner {
    Shared(u64),
    TaskDirect(TaskId),
}

/// Identifier of a cooperative waitable (stream readiness, future completion,
/// condvar/channel notification, or task-private sleep slot).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct WaitableId(WaitableInner);

impl WaitableId {
    /// Construct a caller-scoped waitable identifier (accepts the full `u64` range
    /// without colliding with task-private waitables).
    pub const fn new(raw: u64) -> Self {
        Self(WaitableInner::Shared(raw))
    }

    /// Construct the dedicated waitable slot backing direct `park(timeout_ns)`
    /// for a specific task.
    pub const fn for_task(task_id: TaskId) -> Self {
        Self(WaitableInner::TaskDirect(task_id))
    }

    /// Return the underlying numeric identifier.
    pub const fn raw(self) -> u64 {
        match self.0 {
            WaitableInner::Shared(raw) => raw,
            WaitableInner::TaskDirect(task_id) => task_id.raw(),
        }
    }
}

impl fmt::Display for WaitableId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            WaitableInner::Shared(raw) => write!(formatter, "waitable-{raw}"),
            WaitableInner::TaskDirect(task_id) => write!(formatter, "waitable-direct-{task_id}"),
        }
    }
}

/// Scheduling priority band for cooperative tasks.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum TaskPriority {
    /// Privileged L4-OS maintenance or urgent cancellation handling.
    Critical = 0,
    /// Interactive REPL cell evaluation or I/O readiness continuation.
    High = 1,
    /// Default cooperative user-space CPython thread or Polars/NumPy task.
    #[default]
    Normal = 2,
    /// Low-priority background compaction, GC, or prefetch task.
    Background = 3,
}

impl TaskPriority {
    #[inline]
    const fn index(self) -> usize {
        self as usize
    }

    #[inline]
    const fn bit(self) -> u8 {
        1u8 << (self as usize)
    }

    #[inline]
    const fn from_index(index: usize) -> Self {
        match index {
            0 => Self::Critical,
            1 => Self::High,
            2 => Self::Normal,
            _ => Self::Background,
        }
    }
}

/// Architectural role of a scheduled cooperative task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskKind {
    /// Privileged L4-OS kernel maintenance task.
    KernelService,
    /// Interactive warm REPL cell evaluation (`parru:repl/session.eval-cell`).
    ReplCell { cell_id: u64 },
    /// Cooperative user-space worker (CPython thread, Polars/NumPy compute).
    UserWorker,
}

/// Exact lifecycle state of a cooperative task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TaskState {
    Ready,
    Running,
    Parked(WaitableId),
    Cancelled,
    Completed,
}

impl TaskState {
    /// True when the task counts toward `active-task-count` (`Ready`, `Running`,
    /// or `Parked`).
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Ready | Self::Running | Self::Parked(_))
    }
}

/// Reason a cooperatively parked user-space task resumed execution, matching
/// `parru:l4/os.wake-reason`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WakeReason {
    /// Explicitly woken by `wake(task)`, `wake_one`, or `wake_all`.
    Woken,
    /// Monotonic timeout elapsed via `wasi:clocks/monotonic-clock@0.3.3`.
    TimedOut,
    /// Non-destructive cancellation (`Ctrl+C` / epoch interrupt) signalled.
    Interrupted,
}

/// Scheduling hint returned by [`CoopScheduler::consume_fuel`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum YieldAdvice {
    /// Current task still has slice fuel and no pending interrupt.
    Continue,
    /// Current task exhausted its cooperative slice quantum and should yield.
    YieldRequired,
    /// Non-destructive interrupt was signalled; task should unwind cleanly.
    Interrupted,
}

/// Outcome of [`CoopScheduler::request_interrupt`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InterruptDisposition {
    /// Interrupt flag newly set (and task woken if parked).
    Signalled,
    /// Interrupt flag was already pending on this task.
    AlreadyPending,
    /// Task had already finished (`Completed` or `Cancelled`).
    AlreadyFinished,
}

/// Outcome of [`CoopScheduler::cancel_task`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancelTaskOutcome {
    /// Task transitioned non-destructively to [`TaskState::Cancelled`].
    Cancelled { previous_state: TaskState },
    /// Task was already [`TaskState::Cancelled`].
    AlreadyCancelled,
    /// Task had already [`TaskState::Completed`].
    AlreadyCompleted,
}

/// Per-task cooperative fuel quantum and execution accounting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaskBudget {
    pub quantum_fuel: u64,
    pub slice_fuel_remaining: u64,
    pub total_fuel_limit: u64,
    pub total_fuel_consumed: u64,
    pub yield_count: u64,
    pub dispatch_count: u64,
}

/// Read-only snapshot of a scheduled task.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TaskSnapshot {
    pub id: TaskId,
    pub name: String,
    pub kind: TaskKind,
    pub priority: TaskPriority,
    pub state: TaskState,
    pub budget: TaskBudget,
    pub interrupt_pending: bool,
    pub last_wake_reason: Option<WakeReason>,
    pub park_deadline_ns: Option<u64>,
}

/// Scheduler configuration bounds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchedulerConfig {
    pub max_live_tasks: usize,
    pub fairness_streak_limit: u32,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            max_live_tasks: DEFAULT_MAX_LIVE_TASKS,
            fairness_streak_limit: DEFAULT_FAIRNESS_STREAK_LIMIT,
        }
    }
}

/// Aggregate telemetry counters for [`CoopScheduler`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SchedulerStats {
    pub active_tasks: u32,
    pub ready_tasks: u32,
    pub parked_tasks: u32,
    pub total_spawned: u64,
    pub total_dispatches: u64,
    pub total_yields: u64,
    pub total_completed: u64,
    pub total_cancelled: u64,
    pub total_wakes: u64,
    pub total_timeouts: u64,
}

/// Typed cooperative scheduler failures.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SchedulerError {
    InvalidConfig(&'static str),
    InvalidBudget(&'static str),
    TaskLimitReached { max_live_tasks: usize },
    UnknownTask(TaskId),
    NoRunningTask,
    TaskAlreadyRunning(TaskId),
    FuelExhausted { task_id: TaskId, limit: u64 },
    TaskNotActive { task_id: TaskId, state: TaskState },
}

impl fmt::Display for SchedulerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(detail) => write!(formatter, "invalid scheduler config: {detail}"),
            Self::InvalidBudget(detail) => write!(formatter, "invalid task fuel budget: {detail}"),
            Self::TaskLimitReached { max_live_tasks } => write!(
                formatter,
                "cooperative task limit reached ({max_live_tasks} active tasks)"
            ),
            Self::UnknownTask(id) => write!(formatter, "unknown cooperative task {id}"),
            Self::NoRunningTask => formatter.write_str("no cooperative task is currently running"),
            Self::TaskAlreadyRunning(id) => {
                write!(formatter, "cooperative task {id} is already running")
            }
            Self::FuelExhausted { task_id, limit } => {
                write!(
                    formatter,
                    "cooperative task {task_id} exhausted total fuel limit {limit}"
                )
            }
            Self::TaskNotActive { task_id, state } => {
                write!(
                    formatter,
                    "cooperative task {task_id} is not active (state: {state:?})"
                )
            }
        }
    }
}

impl StdError for SchedulerError {}

/// Zero-allocation intrusive doubly-linked FIFO queue header whose links live
/// directly inside [`TaskRecord`] (every task is in at most one queue at once).
#[derive(Clone, Copy, Debug, Default)]
struct TaskQueue {
    head: Option<TaskId>,
    tail: Option<TaskId>,
    len: usize,
}

impl TaskQueue {
    #[inline]
    const fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn push_back(&mut self, tasks: &mut FastHashMap<TaskId, TaskRecord>, id: TaskId) {
        let prev_tail = self.tail;
        if let Some(task) = tasks.get_mut(&id) {
            debug_assert!(task.queue_prev.is_none() && task.queue_next.is_none());
            task.queue_prev = prev_tail;
            task.queue_next = None;
        }
        if let Some(tail_id) = prev_tail {
            if let Some(tail_task) = tasks.get_mut(&tail_id) {
                tail_task.queue_next = Some(id);
            }
        } else {
            self.head = Some(id);
        }
        self.tail = Some(id);
        self.len += 1;
    }

    #[inline]
    fn push_front(&mut self, tasks: &mut FastHashMap<TaskId, TaskRecord>, id: TaskId) {
        let prev_head = self.head;
        if let Some(task) = tasks.get_mut(&id) {
            debug_assert!(task.queue_prev.is_none() && task.queue_next.is_none());
            task.queue_prev = None;
            task.queue_next = prev_head;
        }
        if let Some(head_id) = prev_head {
            if let Some(head_task) = tasks.get_mut(&head_id) {
                head_task.queue_prev = Some(id);
            }
        } else {
            self.tail = Some(id);
        }
        self.head = Some(id);
        self.len += 1;
    }

    #[inline]
    fn pop_front(&mut self, tasks: &mut FastHashMap<TaskId, TaskRecord>) -> Option<TaskId> {
        let head_id = self.head?;
        let next_id = if let Some(head_task) = tasks.get_mut(&head_id) {
            let next = head_task.queue_next.take();
            head_task.queue_prev = None;
            next
        } else {
            None
        };
        self.head = next_id;
        if let Some(new_head) = next_id {
            if let Some(next_task) = tasks.get_mut(&new_head) {
                next_task.queue_prev = None;
            }
        } else {
            self.tail = None;
        }
        self.len = self.len.saturating_sub(1);
        Some(head_id)
    }

    #[inline]
    fn unlink(&mut self, tasks: &mut FastHashMap<TaskId, TaskRecord>, id: TaskId) {
        let (prev_id, next_id) = match tasks.get_mut(&id) {
            Some(task) => (task.queue_prev.take(), task.queue_next.take()),
            None => return,
        };
        if let Some(prev) = prev_id {
            if let Some(prev_task) = tasks.get_mut(&prev) {
                prev_task.queue_next = next_id;
            }
        } else if self.head == Some(id) {
            self.head = next_id;
        }
        if let Some(next) = next_id {
            if let Some(next_task) = tasks.get_mut(&next) {
                next_task.queue_prev = prev_id;
            }
        } else if self.tail == Some(id) {
            self.tail = prev_id;
        }
        self.len = self.len.saturating_sub(1);
    }
}

struct TaskRecord {
    id: TaskId,
    name: String,
    kind: TaskKind,
    priority: TaskPriority,
    state: TaskState,
    budget: TaskBudget,
    interrupt_pending: bool,
    last_wake_reason: Option<WakeReason>,
    park_deadline_ns: Option<u64>,
    queue_prev: Option<TaskId>,
    queue_next: Option<TaskId>,
}

impl TaskRecord {
    fn snapshot(&self) -> TaskSnapshot {
        TaskSnapshot {
            id: self.id,
            name: self.name.clone(),
            kind: self.kind,
            priority: self.priority,
            state: self.state,
            budget: self.budget,
            interrupt_pending: self.interrupt_pending,
            last_wake_reason: self.last_wake_reason,
            park_deadline_ns: self.park_deadline_ns,
        }
    }
}

/// Deterministic cooperative task scheduler for WASI `0.3.3` cooperative
/// threading inside the Privileged L4-OS component.
pub struct CoopScheduler {
    config: SchedulerConfig,
    next_task_id: u64,
    current: Option<TaskId>,
    tasks: FastHashMap<TaskId, TaskRecord>,
    runnable: [TaskQueue; PRIORITY_COUNT],
    runnable_mask: u8,
    skipped_turns: [u32; PRIORITY_COUNT],
    waiters: FastHashMap<WaitableId, TaskQueue>,
    timers: BTreeSet<(u64, TaskId)>,
    finished_tasks: Vec<TaskId>,
    active_count: u32,
    parked_count: u32,
    total_spawned: u64,
    total_dispatches: u64,
    total_yields: u64,
    total_completed: u64,
    total_cancelled: u64,
    total_wakes: u64,
    total_timeouts: u64,
    stack_pool: CoopStackPool,
    mcs_policy: McsPolicyMode,
}

impl fmt::Debug for CoopScheduler {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CoopScheduler")
            .field("current", &self.current)
            .field("active_count", &self.active_count)
            .field("stats", &self.stats())
            .field("mcs_policy", &self.mcs_policy)
            .field("stack_stats", &self.stack_pool.stats())
            .finish()
    }
}

impl Default for CoopScheduler {
    fn default() -> Self {
        Self::new(SchedulerConfig::default()).expect("default scheduler config is valid")
    }
}

impl CoopScheduler {
    /// Create a new cooperative scheduler with bounded live-task capacity and
    /// anti-starvation fairness limit.
    pub fn new(config: SchedulerConfig) -> Result<Self, SchedulerError> {
        if config.max_live_tasks == 0 {
            return Err(SchedulerError::InvalidConfig(
                "max_live_tasks must be non-zero",
            ));
        }
        if config.fairness_streak_limit == 0 {
            return Err(SchedulerError::InvalidConfig(
                "fairness_streak_limit must be non-zero",
            ));
        }
        Ok(Self {
            config,
            next_task_id: 1,
            current: None,
            tasks: FastHashMap::default(),
            runnable: [TaskQueue::default(); PRIORITY_COUNT],
            runnable_mask: 0,
            skipped_turns: [0; PRIORITY_COUNT],
            waiters: FastHashMap::default(),
            timers: BTreeSet::new(),
            finished_tasks: Vec::new(),
            active_count: 0,
            parked_count: 0,
            total_spawned: 0,
            total_dispatches: 0,
            total_yields: 0,
            total_completed: 0,
            total_cancelled: 0,
            total_wakes: 0,
            total_timeouts: 0,
            stack_pool: CoopStackPool::new(),
            mcs_policy: McsPolicyMode::default(),
        })
    }

    /// Return the active Pareto MCS step-quantum policy mode.
    pub const fn mcs_policy_mode(&self) -> McsPolicyMode {
        self.mcs_policy
    }

    /// Select the active Pareto MCS step-quantum policy mode.
    pub fn set_mcs_policy_mode(&mut self, mode: McsPolicyMode) {
        self.mcs_policy = mode;
    }

    /// Compute recommended batch step rounds under the active MCS policy.
    pub fn recommended_step_rounds(
        &self,
        rem_rt_ns: u64,
        rem_budget_ns: u64,
        rt_suspended: u32,
    ) -> u32 {
        crate::pareto_policy::select_step_rounds(
            self.mcs_policy,
            rem_rt_ns,
            rem_budget_ns,
            rt_suspended,
        )
    }

    /// Return read-only telemetry for the 16-stack cooperative pool.
    pub fn stack_pool_stats(&self) -> CoopStackStats {
        self.stack_pool.stats()
    }

    /// Acquire a canary-checked cooperative stack slot for `task_id`.
    pub fn acquire_stack_slot(&mut self, task_id: TaskId) -> Option<usize> {
        self.stack_pool.acquire_slot(task_id)
    }

    /// Release a cooperative stack slot after verifying its 64-bit canary.
    pub fn release_stack_slot(&mut self, slot: usize) -> bool {
        self.stack_pool.release_slot(slot)
    }

    /// Verify the 64-bit canary of a cooperative stack slot.
    pub fn verify_stack_canary(&mut self, slot: usize) -> bool {
        self.stack_pool.verify_canary(slot)
    }

    /// Spawn a new cooperative task into [`TaskState::Ready`].
    pub fn spawn_task(
        &mut self,
        name: impl Into<String>,
        kind: TaskKind,
        priority: TaskPriority,
        quantum_fuel: u64,
        total_fuel_limit: u64,
    ) -> Result<TaskId, SchedulerError> {
        if quantum_fuel == 0 {
            return Err(SchedulerError::InvalidBudget(
                "quantum_fuel must be non-zero",
            ));
        }
        if total_fuel_limit < quantum_fuel {
            return Err(SchedulerError::InvalidBudget(
                "total_fuel_limit must be >= quantum_fuel",
            ));
        }
        if usize::try_from(self.active_count).unwrap_or(usize::MAX) >= self.config.max_live_tasks {
            return Err(SchedulerError::TaskLimitReached {
                max_live_tasks: self.config.max_live_tasks,
            });
        }

        let Some(id) = TaskId::new(self.next_task_id) else {
            return Err(SchedulerError::TaskLimitReached {
                max_live_tasks: self.config.max_live_tasks,
            });
        };
        let Some(next_id) = self.next_task_id.checked_add(1) else {
            return Err(SchedulerError::TaskLimitReached {
                max_live_tasks: self.config.max_live_tasks,
            });
        };
        self.next_task_id = next_id;

        let record = TaskRecord {
            id,
            name: name.into(),
            kind,
            priority,
            state: TaskState::Ready,
            budget: TaskBudget {
                quantum_fuel,
                slice_fuel_remaining: quantum_fuel,
                total_fuel_limit,
                total_fuel_consumed: 0,
                yield_count: 0,
                dispatch_count: 0,
            },
            interrupt_pending: false,
            last_wake_reason: None,
            park_deadline_ns: None,
            queue_prev: None,
            queue_next: None,
        };
        self.tasks.insert(id, record);
        self.enqueue_runnable_back(priority, id);
        self.active_count = self.active_count.saturating_add(1);
        self.total_spawned = self.total_spawned.saturating_add(1);
        Ok(id)
    }

    /// Currently running cooperative task, if any.
    #[inline]
    pub const fn current_task(&self) -> Option<TaskId> {
        self.current
    }

    /// Count of currently active (`Ready | Running | Parked`) cooperative tasks,
    /// matching `parru:l4/os.active-task-count`.
    #[inline]
    pub const fn active_task_count(&self) -> u32 {
        self.active_count
    }

    /// Inspect a single task's snapshot.
    pub fn task_snapshot(&self, id: TaskId) -> Result<TaskSnapshot, SchedulerError> {
        self.tasks
            .get(&id)
            .map(TaskRecord::snapshot)
            .ok_or(SchedulerError::UnknownTask(id))
    }

    /// Query the current [`TaskState`] of a task.
    #[inline]
    pub fn task_state(&self, id: TaskId) -> Result<TaskState, SchedulerError> {
        self.tasks
            .get(&id)
            .map(|task| task.state)
            .ok_or(SchedulerError::UnknownTask(id))
    }

    /// Query cumulative fuel consumed by `id` without allocating a snapshot.
    #[inline]
    pub fn task_fuel_consumed(&self, id: TaskId) -> Option<u64> {
        self.tasks
            .get(&id)
            .map(|task| task.budget.total_fuel_consumed)
    }

    /// Return aggregate scheduler statistics in O(1).
    pub fn stats(&self) -> SchedulerStats {
        let ready_tasks = self
            .runnable
            .iter()
            .fold(0u32, |acc, queue| acc.saturating_add(queue.len() as u32));
        SchedulerStats {
            active_tasks: self.active_count,
            ready_tasks,
            parked_tasks: self.parked_count,
            total_spawned: self.total_spawned,
            total_dispatches: self.total_dispatches,
            total_yields: self.total_yields,
            total_completed: self.total_completed,
            total_cancelled: self.total_cancelled,
            total_wakes: self.total_wakes,
            total_timeouts: self.total_timeouts,
        }
    }

    /// Wake all parked tasks whose monotonic timeout deadline `<= now_ns` with
    /// [`WakeReason::TimedOut`].
    pub fn poll_timers(&mut self, now_ns: u64) -> Vec<TaskId> {
        if !self.has_expired_timer(now_ns) {
            return Vec::new();
        }
        let mut woken = Vec::new();
        while let Some(&(deadline, task_id)) = self.timers.first() {
            if deadline > now_ns {
                break;
            }
            self.timers.pop_first();
            if self.wake_timed_out_task(task_id) {
                woken.push(task_id);
            }
        }
        woken
    }

    /// Zero-allocation fast path used by `dispatch_next` / `dispatch_task`.
    #[inline]
    fn poll_timers_discard(&mut self, now_ns: u64) {
        if !self.has_expired_timer(now_ns) {
            return;
        }
        while let Some(&(deadline, task_id)) = self.timers.first() {
            if deadline > now_ns {
                break;
            }
            self.timers.pop_first();
            let _ = self.wake_timed_out_task(task_id);
        }
    }

    #[inline]
    fn has_expired_timer(&self, now_ns: u64) -> bool {
        self.timers
            .first()
            .is_some_and(|&(deadline, _)| deadline <= now_ns)
    }

    fn wake_timed_out_task(&mut self, task_id: TaskId) -> bool {
        let Some((waitable, priority)) =
            self.tasks.get(&task_id).and_then(|task| match task.state {
                TaskState::Parked(waitable) => Some((waitable, task.priority)),
                _ => None,
            })
        else {
            return false;
        };
        self.unlink_waiter_without_timer(waitable, task_id);
        if let Some(task) = self.tasks.get_mut(&task_id) {
            task.state = TaskState::Ready;
            task.park_deadline_ns = None;
            task.last_wake_reason = Some(WakeReason::TimedOut);
        }
        self.enqueue_runnable_back(priority, task_id);
        self.total_timeouts = self.total_timeouts.saturating_add(1);
        true
    }

    /// Dispatch the next runnable cooperative task using priority-safe,
    /// anti-starvation FIFO scheduling.
    ///
    /// Fails if another task is already `Running`; callers must yield, park,
    /// complete, or cancel the active task first.
    pub fn dispatch_next(&mut self, now_ns: u64) -> Result<Option<TaskId>, SchedulerError> {
        if let Some(current) = self.current {
            return Err(SchedulerError::TaskAlreadyRunning(current));
        }
        self.poll_timers_discard(now_ns);

        let Some(chosen_priority) = self.select_next_priority() else {
            return Ok(None);
        };
        let Some(next_id) = self.pop_runnable_front(chosen_priority) else {
            return Ok(None);
        };

        self.update_aging_after_dispatch(chosen_priority);

        let Some(task) = self.tasks.get_mut(&next_id) else {
            return Ok(None);
        };
        debug_assert_eq!(task.state, TaskState::Ready);
        let remaining_total = task
            .budget
            .total_fuel_limit
            .saturating_sub(task.budget.total_fuel_consumed);
        task.budget.slice_fuel_remaining = task.budget.quantum_fuel.min(remaining_total);
        task.budget.dispatch_count = task.budget.dispatch_count.saturating_add(1);
        task.state = TaskState::Running;
        self.current = Some(next_id);
        self.total_dispatches = self.total_dispatches.saturating_add(1);
        Ok(Some(next_id))
    }

    /// Explicitly dispatch a specific `Ready` task (e.g., an incoming warm
    /// REPL cell) when the scheduler has no currently running task.
    pub fn dispatch_task(&mut self, task_id: TaskId, now_ns: u64) -> Result<(), SchedulerError> {
        if let Some(current) = self.current {
            return Err(SchedulerError::TaskAlreadyRunning(current));
        }
        self.poll_timers_discard(now_ns);
        let priority = {
            let Some(task) = self.tasks.get(&task_id) else {
                return Err(SchedulerError::UnknownTask(task_id));
            };
            if task.state != TaskState::Ready {
                return Err(SchedulerError::TaskNotActive {
                    task_id,
                    state: task.state,
                });
            }
            task.priority
        };
        self.unlink_from_runnable(priority, task_id);
        self.update_aging_after_dispatch(priority);

        let task = self
            .tasks
            .get_mut(&task_id)
            .ok_or(SchedulerError::UnknownTask(task_id))?;
        let remaining_total = task
            .budget
            .total_fuel_limit
            .saturating_sub(task.budget.total_fuel_consumed);
        task.budget.slice_fuel_remaining = task.budget.quantum_fuel.min(remaining_total);
        task.budget.dispatch_count = task.budget.dispatch_count.saturating_add(1);
        task.state = TaskState::Running;
        self.current = Some(task_id);
        self.total_dispatches = self.total_dispatches.saturating_add(1);
        Ok(())
    }

    /// Charge cooperative fuel to the currently running task and check whether
    /// it should continue, yield, or unwind for a pending interrupt.
    #[inline]
    pub fn consume_fuel(&mut self, fuel: u64) -> Result<YieldAdvice, SchedulerError> {
        let Some(task_id) = self.current else {
            return Err(SchedulerError::NoRunningTask);
        };
        let task = self
            .tasks
            .get_mut(&task_id)
            .ok_or(SchedulerError::UnknownTask(task_id))?;

        if task.interrupt_pending {
            return Ok(YieldAdvice::Interrupted);
        }

        let Some(new_total) = task.budget.total_fuel_consumed.checked_add(fuel) else {
            return Err(SchedulerError::FuelExhausted {
                task_id,
                limit: task.budget.total_fuel_limit,
            });
        };
        if new_total > task.budget.total_fuel_limit {
            return Err(SchedulerError::FuelExhausted {
                task_id,
                limit: task.budget.total_fuel_limit,
            });
        }
        task.budget.total_fuel_consumed = new_total;
        task.budget.slice_fuel_remaining = task.budget.slice_fuel_remaining.saturating_sub(fuel);

        if task.budget.slice_fuel_remaining == 0 {
            Ok(YieldAdvice::YieldRequired)
        } else {
            Ok(YieldAdvice::Continue)
        }
    }

    /// Replenish additional cumulative fuel for an active long-lived task.
    pub fn replenish_fuel(
        &mut self,
        task_id: TaskId,
        additional_fuel: u64,
    ) -> Result<u64, SchedulerError> {
        let task = self
            .tasks
            .get_mut(&task_id)
            .ok_or(SchedulerError::UnknownTask(task_id))?;
        if !task.state.is_active() {
            return Err(SchedulerError::TaskNotActive {
                task_id,
                state: task.state,
            });
        }
        task.budget.total_fuel_limit = task.budget.total_fuel_limit.saturating_add(additional_fuel);
        Ok(task.budget.total_fuel_limit)
    }

    /// Cooperatively yield the currently running task back to the tail of its
    /// priority queue and immediately dispatch the next runnable task.
    pub fn yield_current(&mut self, now_ns: u64) -> Result<Option<TaskId>, SchedulerError> {
        let Some(current_id) = self.current.take() else {
            return Err(SchedulerError::NoRunningTask);
        };
        if let Some(priority) = self.tasks.get_mut(&current_id).map(|task| {
            debug_assert_eq!(task.state, TaskState::Running);
            task.state = TaskState::Ready;
            task.budget.yield_count = task.budget.yield_count.saturating_add(1);
            task.priority
        }) {
            self.enqueue_runnable_back(priority, current_id);
            self.total_yields = self.total_yields.saturating_add(1);
        }
        self.dispatch_next(now_ns)
    }

    /// Cooperatively park the currently running task on `waitable` with an
    /// optional monotonic timeout.
    ///
    /// - Returns `Ok(Some(WakeReason::Interrupted))` immediately (without
    ///   parking) if an interrupt is already pending, preventing lost-interrupt
    ///   deadlocks.
    /// - Returns `Ok(Some(WakeReason::TimedOut))` immediately when
    ///   `timeout_ns == Some(0)`.
    /// - Otherwise transitions the task to [`TaskState::Parked`], clears
    ///   `current`, and returns `Ok(None)`.
    pub fn park_current(
        &mut self,
        waitable: WaitableId,
        timeout_ns: Option<u64>,
        now_ns: u64,
    ) -> Result<Option<WakeReason>, SchedulerError> {
        let Some(task_id) = self.current else {
            return Err(SchedulerError::NoRunningTask);
        };
        let deadline = {
            let task = self
                .tasks
                .get_mut(&task_id)
                .ok_or(SchedulerError::UnknownTask(task_id))?;

            if task.interrupt_pending {
                task.last_wake_reason = Some(WakeReason::Interrupted);
                return Ok(Some(WakeReason::Interrupted));
            }
            if timeout_ns == Some(0) {
                task.last_wake_reason = Some(WakeReason::TimedOut);
                return Ok(Some(WakeReason::TimedOut));
            }

            let deadline = timeout_ns.map(|duration| now_ns.saturating_add(duration));
            task.state = TaskState::Parked(waitable);
            task.last_wake_reason = None;
            task.park_deadline_ns = deadline;
            deadline
        };

        if let Some(deadline_ns) = deadline {
            self.timers.insert((deadline_ns, task_id));
        }
        let mut queue = self.waiters.remove(&waitable).unwrap_or_default();
        queue.push_back(&mut self.tasks, task_id);
        self.waiters.insert(waitable, queue);
        self.parked_count = self.parked_count.saturating_add(1);
        self.current = None;
        Ok(None)
    }

    /// Wake the oldest parked task waiting on `waitable` in FIFO order.
    pub fn wake_one(&mut self, waitable: WaitableId) -> Option<TaskId> {
        let mut queue = self.waiters.remove(&waitable)?;
        let woken_id = queue.pop_front(&mut self.tasks);
        if !queue.is_empty() {
            self.waiters.insert(waitable, queue);
        }
        let task_id = woken_id?;
        self.parked_count = self.parked_count.saturating_sub(1);
        let (priority, deadline) = {
            let task = self.tasks.get_mut(&task_id)?;
            debug_assert_eq!(task.state, TaskState::Parked(waitable));
            task.state = TaskState::Ready;
            let deadline = task.park_deadline_ns.take();
            task.last_wake_reason = Some(WakeReason::Woken);
            (task.priority, deadline)
        };
        if let Some(deadline_ns) = deadline {
            self.timers.remove(&(deadline_ns, task_id));
        }
        self.enqueue_runnable_back(priority, task_id);
        self.total_wakes = self.total_wakes.saturating_add(1);
        Some(task_id)
    }

    /// Wake every parked task waiting on `waitable` in FIFO order.
    pub fn wake_all(&mut self, waitable: WaitableId) -> Vec<TaskId> {
        let Some(mut queue) = self.waiters.remove(&waitable) else {
            return Vec::new();
        };
        let mut woken = Vec::with_capacity(queue.len());
        while let Some(task_id) = queue.pop_front(&mut self.tasks) {
            self.parked_count = self.parked_count.saturating_sub(1);
            if let Some((priority, deadline)) = self.tasks.get_mut(&task_id).map(|task| {
                debug_assert_eq!(task.state, TaskState::Parked(waitable));
                task.state = TaskState::Ready;
                let deadline = task.park_deadline_ns.take();
                task.last_wake_reason = Some(WakeReason::Woken);
                (task.priority, deadline)
            }) {
                if let Some(deadline_ns) = deadline {
                    self.timers.remove(&(deadline_ns, task_id));
                }
                self.enqueue_runnable_back(priority, task_id);
                self.total_wakes = self.total_wakes.saturating_add(1);
                woken.push(task_id);
            }
        }
        woken
    }

    /// Wake a specific parked task by [`TaskId`], matching `parru:l4/os.wake`.
    ///
    /// Returns `Ok(true)` if the task was parked and moved to `Ready`, or
    /// `Ok(false)` if it was not currently parked.
    pub fn wake_task(&mut self, task_id: TaskId) -> Result<bool, SchedulerError> {
        let (waitable, priority, deadline) = {
            let Some(task) = self.tasks.get_mut(&task_id) else {
                return Err(SchedulerError::UnknownTask(task_id));
            };
            let TaskState::Parked(waitable) = task.state else {
                return Ok(false);
            };
            task.state = TaskState::Ready;
            let deadline = task.park_deadline_ns.take();
            task.last_wake_reason = Some(WakeReason::Woken);
            (waitable, task.priority, deadline)
        };
        self.unlink_waiter_without_timer(waitable, task_id);
        if let Some(deadline_ns) = deadline {
            self.timers.remove(&(deadline_ns, task_id));
        }
        self.enqueue_runnable_back(priority, task_id);
        self.total_wakes = self.total_wakes.saturating_add(1);
        Ok(true)
    }

    /// Query whether a non-destructive interrupt is pending for the currently
    /// running task, matching `parru:l4/os.check-interrupt`.
    #[inline]
    pub fn check_interrupt(&self) -> bool {
        self.current
            .and_then(|id| self.tasks.get(&id))
            .is_some_and(|task| task.interrupt_pending)
    }

    /// Query whether an interrupt is pending on a specific task.
    #[inline]
    pub fn is_interrupt_pending(&self, task_id: TaskId) -> Result<bool, SchedulerError> {
        self.tasks
            .get(&task_id)
            .map(|task| task.interrupt_pending)
            .ok_or(SchedulerError::UnknownTask(task_id))
    }

    /// Set or clear the cooperative interrupt flag on `task_id`, matching
    /// `parru:l4/os.set-interrupt`.
    ///
    /// When setting `interrupted = true` on a parked task, immediately wakes
    /// that task to `Ready` with [`WakeReason::Interrupted`] so user-space
    /// unwinds promptly with `KeyboardInterrupt`.
    pub fn set_interrupt(
        &mut self,
        task_id: TaskId,
        interrupted: bool,
    ) -> Result<(), SchedulerError> {
        if interrupted {
            let _ = self.request_interrupt(task_id)?;
        } else {
            let task = self
                .tasks
                .get_mut(&task_id)
                .ok_or(SchedulerError::UnknownTask(task_id))?;
            task.interrupt_pending = false;
        }
        Ok(())
    }

    /// Signal a cooperative non-destructive interrupt on `task_id` so an active
    /// REPL cell task observes [`YieldAdvice::Interrupted`] /
    /// [`WakeReason::Interrupted`] and raises `KeyboardInterrupt` cleanly while
    /// keeping the warm OS and interpreter state alive.
    pub fn request_interrupt(
        &mut self,
        task_id: TaskId,
    ) -> Result<InterruptDisposition, SchedulerError> {
        let parked_info = {
            let Some(task) = self.tasks.get_mut(&task_id) else {
                return Err(SchedulerError::UnknownTask(task_id));
            };
            if !task.state.is_active() {
                return Ok(InterruptDisposition::AlreadyFinished);
            }
            if task.interrupt_pending {
                return Ok(InterruptDisposition::AlreadyPending);
            }
            task.interrupt_pending = true;
            if let TaskState::Parked(waitable) = task.state {
                task.state = TaskState::Ready;
                let deadline = task.park_deadline_ns.take();
                task.last_wake_reason = Some(WakeReason::Interrupted);
                Some((waitable, task.priority, deadline))
            } else {
                None
            }
        };

        if let Some((waitable, priority, deadline)) = parked_info {
            self.unlink_waiter_without_timer(waitable, task_id);
            if let Some(deadline_ns) = deadline {
                self.timers.remove(&(deadline_ns, task_id));
            }
            // Prioritize prompt `KeyboardInterrupt` unwinding at the front of the band.
            self.enqueue_runnable_front(priority, task_id);
            self.total_wakes = self.total_wakes.saturating_add(1);
        }
        Ok(InterruptDisposition::Signalled)
    }

    /// Non-destructively cancel `task_id`, transitioning it to
    /// [`TaskState::Cancelled`] while preserving all sibling tasks, waitables,
    /// arenas, and warm interpreter state.
    pub fn cancel_task(&mut self, task_id: TaskId) -> Result<CancelTaskOutcome, SchedulerError> {
        let (previous_state, priority, deadline) = {
            let Some(task) = self.tasks.get_mut(&task_id) else {
                return Err(SchedulerError::UnknownTask(task_id));
            };
            let previous_state = task.state;
            match previous_state {
                TaskState::Cancelled => return Ok(CancelTaskOutcome::AlreadyCancelled),
                TaskState::Completed => return Ok(CancelTaskOutcome::AlreadyCompleted),
                _ => {}
            }
            task.state = TaskState::Cancelled;
            task.interrupt_pending = true;
            let deadline = task.park_deadline_ns.take();
            task.last_wake_reason = Some(WakeReason::Interrupted);
            (previous_state, task.priority, deadline)
        };

        match previous_state {
            TaskState::Ready => self.unlink_from_runnable(priority, task_id),
            TaskState::Running => {
                if self.current == Some(task_id) {
                    self.current = None;
                }
            }
            TaskState::Parked(waitable) => {
                self.unlink_waiter_without_timer(waitable, task_id);
                if let Some(deadline_ns) = deadline {
                    self.timers.remove(&(deadline_ns, task_id));
                }
            }
            TaskState::Cancelled | TaskState::Completed => {}
        }

        self.active_count = self.active_count.saturating_sub(1);
        self.total_cancelled = self.total_cancelled.saturating_add(1);
        self.finished_tasks.push(task_id);

        Ok(CancelTaskOutcome::Cancelled { previous_state })
    }

    /// Mark the currently running task [`TaskState::Completed`].
    pub fn complete_current(&mut self) -> Result<TaskId, SchedulerError> {
        let Some(task_id) = self.current.take() else {
            return Err(SchedulerError::NoRunningTask);
        };
        let task = self
            .tasks
            .get_mut(&task_id)
            .ok_or(SchedulerError::UnknownTask(task_id))?;
        debug_assert_eq!(task.state, TaskState::Running);
        task.state = TaskState::Completed;
        task.park_deadline_ns = None;
        self.active_count = self.active_count.saturating_sub(1);
        self.total_completed = self.total_completed.saturating_add(1);
        self.finished_tasks.push(task_id);
        Ok(task_id)
    }

    /// Mark a specific active task [`TaskState::Completed`] (whether `Running`,
    /// `Ready`, or `Parked`).
    pub fn complete_task(&mut self, task_id: TaskId) -> Result<(), SchedulerError> {
        let (previous_state, priority, deadline) = {
            let Some(task) = self.tasks.get_mut(&task_id) else {
                return Err(SchedulerError::UnknownTask(task_id));
            };
            let previous_state = task.state;
            if !previous_state.is_active() {
                return Err(SchedulerError::TaskNotActive {
                    task_id,
                    state: previous_state,
                });
            }
            task.state = TaskState::Completed;
            let deadline = task.park_deadline_ns.take();
            (previous_state, task.priority, deadline)
        };

        match previous_state {
            TaskState::Ready => self.unlink_from_runnable(priority, task_id),
            TaskState::Running => {
                if self.current == Some(task_id) {
                    self.current = None;
                }
            }
            TaskState::Parked(waitable) => {
                self.unlink_waiter_without_timer(waitable, task_id);
                if let Some(deadline_ns) = deadline {
                    self.timers.remove(&(deadline_ns, task_id));
                }
            }
            TaskState::Completed | TaskState::Cancelled => {}
        }

        self.active_count = self.active_count.saturating_sub(1);
        self.total_completed = self.total_completed.saturating_add(1);
        self.finished_tasks.push(task_id);
        Ok(())
    }

    /// Reclaim metadata for finished (`Completed` or `Cancelled`) tasks in
    /// O(K_finished) so long-lived warm sessions maintain bounded memory.
    pub fn reap_finished(&mut self) -> usize {
        if self.finished_tasks.is_empty() {
            return 0;
        }
        let mut reaped = 0usize;
        for id in self.finished_tasks.drain(..) {
            if self.tasks.remove(&id).is_some() {
                reaped += 1;
            }
        }
        reaped
    }

    /// Return the count of tasks currently parked on `waitable` in O(1).
    #[inline]
    pub fn waiter_count(&self, waitable: WaitableId) -> usize {
        self.waiters.get(&waitable).map_or(0, TaskQueue::len)
    }

    #[inline]
    fn enqueue_runnable_back(&mut self, priority: TaskPriority, task_id: TaskId) {
        let idx = priority.index();
        self.runnable[idx].push_back(&mut self.tasks, task_id);
        self.runnable_mask |= priority.bit();
    }

    #[inline]
    fn enqueue_runnable_front(&mut self, priority: TaskPriority, task_id: TaskId) {
        let idx = priority.index();
        self.runnable[idx].push_front(&mut self.tasks, task_id);
        self.runnable_mask |= priority.bit();
    }

    #[inline]
    fn pop_runnable_front(&mut self, priority: TaskPriority) -> Option<TaskId> {
        let idx = priority.index();
        let popped = self.runnable[idx].pop_front(&mut self.tasks);
        if self.runnable[idx].is_empty() {
            self.runnable_mask &= !priority.bit();
        }
        popped
    }

    #[inline]
    fn unlink_from_runnable(&mut self, priority: TaskPriority, task_id: TaskId) {
        let idx = priority.index();
        self.runnable[idx].unlink(&mut self.tasks, task_id);
        if self.runnable[idx].is_empty() {
            self.runnable_mask &= !priority.bit();
            self.skipped_turns[idx] = 0;
        }
    }

    #[inline]
    fn unlink_waiter_without_timer(&mut self, waitable: WaitableId, task_id: TaskId) {
        if let Some(mut queue) = self.waiters.remove(&waitable) {
            queue.unlink(&mut self.tasks, task_id);
            self.parked_count = self.parked_count.saturating_sub(1);
            if !queue.is_empty() {
                self.waiters.insert(waitable, queue);
            }
        }
    }

    #[inline]
    fn select_next_priority(&self) -> Option<TaskPriority> {
        if self.runnable_mask == 0 {
            return None;
        }
        // First, check whether any waiting lower-priority band has reached the
        // anti-starvation threshold; pick the most starved band (tie-break higher priority).
        let mut starved: Option<(usize, u32)> = None;
        let limit = self.config.fairness_streak_limit;
        let mut mask = self.runnable_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let age = self.skipped_turns[idx];
            if age >= limit {
                let replace = match starved {
                    None => true,
                    Some((_, best_age)) => age > best_age,
                };
                if replace {
                    starved = Some((idx, age));
                }
            }
        }
        if let Some((idx, _)) = starved {
            return Some(TaskPriority::from_index(idx));
        }

        // Otherwise, dispatch from the highest non-empty priority band in O(1).
        Some(TaskPriority::from_index(
            self.runnable_mask.trailing_zeros() as usize,
        ))
    }

    #[inline]
    fn update_aging_after_dispatch(&mut self, dispatched: TaskPriority) {
        let chosen = dispatched.index();
        self.skipped_turns[chosen] = 0;
        for idx in 0..PRIORITY_COUNT {
            if idx == chosen {
                continue;
            }
            if (self.runnable_mask & (1u8 << idx)) == 0 {
                self.skipped_turns[idx] = 0;
            } else if idx > chosen {
                self.skipped_turns[idx] = self.skipped_turns[idx].saturating_add(1);
            }
        }
    }
}
