#![forbid(unsafe_code)]

use parru_l4os::{
    COOP_STACK_SIZE_BYTES, COOP_STACK_SLOTS, CancelTaskOutcome, CoopScheduler, CoopStackPool,
    DEFAULT_FAIRNESS_STREAK_LIMIT, DEFAULT_MAX_LIVE_TASKS, InterruptDisposition, SchedulerConfig,
    SchedulerError, TaskId, TaskKind, TaskPriority, TaskState, WaitableId, WakeReason, YieldAdvice,
};

#[test]
fn anti_starvation_no_five_consecutive_prio0_when_lower_waits() {
    let mut sched = CoopScheduler::new(SchedulerConfig {
        max_live_tasks: DEFAULT_MAX_LIVE_TASKS,
        fairness_streak_limit: DEFAULT_FAIRNESS_STREAK_LIMIT,
    })
    .expect("sched");
    assert_eq!(DEFAULT_FAIRNESS_STREAK_LIMIT, 4);

    let crit = sched
        .spawn_task(
            "crit",
            TaskKind::KernelService,
            TaskPriority::Critical,
            100,
            1_000_000,
        )
        .unwrap();
    let bg = sched
        .spawn_task(
            "bg",
            TaskKind::UserWorker,
            TaskPriority::Background,
            100,
            1_000_000,
        )
        .unwrap();

    let mut consecutive_prio0 = 0u32;
    let mut crit_runs = 0u32;
    let mut bg_runs = 0u32;

    let mut running = sched.dispatch_next(0).unwrap().expect("first dispatch");
    for tick in 1..=200u64 {
        if running == crit {
            consecutive_prio0 += 1;
            crit_runs += 1;
            assert!(
                consecutive_prio0 <= DEFAULT_FAIRNESS_STREAK_LIMIT,
                "starvation violation at tick {tick}: {consecutive_prio0} consecutive prio-0 dispatches"
            );
        } else {
            assert_eq!(running, bg);
            consecutive_prio0 = 0;
            bg_runs += 1;
        }
        running = sched.yield_current(tick).unwrap().expect("next dispatch");
    }
    assert!(crit_runs > 0);
    assert!(
        bg_runs >= 40,
        "expected >=40 anti-starvation bg turns in 200 slices, got {bg_runs}"
    );
}

#[test]
fn anti_starvation_all_four_bands_tiebreak_and_custom_limits() {
    for limit in [1u32, 2, 3, 4] {
        let mut sched = CoopScheduler::new(SchedulerConfig {
            max_live_tasks: 16,
            fairness_streak_limit: limit,
        })
        .unwrap();

        let t0 = sched
            .spawn_task(
                "p0",
                TaskKind::KernelService,
                TaskPriority::Critical,
                10,
                10_000,
            )
            .unwrap();
        let t1 = sched
            .spawn_task(
                "p1",
                TaskKind::ReplCell { cell_id: 1 },
                TaskPriority::High,
                10,
                10_000,
            )
            .unwrap();
        let t2 = sched
            .spawn_task("p2", TaskKind::UserWorker, TaskPriority::Normal, 10, 10_000)
            .unwrap();
        let t3 = sched
            .spawn_task(
                "p3",
                TaskKind::UserWorker,
                TaskPriority::Background,
                10,
                10_000,
            )
            .unwrap();

        let mut counts = [0u32; 4];
        let mut p0_streak = 0u32;
        let mut cur = sched.dispatch_next(0).unwrap().unwrap();
        for tick in 1..=120u64 {
            let idx = if cur == t0 {
                p0_streak += 1;
                assert!(
                    p0_streak <= limit,
                    "limit={limit} exceeded p0 streak {p0_streak}"
                );
                0
            } else {
                p0_streak = 0;
                if cur == t1 {
                    1
                } else if cur == t2 {
                    2
                } else {
                    assert_eq!(cur, t3);
                    3
                }
            };
            counts[idx] += 1;
            cur = sched.yield_current(tick).unwrap().unwrap();
        }
        for (band, &c) in counts.iter().enumerate() {
            assert!(
                c > 0,
                "limit={limit}: band {band} was starved (0 dispatches in 120 turns)"
            );
        }
    }

    // Verify tie-breaking: when High (1) and Background (3) reach limit simultaneously,
    // High wins first, and Background (age = limit + 1) wins immediately on the next turn.
    let mut sched = CoopScheduler::new(SchedulerConfig {
        max_live_tasks: 8,
        fairness_streak_limit: 2,
    })
    .unwrap();
    let crit = sched
        .spawn_task(
            "crit",
            TaskKind::KernelService,
            TaskPriority::Critical,
            10,
            1000,
        )
        .unwrap();
    let high = sched
        .spawn_task("high", TaskKind::UserWorker, TaskPriority::High, 10, 1000)
        .unwrap();
    let bg = sched
        .spawn_task(
            "bg",
            TaskKind::UserWorker,
            TaskPriority::Background,
            10,
            1000,
        )
        .unwrap();

    // Turns 1 & 2: Critical runs twice (ages of high & bg both reach 2).
    assert_eq!(sched.dispatch_next(0).unwrap(), Some(crit));
    assert_eq!(sched.yield_current(1).unwrap(), Some(crit));
    // Turn 3: High and Background tied at age 2 -> higher priority band (High) wins.
    assert_eq!(sched.yield_current(2).unwrap(), Some(high));
    // Turn 4: Background age is now 3 (>= 2) while High reset to 0 -> Background wins.
    assert_eq!(sched.yield_current(3).unwrap(), Some(bg));
}

#[test]
fn live_tasks_256_saturation_257th_denied_and_reclaim_on_complete_or_cancel() {
    let mut sched = CoopScheduler::default();
    assert_eq!(DEFAULT_MAX_LIVE_TASKS, 256);
    let priorities = [
        TaskPriority::Critical,
        TaskPriority::High,
        TaskPriority::Normal,
        TaskPriority::Background,
    ];

    let mut ids = Vec::with_capacity(DEFAULT_MAX_LIVE_TASKS);
    for i in 0..DEFAULT_MAX_LIVE_TASKS {
        let id = sched
            .spawn_task(
                format!("t-{i}"),
                TaskKind::UserWorker,
                priorities[i % 4],
                100,
                1000,
            )
            .expect("spawn within 256");
        ids.push(id);
    }
    assert_eq!(sched.active_task_count(), 256);

    // 257th spawn fails closed without mutating active count.
    assert_eq!(
        sched.spawn_task(
            "t-257",
            TaskKind::UserWorker,
            TaskPriority::Normal,
            100,
            1000
        ),
        Err(SchedulerError::TaskLimitReached {
            max_live_tasks: 256
        })
    );
    assert_eq!(sched.active_task_count(), 256);

    // Completing 1 task frees exactly 1 live slot.
    sched.complete_task(ids[0]).expect("complete task 0");
    assert_eq!(sched.active_task_count(), 255);
    let replacement1 = sched
        .spawn_task(
            "rep-1",
            TaskKind::UserWorker,
            TaskPriority::Normal,
            100,
            1000,
        )
        .expect("spawn replacement 1");
    assert_eq!(sched.active_task_count(), 256);
    assert!(matches!(
        sched.spawn_task(
            "over",
            TaskKind::UserWorker,
            TaskPriority::Normal,
            100,
            1000
        ),
        Err(SchedulerError::TaskLimitReached { .. })
    ));

    // Park task 1 then cancel it -> frees 1 live slot cleanly.
    sched.dispatch_task(ids[1], 10).expect("dispatch 1");
    assert_eq!(
        sched
            .park_current(WaitableId::new(77), Some(500), 10)
            .expect("park 1"),
        None
    );
    assert_eq!(
        sched.cancel_task(ids[1]).expect("cancel parked"),
        CancelTaskOutcome::Cancelled {
            previous_state: TaskState::Parked(WaitableId::new(77)),
        }
    );
    assert_eq!(sched.active_task_count(), 255);
    assert_eq!(sched.waiter_count(WaitableId::new(77)), 0);
    let replacement2 = sched
        .spawn_task(
            "rep-2",
            TaskKind::UserWorker,
            TaskPriority::Normal,
            100,
            1000,
        )
        .expect("spawn replacement 2");
    assert_ne!(replacement1, replacement2);
    assert_eq!(sched.active_task_count(), 256);

    // Reaping cleans up exactly the 2 finished tasks.
    assert_eq!(sched.reap_finished(), 2);
    assert_eq!(sched.reap_finished(), 0);
    assert_eq!(
        sched.task_state(ids[0]),
        Err(SchedulerError::UnknownTask(ids[0]))
    );
    assert_eq!(
        sched.task_state(ids[1]),
        Err(SchedulerError::UnknownTask(ids[1]))
    );
}

#[test]
fn permanent_cancellation_absorption_across_ready_running_and_parked() {
    let mut sched = CoopScheduler::default();
    let t_ready = sched
        .spawn_task("ready", TaskKind::UserWorker, TaskPriority::High, 100, 1000)
        .unwrap();
    let t_running = sched
        .spawn_task(
            "running",
            TaskKind::UserWorker,
            TaskPriority::High,
            100,
            1000,
        )
        .unwrap();
    let t_parked = sched
        .spawn_task(
            "parked",
            TaskKind::UserWorker,
            TaskPriority::High,
            100,
            1000,
        )
        .unwrap();
    let survivor = sched
        .spawn_task(
            "survivor",
            TaskKind::UserWorker,
            TaskPriority::Background,
            100,
            1000,
        )
        .unwrap();

    // Park t_parked with timer, then make t_running active.
    sched.dispatch_task(t_parked, 0).unwrap();
    assert_eq!(
        sched
            .park_current(WaitableId::new(9), Some(100), 0)
            .unwrap(),
        None
    );
    sched.dispatch_task(t_running, 1).unwrap();

    // Cancel all three from distinct lifecycle states.
    assert_eq!(
        sched.cancel_task(t_ready).unwrap(),
        CancelTaskOutcome::Cancelled {
            previous_state: TaskState::Ready,
        }
    );
    assert_eq!(
        sched.cancel_task(t_running).unwrap(),
        CancelTaskOutcome::Cancelled {
            previous_state: TaskState::Running,
        }
    );
    assert_eq!(sched.current_task(), None);
    assert_eq!(
        sched.cancel_task(t_parked).unwrap(),
        CancelTaskOutcome::Cancelled {
            previous_state: TaskState::Parked(WaitableId::new(9)),
        }
    );

    // Cancelled is a permanent absorbing state: no operation can revive any cancelled task.
    let cancelled_count_before = sched.stats().total_cancelled;
    for tid in [t_ready, t_running, t_parked] {
        assert_eq!(sched.task_state(tid), Ok(TaskState::Cancelled));
        assert_eq!(
            sched.cancel_task(tid),
            Ok(CancelTaskOutcome::AlreadyCancelled)
        );
        assert_eq!(
            sched.dispatch_task(tid, 200),
            Err(SchedulerError::TaskNotActive {
                task_id: tid,
                state: TaskState::Cancelled,
            })
        );
        assert_eq!(
            sched.complete_task(tid),
            Err(SchedulerError::TaskNotActive {
                task_id: tid,
                state: TaskState::Cancelled,
            })
        );
        assert_eq!(
            sched.replenish_fuel(tid, 500),
            Err(SchedulerError::TaskNotActive {
                task_id: tid,
                state: TaskState::Cancelled,
            })
        );
        assert_eq!(sched.wake_task(tid), Ok(false));
        assert_eq!(
            sched.request_interrupt(tid),
            Ok(InterruptDisposition::AlreadyFinished)
        );
    }
    assert_eq!(sched.stats().total_cancelled, cancelled_count_before);
    // Expired timers never revive cancelled tasks.
    assert!(sched.poll_timers(10_000).is_empty());
    // Only the survivor is ever dispatched.
    assert_eq!(sched.dispatch_next(10_000).unwrap(), Some(survivor));
}

#[test]
fn quantum_fuel_strict_termination_replenish_and_overflow_safety() {
    let mut sched = CoopScheduler::default();
    assert!(matches!(
        sched.spawn_task("zero-q", TaskKind::UserWorker, TaskPriority::Normal, 0, 100),
        Err(SchedulerError::InvalidBudget(_))
    ));
    assert!(matches!(
        sched.spawn_task(
            "bad-lim",
            TaskKind::UserWorker,
            TaskPriority::Normal,
            100,
            99
        ),
        Err(SchedulerError::InvalidBudget(_))
    ));

    let tid = sched
        .spawn_task(
            "bounded",
            TaskKind::UserWorker,
            TaskPriority::Normal,
            100,
            350,
        )
        .unwrap();
    sched.dispatch_task(tid, 0).unwrap();

    // Slice 1: 40 (Continue) + 60 (YieldRequired) = 100
    assert_eq!(sched.consume_fuel(40), Ok(YieldAdvice::Continue));
    assert_eq!(sched.consume_fuel(60), Ok(YieldAdvice::YieldRequired));
    assert_eq!(sched.yield_current(1).unwrap(), Some(tid));

    // Slice 2: 100 (YieldRequired) -> total 200
    assert_eq!(sched.consume_fuel(100), Ok(YieldAdvice::YieldRequired));
    assert_eq!(sched.yield_current(2).unwrap(), Some(tid));

    // Slice 3: 100 (YieldRequired) -> total 300
    assert_eq!(sched.consume_fuel(100), Ok(YieldAdvice::YieldRequired));
    assert_eq!(sched.yield_current(3).unwrap(), Some(tid));

    // Slice 4: only 50 total fuel left -> slice_fuel_remaining capped to 50.
    let snap = sched.task_snapshot(tid).unwrap();
    assert_eq!(snap.budget.slice_fuel_remaining, 50);
    // Checked overflow fails closed with FuelExhausted without mutating total_fuel_consumed.
    assert_eq!(
        sched.consume_fuel(u64::MAX),
        Err(SchedulerError::FuelExhausted {
            task_id: tid,
            limit: 350,
        })
    );
    assert_eq!(sched.task_fuel_consumed(tid), Some(300));

    assert_eq!(sched.consume_fuel(50), Ok(YieldAdvice::YieldRequired));
    assert_eq!(sched.task_fuel_consumed(tid), Some(350));

    // Strict termination: 1 more fuel exceeds 350 -> FuelExhausted!
    assert_eq!(
        sched.consume_fuel(1),
        Err(SchedulerError::FuelExhausted {
            task_id: tid,
            limit: 350,
        })
    );

    // Replenishing allows bounded continuation up to the new limit.
    assert_eq!(sched.replenish_fuel(tid, 25), Ok(375));
    assert_eq!(sched.yield_current(4).unwrap(), Some(tid));
    assert_eq!(sched.consume_fuel(25), Ok(YieldAdvice::YieldRequired));
    assert_eq!(
        sched.consume_fuel(1),
        Err(SchedulerError::FuelExhausted {
            task_id: tid,
            limit: 375,
        })
    );
}

#[test]
fn config_and_error_preconditions_fail_closed() {
    assert!(matches!(
        CoopScheduler::new(SchedulerConfig {
            max_live_tasks: 0,
            fairness_streak_limit: 4,
        }),
        Err(SchedulerError::InvalidConfig(_))
    ));
    assert!(matches!(
        CoopScheduler::new(SchedulerConfig {
            max_live_tasks: 4,
            fairness_streak_limit: 0,
        }),
        Err(SchedulerError::InvalidConfig(_))
    ));
    assert_eq!(TaskId::new(0), None);

    let mut sched = CoopScheduler::default();
    assert_eq!(sched.consume_fuel(1), Err(SchedulerError::NoRunningTask));
    assert_eq!(sched.yield_current(0), Err(SchedulerError::NoRunningTask));
    assert_eq!(
        sched.park_current(WaitableId::new(1), None, 0),
        Err(SchedulerError::NoRunningTask)
    );
    assert_eq!(sched.complete_current(), Err(SchedulerError::NoRunningTask));
    assert!(!sched.check_interrupt());

    let bogus = TaskId::new(999).unwrap();
    assert_eq!(
        sched.task_snapshot(bogus),
        Err(SchedulerError::UnknownTask(bogus))
    );
    assert_eq!(
        sched.task_state(bogus),
        Err(SchedulerError::UnknownTask(bogus))
    );
    assert_eq!(
        sched.dispatch_task(bogus, 0),
        Err(SchedulerError::UnknownTask(bogus))
    );
    assert_eq!(
        sched.replenish_fuel(bogus, 1),
        Err(SchedulerError::UnknownTask(bogus))
    );
    assert_eq!(
        sched.wake_task(bogus),
        Err(SchedulerError::UnknownTask(bogus))
    );
    assert_eq!(
        sched.is_interrupt_pending(bogus),
        Err(SchedulerError::UnknownTask(bogus))
    );
    assert_eq!(
        sched.set_interrupt(bogus, true),
        Err(SchedulerError::UnknownTask(bogus))
    );
    assert_eq!(
        sched.request_interrupt(bogus),
        Err(SchedulerError::UnknownTask(bogus))
    );
    assert_eq!(
        sched.cancel_task(bogus),
        Err(SchedulerError::UnknownTask(bogus))
    );
    assert_eq!(
        sched.complete_task(bogus),
        Err(SchedulerError::UnknownTask(bogus))
    );

    // TaskAlreadyRunning guard on dispatch_next & dispatch_task.
    let t1 = sched
        .spawn_task("t1", TaskKind::UserWorker, TaskPriority::Normal, 10, 100)
        .unwrap();
    let t2 = sched
        .spawn_task("t2", TaskKind::UserWorker, TaskPriority::Normal, 10, 100)
        .unwrap();
    sched.dispatch_task(t1, 0).unwrap();
    assert_eq!(
        sched.dispatch_next(0),
        Err(SchedulerError::TaskAlreadyRunning(t1))
    );
    assert_eq!(
        sched.dispatch_task(t2, 0),
        Err(SchedulerError::TaskAlreadyRunning(t1))
    );
}

#[test]
fn park_interrupt_and_zero_timeout_immediate_return_plus_front_of_band_wake() {
    let mut sched = CoopScheduler::default();
    let t1 = sched
        .spawn_task("t1", TaskKind::UserWorker, TaskPriority::Normal, 100, 1000)
        .unwrap();
    let t2 = sched
        .spawn_task("t2", TaskKind::UserWorker, TaskPriority::Normal, 100, 1000)
        .unwrap();

    sched.dispatch_task(t1, 0).unwrap();
    // Zero timeout returns TimedOut immediately without parking.
    assert_eq!(
        sched.park_current(WaitableId::new(1), Some(0), 10).unwrap(),
        Some(WakeReason::TimedOut)
    );
    assert_eq!(sched.current_task(), Some(t1));
    assert_eq!(sched.stats().parked_tasks, 0);

    // Pending interrupt causes park_current to return Interrupted immediately without deadlocking.
    assert_eq!(
        sched.request_interrupt(t1).unwrap(),
        InterruptDisposition::Signalled
    );
    assert_eq!(
        sched.request_interrupt(t1).unwrap(),
        InterruptDisposition::AlreadyPending
    );
    assert!(sched.check_interrupt());
    assert_eq!(sched.consume_fuel(1), Ok(YieldAdvice::Interrupted));
    assert_eq!(
        sched
            .park_current(WaitableId::new(1), Some(1000), 10)
            .unwrap(),
        Some(WakeReason::Interrupted)
    );
    assert_eq!(sched.current_task(), Some(t1));

    // Clearing interrupt allows normal park; subsequent set_interrupt(true) wakes to FRONT of band.
    sched.set_interrupt(t1, false).unwrap();
    assert!(!sched.check_interrupt());
    assert_eq!(
        sched
            .park_current(WaitableId::new(42), Some(500), 20)
            .unwrap(),
        None
    );
    assert_eq!(sched.stats().parked_tasks, 1);

    // t2 is already sitting in Normal queue; interrupting t1 enqueues t1 at FRONT ahead of t2!
    sched.set_interrupt(t1, true).unwrap();
    assert_eq!(sched.stats().parked_tasks, 0);
    assert_eq!(
        sched.task_snapshot(t1).unwrap().last_wake_reason,
        Some(WakeReason::Interrupted)
    );
    assert_eq!(sched.dispatch_next(25).unwrap(), Some(t1));
    sched.complete_current().unwrap();
    assert_eq!(sched.dispatch_next(26).unwrap(), Some(t2));
}

#[test]
fn active_stacks_16_saturation_recycling_and_invalid_slot_rejection() {
    let mut pool = CoopStackPool::new();
    assert_eq!(COOP_STACK_SLOTS, 16);
    assert_eq!(COOP_STACK_SIZE_BYTES, 16 * 1024);

    let mut acquired = Vec::new();
    for i in 0..COOP_STACK_SLOTS {
        let tid = TaskId::new((i + 1) as u64).unwrap();
        let slot = pool.acquire_slot(tid).expect("acquire within 16");
        assert_eq!(slot, i);
        assert!(pool.verify_canary(slot));
        assert!(pool.active_slots() <= COOP_STACK_SLOTS);
        acquired.push(slot);
    }
    assert_eq!(pool.active_slots(), 16);
    // 17th stack slot fails closed with None.
    assert_eq!(pool.acquire_slot(TaskId::new(17).unwrap()), None);

    // Release odd slots (1, 3, ..., 15) and reacquire -> O(1) lowest-free-slot reuse.
    for slot in (1..16).step_by(2) {
        assert!(pool.release_slot(slot));
        // Double-release returns false without corrupting counters.
        assert!(!pool.release_slot(slot));
        // Verifying a freed slot returns false.
        assert!(!pool.verify_canary(slot));
    }
    assert_eq!(pool.active_slots(), 8);
    assert_eq!(pool.canary_errors(), 0);

    for (k, expected_slot) in (1..16).step_by(2).enumerate() {
        let tid = TaskId::new(100 + k as u64).unwrap();
        let slot = pool.acquire_slot(tid).expect("reacquire odd slot");
        assert_eq!(slot, expected_slot);
        assert!(pool.verify_canary(slot));
    }
    assert_eq!(pool.active_slots(), 16);

    // Out-of-bounds slot index rejected cleanly.
    assert!(!pool.release_slot(COOP_STACK_SLOTS));
    assert!(!pool.verify_canary(COOP_STACK_SLOTS));
    assert_eq!(pool.canary_errors(), 1);

    for slot in acquired {
        assert!(pool.release_slot(slot));
    }
    let stats = pool.stats();
    assert_eq!(stats.active_slots, 0);
    assert_eq!(stats.peak_slots, 16);
    assert_eq!(stats.total_acquires, 24);
    assert_eq!(stats.total_releases, 24);
}

#[test]
fn waitable_id_shared_vs_task_direct_namespace_disjointness() {
    let mut sched = CoopScheduler::default();
    let t1 = sched
        .spawn_task("t1", TaskKind::UserWorker, TaskPriority::Normal, 100, 1000)
        .unwrap();
    let t2 = sched
        .spawn_task("t2", TaskKind::UserWorker, TaskPriority::Normal, 100, 1000)
        .unwrap();

    let direct_w = WaitableId::for_task(t1);
    let shared_w = WaitableId::new(t1.raw());
    assert_eq!(direct_w.raw(), shared_w.raw());
    assert_ne!(direct_w, shared_w);

    sched.dispatch_task(t1, 0).unwrap();
    assert_eq!(sched.park_current(direct_w, None, 0).unwrap(), None);
    sched.dispatch_task(t2, 0).unwrap();
    assert_eq!(sched.park_current(shared_w, None, 0).unwrap(), None);

    // Waking shared waitable with same numeric raw ID must NOT disturb task-direct sleeper.
    assert_eq!(sched.wake_one(shared_w), Some(t2));
    assert_eq!(sched.task_state(t2), Ok(TaskState::Ready));
    assert_eq!(sched.task_state(t1), Ok(TaskState::Parked(direct_w)));

    assert_eq!(sched.wake_task(t1), Ok(true));
    assert_eq!(sched.task_state(t1), Ok(TaskState::Ready));
}

#[test]
fn multi_step_scheduler_trace_conservation_invariant() {
    let mut state: u64 = 0x5C4E_D001_CAFE_BABE;
    let mut next_u64 = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    let mut sched = CoopScheduler::new(SchedulerConfig {
        max_live_tasks: 32,
        fairness_streak_limit: 4,
    })
    .unwrap();
    let priorities = [
        TaskPriority::Critical,
        TaskPriority::High,
        TaskPriority::Normal,
        TaskPriority::Background,
    ];
    let mut known_live: Vec<TaskId> = Vec::new();
    let mut now_ns = 0u64;

    for step in 0..400usize {
        now_ns += (next_u64() % 25) + 1;
        let op = next_u64() % 9;
        match op {
            0..=1 => {
                let prio = priorities[(next_u64() as usize) % 4];
                if let Ok(id) =
                    sched.spawn_task(format!("s-{step}"), TaskKind::UserWorker, prio, 50, 200)
                {
                    known_live.push(id);
                }
            }
            2 => {
                if sched.current_task().is_none() {
                    let _ = sched.dispatch_next(now_ns);
                } else {
                    let _ = sched.yield_current(now_ns);
                }
            }
            3 => {
                if let Some(cur) = sched.current_task()
                    && let Err(SchedulerError::FuelExhausted { .. }) = sched.consume_fuel(30)
                {
                    let _ = sched.complete_current();
                    known_live.retain(|&id| id != cur);
                }
            }
            4 => {
                if sched.current_task().is_some() {
                    let w = WaitableId::new((next_u64() % 4) + 1);
                    let timeout = if (next_u64() & 1) == 0 {
                        Some((next_u64() % 40) + 1)
                    } else {
                        None
                    };
                    let _ = sched.park_current(w, timeout, now_ns);
                }
            }
            5 => {
                let w = WaitableId::new((next_u64() % 4) + 1);
                if (next_u64() & 1) == 0 {
                    let _ = sched.wake_one(w);
                } else {
                    let _ = sched.wake_all(w);
                }
            }
            6 => {
                let _ = sched.poll_timers(now_ns);
            }
            7 => {
                if !known_live.is_empty() {
                    let idx = (next_u64() as usize) % known_live.len();
                    let tid = known_live.remove(idx);
                    let _ = sched.cancel_task(tid);
                }
            }
            _ => {
                if let Some(cur) = sched.current_task() {
                    let _ = sched.complete_current();
                    known_live.retain(|&id| id != cur);
                } else if step % 15 == 0 {
                    let _ = sched.reap_finished();
                }
            }
        }

        let stats = sched.stats();
        let running = u32::from(sched.current_task().is_some());
        assert_eq!(
            stats.active_tasks,
            stats.ready_tasks + stats.parked_tasks + running
        );
        assert!(stats.active_tasks <= 32);
        assert_eq!(
            stats.total_spawned,
            u64::from(stats.active_tasks) + stats.total_completed + stats.total_cancelled
        );
    }
}
