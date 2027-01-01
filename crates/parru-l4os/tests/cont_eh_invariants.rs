#![forbid(unsafe_code)]

use parru_l4os::{
    APPLE_CACHE_LINE, ContHandle, ContMode, EMERGENCY_BAD_ALLOC_SLOT, L4ArenaContScheduler,
    L4ContError, L4ContScheduler, L4ContShadowStack, L4ExnSlab, MAX_L4_CATCH_DEPTH,
    MAX_L4_CONTINUATIONS, MAX_L4_EXN_SLOTS, ROOT_CONT_SLOT, SlabError,
};

const PARRU_SETJMP_MAGIC: u64 = 0x5441_4C41_534A_4D50;

/// Mirror of ACL2 `cont_eh_operational.lisp` cooperative `jmp_buf` descriptor
/// layered over [`L4ContScheduler`] + [`L4ContShadowStack`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CoopJmpBuf {
    owner: ContHandle,
    saved_cursor: usize,
    saved_sp: u64,
    magic: u64,
}

fn coop_setjmp(sched: &L4ContScheduler, current_sp: u64) -> Result<CoopJmpBuf, L4ContError> {
    let owner = sched.current();
    let stack = sched.stack(owner)?;
    if current_sp < stack.c_stack_base() || current_sp > stack.c_stack_top() {
        return Err(L4ContError::StackBoundsViolation);
    }
    Ok(CoopJmpBuf {
        owner,
        saved_cursor: stack.cursor(),
        saved_sp: current_sp,
        magic: PARRU_SETJMP_MAGIC,
    })
}

fn coop_longjmp(sched: &mut L4ContScheduler, jb: CoopJmpBuf) -> Result<u64, L4ContError> {
    if jb.magic != PARRU_SETJMP_MAGIC {
        return Err(L4ContError::InvalidHandle(jb.owner));
    }
    if jb.owner != sched.current() {
        return Err(L4ContError::InvalidHandle(jb.owner));
    }
    let stack = sched.stack_mut(jb.owner)?;
    if jb.saved_sp < stack.c_stack_base() || jb.saved_sp > stack.c_stack_top() {
        return Err(L4ContError::StackBoundsViolation);
    }
    stack.rewind_to(jb.saved_cursor)?;
    sched.set_mode(ContMode::UnwindingLongjmp);
    Ok(jb.saved_sp)
}

#[test]
fn root_continuation_immutability_destroy_and_suspend_denied() {
    let mut sched = L4ContScheduler::new(0x10_0000, 64 * 1024).expect("init sched");
    let root = sched.current();
    assert_eq!(root, ContHandle::new(ROOT_CONT_SLOT, 1));
    assert_eq!(sched.live_count(), 1);
    assert_eq!(sched.mode(), ContMode::Normal);

    // Destroying root is denied fail-closed.
    assert_eq!(
        sched.destroy_cont(root),
        Err(L4ContError::CannotDestroyRoot)
    );
    // Even with a fabricated generation on slot 0, destroy is denied as root.
    assert_eq!(
        sched.destroy_cont(ContHandle::new(ROOT_CONT_SLOT, 99)),
        Err(L4ContError::CannotDestroyRoot)
    );
    // Suspending root is denied fail-closed and preserves mode & current handle.
    let root_top = sched.stack(root).unwrap().c_stack_top();
    assert_eq!(
        sched.suspend_current(root_top),
        Err(L4ContError::CannotDestroyRoot)
    );
    assert_eq!(sched.current(), root);
    assert_eq!(sched.live_count(), 1);
    assert_eq!(sched.mode(), ContMode::Normal);

    // Same root immutability holds on L4ArenaContScheduler.
    let mut arena_sched = L4ArenaContScheduler::new(64 * 1024).expect("arena sched");
    let arena_root = arena_sched.current();
    assert_eq!(arena_root, ContHandle::new(ROOT_CONT_SLOT, 1));
    assert_eq!(
        arena_sched.destroy_cont(arena_root),
        Err(L4ContError::CannotDestroyRoot)
    );
    assert_eq!(arena_sched.current(), arena_root);
}

#[test]
fn cont_table_64_slot_saturation_and_65th_alloc_fail_closed() {
    let mut sched = L4ContScheduler::new(0x10_0000, 4096).expect("init sched");
    assert_eq!(sched.live_count(), 1); // root occupies slot 0

    let mut children = Vec::with_capacity(MAX_L4_CONTINUATIONS - 1);
    for expected_slot in 1..MAX_L4_CONTINUATIONS {
        let h = sched.alloc_cont(128, 4096).expect("alloc child cont");
        assert_eq!(h.slot as usize, expected_slot);
        assert_eq!(h.generation, 1);
        children.push(h);
    }
    assert_eq!(sched.live_count(), MAX_L4_CONTINUATIONS);

    // 65th continuation (all 64 slots occupied) fails closed with TableExhausted.
    assert_eq!(
        sched.alloc_cont(128, 4096),
        Err(L4ContError::TableExhausted)
    );
    assert_eq!(sched.live_count(), MAX_L4_CONTINUATIONS);

    // Every live continuation (including root) has a cache-line-aligned, pairwise disjoint C stack.
    let mut ranges: Vec<(u64, u64)> = Vec::with_capacity(MAX_L4_CONTINUATIONS);
    let root = sched.current();
    let root_st = sched.stack(root).unwrap();
    ranges.push((root_st.c_stack_base(), root_st.c_stack_top()));
    for &h in &children {
        let st = sched.stack(h).unwrap();
        assert_eq!(st.c_stack_base() % (APPLE_CACHE_LINE as u64), 0);
        assert_eq!(st.c_stack_top() % 16, 0);
        assert!(st.c_stack_base() < st.c_stack_top());
        ranges.push((st.c_stack_base(), st.c_stack_top()));
    }
    ranges.sort_unstable();
    for pair in ranges.windows(2) {
        assert!(
            pair[0].1 <= pair[1].0,
            "overlapping C stacks: {:?} vs {:?}",
            pair[0],
            pair[1]
        );
    }

    // Releasing slot 17 allows exactly one replacement with generation 2; 65th fails again.
    let victim = children[16];
    sched.destroy_cont(victim).expect("destroy slot 17");
    assert_eq!(sched.live_count(), MAX_L4_CONTINUATIONS - 1);
    let reused = sched
        .alloc_cont(128, 0)
        .expect("reuse slot 17 with default size");
    assert_eq!(reused.slot, victim.slot);
    assert_eq!(reused.generation, victim.generation + 1);
    assert_eq!(
        sched.alloc_cont(128, 4096),
        Err(L4ContError::TableExhausted)
    );
}

#[test]
fn arena_cont_scheduler_64_slot_saturation_and_quota_reclamation() {
    let total_quota = (MAX_L4_CONTINUATIONS as u64) * 16 * 1024;
    let mut sched = L4ArenaContScheduler::new(total_quota).expect("init arena sched");
    let avail_init = sched.pool().available_limit_bytes();

    // Zero stack sizes fail closed without consuming quota.
    assert_eq!(
        sched.alloc_cont(0, 4096),
        Err(L4ContError::InvalidStackSize)
    );
    assert_eq!(sched.alloc_cont(128, 0), Err(L4ContError::InvalidStackSize));
    assert_eq!(sched.pool().available_limit_bytes(), avail_init);

    let mut handles = Vec::new();
    for _ in 1..MAX_L4_CONTINUATIONS {
        handles.push(sched.alloc_cont(512, 1024).expect("alloc arena cont"));
    }
    assert_eq!(sched.live_count(), MAX_L4_CONTINUATIONS - 1);
    assert_eq!(
        sched.alloc_cont(512, 1024),
        Err(L4ContError::TableExhausted)
    );

    for h in handles {
        sched.destroy_cont(h).expect("destroy arena cont");
    }
    assert_eq!(sched.live_count(), 0);
    assert_eq!(sched.pool().available_limit_bytes(), avail_init);
}

#[test]
fn generation_aba_stale_handle_rejection_across_all_ops() {
    let mut sched = L4ContScheduler::new(0x20_0000, 4096).expect("init");
    let c1 = sched.alloc_cont(128, 4096).expect("c1");
    sched.destroy_cont(c1).expect("destroy c1");
    let c2 = sched.alloc_cont(128, 4096).expect("c2");
    assert_eq!(c2.slot, c1.slot);
    assert_eq!(c2.generation, 2);
    sched.destroy_cont(c2).expect("destroy c2");
    let c3 = sched.alloc_cont(128, 4096).expect("c3");
    assert_eq!(c3.slot, c1.slot);
    assert_eq!(c3.generation, 3);

    let root_top = sched.stack(sched.current()).unwrap().c_stack_top();
    let bad_handles = [
        c1,
        c2,
        ContHandle::new(c3.slot, 999),
        ContHandle::new(MAX_L4_CONTINUATIONS as u32, 1),
        ContHandle::new(u32::MAX, 1),
        ContHandle::new(ROOT_CONT_SLOT, 2),
    ];
    for stale in bad_handles {
        assert_eq!(sched.stack(stale), Err(L4ContError::InvalidHandle(stale)));
        assert_eq!(
            sched.stack_mut(stale),
            Err(L4ContError::InvalidHandle(stale))
        );
        assert_eq!(
            sched.resume_cont(stale),
            Err(L4ContError::InvalidHandle(stale))
        );
        assert_eq!(
            sched.switch_cont(stale, root_top),
            Err(L4ContError::InvalidHandle(stale))
        );
        if stale.slot != ROOT_CONT_SLOT {
            assert_eq!(
                sched.destroy_cont(stale),
                Err(L4ContError::InvalidHandle(stale))
            );
        }
    }

    // Same ABA rejection on L4ArenaContScheduler.
    let mut arena_sched = L4ArenaContScheduler::new(64 * 1024).expect("arena sched");
    let a1 = arena_sched.alloc_cont(256, 1024).expect("a1");
    arena_sched.destroy_cont(a1).expect("destroy a1");
    let a2 = arena_sched.alloc_cont(256, 1024).expect("a2");
    assert_eq!(a2.slot, a1.slot);
    assert_eq!(a2.generation, 2);

    assert_eq!(
        arena_sched.push_shadow(a1, b"stale"),
        Err(L4ContError::InvalidHandle(a1))
    );
    let mut buf = [0u8; 4];
    assert_eq!(
        arena_sched.pop_shadow(a1, &mut buf),
        Err(L4ContError::InvalidHandle(a1))
    );
    assert_eq!(
        arena_sched.switch_to(a1, 0),
        Err(L4ContError::InvalidHandle(a1))
    );
    assert_eq!(
        arena_sched.destroy_cont(a1),
        Err(L4ContError::InvalidHandle(a1))
    );
}

#[test]
fn cannot_destroy_active_continuation_on_both_schedulers() {
    let mut sched = L4ContScheduler::new(0x10_0000, 4096).expect("sched");
    let c1 = sched.alloc_cont(128, 4096).expect("c1");
    let sp1 = sched.resume_cont(c1).expect("resume c1");
    assert_eq!(sched.current(), c1);
    assert_eq!(
        sched.destroy_cont(c1),
        Err(L4ContError::CannotDestroyActive(c1))
    );
    sched.suspend_current(sp1 - 16).expect("suspend c1");
    sched.destroy_cont(c1).expect("destroy inactive c1");

    let mut arena_sched = L4ArenaContScheduler::new(64 * 1024).expect("arena sched");
    let root = arena_sched.current();
    let a1 = arena_sched.alloc_cont(256, 1024).expect("a1");
    let sp_a1 = arena_sched.switch_to(a1, 0).expect("switch to a1");
    assert_eq!(arena_sched.current(), a1);
    assert_eq!(
        arena_sched.destroy_cont(a1),
        Err(L4ContError::CannotDestroyActive(a1))
    );
    // Out-of-bounds saved_sp while switching away fails closed.
    assert_eq!(
        arena_sched.switch_to(root, sp_a1 + 16),
        Err(L4ContError::StackBoundsViolation)
    );
    arena_sched
        .switch_to(root, sp_a1 - 16)
        .expect("back to root");
    arena_sched.destroy_cont(a1).expect("destroy inactive a1");
}

#[test]
fn shadow_stack_overflow_underflow_and_corrupt_header_rollback() {
    let mut st = L4ContShadowStack::new(32, 0x40_0000, 4096).expect("shadow");
    assert_eq!(st.base(), 0);
    assert_eq!(st.limit(), 32);

    // Push two 16-byte frames (8B payload + 8B header each) filling exact 32/32 capacity.
    assert_eq!(st.push_frame(1, b"AAAAAAAA").expect("frame 1"), 16);
    assert_eq!(st.push_frame(2, b"BBBBBBBB").expect("frame 2"), 32);
    assert_eq!(st.remaining(), 0);

    // 1-byte raw push and 0-payload frame push both fail closed with zero cursor mutation.
    assert_eq!(
        st.push(&[0xFF]),
        Err(L4ContError::ShadowOverflow {
            requested: 1,
            remaining: 0,
        })
    );
    assert_eq!(
        st.push_frame(3, b""),
        Err(L4ContError::ShadowOverflow {
            requested: 8,
            remaining: 0,
        })
    );
    assert_eq!(st.cursor(), 32);

    // Both frames pop cleanly in exact LIFO order.
    assert_eq!(st.pop_frame().expect("pop 2"), (2, b"BBBBBBBB".to_vec()));
    assert_eq!(st.pop_frame().expect("pop 1"), (1, b"AAAAAAAA".to_vec()));
    assert_eq!(st.used(), 0);

    // Push an inconsistent header claiming payload_len = 100 when only 8 bytes exist.
    st.push(&100u32.to_le_bytes()).expect("bad len");
    st.push(&77u32.to_le_bytes()).expect("site id");
    assert_eq!(st.used(), 8);
    assert_eq!(
        st.pop_frame(),
        Err(L4ContError::ShadowUnderflow {
            requested: 100,
            used: 0,
        })
    );
    // Header bytes and cursor are restored fail-closed on underflow.
    assert_eq!(st.used(), 8);
    let mut raw = [0u8; 8];
    st.pop(&mut raw).expect("pop restored header");
    assert_eq!(&raw[..4], &100u32.to_le_bytes());
    assert_eq!(&raw[4..], &77u32.to_le_bytes());

    // Reset clears used bytes cleanly.
    st.push_frame(5, b"hi").expect("push");
    st.reset();
    assert_eq!(st.used(), 0);
    assert_eq!(st.remaining(), 32);
}

#[test]
fn sibling_switch_preserves_independent_shadow_stacks_and_saved_sp() {
    let mut sched = L4ContScheduler::new(0x10_0000, 4096).expect("sched");
    let root = sched.current();
    let c1 = sched.alloc_cont(256, 4096).expect("c1");
    let c2 = sched.alloc_cont(256, 4096).expect("c2");
    let c3 = sched.alloc_cont(256, 4096).expect("c3");

    sched
        .stack_mut(c1)
        .unwrap()
        .push_frame(101, b"c1-f1")
        .unwrap();
    sched
        .stack_mut(c1)
        .unwrap()
        .push_frame(102, b"c1-f2-payload")
        .unwrap();
    sched
        .stack_mut(c2)
        .unwrap()
        .push_frame(201, b"c2-only")
        .unwrap();
    sched
        .stack_mut(c3)
        .unwrap()
        .push_frame(301, b"c3-alpha")
        .unwrap();
    sched
        .stack_mut(c3)
        .unwrap()
        .push_frame(302, b"c3-beta")
        .unwrap();
    sched
        .stack_mut(c3)
        .unwrap()
        .push_frame(303, b"c3-gamma")
        .unwrap();

    let sp1_top = sched.stack(c1).unwrap().c_stack_top();
    let sp2_top = sched.stack(c2).unwrap().c_stack_top();
    let sp3_top = sched.stack(c3).unwrap().c_stack_top();
    let sp1_base = sched.stack(c1).unwrap().c_stack_base();

    // root -> c1 -> c2 -> c3 -> c1 -> root
    assert_eq!(sched.resume_cont(c1).unwrap(), sp1_top);
    assert_eq!(sched.current(), c1);

    // Self-switch returns caller's sp without mutating current.
    assert_eq!(sched.switch_cont(c1, sp1_top - 32).unwrap(), sp1_top - 32);

    // Out-of-bounds saved_sp rejected fail-closed without switching.
    assert_eq!(
        sched.switch_cont(c2, sp1_base - 1),
        Err(L4ContError::StackBoundsViolation)
    );
    assert_eq!(
        sched.switch_cont(c2, sp1_top + 1),
        Err(L4ContError::StackBoundsViolation)
    );
    assert_eq!(sched.current(), c1);

    assert_eq!(sched.switch_cont(c2, sp1_top - 64).unwrap(), sp2_top);
    assert_eq!(sched.current(), c2);
    assert_eq!(sched.switch_cont(c3, sp2_top - 128).unwrap(), sp3_top);
    assert_eq!(sched.current(), c3);
    assert_eq!(sched.switch_cont(c1, sp3_top - 256).unwrap(), sp1_top - 64);
    assert_eq!(sched.current(), c1);
    assert_eq!(sched.switch_cont(c2, sp1_top - 96).unwrap(), sp2_top - 128);
    assert_eq!(sched.switch_cont(c3, sp2_top - 144).unwrap(), sp3_top - 256);

    // Suspend back up to root via explicit switch_cont(root, ...)
    let root_top = sched.stack(root).unwrap().c_stack_top();
    assert_eq!(sched.switch_cont(root, sp3_top - 32).unwrap(), root_top);
    assert_eq!(sched.current(), root);

    // Every sibling's shadow stack remained bit-for-bit preserved!
    assert_eq!(
        sched.stack_mut(c1).unwrap().pop_frame().unwrap(),
        (102, b"c1-f2-payload".to_vec())
    );
    assert_eq!(
        sched.stack_mut(c1).unwrap().pop_frame().unwrap(),
        (101, b"c1-f1".to_vec())
    );
    assert_eq!(
        sched.stack_mut(c2).unwrap().pop_frame().unwrap(),
        (201, b"c2-only".to_vec())
    );
    assert_eq!(
        sched.stack_mut(c3).unwrap().pop_frame().unwrap(),
        (303, b"c3-gamma".to_vec())
    );
    assert_eq!(
        sched.stack_mut(c3).unwrap().pop_frame().unwrap(),
        (302, b"c3-beta".to_vec())
    );
    assert_eq!(
        sched.stack_mut(c3).unwrap().pop_frame().unwrap(),
        (301, b"c3-alpha".to_vec())
    );
}

#[test]
fn exn_slab_64_plus_1_saturation_and_emergency_bad_alloc_exclusivity() {
    assert_eq!(EMERGENCY_BAD_ALLOC_SLOT, u32::MAX);
    let mut slab = L4ExnSlab::new();

    // Oversized payload fails cleanly without taking a regular slot.
    assert_eq!(
        slab.alloc_exception(1, &[0xEE; 4097]),
        Err(L4ContError::Slab(SlabError::SizeTooLarge {
            requested: 4097,
            max_slot: 4096,
        }))
    );
    assert_eq!(slab.stats().live_exceptions, 0);

    // Fill all 64 regular exception slots across diverse size classes.
    let sizes = [0usize, 1, 16, 64, 128, 256, 512, 1024, 4096];
    let mut ids = Vec::with_capacity(MAX_L4_EXN_SLOTS);
    for i in 0..MAX_L4_EXN_SLOTS {
        let sz = sizes[i % sizes.len()];
        let payload = vec![(i as u8).wrapping_mul(7) | 1; sz];
        let id = slab
            .alloc_exception(1000 + i as u64, &payload)
            .expect("alloc exn");
        let mut readback = vec![0u8; sz];
        let n = slab.read_payload(id, &mut readback).expect("read payload");
        assert_eq!(n, sz);
        assert_eq!(readback, payload);
        ids.push(id);
    }
    assert_eq!(slab.stats().live_exceptions, MAX_L4_EXN_SLOTS);
    assert_eq!(
        slab.alloc_exception(9999, b"65th"),
        Err(L4ContError::ExnTableFull)
    );

    // +1 pre-reserved emergency std::bad_alloc slot succeeds even at 64/64 saturation!
    let em1 = slab
        .alloc_emergency_bad_alloc(0xBAD_A110C)
        .expect("emergency 1");
    assert_eq!(slab.stats().live_exceptions, MAX_L4_EXN_SLOTS + 1);
    assert!(slab.stats().emergency_active);
    assert_eq!(slab.stats().emergency_uses, 1);
    let em_meta = slab.meta(em1).expect("emergency meta");
    assert!(em_meta.is_emergency);
    assert_eq!(em_meta.slot, None);
    assert_eq!(em_meta.refcount, 1);

    // Second emergency acquisition shares the singleton emergency slot (refcount 1 -> 2).
    let em2 = slab
        .alloc_emergency_bad_alloc(0xBAD_A110C)
        .expect("emergency 2");
    assert_eq!(em2, em1);
    assert_eq!(slab.meta(em1).unwrap().refcount, 2);
    assert_eq!(slab.stats().live_exceptions, MAX_L4_EXN_SLOTS + 1);
    assert_eq!(slab.stats().emergency_uses, 1);

    // First decrement retains emergency slot; second releases and wipes it.
    assert!(!slab.decrement_refcount(em1).expect("dec 1"));
    assert!(slab.stats().emergency_active);
    assert!(slab.decrement_refcount(em1).expect("dec 2"));
    assert!(!slab.stats().emergency_active);
    assert!(!slab.contains(em1));
    assert_eq!(slab.stats().live_exceptions, MAX_L4_EXN_SLOTS);

    // Re-acquiring emergency slot gets a fresh id and increments emergency_uses to 2.
    let em3 = slab
        .alloc_emergency_bad_alloc(0xBAD_A110C)
        .expect("emergency 3");
    assert_ne!(em3, em1);
    assert_eq!(slab.stats().emergency_uses, 2);
    assert!(slab.decrement_refcount(em3).expect("free em3"));

    for id in ids {
        assert!(slab.decrement_refcount(id).expect("free regular"));
    }
    let st = slab.stats();
    assert_eq!(st.live_exceptions, 0);
    assert_eq!(st.total_allocated, st.total_freed);
}

#[test]
fn exn_slab_32_catch_depth_and_33rd_overflow_fail_closed() {
    let mut slab = L4ExnSlab::new();
    let mut ids = Vec::with_capacity(MAX_L4_CATCH_DEPTH + 1);
    for i in 0..=MAX_L4_CATCH_DEPTH {
        let id = slab.alloc_exception(i as u64, b"nested").expect("alloc");
        slab.mark_thrown(id).expect("mark thrown");
        ids.push(id);
    }
    assert_eq!(
        slab.stats().uncaught_exceptions as usize,
        MAX_L4_CATCH_DEPTH + 1
    );

    for &id in &ids[..MAX_L4_CATCH_DEPTH] {
        slab.begin_catch(id).expect("begin catch");
    }
    assert_eq!(slab.stats().caught_depth, MAX_L4_CATCH_DEPTH);
    assert_eq!(slab.current_caught(), Some(ids[MAX_L4_CATCH_DEPTH - 1]));
    assert_eq!(slab.stats().uncaught_exceptions, 1);

    // 33rd nested catch fails closed without altering catch stack or uncaught count.
    assert_eq!(
        slab.begin_catch(ids[MAX_L4_CATCH_DEPTH]),
        Err(L4ContError::CatchDepthExhausted)
    );
    assert_eq!(slab.stats().caught_depth, MAX_L4_CATCH_DEPTH);
    assert_eq!(slab.current_caught(), Some(ids[MAX_L4_CATCH_DEPTH - 1]));
    assert_eq!(slab.stats().uncaught_exceptions, 1);

    // Unknown exception cannot begin catch.
    assert_eq!(
        slab.begin_catch(999_999),
        Err(L4ContError::ExnNotFound(999_999))
    );

    // Unwind all 32 catches in exact LIFO order.
    for &expected in ids[..MAX_L4_CATCH_DEPTH].iter().rev() {
        assert_eq!(slab.end_catch().expect("end catch"), (expected, true));
    }
    assert_eq!(slab.stats().caught_depth, 0);
    assert_eq!(slab.current_caught(), None);
    assert_eq!(slab.end_catch(), Err(L4ContError::CatchStackEmpty));
    assert_eq!(slab.rethrow_current(), Err(L4ContError::CatchStackEmpty));

    // Clean up the 33rd exception.
    assert!(slab.decrement_refcount(ids[MAX_L4_CATCH_DEPTH]).unwrap());
    assert_eq!(slab.stats().live_exceptions, 0);
    assert_eq!(slab.stats().uncaught_exceptions, 0);
}

#[test]
fn exn_slab_rethrow_and_end_catch_refcount_conservation_with_emergency() {
    let mut slab = L4ExnSlab::new();
    let e_outer = slab.alloc_exception(1, b"outer").expect("outer");
    let e_emerg = slab.alloc_emergency_bad_alloc(2).expect("emerg");

    slab.mark_thrown(e_outer).unwrap();
    slab.begin_catch(e_outer).unwrap();
    // Rethrow outer twice -> refcount becomes 3, uncaught becomes 2.
    assert_eq!(slab.rethrow_current().unwrap(), e_outer);
    assert_eq!(slab.rethrow_current().unwrap(), e_outer);
    assert_eq!(slab.meta(e_outer).unwrap().refcount, 3);
    assert_eq!(slab.stats().total_refcount, 4); // 3 (outer) + 1 (emerg)

    // Nested catch of emergency bad_alloc inside outer catch block.
    slab.mark_thrown(e_emerg).unwrap();
    slab.begin_catch(e_emerg).unwrap();
    assert_eq!(slab.rethrow_current().unwrap(), e_emerg);
    assert_eq!(slab.meta(e_emerg).unwrap().refcount, 2);
    assert_eq!(slab.stats().total_refcount, 5);

    // Re-catch emergency and unwind both emergency catches.
    slab.begin_catch(e_emerg).unwrap();
    assert_eq!(slab.end_catch().unwrap(), (e_emerg, false));
    assert_eq!(slab.meta(e_emerg).unwrap().refcount, 1);
    assert_eq!(slab.end_catch().unwrap(), (e_emerg, true));
    assert!(!slab.stats().emergency_active);

    // Re-catch both rethrows of outer and unwind all 3 frames.
    slab.begin_catch(e_outer).unwrap();
    slab.begin_catch(e_outer).unwrap();
    assert_eq!(slab.end_catch().unwrap(), (e_outer, false));
    assert_eq!(slab.end_catch().unwrap(), (e_outer, false));
    assert_eq!(slab.end_catch().unwrap(), (e_outer, true));

    let st = slab.stats();
    assert_eq!(st.live_exceptions, 0);
    assert_eq!(st.total_refcount, 0);
    assert_eq!(st.caught_depth, 0);
    assert_eq!(st.uncaught_exceptions, 0);
    assert_eq!(st.total_allocated, 2);
    assert_eq!(st.total_freed, 2);
}

#[test]
fn setjmp_longjmp_exact_n_frame_rewind_and_zeroing() {
    let mut sched = L4ContScheduler::new(0x10_0000, 8192).expect("sched");
    let c1 = sched.alloc_cont(512, 8192).expect("c1");
    let sp_top = sched.resume_cont(c1).expect("resume c1");

    for n_extra in [0usize, 1, 4, 10] {
        sched.stack_mut(c1).unwrap().reset();
        // Push 3 base frames that MUST survive longjmp.
        sched
            .stack_mut(c1)
            .unwrap()
            .push_frame(10, b"base-0")
            .unwrap();
        sched
            .stack_mut(c1)
            .unwrap()
            .push_frame(11, b"base-11")
            .unwrap();
        sched
            .stack_mut(c1)
            .unwrap()
            .push_frame(12, b"base-222")
            .unwrap();

        let jb = coop_setjmp(&sched, sp_top - 64).expect("setjmp");
        let saved_cursor = jb.saved_cursor;

        // Push N extra nested frames after setjmp.
        for k in 0..n_extra {
            let payload = format!("ephemeral-frame-{k}");
            sched
                .stack_mut(c1)
                .unwrap()
                .push_frame(100 + k as u32, payload.as_bytes())
                .unwrap();
        }
        if n_extra > 0 {
            assert!(sched.stack(c1).unwrap().cursor() > saved_cursor);
        }

        // longjmp rewinds exact N frames and switches mode to UnwindingLongjmp.
        let restored_sp = coop_longjmp(&mut sched, jb).expect("longjmp");
        assert_eq!(restored_sp, sp_top - 64);
        assert_eq!(sched.mode(), ContMode::UnwindingLongjmp);
        assert_eq!(sched.stack(c1).unwrap().cursor(), saved_cursor);
        sched.set_mode(ContMode::Normal);

        // Exact 3 base frames pop intact with zero corruption.
        assert_eq!(
            sched.stack_mut(c1).unwrap().pop_frame().unwrap(),
            (12, b"base-222".to_vec())
        );
        assert_eq!(
            sched.stack_mut(c1).unwrap().pop_frame().unwrap(),
            (11, b"base-11".to_vec())
        );
        assert_eq!(
            sched.stack_mut(c1).unwrap().pop_frame().unwrap(),
            (10, b"base-0".to_vec())
        );
        assert_eq!(sched.stack(c1).unwrap().used(), 0);
    }
}

#[test]
fn setjmp_longjmp_invalid_magic_future_cursor_and_cross_cont_denied() {
    let mut sched = L4ContScheduler::new(0x10_0000, 4096).expect("sched");
    let c1 = sched.alloc_cont(256, 4096).expect("c1");
    let c2 = sched.alloc_cont(256, 4096).expect("c2");

    let sp1 = sched.resume_cont(c1).expect("resume c1");
    sched.stack_mut(c1).unwrap().push_frame(1, b"f1").unwrap();
    let jb = coop_setjmp(&sched, sp1 - 32).expect("setjmp in c1");
    sched.stack_mut(c1).unwrap().push_frame(2, b"f2").unwrap();
    sched.set_mode(ContMode::Normal);

    // 1. Invalid magic fails closed with zero state mutation.
    let mut bad_magic = jb;
    bad_magic.magic ^= 1;
    let cursor_before = sched.stack(c1).unwrap().cursor();
    assert!(coop_longjmp(&mut sched, bad_magic).is_err());
    assert_eq!(sched.mode(), ContMode::Normal);
    assert_eq!(sched.stack(c1).unwrap().cursor(), cursor_before);

    // 2. Out-of-bounds saved_sp fails closed with zero state mutation.
    let mut bad_sp = jb;
    bad_sp.saved_sp = sched.stack(c1).unwrap().c_stack_top() + 16;
    assert_eq!(
        coop_longjmp(&mut sched, bad_sp),
        Err(L4ContError::StackBoundsViolation)
    );
    assert_eq!(sched.mode(), ContMode::Normal);
    assert_eq!(sched.stack(c1).unwrap().cursor(), cursor_before);

    // 3. Cross-continuation longjmp (captured in c1, attempted while c2 is active) denied!
    let sp2 = sched.switch_cont(c2, sp1 - 64).expect("switch to c2");
    sched
        .stack_mut(c2)
        .unwrap()
        .push_frame(9, b"c2-frame")
        .unwrap();
    sched.set_mode(ContMode::Normal);
    assert_eq!(
        coop_longjmp(&mut sched, jb),
        Err(L4ContError::InvalidHandle(c1))
    );
    assert_eq!(sched.current(), c2);
    assert_eq!(sched.mode(), ContMode::Normal);
    assert_eq!(sched.stack(c1).unwrap().cursor(), cursor_before);

    // 4. Future cursor (popped past setjmp mark) fails closed with ShadowUnderflow.
    sched.switch_cont(c1, sp2 - 16).expect("back to c1");
    sched.stack_mut(c1).unwrap().reset();
    sched.set_mode(ContMode::Normal);
    assert!(matches!(
        coop_longjmp(&mut sched, jb),
        Err(L4ContError::ShadowUnderflow { .. })
    ));
    assert_eq!(sched.mode(), ContMode::Normal);

    // 5. Stale generation after destroy + realloc is also denied.
    sched.suspend_current(sp1 - 16).expect("suspend c1");
    sched.destroy_cont(c1).expect("destroy c1");
    let c1_reborn = sched.alloc_cont(256, 4096).expect("realloc slot 1");
    sched.resume_cont(c1_reborn).expect("resume reborn");
    assert_eq!(
        coop_longjmp(&mut sched, jb),
        Err(L4ContError::InvalidHandle(c1))
    );
}

#[test]
fn cont_mode_bijection_and_is_unwinding_predicate() {
    let all = [
        (0, ContMode::Normal, false),
        (1, ContMode::UnwindingCppExn, true),
        (2, ContMode::UnwindingLongjmp, true),
        (3, ContMode::Suspending, false),
        (4, ContMode::Rewinding, false),
    ];
    for (raw, mode, unwinding) in all {
        assert_eq!(ContMode::from_i32(raw), Some(mode));
        assert_eq!(mode.as_i32(), raw);
        assert_eq!(mode.is_unwinding(), unwinding);
    }
    for invalid in [-1, 5, 42, i32::MIN, i32::MAX] {
        assert_eq!(ContMode::from_i32(invalid), None);
    }
}

#[test]
fn exn_slab_zero_len_truncated_read_and_not_found_errors() {
    let mut slab = L4ExnSlab::new();
    let e0 = slab.alloc_exception(1, b"").expect("0-byte exn");
    let mut buf = [0xAAu8; 8];
    assert_eq!(slab.read_payload(e0, &mut buf).unwrap(), 0);
    assert_eq!(buf, [0xAAu8; 8]);

    let e1 = slab
        .alloc_exception(2, b"0123456789ABCDEF")
        .expect("16-byte exn");
    let mut small = [0u8; 6];
    assert_eq!(slab.read_payload(e1, &mut small).unwrap(), 6);
    assert_eq!(&small, b"012345");

    // Freeing e0 and e1 causes all subsequent ops to fail with ExnNotFound.
    assert!(slab.decrement_refcount(e0).unwrap());
    assert!(slab.decrement_refcount(e1).unwrap());
    for missing in [e0, e1, 0, u64::MAX] {
        assert_eq!(
            slab.read_payload(missing, &mut small),
            Err(L4ContError::ExnNotFound(missing))
        );
        assert_eq!(
            slab.increment_refcount(missing),
            Err(L4ContError::ExnNotFound(missing))
        );
        assert_eq!(
            slab.decrement_refcount(missing),
            Err(L4ContError::ExnNotFound(missing))
        );
        assert_eq!(
            slab.mark_thrown(missing),
            Err(L4ContError::ExnNotFound(missing))
        );
        assert_eq!(slab.meta(missing), None);
    }
}

#[test]
fn shadow_stack_and_scheduler_reject_invalid_sizes_alignment_and_u64_overflow() {
    assert_eq!(
        L4ContShadowStack::new(0, 0x1000, 4096),
        Err(L4ContError::InvalidStackSize)
    );
    assert_eq!(
        L4ContShadowStack::new(64, 0x1000, 0),
        Err(L4ContError::InvalidStackSize)
    );
    // Base not aligned to 128 B Apple Silicon cache line.
    assert_eq!(
        L4ContShadowStack::new(64, 0x1040, 4096),
        Err(L4ContError::StackBoundsViolation)
    );
    // Top not aligned to 16 B.
    assert_eq!(
        L4ContShadowStack::new(64, 0x1000, 24),
        Err(L4ContError::StackBoundsViolation)
    );
    // c_stack_base + c_stack_size overflows u64.
    let high_aligned = !((APPLE_CACHE_LINE as u64) - 1);
    assert_eq!(
        L4ContShadowStack::new(64, high_aligned, 256),
        Err(L4ContError::StackBoundsViolation)
    );

    assert!(matches!(
        L4ContScheduler::new(0x1000, 0),
        Err(L4ContError::InvalidStackSize)
    ));
    assert!(matches!(
        L4ContScheduler::new(0x1008, 4096),
        Err(L4ContError::InvalidStackSize)
    ));
}

#[test]
fn cont_eh_multi_step_randomized_trace_conservation() {
    type ShadowOracle = Vec<(u32, Vec<u8>)>;

    let mut state: u64 = 0xC0DE_5EED_2026_1102;
    let mut next_u64 = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    let mut sched = L4ContScheduler::new(0x100_0000, 4096).expect("sched");
    let root = sched.current();
    let mut live_children: Vec<(ContHandle, ShadowOracle)> = Vec::new();
    let mut live_uncaught_exns: Vec<u64> = Vec::new();

    for step in 0..300usize {
        let op = (next_u64() % 10) as u8;
        match op {
            0..=1 => {
                // Allocate continuation
                if let Ok(h) = sched.alloc_cont(256, 4096) {
                    live_children.push((h, Vec::new()));
                }
            }
            2 => {
                // Push frame on random live child
                if !live_children.is_empty() {
                    let idx = (next_u64() as usize) % live_children.len();
                    let (h, oracle) = &mut live_children[idx];
                    let payload = vec![(step & 0xFF) as u8; ((next_u64() % 12) + 1) as usize];
                    let site = (step as u32) + 1;
                    if sched
                        .stack_mut(*h)
                        .unwrap()
                        .push_frame(site, &payload)
                        .is_ok()
                    {
                        oracle.push((site, payload));
                    }
                }
            }
            3 => {
                // Pop frame on random live child and compare with oracle
                if !live_children.is_empty() {
                    let idx = (next_u64() as usize) % live_children.len();
                    let (h, oracle) = &mut live_children[idx];
                    match oracle.pop() {
                        Some(expected) => {
                            assert_eq!(sched.stack_mut(*h).unwrap().pop_frame().unwrap(), expected);
                        }
                        None => {
                            assert!(matches!(
                                sched.stack_mut(*h).unwrap().pop_frame(),
                                Err(L4ContError::ShadowUnderflow { .. })
                            ));
                        }
                    }
                }
            }
            4 => {
                // Switch to random live child (or root)
                if !live_children.is_empty() {
                    let idx = (next_u64() as usize) % live_children.len();
                    let target = live_children[idx].0;
                    let cur = sched.current();
                    let cur_sp = sched.stack(cur).unwrap().c_stack_top() - 32;
                    let _ = sched.switch_cont(target, cur_sp).expect("valid switch");
                }
            }
            5 => {
                // Suspend current back toward parent if not root
                if sched.current() != root {
                    let cur = sched.current();
                    let sp = sched.stack(cur).unwrap().c_stack_top() - 16;
                    let _ = sched.suspend_current(sp);
                }
            }
            6 => {
                // Destroy a non-active child
                if !live_children.is_empty() {
                    let idx = (next_u64() as usize) % live_children.len();
                    let h = live_children[idx].0;
                    if h != sched.current() {
                        // Ensure no other child's parent pointer will suspend into destroyed slot
                        // by switching to root before destroying.
                        let cur = sched.current();
                        let sp = sched.stack(cur).unwrap().c_stack_top();
                        sched.switch_cont(root, sp).expect("to root");
                        sched.destroy_cont(h).expect("destroy child");
                        live_children.remove(idx);
                    }
                }
            }
            7 => {
                // Allocate and throw exception
                let slab = sched.exn_slab_mut();
                if let Ok(id) = slab.alloc_exception(step as u64, b"trace-exn") {
                    slab.mark_thrown(id).unwrap();
                    live_uncaught_exns.push(id);
                }
            }
            8 => {
                // Begin catch on an uncaught exception
                if let Some(id) = live_uncaught_exns.pop()
                    && sched.exn_slab_mut().begin_catch(id).is_err()
                {
                    live_uncaught_exns.push(id);
                }
            }
            _ => {
                // End catch if any active
                let _ = sched.exn_slab_mut().end_catch();
            }
        }

        // Core ACL2 invariants at every step:
        assert!(sched.live_count() <= MAX_L4_CONTINUATIONS);
        assert_eq!(sched.live_count(), live_children.len() + 1);
        assert!(sched.stack(root).is_ok());
        let exn = sched.exn_slab().stats();
        assert_eq!(exn.uncaught_exceptions as usize, live_uncaught_exns.len());
        assert!(exn.caught_depth <= MAX_L4_CATCH_DEPTH);
        assert!(exn.live_exceptions <= MAX_L4_EXN_SLOTS + 1);
        assert_eq!(
            exn.total_allocated - exn.total_freed,
            exn.live_exceptions as u64
        );
    }

    // Drain remaining catches and uncaught exceptions; verify exact zero leak.
    while sched.exn_slab_mut().end_catch().is_ok() {}
    for id in live_uncaught_exns {
        let _ = sched.exn_slab_mut().decrement_refcount(id);
    }
    assert_eq!(sched.exn_slab().stats().live_exceptions, 0);
    assert_eq!(sched.exn_slab().stats().total_refcount, 0);
}
