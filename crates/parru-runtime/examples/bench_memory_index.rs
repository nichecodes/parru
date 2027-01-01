//! Time dependent loads with the workspace's Wasmtime. The production allocator
//! accepts only memory64, so all three cases use Wasmtime's own allocator.

#![forbid(unsafe_code)]

use std::time::Instant;
use wasmtime::{Config, Engine, Instance, Module, OptLevel, Store};

fn main() -> wasmtime::Result<()> {
    // Same data and load width throughout. Only the address type and the
    // virtual reservation differ. The two memory32 runs use identical Wasm.
    for (index, reservation_gib) in [("i32", 16_u64), ("i32", 1), ("i64", 16)] {
        let mut config = Config::new();
        config
            .wasm_memory64(true)
            .memory_may_move(false)
            .memory_reservation(reservation_gib << 30)
            .memory_guard_size(32 << 20)
            .memory_init_cow(false)
            .epoch_interruption(true)
            .cranelift_opt_level(OptLevel::Speed);
        let engine = Engine::new(&config)?;
        let wrap = if index == "i32" { "i32.wrap_i64" } else { "" };
        let wasm = wat::parse_str(format!(
            r#"(module
                (memory (export "memory") {index} 1)
                (func (export "chase") (param $n i32) (result i64) (local $p i64)
                    (loop $next
                        local.get $p {wrap} i64.load local.set $p
                        local.get $n i32.const 1 i32.sub local.tee $n br_if $next)
                    local.get $p))"#
        ))
        .expect("valid benchmark module");
        let module = Module::new(&engine, wasm)?;
        let mut store = Store::new(&engine, ());
        store.set_epoch_deadline(1);
        let instance = Instance::new(&mut store, &module, &[])?;
        let memory = instance.get_memory(&mut store, "memory").unwrap();
        // An odd stride visits all 1024 nodes in the 32 KiB working set.
        let nodes = &mut memory.data_mut(&mut store)[..32768];
        for (i, node) in nodes.chunks_exact_mut(32).enumerate() {
            let next = ((i + 67) % 1024 * 32) as u64;
            node[..8].copy_from_slice(&next.to_le_bytes());
        }
        let chase = instance.get_typed_func::<i32, i64>(&mut store, "chase")?;
        let loads = 1024 * 16_000 + 1;
        assert_eq!(chase.call(&mut store, loads)?, 67 * 32);
        let mut samples = [0; 9];
        for sample in &mut samples {
            let start = Instant::now();
            let result = chase.call(&mut store, loads)?;
            *sample = start.elapsed().as_nanos();
            assert_eq!(result, 67 * 32);
        }
        samples.sort_unstable();
        let ns = samples[samples.len() / 2] as f64 / f64::from(loads);
        println!("{index} index, {reservation_gib} GiB reservation: {ns:.3} ns/load");
    }
    Ok(())
}
