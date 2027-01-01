# Pure Wasm64 stack-pointer accessors for L4-OS cooperative continuations.
# Zero inline assembly, zero Wasmtime extensions, zero POSIX.
    .globaltype __stack_pointer, i64

    .section .text.parru_l4_cont_read_sp,"",@
    .globl parru_l4_cont_read_sp
    .type parru_l4_cont_read_sp,@function
parru_l4_cont_read_sp:
    .functype parru_l4_cont_read_sp () -> (i64)
    global.get __stack_pointer
    end_function

    .section .text.parru_l4_cont_write_sp,"",@
    .globl parru_l4_cont_write_sp
    .type parru_l4_cont_write_sp,@function
parru_l4_cont_write_sp:
    .functype parru_l4_cont_write_sp (i64) -> ()
    local.get 0
    global.set __stack_pointer
    end_function
