#![forbid(unsafe_code)]

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=DUCKDB_LIB_DIR");

    #[cfg(feature = "extension-module")]
    {
        match std::env::var("CARGO_CFG_TARGET_OS").as_deref() {
            Ok("linux") => {
                println!("cargo::rustc-cdylib-link-arg=-Wl,--enable-new-dtags");
                println!("cargo::rustc-cdylib-link-arg=-Wl,-rpath,$ORIGIN/../parru_duckdb_runtime");
            }
            Ok("macos") => {
                println!("cargo::rustc-cdylib-link-arg=-undefined");
                println!("cargo::rustc-cdylib-link-arg=dynamic_lookup");
                println!(
                    "cargo::rustc-cdylib-link-arg=-Wl,-rpath,@loader_path/../parru_duckdb_runtime"
                );
            }
            Ok(other) => {
                panic!("unsupported parru-py extension-module target OS: {other}");
            }
            Err(err) => {
                panic!("CARGO_CFG_TARGET_OS unset during parru-py build: {err}");
            }
        }
    }
}
