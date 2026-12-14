use std::env;

fn main() {
    let _ = std::fs::create_dir_all("workbench-ui/dist");
    println!("cargo:rerun-if-changed=workbench-ui/dist");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    // enable thunk-rs when target os is windows and arch is x86_64 or i686
    if target_os == "windows" && (target_arch == "x86" || target_arch == "x86_64") {
        thunk::thunk();
    }
}
