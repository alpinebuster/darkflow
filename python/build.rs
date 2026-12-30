fn main() {
    // The shared FlowTable contains CLI-only subsystem benchmarks.
    println!("cargo:rustc-check-cfg=cfg(darkflow_python)");
    println!("cargo:rustc-cfg=darkflow_python");
}
