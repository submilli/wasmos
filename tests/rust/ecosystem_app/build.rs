fn main() {
    println!("cargo:rerun-if-changed=csrc/helper.c");
    cc::Build::new()
        .file("csrc/helper.c")
        .warnings(true)
        .compile("wasmos_cc_helper");
}
