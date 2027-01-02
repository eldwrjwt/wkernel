//! Has the code of the program begin where a large page can, for `large::own_code`.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "linux") {
        println!("cargo:rustc-link-arg-bins=-Wl,-z,max-page-size=0x200000,-z,separate-code");
    }
}
