//! Has the code of the program begin where a large page can, for `large::own_code`. On Android the
//! unwinder is in the program, where `guard` can only be asked first if the linker knows.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if os == "linux" || os == "android" {
        println!("cargo:rustc-link-arg-bins=-Wl,-z,max-page-size=0x200000,-z,separate-code");
    }
    if os == "android" {
        println!("cargo:rustc-link-arg=-Wl,--wrap=_Unwind_RaiseException");
    }
}
