//! Media Foundation (the Windows camera backend) is loaded on demand: Windows N editions ship without it, and the
//! library must still load there. `camera.rs` checks that the DLLs exist before the first call into them.

const DELAY_LOADED: [&str; 3] = ["mf.dll", "mfplat.dll", "mfreadwrite.dll"];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    for dll in DELAY_LOADED {
        if msvc {
            println!("cargo:rustc-link-arg-cdylib=/DELAYLOAD:{dll}");
        } else {
            println!("cargo:rustc-link-arg-cdylib=-Wl,--delayload={dll}");
        }
    }
    if msvc {
        println!("cargo:rustc-link-arg-cdylib=delayimp.lib");
    }
}
