fn main() {
    println!("cargo:rerun-if-changed=src/native_text.h");
    println!("cargo:rerun-if-changed=src/share.m");
    println!("cargo:rerun-if-changed=src/macos.m");
    println!("cargo:rerun-if-changed=tauri.network.conf.json");
    println!("cargo:rerun-if-env-changed=TAURI_CONFIG");
    let mut compiler = cc::Build::new();
    if std::env::var_os("CARGO_FEATURE_NETWORK").is_some() {
        compiler.define("BARIUM_NETWORK", None);
    }
    compiler
        .file("src/macos.m")
        .file("src/share.m")
        .flag("-fobjc-arc")
        .compile("lab_macos");
    for framework in [
        "AppKit",
        "CoreImage",
        "CoreGraphics",
        "CoreServices",
        "ServiceManagement",
        "UniformTypeIdentifiers",
    ] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
    tauri_build::build()
}
