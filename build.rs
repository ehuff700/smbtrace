fn main() {
    // Merges empty `.rdata` and `.pdata` into .text section saving a few bytes in
    // data directories portion of PE header.
    println!("cargo:rustc-link-arg=/MERGE:.rdata=.text");
    println!("cargo:rustc-link-arg=/MERGE:.pdata=.text");

    // Prevents linking default C runtime libraries.
    println!("cargo:rustc-link-arg=/NODEFAULTLIB");

    // Link mimalloc statically
    let mut build = cc::Build::new();
    build
        .file("mimalloc/src/static.c")
        .include("mimalloc/include")
        .define("MI_STATIC_LIB", None)
        .define("MI_NO_TLS", None) // Disable thread-local storage
        .define("MI_OSI", "0") // Disable OS info
        .opt_level(3)
        .compile("mimalloc");

    // Link minimal CRT for errno support
    // Option 1: Link libvcruntime (minimal runtime)

    // removes dependency on `__load_config_used` https://stackoverflow.com/questions/12016138/any-up-to-date-references-for-replacing-the-ms-crt
    println!("cargo:rustc-link-arg=/SAFESEH:NO");
    println!("cargo:rustc-link-arg=/ENTRY:main");

    // Removes `IMAGE_DEBUG_DIRECTORY` from PE.
    println!("verify check: debug symbols being stripped");
    println!("cargo:rustc-link-arg=/EMITPOGOPHASEINFO");
    println!("cargo:rustc-link-arg=/DEBUG:NONE");

    println!("cargo:rustc-link-arg=/STUB:stub.exe");

    println!("cargo:rustc-link-lib={}", "kernel32");
}
