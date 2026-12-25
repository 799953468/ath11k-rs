use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(dir) => PathBuf::from(dir),
        Err(_) => {
            panic!("CARGO_MANIFEST_DIR is not set");
        }
    };

    let has_ipq8074 = env::var_os("CARGO_FEATURE_IPQ8074").is_some();
    let has_ipq6018 = env::var_os("CARGO_FEATURE_IPQ6018").is_some();

    let linker_script = if has_ipq8074 && !has_ipq6018 {
        "link-ipq8074.ld"
    } else if has_ipq6018 && !has_ipq8074 {
        "link-ipq6018.ld"
    } else {
        panic!("Exactly one of features `ipq8074` or `ipq6018` must be enabled");
    };

    println!("cargo:rustc-link-search={}", manifest_dir.display());
    println!("cargo:rustc-link-arg=-T{}", linker_script);
    println!("cargo:rustc-link-arg=--nmagic");
    println!("cargo:rustc-link-arg=--gc-sections");

    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=link-ipq8074.ld");
    println!("cargo:rerun-if-changed=link-ipq6018.ld");
}
