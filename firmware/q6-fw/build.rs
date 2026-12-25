use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = match env::var("CARGO_MANIFEST_DIR") {
        Ok(dir) => PathBuf::from(dir),
        Err(_) => PathBuf::from("."),
    };

    let is_ipq6018 = env::var("CARGO_FEATURE_IPQ6018").is_ok();
    let script_name = if is_ipq6018 {
        "link-ipq6018.ld"
    } else {
        "link-ipq8074.ld"
    };

    let script_path = manifest_dir.join(script_name);
    println!("cargo:rerun-if-changed={}", script_path.display());
    println!("cargo:rustc-link-arg=-T{}", script_path.display());
    println!("cargo:rustc-link-arg=--gc-sections");
    println!("cargo:rustc-link-arg=-zmax-page-size=0x1000");
}
