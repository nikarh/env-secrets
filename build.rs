use std::env;

fn main() {
    // The version env-secrets reports: Cargo.toml's, with a suffix for builds of main
    // (e.g. -dev.205+abc1234: the commits up to it, then the commit), so a bug report tells which build it was.
    println!("cargo:rerun-if-env-changed=ENV_SECRETS_VERSION_SUFFIX");
    println!(
        "cargo:rustc-env=ENV_SECRETS_VERSION={}{}",
        env::var("CARGO_PKG_VERSION").unwrap_or_default(),
        env::var("ENV_SECRETS_VERSION_SUFFIX").unwrap_or_default()
    );
}
