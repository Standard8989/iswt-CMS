//! コンパイル時に `git rev-parse --short HEAD` を取得し、環境変数 `ISWT_GIT_HASH` として
//! バイナリへ埋め込むビルドスクリプト（C/C++ の `-DGIT_HASH=...` 指定に相当）。

use std::{fs, path::Path, process::Command};

fn main() {
    println!("cargo:rerun-if-env-changed=ISWT_GIT_HASH");

    // `.git/HEAD` や参照先ブランチが変わった時だけ再実行させ、普段のビルド速度を落とさない。
    let git_head = Path::new(".git/HEAD");
    if git_head.exists() {
        println!("cargo:rerun-if-changed=.git/HEAD");
        if let Ok(head_contents) = fs::read_to_string(git_head)
            && let Some(ref_path) = head_contents.trim().strip_prefix("ref: ")
        {
            let full_ref = Path::new(".git").join(ref_path);
            if full_ref.exists() {
                println!("cargo:rerun-if-changed={}", full_ref.display());
            }
        }
        let packed_refs = Path::new(".git/packed-refs");
        if packed_refs.exists() {
            println!("cargo:rerun-if-changed=.git/packed-refs");
        }
    }

    // 外部から `ISWT_GIT_HASH` が指定されていれば優先し、無ければ `git` から取得する（`.git` 無しでもビルド可）。
    let hash = std::env::var("ISWT_GIT_HASH")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(read_git_short_hash)
        .unwrap_or_default();

    println!("cargo:rustc-env=ISWT_GIT_HASH={hash}");
}

fn read_git_short_hash() -> Option<String> {
    let out = Command::new("git")
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    if s.is_empty() { None } else { Some(s) }
}
