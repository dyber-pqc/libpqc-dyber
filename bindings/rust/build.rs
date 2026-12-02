// libpqc-dyber - Post-Quantum Cryptography Library
// Copyright (c) 2024-2026 Dyber, Inc.
// SPDX-License-Identifier: Apache-2.0 OR MIT
//
// Build script: builds libpqc from source (or, on request, uses a system
// copy) and links it statically.
//
// Source: the copy vendored into this crate at `libpqc/` (the published
// crate carries one; `vendor_libpqc.py` creates it), else the repository
// root two directories up (a git checkout).
//
// LIBPQC_USE_SYSTEM=1 links a system-wide libpqc found with pkg-config
// instead, and requires it to be exactly this crate's version, so an older
// (possibly vulnerable) install is never picked up silently.

use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=LIBPQC_USE_SYSTEM");
    if env::var("LIBPQC_USE_SYSTEM").map(|v| v == "1").unwrap_or(false) {
        use_system_library();
    } else {
        build_with_cmake();
    }
}

fn use_system_library() {
    let want = env::var("CARGO_PKG_VERSION").unwrap();
    let lib = pkg_config::Config::new()
        .exactly_version(&want)
        .probe("libpqc")
        .unwrap_or_else(|e| {
            panic!("LIBPQC_USE_SYSTEM=1 but no libpqc {want} via pkg-config: {e}")
        });
    for path in &lib.include_paths {
        println!("cargo:include={}", path.display());
    }
}

fn source_dir() -> PathBuf {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let vendored = manifest.join("libpqc");
    if vendored.join("CMakeLists.txt").is_file() {
        return vendored;
    }
    let repo = manifest.join("..").join("..");
    if repo.join("CMakeLists.txt").is_file() {
        return repo;
    }
    panic!(
        "libpqc sources not found: expected {} or {}",
        vendored.display(),
        repo.display()
    );
}

fn build_with_cmake() {
    let src = source_dir();
    println!("cargo:rerun-if-changed={}", src.join("VERSION").display());

    let dst = cmake::Config::new(&src)
        .define("PQC_BUILD_SHARED", "OFF")
        .define("PQC_BUILD_STATIC", "ON")
        .define("PQC_BUILD_TESTS", "OFF")
        .define("PQC_BUILD_BENCHMARKS", "OFF")
        .define("PQC_BUILD_CLI", "OFF")
        .profile("Release")
        .build();

    println!("cargo:rustc-link-search=native={}/lib", dst.display());
    println!("cargo:rustc-link-search=native={}/lib64", dst.display());
    println!("cargo:rustc-link-lib=static=pqc");

    // Platform-specific dependencies
    let target = env::var("TARGET").unwrap();
    if target.contains("linux") {
        println!("cargo:rustc-link-lib=dylib=pthread");
    } else if target.contains("windows") {
        println!("cargo:rustc-link-lib=dylib=bcrypt");
        println!("cargo:rustc-link-lib=dylib=advapi32");
    } else if target.contains("apple") {
        println!("cargo:rustc-link-lib=framework=Security");
    }

    println!("cargo:include={}/include", dst.display());
}
