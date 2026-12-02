//! Build script: compiles CUI and the small C files that describe the traffic
//! and statistics windows.
//!
//! CUI is the UI library behind the Real-time Traffic and Traffic Statistics
//! windows. It is not vendored: set `CUI_DIR` to a CUI checkout, or keep one
//! next to this repository (the default is `../CUI`).
//!
//! Every component file goes into one static library, one object file per
//! component and one COMDAT/section per function, and the linker drops what
//! the app never references: CUI ships about 210 components, this app uses a
//! data grid, cards, a heading, rows, columns, text, badges, buttons and an
//! empty state, and the other 200-odd stay out of the binary.

use std::path::{Path, PathBuf};

/// Component files that only build with CUI_TEXT_SHAPING (Arabic text shaping),
/// which this project does not turn on.
const CUI_OPTIONAL_SOURCES: &[&str] = &["cui_bidi.c", "cui_shape.c"];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=csrc");
    println!("cargo:rerun-if-env-changed=CUI_DIR");

    let manifest_dir = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by cargo"),
    );

    build_cui(&manifest_dir);

    #[cfg(windows)]
    build_windows_icon(&manifest_dir);
}

/// The CUI checkout: `CUI_DIR`, or a sibling `CUI` directory.
fn cui_dir(manifest_dir: &Path) -> PathBuf {
    std::env::var_os("CUI_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| manifest_dir.join("..").join("CUI"))
}

/// `CARGO_CFG_TARGET_OS`, not `cfg!(target_os)`: the build script runs on the
/// host and may be cross-compiling.
fn target_os() -> String {
    std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default()
}

fn is_msvc() -> bool {
    std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
}

fn build_cui(manifest_dir: &Path) {
    let cui_dir = cui_dir(manifest_dir);
    let include_dir = cui_dir.join("include");
    let header = include_dir.join("cui").join("cui.h");
    if !header.is_file() {
        panic!(
            "CUI was not found at {} (expected {}).\n\
             Clone CUI into that directory, or set CUI_DIR to its checkout:\n\
             \n    git clone https://github.com/yappologistic/CUI.git {}\n",
            cui_dir.display(),
            header.display(),
            manifest_dir.join("..").join("CUI").display(),
        );
    }
    // Rebuild when the checkout changes, without watching its build dirs.
    println!("cargo:rerun-if-changed={}", cui_dir.join("src").display());
    println!("cargo:rerun-if-changed={}", include_dir.display());

    let mut build = cc::Build::new();
    build.warnings(false);
    build.include(&include_dir);
    build.include(manifest_dir.join("csrc"));
    build.file(manifest_dir.join("csrc").join("traffic_window.c"));
    build.file(manifest_dir.join("csrc").join("stats_window.c"));
    for source in cui_sources(&cui_dir) {
        build.file(source);
    }

    // The macOS window layer is Objective-C, which needs its own flags; the
    // other backends are plain C and are part of `cui_sources`.
    if target_os() == "macos" {
        let mut objective_c = cc::Build::new();
        objective_c.warnings(false);
        objective_c.include(&include_dir);
        objective_c.flag("-fobjc-arc");
        objective_c.flag("-ffunction-sections");
        objective_c.flag("-fdata-sections");
        objective_c.file(cui_dir.join("src").join("platform").join("cui_app_cocoa.m"));
        for object in objective_c.compile_intermediates() {
            build.object(object);
        }
    }

    if is_msvc() {
        // One function and one datum per COMDAT, and static CRT to match the
        // `+crt-static` this project builds Rust with (see `.cargo/config.toml`).
        build.flag("/Gy");
        build.flag("/Gw");
        build.flag("/utf-8");
        build.define("_CRT_SECURE_NO_WARNINGS", None);
        build.static_crt(true);
    } else {
        build.flag("-ffunction-sections");
        build.flag("-fdata-sections");
    }

    // Emits the link search path and the `cui` static library.
    build.compile("cui");

    for library in system_libraries() {
        println!("cargo:rustc-link-lib={library}");
    }

    // Drop the components nothing references, matching what CUI's own
    // `cui_app_target()` CMake helper adds to an app's link line.
    if std::env::var("PROFILE").as_deref() == Ok("release") {
        if is_msvc() {
            println!("cargo:rustc-link-arg=/OPT:REF");
            println!("cargo:rustc-link-arg=/OPT:ICF");
        } else if target_os() == "macos" {
            println!("cargo:rustc-link-arg=-Wl,-dead_strip");
        } else {
            println!("cargo:rustc-link-arg=-Wl,--gc-sections");
        }
    }
}

/// Every CUI component, plus the window layer for the target platform.
fn cui_sources(cui_dir: &Path) -> Vec<PathBuf> {
    let mut sources = Vec::new();

    let component_dir = cui_dir.join("src");
    let entries = std::fs::read_dir(&component_dir)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", component_dir.display()));
    for entry in entries {
        let path = entry.expect("a directory entry").path();
        let file_name = path.file_name().and_then(|name| name.to_str()).unwrap_or("");
        if path.extension().is_some_and(|extension| extension == "c")
            && !CUI_OPTIONAL_SOURCES.contains(&file_name)
        {
            sources.push(path);
        }
    }

    // The renderers CUI builds by default: the software one and OpenGL. The
    // Direct3D 12, Vulkan and Metal renderers are opt-in and not used here.
    sources.push(component_dir.join("render").join("cui_render_sw.c"));
    sources.push(component_dir.join("render").join("cui_render_gl.c"));

    // The window layer: shared parts, then one backend.
    let platform_dir = component_dir.join("platform");
    sources.push(platform_dir.join("cui_app.c"));
    sources.push(platform_dir.join("cui_dialogs.c"));
    match target_os().as_str() {
        "windows" => sources.push(platform_dir.join("cui_app_win32.c")),
        "macos" => {} // Objective-C, compiled separately
        _ => sources.push(platform_dir.join("cui_app_x11.c")),
    }

    sources.sort();
    sources
}

/// The libraries each CUI backend links against.
fn system_libraries() -> &'static [&'static str] {
    match target_os().as_str() {
        "windows" => &[
            // `advapi32` is not in CUI's own list but its Win32 backend reads the
            // registry for the system theme (`RegQueryValueExW`).
            "user32", "gdi32", "opengl32", "shell32", "imm32", "dwmapi", "comdlg32", "ole32",
            "advapi32",
        ],
        "macos" | "ios" => &["framework=Cocoa", "framework=QuartzCore", "framework=OpenGL"],
        "linux" | "freebsd" | "openbsd" | "netbsd" | "dragonfly" => &["X11", "dl", "m"],
        _ => &[],
    }
}

#[cfg(windows)]
fn build_windows_icon(manifest_dir: &Path) {
    let mut resource = winres::WindowsResource::new();
    let icon = manifest_dir.join("resources").join("icon.ico");
    resource.set_icon(icon.to_str().expect("icon path is valid UTF-8"));
    resource.compile().expect("failed to compile the Windows icon");
}
