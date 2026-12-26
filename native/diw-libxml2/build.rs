//! Builds the vendored libxml2 (../vendor/libxml2, release 2.15.4) and the SAX bridge in csrc/ as one static library.
//!
//! Only the parser core is compiled: threads on (the wallet parses from several threads), and everything that is not
//! needed to read a document is left out: no HTTP, no catalogs, no iconv or ICU (the Kotlin side decodes the bytes and
//! passes UTF-8), no zlib, no validation, no XPath, no output. The configuration headers that libxml2's CMake build
//! would generate are written here, so the same build works for every target cc supports (Android NDK, iOS, Linux
//! with or without Zig, macOS, Windows with llvm-mingw).

use std::env;
use std::fs;
use std::path::PathBuf;

const VERSION: &str = "2.15.4";
const VERSION_NUMBER: &str = "21504";

const SOURCES: &[&str] = &[
    "buf.c",
    "chvalid.c",
    "dict.c",
    "encoding.c",
    "entities.c",
    "error.c",
    "globals.c",
    "hash.c",
    "list.c",
    "parser.c",
    "parserInternals.c",
    "SAX2.c",
    "threads.c",
    "tree.c",
    "uri.c",
    "valid.c",
    "xmlIO.c",
    "xmlmemory.c",
    "xmlstring.c",
];

/// The features of xmlversion.h.in: only threads are on.
const FEATURES: &[(&str, bool)] = &[
    ("WITH_THREADS", true),
    ("WITH_THREAD_ALLOC", false),
    ("WITH_OUTPUT", false),
    ("WITH_PUSH", false),
    ("WITH_READER", false),
    ("WITH_PATTERN", false),
    ("WITH_WRITER", false),
    ("WITH_SAX1", false),
    ("WITH_HTTP", false),
    ("WITH_VALID", false),
    ("WITH_HTML", false),
    ("WITH_C14N", false),
    ("WITH_CATALOG", false),
    ("WITH_XPATH", false),
    ("WITH_XPTR", false),
    ("WITH_XINCLUDE", false),
    ("WITH_ICONV", false),
    ("WITH_ICU", false),
    ("WITH_ISO8859X", false),
    ("WITH_DEBUG", false),
    ("WITH_REGEXPS", false),
    ("WITH_RELAXNG", false),
    ("WITH_SCHEMAS", false),
    ("WITH_SCHEMATRON", false),
    ("WITH_MODULES", false),
    ("WITH_ZLIB", false),
];

const CONFIG_H: &str = "\
/* Written by diw-libxml2/build.rs in place of libxml2's generated config.h. */
#define HAVE_STDINT_H 1
#define HAVE_DECL_GETENTROPY 0
#define HAVE_DECL_GLOB 0
#define HAVE_DECL_MMAP 0
";

fn main() {
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let vendor = manifest.join("../vendor/libxml2");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    let generated = out.join("include");
    fs::create_dir_all(generated.join("libxml")).unwrap();

    let template = fs::read_to_string(vendor.join("include/libxml/xmlversion.h.in")).unwrap();
    let mut header = template
        .replace("@VERSION@", VERSION)
        .replace("@LIBXML_VERSION_NUMBER@", VERSION_NUMBER)
        .replace("@LIBXML_VERSION_EXTRA@", "")
        .replace("@MODULE_EXTENSION@", "");
    for (name, on) in FEATURES {
        header = header.replace(&format!("@{name}@"), if *on { "1" } else { "0" });
    }
    assert!(!header.contains("@WITH_"), "xmlversion.h.in has a feature this build does not set");
    fs::write(generated.join("libxml/xmlversion.h"), header).unwrap();
    fs::write(generated.join("config.h"), CONFIG_H).unwrap();

    let mut build = cc::Build::new();
    build
        .include(&generated)
        .include(&vendor)
        .include(vendor.join("include"))
        .define("LIBXML_STATIC", None)
        .warnings(false)
        .flag_if_supported("-fvisibility=hidden")
        .flag_if_supported("-fno-strict-aliasing");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        // xmlIO's file functions use fseeko and friends, which older NDK API levels only declare with this off.
        build.define("NO_LARGEFILE_SOURCE", None);
    }
    for source in SOURCES {
        build.file(vendor.join(source));
    }
    build.file(manifest.join("csrc/diw_xml.c"));
    build.compile("diw_xml2");

    println!("cargo:rerun-if-changed=csrc/diw_xml.c");
    println!("cargo:rerun-if-changed=../vendor/libxml2");
    println!("cargo:include={}", generated.display());
}
