//! What a module needs: the validator of the parser's own release, asked with one set of
//! features after another. It says which scripts can run, and which modules of the others
//! the engine has to refuse.

use wasmparser::{Imports, Parser, Payload, TypeRef, Validator, WasmFeatures};

/// The features of the manifest, and what the validator calls each. A name that is not
/// here is known to the manifest only (`bulk-memory-semantics`, for one).
const FLAGS: &[(&str, WasmFeatures)] = &[
    ("mutable-global", WasmFeatures::MUTABLE_GLOBAL),
    ("sign-extension", WasmFeatures::SIGN_EXTENSION),
    ("saturating-float-to-int", WasmFeatures::SATURATING_FLOAT_TO_INT),
    ("multi-value", WasmFeatures::MULTI_VALUE),
    ("extended-const", WasmFeatures::EXTENDED_CONST),
    ("bulk-memory", WasmFeatures::BULK_MEMORY),
    ("reference-types", WasmFeatures::REFERENCE_TYPES),
    ("memory64", WasmFeatures::MEMORY64),
    ("tail-call", WasmFeatures::TAIL_CALL),
    ("threads", WasmFeatures::THREADS),
    ("simd", WasmFeatures::SIMD),
    ("exceptions", WasmFeatures::EXCEPTIONS),
    ("relaxed-simd", WasmFeatures::RELAXED_SIMD),
    ("legacy-exceptions", WasmFeatures::LEGACY_EXCEPTIONS),
    ("function-references", WasmFeatures::FUNCTION_REFERENCES),
    ("gc", WasmFeatures::GC),
    ("multi-memory", WasmFeatures::MULTI_MEMORY),
    ("custom-page-sizes", WasmFeatures::CUSTOM_PAGE_SIZES),
    ("wide-arithmetic", WasmFeatures::WIDE_ARITHMETIC),
    ("custom-descriptors", WasmFeatures::CUSTOM_DESCRIPTORS),
    ("compact-imports", WasmFeatures::COMPACT_IMPORTS),
];

fn flag(name: &str) -> Option<WasmFeatures> {
    FLAGS.iter().find(|(known, _)| *known == name).map(|(_, flag)| *flag)
}

/// The validator's features for a list of the manifest's.
pub fn features(names: &[&str]) -> WasmFeatures {
    names.iter().filter_map(|name| flag(name)).fold(WasmFeatures::MVP, WasmFeatures::union)
}

/// Whether a binary is a valid module with these features and no others.
pub fn valid(wasm: &[u8], features: WasmFeatures) -> bool {
    Validator::new_with_features(features).validate_all(wasm).is_ok()
}

/// A smallest set of the manifest's features with which a binary is valid, or `None` if it
/// is not valid with all of them.
pub fn needs(wasm: &[u8]) -> Option<Vec<&'static str>> {
    let union = |flags: &[(&'static str, WasmFeatures)]| {
        flags.iter().fold(WasmFeatures::MVP, |set, (_, flag)| set.union(*flag))
    };
    let mut kept = FLAGS.to_vec();
    if !valid(wasm, union(&kept)) {
        return None;
    }
    for (name, _) in FLAGS {
        let without: Vec<_> = kept.iter().copied().filter(|(other, _)| other != name).collect();
        if valid(wasm, union(&without)) {
            kept = without;
        }
    }
    Some(kept.into_iter().map(|(name, _)| name).collect())
}

/// Why a binary is not valid with every feature the manifest knows.
pub fn why_invalid(wasm: &[u8]) -> String {
    let all = FLAGS.iter().fold(WasmFeatures::MVP, |all, (_, flag)| all.union(*flag));
    match Validator::new_with_features(all).validate_all(wasm) {
        Ok(_) => "valid".to_string(),
        Err(err) => err.to_string(),
    }
}

/// Whether instantiating a module could change what other instances see: it imports a
/// table or a memory, or anything at all from an instance of the script. (What `spectest`
/// gives besides its table and memory cannot be changed.)
pub fn touches_others(wasm: &[u8]) -> bool {
    for payload in Parser::new(0).parse_all(wasm) {
        let Ok(Payload::ImportSection(reader)) = payload else { continue };
        for group in reader {
            let Ok(Imports::Single(_, import)) = group else { return true };
            let shared = matches!(import.ty, TypeRef::Table(_) | TypeRef::Memory(_));
            if import.module != "spectest" || shared {
                return true;
            }
        }
    }
    false
}
