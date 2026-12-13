extern crate proc_macro;

use std::cell::Cell;

use proc_macro::{TokenStream, TokenTree};

thread_local! {
    static EXPANSIONS: Cell<u32> = const { Cell::new(0) };
}

fn next_expansion_id() -> u32 {
    EXPANSIONS.with(|c| {
        let n = c.get() + 1;
        c.set(n);
        n
    })
}

/// Function-like proc-macro that defines a `const` holding 42 and tracks TLS expansion count.
#[proc_macro]
pub fn make_answer(_input: TokenStream) -> TokenStream {
    let seq = next_expansion_id();
    format!("pub const ANSWER: u64 = 42;\npub const ANSWER_SEQ: u32 = {seq};")
        .parse()
        .expect("valid tokens")
}

/// Attribute proc-macro that wraps a `fn name() -> i64` and doubles its return value.
#[proc_macro_attribute]
pub fn double_result(_attr: TokenStream, item: TokenStream) -> TokenStream {
    let _seq = next_expansion_id();
    let src = item.to_string();
    let fn_pos = src.find("fn ").expect("expected fn item");
    let after_fn = &src[fn_pos + 3..];
    let name_end = after_fn
        .find(|c: char| !c.is_alphanumeric() && c != '_')
        .expect("expected fn name");
    let fn_name = &after_fn[..name_end];
    let inner_name = format!("__inner_{fn_name}");
    let rewritten = src.replacen(&format!("fn {fn_name}"), &format!("fn {inner_name}"), 1);
    format!("{rewritten}\npub fn {fn_name}() -> i64 {{ {inner_name}() * 2 }}")
        .parse()
        .expect("valid attribute expansion")
}

/// Derive macro that implements `fn describe() -> &'static str` on a struct.
#[proc_macro_derive(Describe, attributes(describe_tag))]
pub fn derive_describe(input: TokenStream) -> TokenStream {
    let seq = next_expansion_id();
    let tokens: Vec<TokenTree> = input.into_iter().collect();
    let mut struct_name = String::new();
    let mut i = 0;
    while i < tokens.len() {
        if let TokenTree::Ident(ref id) = tokens[i] {
            if id.to_string() == "struct" {
                if let Some(TokenTree::Ident(name)) = tokens.get(i + 1) {
                    struct_name = name.to_string();
                    break;
                }
            }
        }
        i += 1;
    }
    assert!(!struct_name.is_empty(), "Describe only supports structs");
    format!(
        "impl {struct_name} {{ pub fn describe() -> &'static str {{ \"{struct_name}:seq={seq}\" }} }}"
    )
    .parse()
    .expect("valid derive expansion")
}
