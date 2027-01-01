//! Two directives that scripts of the 1.0 suite use and today's script syntax lacks:
//! `assert_return_canonical_nan` and `assert_return_arithmetic_nan`. Each is the same as an
//! `assert_return` whose one result is a NaN pattern, which is how later suites write it,
//! so a script is read with each rewritten that way. The files stay as they are.

/// The index of the `)` that closes the form starting at `open`, which is a `(`.
fn close(text: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut at = open;
    while at < text.len() {
        match text[at] {
            b'"' => {
                at += 1;
                while at < text.len() && text[at] != b'"' {
                    at += if text[at] == b'\\' { 2 } else { 1 };
                }
            }
            b';' if text.get(at + 1) == Some(&b';') => {
                while at < text.len() && text[at] != b'\n' {
                    at += 1;
                }
            }
            b'(' if text.get(at + 1) == Some(&b';') => {
                while at + 1 < text.len() && !(text[at] == b';' && text[at + 1] == b')') {
                    at += 1;
                }
                at += 1;
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(at);
                }
            }
            _ => {}
        }
        at += 1;
    }
    None
}

/// The script with each retired directive written as an `assert_return`.
pub fn rewrite(text: &str) -> String {
    const RETIRED: [(&str, &str); 2] = [
        ("(assert_return_canonical_nan", " (f32.const nan:canonical)"),
        ("(assert_return_arithmetic_nan", " (f32.const nan:arithmetic)"),
    ];
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let next = RETIRED
            .iter()
            .filter_map(|(head, result)| Some((rest.find(head)?, *head, *result)))
            .min_by_key(|(at, _, _)| *at);
        let Some((at, head, result)) = next else { break };
        let Some(end) = close(rest.as_bytes(), at) else { break };
        out.push_str(&rest[..at]);
        out.push_str("(assert_return");
        out.push_str(&rest[at + head.len()..end]);
        out.push_str(result);
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}
