use macro_crate::{double_result, make_answer, Describe};

make_answer!();

#[double_result]
fn base_value() -> i64 {
    21
}

#[derive(Describe)]
struct Widget {
    #[allow(dead_code)]
    id: u32,
}

fn main() {
    println!(
        "proc-macro ok: answer={} doubled={} describe={}",
        ANSWER,
        base_value(),
        Widget::describe()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn function_like_macro_expands() {
        assert_eq!(ANSWER, 42);
        const { assert!(ANSWER_SEQ >= 1) };
    }

    #[test]
    fn attribute_macro_wraps_function() {
        assert_eq!(base_value(), 42);
    }

    #[test]
    fn derive_macro_generates_impl() {
        let desc = Widget::describe();
        assert!(desc.starts_with("Widget:seq="), "unexpected: {desc}");
    }
}
