//! Reading a script of the suite: its text for the parser, and the modules in it.

use wast::parser::{self, ParseBuffer};
use wast::token::Span;
use wast::{Wast, WastDirective, WastExecute};

/// The text of a script, for the parser. Scripts test names with characters that read
/// right to left, which the parser would otherwise warn about as an error.
pub fn buffer(text: &str) -> Result<ParseBuffer<'_>, wast::Error> {
    let mut lexer = wast::lexer::Lexer::new(text);
    lexer.allow_confusing_unicode(true);
    ParseBuffer::new_with_lexer(lexer)
}

pub fn line(text: &str, span: Span) -> usize {
    span.linecol_in(text).0 + 1
}

/// The modules of a script that are meant to be valid, as binaries, each with its line.
/// A module only the parser can refuse is left out.
pub fn modules(text: &str) -> Result<Vec<(usize, Vec<u8>)>, String> {
    let buffer = buffer(text).map_err(|err| err.to_string())?;
    let wast = parser::parse::<Wast<'_>>(&buffer).map_err(|err| {
        let mut err = err;
        err.set_text(text);
        err.to_string()
    })?;
    let mut modules = Vec::new();
    for mut directive in wast.directives {
        let at = line(text, directive.span());
        let wasm = match &mut directive {
            WastDirective::Module(module) | WastDirective::ModuleDefinition(module) => {
                module.encode().ok()
            }
            WastDirective::AssertUnlinkable { module, .. } => module.encode().ok(),
            WastDirective::AssertTrap { exec: WastExecute::Wat(wat), .. } => wat.encode().ok(),
            _ => None,
        };
        modules.extend(wasm.map(|wasm| (at, wasm)));
    }
    Ok(modules)
}
