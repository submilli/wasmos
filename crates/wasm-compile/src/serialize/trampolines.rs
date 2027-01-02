//! The trampolines of an engine as bytes, and as one piece of code
//! (`docs/wasm-engine.md` §5.4): what an engine that finds them stored does not compile.
//!
//! Of a trampoline's code this keeps what a runtime uses of it: the text, the trap sites
//! and the places of libcalls.

use super::{tag, untag, Reader, Writer, BROKEN, LIBCALLS, VAL_TYPES};
use crate::artifact::{Code, LibcallSite, Trampoline, TrampolineKind, TrampolineOf, TrapSite};
use crate::error::CompileError;
use crate::trap::TrapCode;
use crate::types::{FuncType, ValType};

const ENTRY: u8 = 0;
const HOST: u8 = 1;
const SAFEPOINT_CALL: u8 = 2;

const TOO_LARGE: CompileError = CompileError::TooLarge("the code of an engine's trampolines");

fn val_types(r: &mut Reader<'_>) -> Result<Vec<ValType>, CompileError> {
    r.bytes()?.iter().map(|ty| untag(&VAL_TYPES, *ty)).collect()
}

impl Trampoline {
    /// Trampolines, each with what it is, as bytes for [`Trampoline::decode_all`].
    pub fn encode_all(items: &[(TrampolineOf, Trampoline)]) -> Vec<u8> {
        let mut w = Writer::default();
        w.list(items, |w, (of, trampoline)| {
            match of {
                TrampolineOf::Type(ty, kind) => {
                    w.u8(match kind {
                        TrampolineKind::Entry => ENTRY,
                        TrampolineKind::Host => HOST,
                    });
                    for types in [ty.params(), ty.results()] {
                        let tags: Vec<u8> = types.iter().map(|ty| tag(&VAL_TYPES, ty)).collect();
                        w.bytes(&tags);
                    }
                }
                TrampolineOf::SafepointCall => w.u8(SAFEPOINT_CALL),
            }
            let code = &trampoline.code;
            w.u32(trampoline.at);
            w.u32(code.align);
            w.list(&code.traps, |w, trap| {
                w.u32(trap.offset);
                w.u8(tag(&TrapCode::ALL, &trap.code));
            });
            w.list(&code.libcalls, |w, site| {
                w.u32(site.offset);
                w.u8(tag(&LIBCALLS, &site.libcall));
            });
            w.bytes(&code.text);
        });
        w.0
    }

    /// The trampolines of the bytes of [`Trampoline::encode_all`].
    pub fn decode_all(bytes: &[u8]) -> Result<Vec<(TrampolineOf, Trampoline)>, CompileError> {
        let mut r = Reader(bytes);
        let items = r.list(|r| {
            let of = match r.u8()? {
                SAFEPOINT_CALL => TrampolineOf::SafepointCall,
                kind @ (ENTRY | HOST) => {
                    let (params, results) = (val_types(r)?, val_types(r)?);
                    let kind = if kind == ENTRY { TrampolineKind::Entry } else { TrampolineKind::Host };
                    TrampolineOf::Type(FuncType::new(params, results), kind)
                }
                _ => return Err(BROKEN),
            };
            let (at, align) = (r.u32()?, r.u32()?);
            let word = |bytes: [u8; 4]| u32::from_le_bytes(bytes);
            let traps = r.records(|&[a, b, c, d, code]: &[u8; 5]| {
                Ok(TrapSite { offset: word([a, b, c, d]), code: untag(&TrapCode::ALL, code)? })
            })?;
            let libcalls = r.records(|&[a, b, c, d, libcall]: &[u8; 5]| {
                Ok(LibcallSite { offset: word([a, b, c, d]), libcall: untag(&LIBCALLS, libcall)? })
            })?;
            let text = r.bytes()?.to_vec();
            let code = Code { text, traps, libcalls, align, ..Code::default() };
            Ok((of, Trampoline { code, at }))
        })?;
        if !r.0.is_empty() {
            return Err(BROKEN);
        }
        Ok(items)
    }

    /// The code of several trampolines as one, in their order, and where each of them
    /// starts in it: one piece of memory to publish instead of one for each.
    pub fn join<'a>(
        items: impl IntoIterator<Item = &'a Trampoline>,
    ) -> Result<(Code, Vec<u32>), CompileError> {
        let mut joined = Code { align: 1, ..Code::default() };
        let mut starts = Vec::new();
        for item in items {
            let align = item.code.align.max(1);
            joined.align = joined.align.max(align);
            let base = u32::try_from(joined.text.len())
                .ok()
                .and_then(|len| len.checked_next_multiple_of(align))
                .ok_or(TOO_LARGE)?;
            // Nothing runs the bytes between two trampolines.
            joined.text.resize(usize::try_from(base).map_err(|_| TOO_LARGE)?, 0);
            joined.text.extend_from_slice(&item.code.text);
            for trap in &item.code.traps {
                let offset = trap.offset.checked_add(base).ok_or(TOO_LARGE)?;
                joined.traps.push(TrapSite { offset, code: trap.code });
            }
            for site in &item.code.libcalls {
                let offset = site.offset.checked_add(base).ok_or(TOO_LARGE)?;
                joined.libcalls.push(LibcallSite { offset, libcall: site.libcall });
            }
            starts.push(item.at.checked_add(base).ok_or(TOO_LARGE)?);
        }
        Ok((joined, starts))
    }
}
