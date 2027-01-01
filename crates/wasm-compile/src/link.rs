//! Linking: function bodies laid out in one text, and the calls between them resolved
//! (`docs/wasm-engine.md` §5.2).

use cranelift_codegen::binemit::Reloc;

use crate::artifact::{Code, Handler, Libcall, LibcallSite, Location, Redirect, TrapSite};
use crate::error::CompileError;

/// What a relocation refers to.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Target {
    /// The function of the module with this index.
    Func(u32),
    /// A function of the runtime.
    Libcall(Libcall),
}

/// A place in a function body that depends on an address.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Relocation {
    pub(crate) offset: u32,
    pub(crate) kind: Reloc,
    pub(crate) target: Target,
    pub(crate) addend: i64,
}

/// One compiled function, before it has a place in the text.
#[derive(Debug, Default)]
pub(crate) struct Body {
    pub(crate) bytes: Vec<u8>,
    pub(crate) align: u32,
    pub(crate) relocs: Vec<Relocation>,
    pub(crate) traps: Vec<TrapSite>,
    pub(crate) redirects: Vec<Redirect>,
    pub(crate) locations: Vec<Location>,
    pub(crate) handlers: Vec<Handler>,
}

const TOO_LARGE: CompileError = CompileError::TooLarge("the module's code");
fn outside() -> CompileError {
    CompileError::Body("a body names a place outside itself".to_string())
}

fn patch<const N: usize>(
    text: &mut [u8],
    offset: u32,
    f: impl FnOnce([u8; N]) -> Result<[u8; N], CompileError>,
) -> Result<(), CompileError> {
    let bad = CompileError::Internal("a relocation outside the text");
    let start = usize::try_from(offset).map_err(|_| TOO_LARGE)?;
    let end = start.checked_add(N).ok_or(TOO_LARGE)?;
    let field = text.get_mut(start..end).ok_or(bad)?;
    let mut old = [0u8; N];
    old.copy_from_slice(field);
    field.copy_from_slice(&f(old)?);
    Ok(())
}

/// Writes one relocation whose target is at `target` in the text.
fn apply(text: &mut [u8], site: u32, kind: Reloc, target: u32, addend: i64) -> Result<(), CompileError> {
    let delta = i64::from(target)
        .checked_add(addend)
        .and_then(|value| value.checked_sub(i64::from(site)))
        .ok_or(TOO_LARGE)?;
    match kind {
        // x86-64: a 32-bit displacement from the field.
        Reloc::X86CallPCRel4 | Reloc::X86PCRel4 => {
            let delta = i32::try_from(delta).map_err(|_| TOO_LARGE)?;
            patch::<4>(text, site, |_| Ok(delta.to_le_bytes()))
        }
        // AArch64 `bl`: a displacement in instructions, in the low 26 bits.
        Reloc::Arm64Call => {
            if delta % 4 != 0 || !(-(1 << 27)..(1 << 27)).contains(&delta) {
                // A body further than 128 MiB from its caller needs a veneer, which the
                // linker does not make yet.
                return Err(TOO_LARGE);
            }
            let field = u32::try_from((delta >> 2) & 0x03ff_ffff).map_err(|_| TOO_LARGE)?;
            patch::<4>(text, site, |old| {
                let instruction = (u32::from_le_bytes(old) & 0xfc00_0000) | field;
                Ok(instruction.to_le_bytes())
            })
        }
        _ => Err(CompileError::Internal("a relocation kind the linker does not know")),
    }
}

/// The result of linking: the code and where each body went.
pub(crate) struct Linked {
    pub(crate) code: Code,
    pub(crate) offsets: Vec<u32>,
}

/// Lays `bodies` out in order and resolves their relocations. `position` says which body a
/// function index names.
pub(crate) fn link(
    bodies: &[Body],
    position: impl Fn(u32) -> Option<usize>,
) -> Result<Linked, CompileError> {
    let mut text: Vec<u8> = Vec::new();
    let mut offsets = Vec::with_capacity(bodies.len());
    let mut align = 1u32;
    for body in bodies {
        let body_align = body.align.max(1);
        align = align.max(body_align);
        let start = u32::try_from(text.len())
            .ok()
            .and_then(|len| len.checked_next_multiple_of(body_align))
            .ok_or(TOO_LARGE)?;
        text.resize(usize::try_from(start).map_err(|_| TOO_LARGE)?, 0);
        text.extend_from_slice(&body.bytes);
        offsets.push(start);
    }
    if u32::try_from(text.len()).is_err() {
        return Err(TOO_LARGE);
    }

    let mut traps = Vec::new();
    let mut libcalls = Vec::new();
    let mut redirects = Vec::new();
    let mut locations = Vec::new();
    let mut handlers = Vec::new();
    for (body, start) in bodies.iter().zip(&offsets) {
        let len = u32::try_from(body.bytes.len()).map_err(|_| TOO_LARGE)?;
        // An offset a body gives is inside the body, whoever wrote it.
        let place = |offset: u32, limit: u32| {
            let inside = (offset <= limit).then_some(offset);
            inside.and_then(|offset| start.checked_add(offset)).ok_or_else(outside)
        };
        for trap in &body.traps {
            let offset = place(trap.offset, len.saturating_sub(1))?;
            traps.push(TrapSite { offset, code: trap.code });
        }
        for redirect in &body.redirects {
            let from = place(redirect.from, len.saturating_sub(1))?;
            redirects.push(Redirect { from, to: place(redirect.to, len.saturating_sub(1))? });
        }
        for location in &body.locations {
            if location.start > location.end {
                return Err(outside());
            }
            let (start, end) = (place(location.start, len)?, place(location.end, len)?);
            locations.push(Location { start, end, loc: location.loc });
        }
        for site in &body.handlers {
            let (ret, handler) = (place(site.ret, len)?, place(site.handler, len.saturating_sub(1))?);
            handlers.push(Handler { ret, frame: site.frame, handler });
        }
        for reloc in &body.relocs {
            let site = start.checked_add(reloc.offset).ok_or(TOO_LARGE)?;
            match reloc.target {
                Target::Func(func) => {
                    let target = position(func)
                        .and_then(|position| offsets.get(position))
                        .ok_or(CompileError::Internal("a call of a function with no code"))?;
                    apply(&mut text, site, reloc.kind, *target, reloc.addend)?;
                }
                Target::Libcall(libcall) => {
                    if reloc.kind != Reloc::Abs8 || reloc.addend != 0 {
                        return Err(CompileError::Internal("a libcall that is not by address"));
                    }
                    libcalls.push(LibcallSite { offset: site, libcall });
                }
            }
        }
    }
    traps.sort_by_key(|trap| trap.offset);
    redirects.sort_by_key(|redirect| redirect.from);
    locations.sort_by_key(|location| location.start);
    handlers.sort_by_key(|site| site.ret);
    let code = Code { text, traps, libcalls, align, redirects, locations, handlers };
    Ok(Linked { code, offsets })
}
