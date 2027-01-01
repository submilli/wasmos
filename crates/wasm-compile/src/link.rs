//! Linking: function bodies laid out in one text, and the calls between them resolved
//! (`docs/wasm-engine.md` §5.2).

use cranelift_codegen::binemit::Reloc;

use crate::artifact::{Code, Handler, Libcall, LibcallSite, Location, Redirect, TrapSite};
use crate::error::CompileError;

mod veneers;
#[cfg(test)]
mod tests;

pub(crate) use veneers::CallReach;
use veneers::{Callee, Calls};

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

/// Writes one x86-64 relocation, a 32-bit displacement from the field, whose target is at
/// `target` in the text.
fn displace(text: &mut [u8], site: u32, target: u32, addend: i64) -> Result<(), CompileError> {
    let delta = i64::from(target)
        .checked_add(addend)
        .and_then(|value| value.checked_sub(i64::from(site)))
        .and_then(|delta| i32::try_from(delta).ok())
        .ok_or(TOO_LARGE)?;
    patch::<4>(text, site, |_| Ok(delta.to_le_bytes()))
}

/// The result of linking: the code and where each body went.
pub(crate) struct Linked {
    pub(crate) code: Code,
    pub(crate) offsets: Vec<u32>,
}

/// Lays `bodies` out in order and resolves their relocations. `position` says which body a
/// function index names, and `reach` how far an arm64 call goes; a call that goes further
/// has a veneer between two bodies, or after the last (`veneers.rs`).
pub(crate) fn link(
    bodies: &[Body],
    position: impl Fn(u32) -> Option<usize>,
    reach: CallReach,
) -> Result<Linked, CompileError> {
    let mut text: Vec<u8> = Vec::new();
    let mut offsets = Vec::with_capacity(bodies.len());
    let mut align = 1u32;
    let mut calls = Calls::new(reach);
    let mut displaced = Vec::new();
    for body in bodies {
        let body_align = body.align.max(1);
        align = align.max(body_align);
        calls.before_body(&mut text, &offsets, body.bytes.len(), body_align, body.relocs.len())?;
        let start = u32::try_from(text.len())
            .ok()
            .and_then(|len| len.checked_next_multiple_of(body_align))
            .ok_or(TOO_LARGE)?;
        text.resize(usize::try_from(start).map_err(|_| TOO_LARGE)?, 0);
        text.extend_from_slice(&body.bytes);
        offsets.push(start);

        let mut arm64 = Vec::new();
        for reloc in &body.relocs {
            let Target::Func(func) = reloc.target else { continue };
            // The field is inside the body, whoever wrote it.
            let end = usize::try_from(reloc.offset).ok().and_then(|at| at.checked_add(4));
            if end.is_none_or(|end| end > body.bytes.len()) {
                return Err(outside());
            }
            let site = start.checked_add(reloc.offset).ok_or(TOO_LARGE)?;
            let target = position(func)
                .filter(|position| *position < bodies.len())
                .ok_or(CompileError::Internal("a call of a function with no code"))?;
            match reloc.kind {
                Reloc::X86CallPCRel4 | Reloc::X86PCRel4 => displaced.push((site, target, reloc.addend)),
                Reloc::Arm64Call => arm64.push((site, Callee { body: target, addend: reloc.addend })),
                _ => return Err(CompileError::Internal("a relocation kind the linker does not know")),
            }
        }
        // An embedder lists the relocations of a body in any order.
        arm64.sort_by_key(|(site, _)| *site);
        arm64.into_iter().for_each(|(site, callee)| calls.push(site, callee));
    }
    calls.finish(&mut text, &offsets)?;
    for (site, target, addend) in displaced {
        let target = offsets.get(target).ok_or(CompileError::Internal("a body with no place"))?;
        displace(&mut text, site, *target, addend)?;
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
            let Target::Libcall(libcall) = reloc.target else { continue };
            if reloc.kind != Reloc::Abs8 || reloc.addend != 0 {
                return Err(CompileError::Internal("a libcall that is not by address"));
            }
            let offset = start.checked_add(reloc.offset).ok_or(TOO_LARGE)?;
            libcalls.push(LibcallSite { offset, libcall });
        }
    }
    traps.sort_by_key(|trap| trap.offset);
    redirects.sort_by_key(|redirect| redirect.from);
    locations.sort_by_key(|location| location.start);
    handlers.sort_by_key(|site| site.ret);
    let code = Code { text, traps, libcalls, align, redirects, locations, handlers };
    Ok(Linked { code, offsets })
}
