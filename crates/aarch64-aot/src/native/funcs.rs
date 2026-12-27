//! The functions a module has for its native code, after its guest functions and their
//! enter-anywhere copies.

use super::buffer::{Callee, Helper};

/// Where they are among the module's functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Funcs {
    /// Function index of the first.
    pub first: u32,
    /// Table index of the code directory, in a module of a process of several (`far`).
    pub code_directory: Option<u32>,
}

/// What one of them is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// `thunk::enter`: what compiled guest code calls to run native code at an address and
    /// receive the address it returns to.
    Enter,
    /// `thunk::run`: what `__a64_enter` calls at the top of a thread, going on at each
    /// address the code returns until `UNWOUND` or the engine's deadline (`thunk::go_on`).
    Run,
    Callee(Callee),
}

/// What the name of each of them starts with in the module, before its ordinal.
const NAME: &str = "__a64_native";

const HELPERS: [Helper; 6] = [Helper::Fallback, Helper::Poll, Helper::Fault, Helper::Trap, Helper::Syscall, Helper::IcIvau];
const ROLES: [Role; Funcs::COUNT as usize] = [
    Role::Enter,
    Role::Run,
    Role::Callee(Callee::Code),
    Role::Callee(Callee::Thunk(Helper::Fallback)),
    Role::Callee(Callee::Thunk(Helper::Poll)),
    Role::Callee(Callee::Thunk(Helper::Fault)),
    Role::Callee(Callee::Thunk(Helper::Trap)),
    Role::Callee(Callee::Thunk(Helper::Syscall)),
    Role::Callee(Callee::Thunk(Helper::IcIvau)),
    Role::Callee(Callee::Compiled(Helper::Fallback)),
    Role::Callee(Callee::Compiled(Helper::Poll)),
    Role::Callee(Callee::Compiled(Helper::Fault)),
    Role::Callee(Callee::Compiled(Helper::Trap)),
    Role::Callee(Callee::Compiled(Helper::Syscall)),
    Role::Callee(Callee::Compiled(Helper::IcIvau)),
    Role::Callee(Callee::ClockGettime),
];

impl Role {
    /// The name the function with this role has in the module.
    #[must_use]
    pub fn name(self) -> String {
        format!("{NAME}{}", Funcs::ordinal(self))
    }

    /// The role of the function of the module named `name`, if it is one of these.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        name.strip_prefix(NAME)?.parse::<usize>().ok().and_then(Funcs::role)
    }

    /// Whether this function is one of the entry thunks (`thunk::enter` or `thunk::run`).
    #[must_use]
    pub fn is_entry(self) -> bool {
        matches!(self, Self::Enter | Self::Run)
    }

    /// Whether a frame of the function is one of the code's, which has records below its
    /// frame pointer (`frames`): the code itself, and the thunks it calls.
    #[must_use]
    pub fn keeps_records(self) -> bool {
        matches!(self, Self::Callee(Callee::Code | Callee::Thunk(_)))
    }
}

impl Funcs {
    pub const COUNT: u32 = 4 + 2 * HELPERS.len() as u32;

    /// The role of the `ordinal`-th.
    #[must_use]
    pub fn role(ordinal: usize) -> Option<Role> {
        ROLES.get(ordinal).copied()
    }

    /// Which of them has `role`.
    #[must_use]
    pub fn ordinal(role: Role) -> u32 {
        ROLES.iter().position(|&other| other == role).unwrap_or(0) as u32
    }

    /// Function index of the one compiled guest code calls with an address.
    #[must_use]
    pub fn enter(self) -> u32 {
        self.first
    }

    /// Function index of the one `__a64_enter` calls at the top of a thread.
    #[must_use]
    pub fn run(self) -> u32 {
        self.first.saturating_add(Self::ordinal(Role::Run))
    }

    /// Function index of the code.
    #[must_use]
    pub fn code(self) -> u32 {
        self.first.saturating_add(Self::ordinal(Role::Callee(Callee::Code)))
    }

    /// Function index of the helper compiled by Cranelift.
    #[must_use]
    pub fn compiled(self, helper: Helper) -> u32 {
        self.first.saturating_add(Self::ordinal(Role::Callee(Callee::Compiled(helper))))
    }

    /// Function index of the fast `clock_gettime` helper compiled by Cranelift.
    #[must_use]
    pub fn clock_gettime(self) -> u32 {
        self.first.saturating_add(Self::ordinal(Role::Callee(Callee::ClockGettime)))
    }
}
