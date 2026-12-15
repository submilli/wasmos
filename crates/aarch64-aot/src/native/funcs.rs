//! The functions a module has for its native code, after its guest functions and their
//! enter-anywhere copies.

use super::buffer::{Callee, Helper};

/// Where they are among the module's functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Funcs {
    /// Function index of the first.
    pub first: u32,
}

/// What one of them is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// `thunk::enter`: what compiled code calls to run guest code at an address.
    Enter,
    Callee(Callee),
}

const HELPERS: [Helper; 5] = [Helper::Fallback, Helper::Poll, Helper::Fault, Helper::Trap, Helper::Syscall];
const ROLES: [Role; Funcs::COUNT as usize] = [
    Role::Enter,
    Role::Callee(Callee::Code),
    Role::Callee(Callee::Thunk(Helper::Fallback)),
    Role::Callee(Callee::Thunk(Helper::Poll)),
    Role::Callee(Callee::Thunk(Helper::Fault)),
    Role::Callee(Callee::Thunk(Helper::Trap)),
    Role::Callee(Callee::Thunk(Helper::Syscall)),
    Role::Callee(Callee::Compiled(Helper::Fallback)),
    Role::Callee(Callee::Compiled(Helper::Poll)),
    Role::Callee(Callee::Compiled(Helper::Fault)),
    Role::Callee(Callee::Compiled(Helper::Trap)),
    Role::Callee(Callee::Compiled(Helper::Syscall)),
];

impl Funcs {
    pub const COUNT: u32 = 2 + 2 * HELPERS.len() as u32;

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

    /// Function index of the one compiled code calls with an address.
    #[must_use]
    pub fn enter(self) -> u32 {
        self.first
    }

    /// Function index of the helper compiled by Cranelift.
    #[must_use]
    pub fn compiled(self, helper: Helper) -> u32 {
        self.first.saturating_add(Self::ordinal(Role::Callee(Callee::Compiled(helper))))
    }
}
