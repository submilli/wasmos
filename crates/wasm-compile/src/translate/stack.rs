//! The value stack and the control stack of a function being translated.
//!
//! Ported from the upstream translator (`wasmtime-cranelift`, `translate/stack.rs`): the same
//! frames and the same bookkeeping. What differs is that every operation on a stack that
//! could be empty returns an error in place of a panic. Validation ran first, so such an
//! error is a bug of the translator, and it is reported as one.

use std::collections::HashMap;

use cranelift_codegen::ir::{Block, Inst, Value};
use cranelift_frontend::Variable;

use crate::error::CompileError;

const UNDERFLOW: CompileError = CompileError::Internal("the value stack is shorter than validated");
const NO_FRAME: CompileError = CompileError::Internal("the control stack is shorter than validated");

/// What an `if` knows of its `else` before the `else` is seen.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ElseData {
    /// The `if` gives back what it takes, so it may have no `else`: the false edge jumps
    /// straight to the end, and is redirected if an `else` turns up.
    NoElse {
        /// The branch whose false edge may need redirecting.
        branch: Inst,
        /// Where that edge points for now.
        placeholder: Block,
    },
    /// The `if` must have an `else`, and this is its block.
    WithElse {
        /// The block of the `else`.
        block: Block,
    },
    /// The `if` itself was unreachable; nothing was emitted for it.
    Unreachable,
}

/// One entry of the control stack.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Frame {
    /// An `if`.
    If {
        destination: Block,
        else_data: ElseData,
        params: usize,
        results: usize,
        original_stack_size: usize,
        exit_is_branched_to: bool,
        block_type: wasmparser::BlockType,
        /// Whether the code just before the `if` was reachable.
        head_is_reachable: bool,
        /// Whether the end of the consequent was reachable, once the `else` is seen.
        consequent_ends_reachable: Option<bool>,
    },
    /// A `block`, or the function's body.
    Block {
        destination: Block,
        params: usize,
        results: usize,
        original_stack_size: usize,
        exit_is_branched_to: bool,
    },
    /// A `loop`.
    Loop {
        destination: Block,
        header: Block,
        params: usize,
        results: usize,
        original_stack_size: usize,
    },
}

impl Frame {
    /// How many values the construct leaves on the stack.
    pub(crate) fn results(&self) -> usize {
        match *self {
            Self::If { results, .. } | Self::Block { results, .. } | Self::Loop { results, .. } => {
                results
            }
        }
    }

    /// How many values the construct takes.
    pub(crate) fn params(&self) -> usize {
        match *self {
            Self::If { params, .. } | Self::Block { params, .. } | Self::Loop { params, .. } => {
                params
            }
        }
    }

    /// The block of the code after the construct.
    pub(crate) fn following_code(&self) -> Block {
        match *self {
            Self::If { destination, .. }
            | Self::Block { destination, .. }
            | Self::Loop { destination, .. } => destination,
        }
    }

    /// Where a branch to the construct goes: its end, or for a loop its start.
    pub(crate) fn br_destination(&self) -> Block {
        match *self {
            Self::If { destination, .. } | Self::Block { destination, .. } => destination,
            Self::Loop { header, .. } => header,
        }
    }

    /// How many values a branch to the construct carries.
    pub(crate) fn br_arity(&self) -> usize {
        if self.is_loop() {
            self.params()
        } else {
            self.results()
        }
    }

    fn original_stack_size(&self) -> usize {
        match *self {
            Self::If { original_stack_size, .. }
            | Self::Block { original_stack_size, .. }
            | Self::Loop { original_stack_size, .. } => original_stack_size,
        }
    }

    pub(crate) fn is_loop(&self) -> bool {
        matches!(self, Self::Loop { .. })
    }

    pub(crate) fn exit_is_branched_to(&self) -> bool {
        match *self {
            Self::If { exit_is_branched_to, .. } | Self::Block { exit_is_branched_to, .. } => {
                exit_is_branched_to
            }
            Self::Loop { .. } => false,
        }
    }

    pub(crate) fn set_branched_to_exit(&mut self) {
        match self {
            Self::If { exit_is_branched_to, .. } | Self::Block { exit_is_branched_to, .. } => {
                *exit_is_branched_to = true;
            }
            Self::Loop { .. } => {}
        }
    }

    /// The stack height below which a branch to the construct leaves every value.
    pub(crate) fn base(&self) -> usize {
        self.original_stack_size()
    }

    /// The stack height the `else` of an `if` starts with: the `if`'s parameters are still
    /// there, in the copy `push_if` made.
    pub(crate) fn else_stack_size(&self) -> usize {
        self.original_stack_size()
    }

    /// The stack height after the construct, before its results are pushed.
    pub(crate) fn end_stack_size(&self) -> usize {
        // An `if` holds its parameters twice; see `push_if`.
        let duplicated = match *self {
            Self::If { params, .. } => params,
            Self::Block { .. } | Self::Loop { .. } => 0,
        };
        self.original_stack_size().saturating_sub(duplicated)
    }
}

/// A `try_table` that is open.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Landing {
    /// Which frame of the control stack is the `try_table`'s.
    frame: usize,
    /// The block an exception raised inside it comes to.
    pub(crate) block: Block,
    /// The same of the `try_table` around it, if it is inside one.
    pub(crate) outer: Option<Block>,
}

/// Both stacks, and whether the code being translated can be reached.
pub(crate) struct Stacks {
    /// The values the instructions so far have left.
    pub(crate) values: Vec<Value>,
    /// The constructs that are open.
    pub(crate) control: Vec<Frame>,
    /// The `try_table`s among them.
    landings: Vec<Landing>,
    /// The variables that carry values into a block: a block's parameters, a loop's, the
    /// function's results. A jump defines them, the block uses them.
    pub(crate) block_vars: HashMap<Block, Vec<Variable>>,
    /// False after an instruction that does not continue, until a block that can be reached
    /// starts.
    pub(crate) reachable: bool,
}

impl Stacks {
    pub(crate) fn new() -> Self {
        Self {
            values: Vec::new(),
            control: Vec::new(),
            landings: Vec::new(),
            block_vars: HashMap::new(),
            reachable: true,
        }
    }

    /// Ready for a new function whose body ends at `exit` with `results` values.
    pub(crate) fn initialize(&mut self, exit: Block, results: usize) {
        self.values.clear();
        self.control.clear();
        self.landings.clear();
        self.block_vars.clear();
        self.reachable = true;
        self.push_block(exit, 0, results);
    }

    pub(crate) fn push1(&mut self, value: Value) {
        self.values.push(value);
    }

    pub(crate) fn pop1(&mut self) -> Result<Value, CompileError> {
        self.values.pop().ok_or(UNDERFLOW)
    }

    pub(crate) fn peek1(&self) -> Result<Value, CompileError> {
        self.values.last().copied().ok_or(UNDERFLOW)
    }

    pub(crate) fn pop2(&mut self) -> Result<(Value, Value), CompileError> {
        let second = self.pop1()?;
        let first = self.pop1()?;
        Ok((first, second))
    }

    pub(crate) fn pop3(&mut self) -> Result<(Value, Value, Value), CompileError> {
        let third = self.pop1()?;
        let (first, second) = self.pop2()?;
        Ok((first, second, third))
    }

    /// Drops the top `n` values.
    pub(crate) fn popn(&mut self, n: usize) -> Result<(), CompileError> {
        let len = self.values.len().checked_sub(n).ok_or(UNDERFLOW)?;
        self.values.truncate(len);
        Ok(())
    }

    /// The top `n` values, oldest first.
    pub(crate) fn peekn(&self, n: usize) -> Result<&[Value], CompileError> {
        let start = self.values.len().checked_sub(n).ok_or(UNDERFLOW)?;
        self.values.get(start..).ok_or(UNDERFLOW)
    }

    fn stack_size_below(&self, params: usize) -> usize {
        self.values.len().saturating_sub(params)
    }

    pub(crate) fn push_block(&mut self, following_code: Block, params: usize, results: usize) {
        self.control.push(Frame::Block {
            destination: following_code,
            original_stack_size: self.stack_size_below(params),
            params,
            results,
            exit_is_branched_to: false,
        });
    }

    /// Opens a `try_table`: a block, and where an exception raised inside it goes.
    pub(crate) fn push_try_table(
        &mut self,
        following_code: Block,
        params: usize,
        results: usize,
        landing: Block,
        outer: Option<Block>,
    ) {
        self.landings.push(Landing { frame: self.control.len(), block: landing, outer });
        self.push_block(following_code, params, results);
    }

    /// The `try_table` whose frame was just closed, if that frame was one.
    pub(crate) fn pop_landing(&mut self) -> Option<Landing> {
        if self.landings.last()?.frame != self.control.len() {
            return None;
        }
        self.landings.pop()
    }

    pub(crate) fn push_loop(
        &mut self,
        header: Block,
        following_code: Block,
        params: usize,
        results: usize,
    ) {
        self.control.push(Frame::Loop {
            header,
            destination: following_code,
            original_stack_size: self.stack_size_below(params),
            params,
            results,
        });
    }

    /// Opens an `if`. Its parameters are duplicated on the value stack, so that the `else`
    /// finds them again after the consequent has consumed one copy.
    pub(crate) fn push_if(
        &mut self,
        destination: Block,
        else_data: ElseData,
        params: usize,
        results: usize,
        block_type: wasmparser::BlockType,
    ) -> Result<(), CompileError> {
        let copies = self.peekn(params)?.to_vec();
        self.values.extend(copies);
        self.control.push(Frame::If {
            destination,
            else_data,
            original_stack_size: self.stack_size_below(params),
            params,
            results,
            exit_is_branched_to: false,
            head_is_reachable: self.reachable,
            consequent_ends_reachable: None,
            block_type,
        });
        Ok(())
    }

    /// The frame `depth` constructs out from the innermost one.
    pub(crate) fn frame_mut(&mut self, depth: u32) -> Result<&mut Frame, CompileError> {
        let depth = usize::try_from(depth).map_err(|_| NO_FRAME)?;
        let index = self.control.len().checked_sub(1).and_then(|top| top.checked_sub(depth));
        self.control.get_mut(index.ok_or(NO_FRAME)?).ok_or(NO_FRAME)
    }

    /// The innermost frame.
    pub(crate) fn top_mut(&mut self) -> Result<&mut Frame, CompileError> {
        self.control.last_mut().ok_or(NO_FRAME)
    }

    /// Closes the innermost frame.
    pub(crate) fn pop_frame(&mut self) -> Result<Frame, CompileError> {
        self.control.pop().ok_or(NO_FRAME)
    }

    /// The frame of the function's body.
    pub(crate) fn function_frame(&self) -> Result<&Frame, CompileError> {
        self.control.first().ok_or(NO_FRAME)
    }
}
