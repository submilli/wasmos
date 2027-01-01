# The specification's test suite

`docs/wasm-engine.md` §9.1 says what the gate is. This file says where the files came from and how to change them.

## What is here

| Path | What |
|---|---|
| `../testsuite/` | [`WebAssembly/testsuite`](https://github.com/WebAssembly/testsuite) at commit `8e2554a5363cfc97c12b99604cde12bd04c4e11c` (2026-12-17): the `test/core` of the specification, and under `proposals/` the suites of the proposals that are not merged. 297 scripts. |
| `../testsuite-1.0/` | `test/core` of [`WebAssembly/spec`](https://github.com/WebAssembly/spec) at commit `977f97014c962f7bd1291fcc6d28b41a924882bf`, the tag `wg-1.0`: the suite as it was for WebAssembly 1.0. 73 scripts. |
| `manifest.txt`, `manifest-1.0.txt` | For each copy: the commit, the features the engine has, and what each script needs. |
| `main.rs`, `script.rs`, `read.rs`, `expect.rs`, `spectest.rs` | The runner. |
| `manifest.rs`, `probe.rs`, `retired.rs` | Reading a manifest; finding what a module needs; two directives of 1.0 that today's script syntax lacks. |
| `partial.rs` | Three scripts that wait, run for the part of them the engine has: `proposals/threads/atomic.wast` without `shared`, and `return_call.wast` and `return_call_indirect.wast` without the functions that need more (`docs/wasm-engine.md` §9.1). The text is changed in memory, never in the file. |

Both copies are the upstream files, byte for byte. From `testsuite` only upstream's `.github/` and `.gitignore` were left out; from the specification's repository only `test/core/*.wast` and `LICENSE` were taken. Both are under the Apache License 2.0 (`LICENSE` in each directory). `.gitattributes` keeps git from converting their line endings, and an architecture guard checks that it does.

**Never edit a file of either copy.** A directive the engine cannot run is said in the manifest, with its reason.

## Running

```sh
cargo test -p wasmos-wasm-engine --test spec -- --nocapture
```

prints, for each copy, the commit and the counts: scripts that passed (and how many directives), scripts waiting by issue, scripts outside the profile, and how many modules of scripts that do not run were refused as they have to be.

## The manifest

```
suite <repository> <commit>
feature <name> has | waits SUB-<n> | outside
file <path> <feature>...
part <path> <feature>...
skip <path>:<line> <reason>
restricted <path>:<line> <what>
unreadable <path> <reason>
```

- A script runs when every feature of its `file` line is `has`. Then every directive has to pass, except those with a `skip` line.
- Otherwise it is counted as waiting (if all that is missing `waits`) or outside the profile, and every module in it that needs a missing feature has to be refused by the engine.
- A script that is in the copy and not in the manifest fails the test, and so does the reverse.
- `part` is for a script that is not about a feature outside the profile but has some modules that need one: `table.wast` is about tables, and six of its eighteen modules use typed references. Its `file` line says what the rest needs, and its `part` line which outside features its modules may need. When the script runs, such a module is given to the engine, which has to refuse it, and the directives about that module do not run; the run prints how many. A refused module that imports a table or a memory, or anything from another instance of the script, could have changed what those instances hold, so every instance that exists when it is refused is left out from there on as well (`Script::taint`). A module that needs an outside feature its script's `part` line does not name fails the test.
- A script of which every module needs an outside feature has that feature in its `file` line, and is outside the profile as a whole. So has one of which nothing would be left to run: a script that runs and passes no directive fails the test.
- `restricted` is a directive that does not run because of the engine's restriction on references to exceptions (`docs/wasm-engine.md` §2.3): a module that has one in a global, a table, a function's parameters or results or a tag's parameters, which the engine has to refuse with `CompileError::ExceptionEscapes`, and every directive about such a module (they are left out as the directives about a module outside the profile are). The list is exact both ways. A line whose directive runs fails the test, so the issue that lifts the restriction (SUB-2940) takes the lines out; a directive the restriction keeps out that has no line fails it too, so nothing is left out without being named. The run prints how many there are.
- `unreadable` is a script the runner's parser (the `wast` crate) cannot read at all. The test fails if a script is said to be unreadable and is not, or the reverse.

**When an issue adds a feature**, change its `feature` line to `has`. Scripts that need nothing else start to run. Do not change a `file` line to make a script pass. A directive of such a script that cannot run, because the runner's parser accepts text the specification's refuses, gets a `skip` line with that reason (exception handling brought 47: three orders of imports and tags that exist only in text, and the 44 directives of `proposals/extended-name-section/custom/name.wast` that give a malformed name section as the bytes of a custom section, which the engine does not read).

The `file` lines were started by the tool

```sh
cargo test -p wasmos-wasm-engine --test spec -- --ignored suggest --nocapture
```

which gives each module of each script to a validator with one feature after another turned on and prints what it needed (`-- --ignored parts` prints how many modules of a script need a feature outside the profile). It sees what a module's binary needs. What a script needs beyond that (an `assert_invalid` that is only invalid without a later proposal, a directive that expects the behaviour of a later version) was added by hand where a run showed it.

## Moving to a newer commit

1. Replace the contents of `../testsuite/` with the new commit's files (all of them, without `.github/` and `.gitignore`), and put the commit in `manifest.txt`.
2. Run the tool above and add a `file` line for each new script; remove the lines of scripts that are gone.
3. Run the test. A script that used to run and now fails either needs a feature its new directives use (say so in its `file` line) or found a bug.
4. Update the commit in the table above.
