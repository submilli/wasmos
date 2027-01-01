//! Running one script of the suite: every directive of it.

use std::collections::{HashMap, HashSet};

use wasmos_wasm_engine::{
    Engine, Error, Extern, ExternType, Global, Instance, Module, Store, Thread, Val,
};
use wast::parser::{self, ParseBuffer};
use wast::token::{Id, Span};
use wast::{QuoteWat, Wast, WastDirective, WastExecute, WastInvoke};

use crate::expect::{arg, expect_trap, expect_values};
use crate::{probe, spectest};

/// What a script did.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Directives that did what the script says.
    pub passed: usize,
    /// Directives that did not, each with its line and what happened.
    pub failed: Vec<(usize, String)>,
    /// Directives the manifest says not to run.
    pub skipped: usize,
    /// Directives that did not run because their module is outside the engine's profile.
    /// The engine was given each such module and refused it.
    pub outside: usize,
}

/// How a directive that did not fail ended.
enum Done {
    Passed,
    /// It is about a module outside the profile.
    Outside,
}

/// Says whether a module needs a feature outside the engine's profile, one the manifest
/// names for this script. An error is such a feature the manifest does not name.
pub type IsOutside<'a> = &'a dyn Fn(&[u8]) -> Result<bool, String>;

struct Script<'e> {
    engine: &'e Engine,
    is_outside: IsOutside<'e>,
    store: Store,
    thread: Thread,
    spectest: HashMap<String, Extern>,
    /// Instances by the name they were registered under, for imports.
    registered: HashMap<String, Instance>,
    /// Instances and module definitions by their identifier in the script.
    instances: HashMap<String, Instance>,
    definitions: HashMap<String, Module>,
    /// The most recent of each.
    instance: Option<Instance>,
    definition: Option<Module>,
    /// What is outside the profile, and so does not exist or is not what the script
    /// expects: instances by identifier, with `None` for the most recent, and the names
    /// instances are registered under. A module that is refused takes with it every
    /// instance it could have changed ([`Script::taint`]).
    outside_instances: HashSet<Option<String>>,
    outside_registered: HashSet<String>,
    /// Definitions outside the profile, each with whether an instance of it would have
    /// touched others.
    outside_definitions: HashMap<Option<String>, bool>,
    /// The table and the memory of `spectest` may lack what a refused module would have
    /// written.
    spectest_tainted: bool,
}

/// What a module of a script is to the engine.
enum Defined {
    Module(Module),
    /// Outside the profile, and refused. `touches` is [`probe::touches_others`].
    Outside { touches: bool },
}

fn named(id: Option<Id<'_>>) -> Option<String> {
    id.map(|id| id.name().to_string())
}

impl<'e> Script<'e> {
    fn new(engine: &'e Engine, is_outside: IsOutside<'e>) -> Result<Self, Error> {
        let store = Store::new(engine);
        Ok(Self {
            engine,
            is_outside,
            outside_instances: HashSet::new(),
            outside_registered: HashSet::new(),
            outside_definitions: HashMap::new(),
            spectest_tainted: false,
            thread: Thread::new(&store)?,
            spectest: spectest::exports(&store)?,
            store,
            registered: HashMap::new(),
            instances: HashMap::new(),
            definitions: HashMap::new(),
            instance: None,
            definition: None,
        })
    }

    fn instance_named(&self, id: Option<Id<'_>>) -> Result<Instance, String> {
        let found = match id {
            Some(id) => self.instances.get(id.name()).copied(),
            None => self.instance,
        };
        found.ok_or_else(|| format!("no instance {:?}", id.map(|id| id.name())))
    }

    /// Instantiates a module, finding each import in `spectest` or in a registered instance.
    fn instantiate(&mut self, module: &Module) -> Result<Instance, Error> {
        let mut imports = Vec::new();
        for import in module.imports() {
            let found = if import.module == "spectest" {
                self.spectest.get(&import.name).copied()
            } else {
                match self.registered.get(&import.module) {
                    Some(instance) => instance.export(&self.store, &import.name)?,
                    None => None,
                }
            };
            let unknown = || Error::Link(format!("unknown import {}.{}", import.module, import.name));
            imports.push(found.ok_or_else(unknown)?);
        }
        Instance::new(&self.store, module, &imports, &mut self.thread)
    }

    fn invoke(&mut self, invoke: &WastInvoke<'_>) -> Result<Result<Vec<Val>, Error>, String> {
        let instance = self.instance_named(invoke.module)?;
        let func = instance.func(&self.store, invoke.name).map_err(|err| err.to_string())?;
        let func = func.ok_or_else(|| format!("no exported function {:?}", invoke.name))?;
        let args: Vec<Val> = invoke.args.iter().map(arg).collect::<Result<_, _>>()?;
        Ok(self.thread.call(func, &args))
    }

    fn execute(&mut self, exec: &mut WastExecute<'_>) -> Result<Result<Vec<Val>, Error>, String> {
        match exec {
            WastExecute::Invoke(invoke) => self.invoke(invoke),
            WastExecute::Wat(wat) => {
                let wasm = wat.encode().map_err(|err| err.to_string())?;
                let module = Module::new(self.engine, &wasm).map_err(|err| err.to_string())?;
                Ok(self.instantiate(&module).map(|_| Vec::new()))
            }
            WastExecute::Get { module, global, .. } => {
                let instance = self.instance_named(*module)?;
                let export = instance.export(&self.store, global).map_err(|err| err.to_string())?;
                let Some(Extern::Global(global)) = export else {
                    return Err(format!("no exported global {global:?}"));
                };
                Ok(Global::get(&global, &self.store).map(|value| vec![value]))
            }
        }
    }

    /// A module that has to be refused. Text the parser refuses already is refused.
    fn refused(&mut self, module: &mut QuoteWat<'_>) -> Result<(), String> {
        let Ok(wasm) = module.encode() else { return Ok(()) };
        self.refuses(&wasm)
    }

    fn refuses(&self, wasm: &[u8]) -> Result<(), String> {
        match Module::new(self.engine, wasm) {
            Err(Error::Compile(_)) => Ok(()),
            Err(other) => Err(format!("refused, but not as a module: {other}")),
            Ok(_) => Err("the engine accepted the module".to_string()),
        }
    }

    /// Whether a module is outside the profile, and if so whether an instance of it would
    /// have touched others. If it is, the engine has refused it.
    fn outside(&self, wasm: &[u8]) -> Result<Option<bool>, String> {
        if !(self.is_outside)(wasm)? {
            return Ok(None);
        }
        self.refuses(wasm)?;
        Ok(Some(probe::touches_others(wasm)))
    }

    /// A module that did not run could have written to a table or a memory of any instance
    /// there is, or called into it. From here on none of them is what the script expects,
    /// and the directives about them do not run.
    fn taint(&mut self) {
        self.outside_instances.extend(self.instances.keys().cloned().map(Some));
        if self.instance.is_some() {
            self.outside_instances.insert(None);
        }
        self.outside_registered.extend(self.registered.keys().cloned());
        self.spectest_tainted = true;
    }

    /// Whether a module imports from an instance that is outside the profile.
    fn imports_outside(&self, module: &Module) -> bool {
        module.imports().iter().any(|import| {
            let shared = matches!(import.ty, ExternType::Table(_) | ExternType::Memory(_));
            self.outside_registered.contains(&import.module)
                || (self.spectest_tainted && import.module == "spectest" && shared)
        })
    }

    /// Whether what an execution is about is outside the profile.
    fn exec_outside(&mut self, exec: &mut WastExecute<'_>) -> Result<bool, String> {
        match exec {
            WastExecute::Invoke(invoke) => Ok(self.outside_instances.contains(&named(invoke.module))),
            WastExecute::Get { module, .. } => Ok(self.outside_instances.contains(&named(*module))),
            WastExecute::Wat(wat) => {
                let wasm = wat.encode().map_err(|err| err.to_string())?;
                let touches = match self.outside(&wasm)? {
                    Some(touches) => Some(touches),
                    None => {
                        let module = Module::new(self.engine, &wasm).ok();
                        module.filter(|module| self.imports_outside(module)).map(|_| true)
                    }
                };
                if touches == Some(true) {
                    self.taint();
                }
                Ok(touches.is_some())
            }
        }
    }

    /// Records a definition, or that it is outside the profile.
    fn define(&mut self, module: &mut QuoteWat<'_>) -> Result<Defined, String> {
        let name = module.name().map(|id| id.name().to_string());
        let wasm = module.encode().map_err(|err| err.to_string())?;
        let keys = [None, name.clone()];
        if let Some(touches) = self.outside(&wasm)? {
            self.outside_definitions.extend(keys.map(|key| (key, touches)));
            return Ok(Defined::Outside { touches });
        }
        let module = Module::new(self.engine, &wasm).map_err(|err| err.to_string())?;
        for key in &keys {
            self.outside_definitions.remove(key);
        }
        if let Some(name) = name {
            self.definitions.insert(name, module.clone());
        }
        self.definition = Some(module.clone());
        Ok(Defined::Module(module))
    }

    /// Records an instance of a definition, or that there is none because the definition,
    /// or an instance it imports from, is outside the profile.
    fn instantiated(&mut self, name: Option<String>, defined: &Defined) -> Result<Done, String> {
        let keys = [None, name.clone()];
        let module = match defined {
            Defined::Module(module) if !self.imports_outside(module) => module,
            Defined::Outside { touches: false } => {
                self.outside_instances.extend(keys);
                return Ok(Done::Outside);
            }
            Defined::Module(_) | Defined::Outside { touches: true } => {
                self.taint();
                self.outside_instances.extend(keys);
                return Ok(Done::Outside);
            }
        };
        let instance = self.instantiate(module).map_err(|err| err.to_string())?;
        for key in &keys {
            self.outside_instances.remove(key);
        }
        if let Some(name) = name {
            self.instances.insert(name, instance);
        }
        self.instance = Some(instance);
        Ok(Done::Passed)
    }

    fn directive(&mut self, directive: &mut WastDirective<'_>) -> Result<Done, String> {
        let passed = |result: Result<(), String>| result.map(|()| Done::Passed);
        match directive {
            WastDirective::Module(module) => {
                let name = module.name().map(|id| id.name().to_string());
                let defined = self.define(module)?;
                self.instantiated(name, &defined)
            }
            WastDirective::ModuleDefinition(module) => Ok(match self.define(module)? {
                Defined::Module(_) => Done::Passed,
                Defined::Outside { .. } => Done::Outside,
            }),
            WastDirective::ModuleInstance { instance, module, .. } => {
                let defined = match self.outside_definitions.get(&named(*module)) {
                    Some(touches) => Defined::Outside { touches: *touches },
                    None => {
                        let found = match module {
                            Some(id) => self.definitions.get(id.name()).cloned(),
                            None => self.definition.clone(),
                        };
                        Defined::Module(found.ok_or("no such module definition")?)
                    }
                };
                self.instantiated(named(*instance), &defined)
            }
            WastDirective::AssertMalformed { module, .. }
            | WastDirective::AssertInvalid { module, .. } => passed(self.refused(module)),
            // What is wrong is in an annotation of the text, which only a parser of text
            // can refuse. The engine is never given such a module.
            WastDirective::AssertMalformedCustom { module, .. }
            | WastDirective::AssertInvalidCustom { module, .. } => match module.encode() {
                Err(_) => Ok(Done::Passed),
                Ok(_) => Err("the parser of the script accepted the annotation".to_string()),
            },
            WastDirective::Register { name, module, .. } => {
                if self.outside_instances.contains(&named(*module)) {
                    self.outside_registered.insert((*name).to_string());
                    return Ok(Done::Outside);
                }
                let instance = self.instance_named(*module)?;
                self.outside_registered.remove(*name);
                self.registered.insert((*name).to_string(), instance);
                Ok(Done::Passed)
            }
            WastDirective::Invoke(invoke) => {
                if self.outside_instances.contains(&named(invoke.module)) {
                    return Ok(Done::Outside);
                }
                passed(self.invoke(invoke)?.map(|_| ()).map_err(|err| err.to_string()))
            }
            WastDirective::AssertTrap { exec, message, .. } => {
                if self.exec_outside(exec)? {
                    return Ok(Done::Outside);
                }
                passed(expect_trap(self.execute(exec)?, message))
            }
            WastDirective::AssertReturn { exec, results, .. } => {
                if self.exec_outside(exec)? {
                    return Ok(Done::Outside);
                }
                let values = self.execute(exec)?.map_err(|err| err.to_string())?;
                passed(expect_values(&values, results))
            }
            WastDirective::AssertExhaustion { call, message, .. } => {
                if self.outside_instances.contains(&named(call.module)) {
                    return Ok(Done::Outside);
                }
                passed(expect_trap(self.invoke(call)?, message))
            }
            WastDirective::AssertUnlinkable { module, .. } => {
                // A module that does not link changes nothing, so nothing is tainted.
                let wasm = module.encode().map_err(|err| err.to_string())?;
                if self.outside(&wasm)?.is_some() {
                    return Ok(Done::Outside);
                }
                let module = Module::new(self.engine, &wasm).map_err(|err| err.to_string())?;
                if self.imports_outside(&module) {
                    return Ok(Done::Outside);
                }
                match self.instantiate(&module) {
                    Err(Error::Link(_)) => Ok(Done::Passed),
                    other => Err(format!("expected a link error, got {:?}", other.map(|_| ()))),
                }
            }
            other => Err(format!("a directive the runner does not know: {:?}", other.span())),
        }
    }
}

/// The text of a script, for the parser. Scripts test names with characters that read
/// right to left, which the parser would otherwise warn about as an error.
fn buffer(text: &str) -> Result<ParseBuffer<'_>, wast::Error> {
    let mut lexer = wast::lexer::Lexer::new(text);
    lexer.allow_confusing_unicode(true);
    ParseBuffer::new_with_lexer(lexer)
}

fn line(text: &str, span: Span) -> usize {
    span.linecol_in(text).0 + 1
}

/// Runs a script. `skip` says which directives the manifest leaves out, by line, and
/// `is_outside` which modules are outside the engine's profile.
pub fn run(
    engine: &Engine,
    text: &str,
    skip: &dyn Fn(usize) -> bool,
    is_outside: IsOutside<'_>,
) -> Outcome {
    let mut outcome = Outcome::default();
    let fail = |outcome: &mut Outcome, why: String| outcome.failed.push((0, why));
    let buffer = match buffer(text) {
        Ok(buffer) => buffer,
        Err(err) => {
            fail(&mut outcome, format!("the script cannot be read: {err}"));
            return outcome;
        }
    };
    let wast = match parser::parse::<Wast<'_>>(&buffer) {
        Ok(wast) => wast,
        Err(err) => {
            fail(&mut outcome, format!("the script cannot be read: {err}"));
            return outcome;
        }
    };
    let mut script = match Script::new(engine, is_outside) {
        Ok(script) => script,
        Err(err) => {
            fail(&mut outcome, format!("no store: {err}"));
            return outcome;
        }
    };
    for mut directive in wast.directives {
        let at = line(text, directive.span());
        if skip(at) {
            outcome.skipped += 1;
            continue;
        }
        match script.directive(&mut directive) {
            Ok(Done::Passed) => outcome.passed += 1,
            Ok(Done::Outside) => outcome.outside += 1,
            Err(why) => outcome.failed.push((at, why)),
        }
    }
    outcome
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
