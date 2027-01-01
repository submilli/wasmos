//! Running one script of the suite: every directive of it.

use std::collections::HashMap;

use wasmos_wasm_engine::{
    CompileError, Engine, Error, Extern, ExternType, Global, Instance, Module, Store, Thread, Val,
};
use wast::parser;
use wast::token::Id;
use wast::{QuoteWat, Wast, WastDirective, WastExecute, WastInvoke};

use crate::expect::{arg, expect_trap, expect_values};
use crate::read::{buffer, line};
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
    /// The same for modules the engine refuses because a reference to an exception leaves
    /// its function in them. The manifest names each of these directives.
    pub restricted: usize,
}

/// Why a module is not there, and the directives about it do not run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// It needs a feature outside the engine's profile.
    Profile,
    /// A reference to an exception leaves its function in it (`docs/wasm-engine.md` §2.3).
    Restriction,
}

/// How a directive that did not fail ended.
enum Done {
    Passed,
    /// It is about a module that is not there.
    Outside(Why),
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
    outside_instances: HashMap<Option<String>, Why>,
    outside_registered: HashMap<String, Why>,
    /// Definitions that were refused, each with whether an instance of it would have
    /// touched others.
    outside_definitions: HashMap<Option<String>, (bool, Why)>,
    /// The table and the memory of `spectest` may lack what a refused module would have
    /// written.
    spectest_tainted: Option<Why>,
}

/// What a module of a script is to the engine.
enum Defined {
    Module(Module),
    /// Refused, as it has to be. `touches` is [`probe::touches_others`].
    Outside { touches: bool, why: Why },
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
            outside_instances: HashMap::new(),
            outside_registered: HashMap::new(),
            outside_definitions: HashMap::new(),
            spectest_tainted: None,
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

    /// Whether a module is one the engine has to refuse, and if so whether an instance of
    /// it would have touched others, and why. If it is, the engine has refused it: a
    /// module outside the profile in any way, and one that lets a reference to an
    /// exception leave its function by saying exactly that.
    fn outside(&self, wasm: &[u8]) -> Result<Option<(bool, Why)>, String> {
        let why = if (self.is_outside)(wasm)? {
            self.refuses(wasm)?;
            Why::Profile
        } else {
            match Module::new(self.engine, wasm) {
                Err(Error::Compile(CompileError::ExceptionEscapes(_))) => Why::Restriction,
                _ => return Ok(None),
            }
        };
        Ok(Some((probe::touches_others(wasm), why)))
    }

    /// A module that did not run could have written to a table or a memory of any instance
    /// there is, or called into it. From here on none of them is what the script expects,
    /// and the directives about them do not run.
    fn taint(&mut self, why: Why) {
        let instances = self.instances.keys().cloned().map(Some);
        self.outside_instances.extend(instances.map(|name| (name, why)));
        if self.instance.is_some() {
            self.outside_instances.insert(None, why);
        }
        self.outside_registered.extend(self.registered.keys().cloned().map(|name| (name, why)));
        self.spectest_tainted = Some(why);
    }

    /// Whether a module imports from an instance that is not there, and why it is not.
    fn imports_outside(&self, module: &Module) -> Option<Why> {
        module.imports().iter().find_map(|import| {
            let shared = matches!(import.ty, ExternType::Table(_) | ExternType::Memory(_));
            let tainted = self.spectest_tainted.filter(|_| import.module == "spectest" && shared);
            self.outside_registered.get(&import.module).copied().or(tainted)
        })
    }

    /// Whether what an execution is about is not there, and why.
    fn exec_outside(&mut self, exec: &mut WastExecute<'_>) -> Result<Option<Why>, String> {
        match exec {
            WastExecute::Invoke(invoke) => Ok(self.gone(invoke.module)),
            WastExecute::Get { module, .. } => Ok(self.gone(*module)),
            WastExecute::Wat(wat) => {
                let wasm = wat.encode().map_err(|err| err.to_string())?;
                let found = match self.outside(&wasm)? {
                    Some(found) => Some(found),
                    None => {
                        let module = Module::new(self.engine, &wasm).ok();
                        module.and_then(|module| self.imports_outside(&module)).map(|why| (true, why))
                    }
                };
                if let Some((true, why)) = found {
                    self.taint(why);
                }
                Ok(found.map(|(_, why)| why))
            }
        }
    }

    /// Why the instance a directive names is not there, if it is not.
    fn gone(&self, id: Option<Id<'_>>) -> Option<Why> {
        self.outside_instances.get(&named(id)).copied()
    }

    /// Records a definition, or that it is outside the profile.
    fn define(&mut self, module: &mut QuoteWat<'_>) -> Result<Defined, String> {
        let name = module.name().map(|id| id.name().to_string());
        let wasm = module.encode().map_err(|err| err.to_string())?;
        let keys = [None, name.clone()];
        if let Some((touches, why)) = self.outside(&wasm)? {
            self.outside_definitions.extend(keys.map(|key| (key, (touches, why))));
            return Ok(Defined::Outside { touches, why });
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
        let (module, imported) = match defined {
            Defined::Module(module) => (module, self.imports_outside(module)),
            Defined::Outside { touches, why } => {
                if *touches {
                    self.taint(*why);
                }
                self.outside_instances.extend(keys.map(|key| (key, *why)));
                return Ok(Done::Outside(*why));
            }
        };
        if let Some(why) = imported {
            self.taint(why);
            self.outside_instances.extend(keys.map(|key| (key, why)));
            return Ok(Done::Outside(why));
        }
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
                Defined::Outside { why, .. } => Done::Outside(why),
            }),
            WastDirective::ModuleInstance { instance, module, .. } => {
                let defined = match self.outside_definitions.get(&named(*module)) {
                    Some((touches, why)) => Defined::Outside { touches: *touches, why: *why },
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
                if let Some(why) = self.gone(*module) {
                    self.outside_registered.insert((*name).to_string(), why);
                    return Ok(Done::Outside(why));
                }
                let instance = self.instance_named(*module)?;
                self.outside_registered.remove(*name);
                self.registered.insert((*name).to_string(), instance);
                Ok(Done::Passed)
            }
            WastDirective::Invoke(invoke) => {
                if let Some(why) = self.gone(invoke.module) {
                    return Ok(Done::Outside(why));
                }
                passed(self.invoke(invoke)?.map(|_| ()).map_err(|err| err.to_string()))
            }
            WastDirective::AssertTrap { exec, message, .. } => {
                if let Some(why) = self.exec_outside(exec)? {
                    return Ok(Done::Outside(why));
                }
                passed(expect_trap(self.execute(exec)?, message))
            }
            WastDirective::AssertReturn { exec, results, .. } => {
                if let Some(why) = self.exec_outside(exec)? {
                    return Ok(Done::Outside(why));
                }
                let values = self.execute(exec)?.map_err(|err| err.to_string())?;
                passed(expect_values(&values, results))
            }
            WastDirective::AssertException { exec, .. } => {
                if let Some(why) = self.exec_outside(exec)? {
                    return Ok(Done::Outside(why));
                }
                match self.execute(exec)? {
                    Err(Error::Exception(_)) => Ok(Done::Passed),
                    other => Err(format!("expected an exception, got {other:?}")),
                }
            }
            WastDirective::AssertExhaustion { call, message, .. } => {
                if let Some(why) = self.gone(call.module) {
                    return Ok(Done::Outside(why));
                }
                passed(expect_trap(self.invoke(call)?, message))
            }
            WastDirective::AssertUnlinkable { module, .. } => {
                // A module that does not link changes nothing, so nothing is tainted.
                let wasm = module.encode().map_err(|err| err.to_string())?;
                if let Some((_, why)) = self.outside(&wasm)? {
                    return Ok(Done::Outside(why));
                }
                let module = Module::new(self.engine, &wasm).map_err(|err| err.to_string())?;
                if let Some(why) = self.imports_outside(&module) {
                    return Ok(Done::Outside(why));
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

/// What the manifest says of the directive at a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Said {
    /// Nothing: it runs.
    Runs,
    /// It does not run.
    Skip,
    /// It does not run because a reference to an exception leaves its function, in the
    /// module it is or the module it is about.
    Restricted,
}

/// Runs a script. `said` is what the manifest says of a directive, by line, and
/// `is_outside` which modules are outside the engine's profile.
pub fn run(
    engine: &Engine,
    text: &str,
    said: &dyn Fn(usize) -> Said,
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
        let said = said(at);
        if said == Said::Skip {
            outcome.skipped += 1;
            continue;
        }
        // The manifest's list of what the restriction keeps out is exact, both ways.
        let unsaid = "the restriction on references to exceptions keeps this from running, \
                      and the manifest does not say so";
        let wrong = "the manifest says the restriction on references to exceptions keeps \
                     this from running, and it does not";
        match (script.directive(&mut directive), said == Said::Restricted) {
            (Ok(Done::Passed), false) => outcome.passed += 1,
            (Ok(Done::Outside(Why::Profile)), false) => outcome.outside += 1,
            (Ok(Done::Outside(Why::Restriction)), true) => outcome.restricted += 1,
            (Ok(Done::Outside(Why::Restriction)), false) => outcome.failed.push((at, unsaid.into())),
            (Ok(_), true) => outcome.failed.push((at, wrong.into())),
            (Err(why), _) => outcome.failed.push((at, why)),
        }
    }
    outcome
}
