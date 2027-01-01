//! The manifest of the specification's suite: which commit it is, which features the
//! engine has, and which features each script needs (`manifest.txt`).

use std::collections::BTreeMap;

/// Where the engine stands on a feature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    /// The engine has it.
    Has,
    /// The named issue will add it.
    Waits(String),
    /// The engine never will: a module that needs it is refused.
    Outside,
}

/// What a script of the suite does in a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The engine has everything it needs: every directive runs and has to pass.
    Runs,
    /// It needs features these issues add.
    Waits(Vec<String>),
    /// It needs a feature outside the engine's profile.
    Outside,
}

#[derive(Debug, Default)]
pub struct Manifest {
    /// The repository and the commit of the suite.
    pub suite: (String, String),
    pub features: BTreeMap<String, State>,
    /// The features each script needs, by its path in the suite.
    pub files: BTreeMap<String, Vec<String>>,
    /// Directives that do not run, by script and line, each with its reason.
    pub skips: BTreeMap<(String, usize), String>,
    /// Directives that do not run because of the restriction on references to exceptions,
    /// by script and line, each with what the module does with one.
    pub restricted: BTreeMap<(String, usize), String>,
    /// Scripts the runner's parser cannot read, each with the reason.
    pub unreadable: BTreeMap<String, String>,
    /// The features outside the profile that some modules of a script need, by script.
    /// Such a module is refused, and the directives about it do not run.
    pub parts: BTreeMap<String, Vec<String>>,
}

impl Manifest {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut manifest = Self::default();
        for (number, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            let bad = |why: &str| format!("manifest.txt:{}: {why}", number + 1);
            let mut words = line.split_whitespace();
            match words.next() {
                None => {}
                Some("suite") => match (words.next(), words.next()) {
                    (Some(repository), Some(commit)) => {
                        manifest.suite = (repository.to_string(), commit.to_string());
                    }
                    _ => return Err(bad("suite <repository> <commit>")),
                },
                Some("feature") => {
                    let name = words.next().ok_or_else(|| bad("a feature without a name"))?;
                    let state = match (words.next(), words.next()) {
                        (Some("has"), None) => State::Has,
                        (Some("outside"), None) => State::Outside,
                        (Some("waits"), Some(issue)) => State::Waits(issue.to_string()),
                        _ => return Err(bad("has, waits <issue> or outside")),
                    };
                    if manifest.features.insert(name.to_string(), state).is_some() {
                        return Err(bad("a feature listed twice"));
                    }
                }
                Some("file") => {
                    let path = words.next().ok_or_else(|| bad("a file without a path"))?;
                    let features: Vec<String> = words.map(str::to_string).collect();
                    if let Some(unknown) =
                        features.iter().find(|name| !manifest.features.contains_key(*name))
                    {
                        return Err(bad(&format!("unknown feature {unknown}")));
                    }
                    if features.is_empty() {
                        return Err(bad("a file that needs nothing; say mvp"));
                    }
                    if manifest.files.insert(path.to_string(), features).is_some() {
                        return Err(bad("a file listed twice"));
                    }
                }
                Some(kind @ ("skip" | "restricted")) => {
                    let place = words.next().and_then(|place| place.rsplit_once(':'));
                    let place = place.and_then(|(path, line)| Some((path, line.parse().ok()?)));
                    let (path, at) = place.ok_or_else(|| bad("<file>:<line> <reason>"))?;
                    let reason = words.collect::<Vec<_>>().join(" ");
                    if reason.is_empty() {
                        return Err(bad("a directive that does not run, without a reason"));
                    }
                    let list = match kind {
                        "skip" => &mut manifest.skips,
                        _ => &mut manifest.restricted,
                    };
                    list.insert((path.to_string(), at), reason);
                }
                Some("part") => {
                    let path = words.next().ok_or_else(|| bad("part <file> <feature>..."))?;
                    let features: Vec<String> = words.map(str::to_string).collect();
                    let outside = |name: &String| manifest.features.get(name) == Some(&State::Outside);
                    if features.is_empty() || !features.iter().all(outside) {
                        return Err(bad("a part names features that are outside"));
                    }
                    if manifest.parts.insert(path.to_string(), features).is_some() {
                        return Err(bad("the parts of a file listed twice"));
                    }
                }
                Some("unreadable") => {
                    let path = words.next().ok_or_else(|| bad("unreadable <file> <reason>"))?;
                    let reason = words.collect::<Vec<_>>().join(" ");
                    if reason.is_empty() {
                        return Err(bad("an unreadable script without a reason"));
                    }
                    manifest.unreadable.insert(path.to_string(), reason);
                }
                Some(other) => return Err(bad(&format!("unknown entry {other}"))),
            }
        }
        if let Some(path) = manifest.parts.keys().find(|path| !manifest.files.contains_key(*path)) {
            return Err(format!("manifest.txt: the parts of {path}, which is not a file"));
        }
        if manifest.suite.1.len() != 40 {
            return Err("manifest.txt: no commit of the suite".to_string());
        }
        Ok(manifest)
    }

    /// The features the engine has.
    pub fn has(&self) -> Vec<&str> {
        let has = self.features.iter().filter(|(_, state)| **state == State::Has);
        has.map(|(name, _)| name.as_str()).collect()
    }

    /// The features the engine has or will have: all that are not outside.
    pub fn profile(&self) -> Vec<&str> {
        let inside = self.features.iter().filter(|(_, state)| **state != State::Outside);
        inside.map(|(name, _)| name.as_str()).collect()
    }

    /// Whether a module that needs these features is outside the profile in a way the
    /// manifest says of `path`. An error names a feature it does not say.
    pub fn outside(&self, path: &str, needs: &[&str]) -> Result<bool, String> {
        let said = self.parts.get(path).map(Vec::as_slice).unwrap_or_default();
        let mut outside = needs.iter().filter(|name| self.features.get(**name) == Some(&State::Outside));
        match outside.clone().find(|name| !said.iter().any(|said| said == *name)) {
            Some(unsaid) => Err(format!("a module needs {unsaid}, which the manifest does not say of {path}")),
            None => Ok(outside.next().is_some()),
        }
    }

    /// What a script does, from the features it needs.
    pub fn verdict(&self, path: &str) -> Option<Verdict> {
        let needs = self.files.get(path)?;
        let states: Vec<&State> = needs.iter().filter_map(|name| self.features.get(name)).collect();
        if states.contains(&&State::Outside) {
            return Some(Verdict::Outside);
        }
        let mut issues: Vec<String> = states
            .iter()
            .filter_map(|state| match state {
                State::Waits(issue) => Some(issue.clone()),
                _ => None,
            })
            .collect();
        issues.sort();
        issues.dedup();
        Some(if issues.is_empty() { Verdict::Runs } else { Verdict::Waits(issues) })
    }
}
