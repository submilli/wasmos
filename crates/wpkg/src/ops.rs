//! High-level `wpkg` package manager operations (`update`, `install`, `remove`,
//! `upgrade`, `search`, `info`, `list`, `files`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::db::PkgDb;
use crate::model::{IndexPackage, InstalledPackage, PackageIndex, PkgSpec};
use crate::oci::OciClient;

pub struct Wpkg {
    db: PkgDb,
    oci: OciClient,
    abi_override: Option<u32>,
}

impl Wpkg {
    #[cfg(test)]
    pub fn new(db: PkgDb, oci: OciClient) -> Self {
        Self {
            db,
            oci,
            abi_override: None,
        }
    }

    pub fn with_abi_override(db: PkgDb, oci: OciClient, abi_override: Option<u32>) -> Self {
        Self {
            db,
            oci,
            abi_override,
        }
    }

    pub fn target_abi(&self) -> Result<u32, String> {
        if let Some(abi) = self.abi_override {
            if abi == 0 {
                return Err("ABI major version must be >= 1".to_string());
            }
            return Ok(abi);
        }
        self.db.detect_abi_major()
    }

    pub fn update(&self, out: &mut dyn Write) -> Result<PackageIndex, String> {
        let abi = self.target_abi()?;
        let _ = writeln!(
            out,
            "Fetching package index from {}/{}/index:v{abi} ...",
            self.oci.registry(),
            self.oci.org()
        );
        let index = self.oci.fetch_index(abi)?;
        self.db.save_index(&index)?;
        let _ = writeln!(
            out,
            "Updated index (ABI v{}): {} packages ({}, {})",
            index.abi,
            index.packages.len(),
            index.triple,
            if index.generated_at.is_empty() {
                "local"
            } else {
                &index.generated_at
            }
        );
        Ok(index)
    }

    fn ensure_index(&self, out: &mut dyn Write) -> Result<PackageIndex, String> {
        let abi = self.target_abi()?;
        if let Some(idx) = self.db.load_index()? {
            if idx.abi == abi {
                return Ok(idx);
            }
        }
        self.update(out)
    }

    pub fn search(&self, query: Option<&str>, out: &mut dyn Write) -> Result<(), String> {
        let index = self.ensure_index(out)?;
        let installed = self.db.load_installed_map()?;
        let needle = query.map(str::to_ascii_lowercase);

        let mut matched: Vec<&IndexPackage> = index
            .packages
            .iter()
            .filter(|p| {
                needle.as_ref().is_none_or(|q| {
                    p.name.to_ascii_lowercase().contains(q)
                        || p.description.to_ascii_lowercase().contains(q)
                })
            })
            .collect();
        matched.sort_by(|a, b| a.name.cmp(&b.name));

        if matched.is_empty() {
            let _ = writeln!(out, "No matching packages found.");
            return Ok(());
        }

        for pkg in matched {
            let badge = match installed.get(&pkg.name) {
                Some(inst) if inst.full_version == pkg.full_version => " [installed]".to_string(),
                Some(inst) => format!(" [installed: {}]", inst.full_version),
                None => String::new(),
            };
            let _ = writeln!(
                out,
                "{:<16} {:<14} {:<8} {}{}",
                pkg.name, pkg.full_version, pkg.kind, pkg.description, badge
            );
        }
        Ok(())
    }

    pub fn list(&self, available: bool, out: &mut dyn Write) -> Result<(), String> {
        if available {
            return self.search(None, out);
        }
        let installed = self.db.load_installed_map()?;
        if installed.is_empty() {
            let _ = writeln!(out, "No packages installed.");
            return Ok(());
        }
        for pkg in installed.values() {
            let _ = writeln!(
                out,
                "{:<16} {:<14} {:<8} {}",
                pkg.name, pkg.full_version, pkg.kind, pkg.description
            );
        }
        Ok(())
    }

    pub fn info(&self, name: &str, show_files: bool, out: &mut dyn Write) -> Result<(), String> {
        let installed_map = self.db.load_installed_map()?;
        let installed = installed_map.get(name);
        let index_pkg = self
            .db
            .load_index()?
            .and_then(|idx| idx.packages.into_iter().find(|p| p.name == name));

        if installed.is_none() && index_pkg.is_none() {
            // Try refreshing index once if it wasn't loaded yet.
            let refreshed = self.ensure_index(out)?;
            if let Some(pkg) = refreshed.packages.into_iter().find(|p| p.name == name) {
                print_pkg_info(out, Some(&pkg), None, show_files);
                return Ok(());
            }
            return Err(format!("package `{name}` not found"));
        }

        print_pkg_info(out, index_pkg.as_ref(), installed, show_files);
        Ok(())
    }

    pub fn files(&self, name: &str, out: &mut dyn Write) -> Result<(), String> {
        let installed = self.db.load_installed_map()?;
        let pkg = installed
            .get(name)
            .ok_or_else(|| format!("package `{name}` is not installed"))?;
        for f in &pkg.files {
            let _ = writeln!(out, "{f}");
        }
        Ok(())
    }

    pub fn install(
        &self,
        specs: &[PkgSpec],
        reinstall: bool,
        out: &mut dyn Write,
    ) -> Result<(), String> {
        if specs.is_empty() {
            return Err("specify at least one package to install".to_string());
        }
        let index = self.ensure_index(out)?;
        let by_name: BTreeMap<&str, &IndexPackage> = index
            .packages
            .iter()
            .map(|p| (p.name.as_str(), p))
            .collect();

        // Build topologically ordered install plan (deps before dependents).
        let mut plan: Vec<PkgSpec> = Vec::new();
        let mut visiting: BTreeSet<String> = BTreeSet::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let explicit_tags: BTreeMap<String, Option<String>> = specs
            .iter()
            .map(|s| (s.name.clone(), s.tag.clone()))
            .collect();

        for spec in specs {
            resolve_install_order(
                &spec.name,
                &by_name,
                &explicit_tags,
                &mut visiting,
                &mut visited,
                &mut plan,
            )?;
        }

        let target_abi = self.target_abi()?;
        let mut installed_map = self.db.load_installed_map()?;
        let mut installed_count: usize = 0;

        for item in &plan {
            let index_entry = by_name.get(item.name.as_str()).copied();
            let (pull_ref, desired_ver) = match (&item.tag, index_entry) {
                (Some(t), _) => (t.clone(), t.clone()),
                (None, Some(entry)) => {
                    if entry.abi != target_abi {
                        return Err(format!(
                            "ABI mismatch: index entry `{}` is ABI v{}, cannot install into ABI v{target_abi} image",
                            entry.name, entry.abi
                        ));
                    }
                    (entry.pull_reference(), entry.full_version.clone())
                }
                (None, None) => {
                    return Err(format!(
                        "package `{}` not found in index (run `wpkg update` or specify `{}@<tag>`)",
                        item.name, item.name
                    ));
                }
            };

            if !reinstall {
                if let Some(existing) = installed_map.get(&item.name) {
                    let same_digest = index_entry.is_some_and(|e| {
                        !e.manifest_digest.is_empty()
                            && existing.manifest_digest == e.manifest_digest
                    });
                    let same_ver =
                        existing.abi == target_abi && existing.full_version == desired_ver;
                    if same_digest || same_ver {
                        let _ = writeln!(
                            out,
                            "Skipping {} {} (already installed)",
                            existing.name, existing.full_version
                        );
                        continue;
                    }
                }
            }

            let _ = writeln!(out, "Pulling {} ({}) ...", item.name, pull_ref);
            let pulled = self.oci.pull_package(&item.name, &pull_ref, Some(target_abi))?;
            if let Some(entry) = index_entry {
                if item.tag.is_none()
                    && !entry.layer_digest.is_empty()
                    && pulled.layer_digest != entry.layer_digest
                {
                    return Err(format!(
                        "layer digest mismatch for `{}`: index expects {}, got {}",
                        item.name, entry.layer_digest, pulled.layer_digest
                    ));
                }
            }
            // Verify embedded metadata and Wasm binary headers BEFORE writing any files to `<root>`.
            self.db
                .verify_tar_gz_abi(&item.name, &pulled.layer_tar_gz, target_abi)?;

            let old_files = installed_map
                .get(&item.name)
                .map(|p| p.files.clone())
                .unwrap_or_default();

            let (files, embedded) = self.db.extract_tar_gz(&pulled.layer_tar_gz)?;

            // Clean up any stale files that belonged to the previous version of this package.
            if !old_files.is_empty() {
                let new_set: BTreeSet<&str> = files.iter().map(String::as_str).collect();
                let stale: Vec<String> = old_files
                    .into_iter()
                    .filter(|f| !new_set.contains(f.as_str()))
                    .collect();
                if !stale.is_empty() {
                    let owned_by_others = collect_other_owned_files(&installed_map, &item.name);
                    let _ = self.db.remove_unowned_files(&stale, &owned_by_others);
                }
            }

            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());

            let record = build_installed_record(
                &item.name,
                &desired_ver,
                pulled.abi_major.unwrap_or(target_abi),
                index_entry,
                embedded.as_ref(),
                pulled.image_ref,
                pulled.manifest_digest,
                pulled.layer_digest,
                now_unix,
                files,
            );
            self.db.save_installed(&record)?;
            let _ = writeln!(
                out,
                "Installed {} {} ({} files)",
                record.name,
                record.full_version,
                record.files.len()
            );
            installed_map.insert(record.name.clone(), record);
            installed_count = installed_count.saturating_add(1);
        }

        if installed_count == 0 {
            let _ = writeln!(out, "Nothing to install.");
        }
        Ok(())
    }

    pub fn upgrade(&self, names: &[String], out: &mut dyn Write) -> Result<(), String> {
        let index = self.update(out)?;
        let by_name: BTreeMap<&str, &IndexPackage> = index
            .packages
            .iter()
            .map(|p| (p.name.as_str(), p))
            .collect();
        let installed = self.db.load_installed_map()?;

        let targets: Vec<String> = if names.is_empty() {
            installed.keys().cloned().collect()
        } else {
            names.to_vec()
        };

        let mut to_upgrade = Vec::new();
        for name in targets {
            let Some(inst) = installed.get(&name) else {
                return Err(format!("package `{name}` is not installed"));
            };
            if let Some(latest) = by_name.get(name.as_str()) {
                let digest_changed = !latest.manifest_digest.is_empty()
                    && !inst.manifest_digest.is_empty()
                    && inst.manifest_digest != latest.manifest_digest;
                if inst.full_version != latest.full_version || digest_changed {
                    to_upgrade.push(PkgSpec {
                        name: name.clone(),
                        tag: None,
                    });
                }
            }
        }

        if to_upgrade.is_empty() {
            let _ = writeln!(out, "All installed packages are up to date.");
            return Ok(());
        }
        self.install(&to_upgrade, true, out)
    }

    pub fn remove(&self, names: &[String], force: bool, out: &mut dyn Write) -> Result<(), String> {
        if names.is_empty() {
            return Err("specify at least one package to remove".to_string());
        }
        let mut installed = self.db.load_installed_map()?;
        let removal_set: BTreeSet<&str> = names.iter().map(String::as_str).collect();

        for name in names {
            if !installed.contains_key(name) {
                return Err(format!("package `{name}` is not installed"));
            }
        }

        if !force {
            for (other_name, other_pkg) in &installed {
                if removal_set.contains(other_name.as_str()) {
                    continue;
                }
                for dep in &other_pkg.runtime_deps {
                    if removal_set.contains(dep.as_str()) {
                        return Err(format!(
                            "cannot remove `{dep}`: required by installed package `{other_name}` (use --force to override)"
                        ));
                    }
                }
            }
        }

        for name in names {
            let Some(pkg) = installed.remove(name) else {
                continue;
            };
            let owned_by_others = collect_other_owned_files(&installed, name);
            let removed = self.db.remove_unowned_files(&pkg.files, &owned_by_others);
            self.db.delete_installed_record(name)?;
            let _ = writeln!(
                out,
                "Removed {} {} ({removed} files removed)",
                pkg.name, pkg.full_version
            );
        }
        Ok(())
    }
}

fn resolve_install_order(
    name: &str,
    by_name: &BTreeMap<&str, &IndexPackage>,
    explicit_tags: &BTreeMap<String, Option<String>>,
    visiting: &mut BTreeSet<String>,
    visited: &mut BTreeSet<String>,
    plan: &mut Vec<PkgSpec>,
) -> Result<(), String> {
    if visited.contains(name) {
        return Ok(());
    }
    if !visiting.insert(name.to_string()) {
        return Err(format!("dependency cycle detected involving `{name}`"));
    }

    if let Some(entry) = by_name.get(name) {
        for dep in &entry.runtime_deps {
            resolve_install_order(dep, by_name, explicit_tags, visiting, visited, plan)?;
        }
    } else if !explicit_tags
        .get(name)
        .is_some_and(Option::is_some)
    {
        return Err(format!(
            "package `{name}` not found in index (run `wpkg update` or specify `{name}@<tag>`)"
        ));
    }

    visiting.remove(name);
    visited.insert(name.to_string());
    let tag = explicit_tags.get(name).cloned().flatten();
    plan.push(PkgSpec {
        name: name.to_string(),
        tag,
    });
    Ok(())
}

fn collect_other_owned_files(
    installed: &BTreeMap<String, InstalledPackage>,
    excluding: &str,
) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for (name, pkg) in installed {
        if name == excluding {
            continue;
        }
        for f in &pkg.files {
            set.insert(f.clone());
        }
    }
    set
}

#[allow(clippy::too_many_arguments)]
fn build_installed_record(
    name: &str,
    tag: &str,
    abi: u32,
    index_entry: Option<&IndexPackage>,
    embedded: Option<&crate::model::EmbeddedPkgMeta>,
    image_ref: String,
    manifest_digest: String,
    layer_digest: String,
    installed_at_unix: u64,
    files: Vec<String>,
) -> InstalledPackage {
    if let Some(meta) = embedded {
        return InstalledPackage {
            name: meta.name.clone(),
            abi: meta.abi,
            version: meta.version.clone(),
            rev: meta.rev,
            full_version: meta.full_version.clone(),
            kind: meta.kind.clone(),
            description: meta.description.clone(),
            license: meta.license.clone(),
            homepage: meta.homepage.clone(),
            runtime_deps: meta.runtime_deps.clone(),
            image: image_ref,
            manifest_digest,
            layer_digest,
            installed_at_unix,
            files,
        };
    }
    if let Some(entry) = index_entry {
        return InstalledPackage {
            name: entry.name.clone(),
            abi: entry.abi,
            version: entry.version.clone(),
            rev: entry.rev,
            full_version: tag.to_string(),
            kind: entry.kind.clone(),
            description: entry.description.clone(),
            license: entry.license.clone(),
            homepage: entry.homepage.clone(),
            runtime_deps: entry.runtime_deps.clone(),
            image: image_ref,
            manifest_digest,
            layer_digest,
            installed_at_unix,
            files,
        };
    }
    InstalledPackage {
        name: name.to_string(),
        abi,
        version: tag.to_string(),
        rev: 0,
        full_version: tag.to_string(),
        kind: "runtime".to_string(),
        description: String::new(),
        license: String::new(),
        homepage: String::new(),
        runtime_deps: Vec::new(),
        image: image_ref,
        manifest_digest,
        layer_digest,
        installed_at_unix,
        files,
    }
}

fn print_pkg_info(
    out: &mut dyn Write,
    index: Option<&IndexPackage>,
    installed: Option<&InstalledPackage>,
    show_files: bool,
) {
    let name = installed
        .map(|p| p.name.as_str())
        .or_else(|| index.map(|p| p.name.as_str()))
        .unwrap_or("");
    let version = installed
        .map(|p| p.full_version.as_str())
        .or_else(|| index.map(|p| p.full_version.as_str()))
        .unwrap_or("");
    let kind = installed
        .map(|p| p.kind.as_str())
        .or_else(|| index.map(|p| p.kind.as_str()))
        .unwrap_or("runtime");
    let description = installed
        .map(|p| p.description.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| index.map(|p| p.description.as_str()))
        .unwrap_or("");
    let license = installed
        .map(|p| p.license.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| index.map(|p| p.license.as_str()))
        .unwrap_or("");
    let homepage = installed
        .map(|p| p.homepage.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| index.map(|p| p.homepage.as_str()))
        .unwrap_or("");
    let image = installed
        .map(|p| p.image.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| index.map(|p| p.image.as_str()))
        .unwrap_or("");

    let _ = writeln!(out, "Name:         {name}");
    let _ = writeln!(out, "Version:      {version}");
    if let (Some(inst), Some(idx)) = (installed, index) {
        if inst.full_version != idx.full_version {
            let _ = writeln!(out, "Available:    {}", idx.full_version);
        }
    }
    let _ = writeln!(
        out,
        "Status:       {}",
        if installed.is_some() {
            "installed"
        } else {
            "available"
        }
    );
    let _ = writeln!(out, "Kind:         {kind}");
    if !description.is_empty() {
        let _ = writeln!(out, "Description:  {description}");
    }
    if !license.is_empty() {
        let _ = writeln!(out, "License:      {license}");
    }
    if !homepage.is_empty() {
        let _ = writeln!(out, "Homepage:     {homepage}");
    }
    if !image.is_empty() {
        let _ = writeln!(out, "Image:        {image}");
    }
    let deps: &[String] = installed
        .map(|p| p.runtime_deps.as_slice())
        .or_else(|| index.map(|p| p.runtime_deps.as_slice()))
        .unwrap_or(&[]);
    if !deps.is_empty() {
        let _ = writeln!(out, "Depends:      {}", deps.join(", "));
    }
    if let Some(inst) = installed {
        let _ = writeln!(out, "Files:        {}", inst.files.len());
        if !inst.layer_digest.is_empty() {
            let _ = writeln!(out, "Layer SHA256: {}", inst.layer_digest);
        }
        if show_files {
            for f in &inst.files {
                let _ = writeln!(out, "  {f}");
            }
        }
    }
}
