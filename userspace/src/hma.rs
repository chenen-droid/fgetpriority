// SPDX-License-Identifier: GPL-2.0-only
//! HMA-OSS hidden-app rule evaluation, ported from userspace/fgp-sync.c.
use crate::config::{self, CACHE_OLD, CACHE_V2};
use crate::presets::STATIC_PRESETS;
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;

pub const MANAGER_PACKAGE: &str = "org.frknkrc44.hma_oss";
const ANYDESK: &str = "com.anydesk.anydeskandroid";

const RESERVED_PACKAGES: &[&str] = &[
    "android",
    "android.media",
    "android.uid.system",
    "android.uid.shell",
    "android.uid.systemui",
    "com.android.permissioncontroller",
    "com.android.providers.downloads",
    "com.android.providers.downloads.ui",
    "com.android.providers.media",
    "com.android.providers.media.module",
    "com.android.providers.settings",
    "com.google.android.providers.media.module",
    "com.google.android.permissioncontroller",
    "com.miui.securitycenter",
];

const GMS_CALLERS: &[&str] = &[
    "com.google.android.gms",
    "com.google.android.gsf",
    "com.android.vending",
];

const BOOL_FIELDS: &[&str] = &["useWhitelist", "excludeSystemApps"];
const LIST_FIELDS: &[&str] = &[
    "applyTemplates",
    "applyPresets",
    "extraAppList",
    "extraOppositeAppList",
];

#[derive(Debug)]
pub enum ConfigError {
    Missing,
    Unreadable,
    Malformed,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("config not found"),
            Self::Unreadable => f.write_str("config unreadable"),
            Self::Malformed => f.write_str("invalid JSON config"),
        }
    }
}

pub struct AppCfg {
    pub name: String,
    use_whitelist: bool,
    exclude_system_apps: bool,
    extra_app: HashSet<String>,
    extra_opposite: HashSet<String>,
    templates: Vec<String>,
    presets: Vec<String>,
}

pub struct HmaRules {
    apps: HashMap<String, AppCfg>,
    templates: HashMap<String, HashSet<String>>,
    presets: HashMap<String, HashSet<String>>,
    ignored_presets: HashSet<String>,
    gms_connected: HashSet<String>,
}

/// Parse an optional JSON array of strings. Missing is empty; any other shape
/// (including non-string elements) is a malformed configuration.
fn string_vec(value: Option<&Value>) -> Result<Vec<String>, ConfigError> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let items = value.as_array().ok_or(ConfigError::Malformed)?;
    let mut out = Vec::new();
    for item in items {
        let s = item.as_str().ok_or(ConfigError::Malformed)?;
        if !out.iter().any(|existing| existing == s) {
            out.push(s.to_string());
        }
    }
    Ok(out)
}

fn string_set(value: Option<&Value>) -> Result<HashSet<String>, ConfigError> {
    let mut out = HashSet::new();
    let Some(value) = value else {
        return Ok(out);
    };
    let items = value.as_array().ok_or(ConfigError::Malformed)?;
    for item in items {
        let s = item.as_str().ok_or(ConfigError::Malformed)?;
        out.insert(s.to_string());
    }
    Ok(out)
}

fn bool_or(value: Option<&Value>, default: bool) -> Result<bool, ConfigError> {
    match value {
        None => Ok(default),
        Some(value) => value.as_bool().ok_or(ConfigError::Malformed),
    }
}

pub fn is_reserved(package: &str) -> bool {
    RESERVED_PACKAGES.contains(&package)
}

impl HmaRules {
    pub fn new() -> Self {
        let mut presets = HashMap::new();
        for (name, packages) in STATIC_PRESETS {
            let set: HashSet<String> = packages.iter().map(|s| s.to_string()).collect();
            presets.insert((*name).to_string(), set);
        }
        let mut gms_connected = HashSet::new();
        gms_connected.insert(ANYDESK.to_string());
        Self {
            apps: HashMap::new(),
            templates: HashMap::new(),
            presets,
            ignored_presets: HashSet::new(),
            gms_connected,
        }
    }

    pub fn app_count(&self) -> usize {
        self.apps.len()
    }

    pub fn apps(&self) -> impl Iterator<Item = &AppCfg> {
        self.apps.values()
    }

    /// The system-package flag is only consulted by an installed whitelist
    /// entry that keeps its default `excludeSystemApps` behavior.  Stale scope
    /// entries for uninstalled packages cannot produce policy rules.
    pub fn needs_system_flags(&self, db: &crate::packages::PackageDb) -> bool {
        self.apps.values().any(|app| {
            app.use_whitelist
                && app.exclude_system_apps
                && app.name != MANAGER_PACKAGE
                && !is_reserved(&app.name)
                && db.find(&app.name).is_some_and(|pkg| {
                    (crate::netlink::APP_UID_MIN..=crate::netlink::APP_UID_MAX)
                        .contains(&pkg.appid)
                })
        })
    }

    fn merge_preset_cache(&mut self, cache_root: &Value) {
        self.gms_connected.insert(ANYDESK.to_string());
        if let Some(cache) = cache_root.get("cache").and_then(Value::as_object) {
            for (name, arr) in cache {
                let entry = self.presets.entry(name.clone()).or_default();
                if let Some(items) = arr.as_array() {
                    for s in items.iter().filter_map(Value::as_str) {
                        entry.insert(s.to_string());
                    }
                }
            }
        }
        if let Some(risky) = cache_root
            .get("riskyPackageCache")
            .and_then(Value::as_array)
        {
            for s in risky.iter().filter_map(Value::as_str) {
                self.gms_connected.insert(s.to_string());
            }
        }
    }

    fn parse_root(&mut self, root: &Map<String, Value>) -> Result<(), ConfigError> {
        let ignored = string_vec(root.get("ignoredPackagesForPresets"))?;
        for s in ignored {
            self.ignored_presets.insert(s);
        }
        if let Some(templates) = root.get("templates") {
            let templates = templates.as_object().ok_or(ConfigError::Malformed)?;
            for (name, tpl) in templates {
                let tpl = tpl.as_object().ok_or(ConfigError::Malformed)?;
                let list = string_set(tpl.get("appList"))?;
                self.templates.insert(name.clone(), list);
            }
        }
        if let Some(scope) = root.get("scope") {
            let scope = scope.as_object().ok_or(ConfigError::Malformed)?;
            for (name, entry) in scope {
                let entry = entry.as_object().ok_or(ConfigError::Malformed)?;
                // Validate every known field before accepting the entry.
                for field in BOOL_FIELDS {
                    if let Some(value) = entry.get(*field) {
                        if !value.is_boolean() {
                            return Err(ConfigError::Malformed);
                        }
                    }
                }
                for field in LIST_FIELDS {
                    if let Some(value) = entry.get(*field) {
                        if !value
                            .as_array()
                            .is_some_and(|items| items.iter().all(Value::is_string))
                        {
                            return Err(ConfigError::Malformed);
                        }
                    }
                }
                let app = AppCfg {
                    name: name.clone(),
                    use_whitelist: bool_or(entry.get("useWhitelist"), false)?,
                    exclude_system_apps: bool_or(entry.get("excludeSystemApps"), true)?,
                    extra_app: string_set(entry.get("extraAppList"))?,
                    extra_opposite: string_set(entry.get("extraOppositeAppList"))?,
                    templates: string_vec(entry.get("applyTemplates"))?,
                    presets: string_vec(entry.get("applyPresets"))?,
                };
                self.apps.insert(name.clone(), app);
            }
        }
        Ok(())
    }

    fn is_gms_ignored(&self, caller: &str, target: &str) -> bool {
        GMS_CALLERS.contains(&caller) && self.gms_connected.contains(target)
    }

    fn should_hide_int(
        &self,
        app: &AppCfg,
        caller: &str,
        target: &str,
        target_system: bool,
    ) -> bool {
        if app.extra_app.contains(target) {
            return !app.use_whitelist;
        }
        if app.extra_opposite.contains(target) {
            return app.use_whitelist;
        }
        for template in &app.templates {
            if let Some(list) = self.templates.get(template) {
                if list.contains(target) {
                    return !app.use_whitelist && !self.is_gms_ignored(caller, target);
                }
            }
        }
        if !self.ignored_presets.contains(target) {
            for preset in &app.presets {
                if self
                    .presets
                    .get(preset)
                    .is_some_and(|list| list.contains(target))
                {
                    return !self.is_gms_ignored(caller, target);
                }
            }
        }
        if app.use_whitelist && app.exclude_system_apps && target_system {
            return false;
        }
        app.use_whitelist
    }

    pub fn should_hide(&self, caller: &str, target: &str, target_system: bool) -> bool {
        if caller == MANAGER_PACKAGE {
            return false;
        }
        if is_reserved(caller) || is_reserved(target) {
            return false;
        }
        if caller == target {
            return false;
        }
        let Some(app) = self.apps.get(caller) else {
            return false;
        };
        self.should_hide_int(app, caller, target, target_system)
    }
}

impl Default for HmaRules {
    fn default() -> Self {
        Self::new()
    }
}

pub fn load(config_path: &Path, config_dir: &Path) -> Result<HmaRules, ConfigError> {
    let root = match config::load_json(config_path) {
        Ok(value) => value,
        Err(config::JsonError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ConfigError::Missing);
        }
        Err(config::JsonError::Io(_)) => return Err(ConfigError::Unreadable),
        Err(config::JsonError::Invalid) => return Err(ConfigError::Malformed),
    };
    let cache = config::load_json(&config_dir.join(CACHE_V2))
        .ok()
        .or_else(|| config::load_json(&config_dir.join(CACHE_OLD)).ok());
    let Some(root_obj) = root.as_object() else {
        return Err(ConfigError::Malformed);
    };
    let mut rules = HmaRules::new();
    if let Some(cache) = cache {
        rules.merge_preset_cache(&cache);
    }
    rules.parse_root(root_obj)?;
    Ok(rules)
}

#[cfg(test)]
pub fn parse_value(root: &Value, cache: Option<&Value>) -> Result<HmaRules, ConfigError> {
    let obj = root.as_object().ok_or(ConfigError::Malformed)?;
    let mut rules = HmaRules::new();
    if let Some(cache) = cache {
        rules.merge_preset_cache(cache);
    }
    rules.parse_root(obj)?;
    Ok(rules)
}
