//! Engine module data registry — runtime-loaded from DB instead of hardcoded constants.
//!
//! This replaces all hardcoded `const &[&str]` / `LazyLock<HashSet>` data lists in detection
//! modules. Data is seeded via SQL migration (`engine_module_data_seed` config key) and can
//! be customized by admins via the `/api/security/module-data-overrides` endpoint.
//!
//! # Architecture
//!
//! ```text
//! shared/schemas/engine_module_data_seed.json + semantic/data/*.json
//!   → vigilyx_db::security::embedded_module_data_seed() (one composed seed)
//!   → migration seeds to config table (key = "engine_module_data_seed")
//!   → engine startup: load seed + overrides → ModuleDataRegistry
//!   → modules call module_data().contains("list_name", value)
//!   → admin UI: GET/PUT /api/security/module-data-overrides
//! ```

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use crate::modules::domain_impersonation::DomainImpersonationTargets;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use vigilyx_db::security::embedded_module_data_seed;

/// Monotonically increasing version of the global registry.
///
/// Incremented on every successful `set_module_data()`. Cached structures
/// (e.g. compiled `aho-corasick` automata in `crate::matcher`) compare against
/// this counter to detect hot-reloads and rebuild lazily.
static REGISTRY_EPOCH: AtomicU64 = AtomicU64::new(0);

/// Read the current registry epoch (load order: `Acquire`).
#[inline]
pub fn module_data_epoch() -> u64 {
    REGISTRY_EPOCH.load(Ordering::Acquire)
}

// ── Global singleton ────────────────────────────────────────────────

// The database seed composer embeds both shared and semantic-owned files.
// Bootstrap, migrations and reloads consume that same compiled default.

// Keep an immutable registry behind the lock and hand callers an `Arc`
// snapshot. Returning a live `RwLockReadGuard` here used to make seemingly
// harmless code such as `let data = module_data(); matcher.is_match(...)`
// vulnerable to a writer-priority deadlock: a hot-reload writer could queue
// between the outer read and the matcher's nested registry read. The snapshot
// releases the lock before callers inspect the registry, so replacements are
// atomic and existing scans can safely finish against the previous version.
static MODULE_DATA: OnceLock<RwLock<Arc<ModuleDataRegistry>>> = OnceLock::new();

/// Initialize (or replace) the global module data registry.
///
/// Bumps `REGISTRY_EPOCH` so that consumers caching derived structures
/// (e.g. `crate::matcher::PhraseMatcher`) can detect the hot-reload and
/// rebuild on next access.
pub fn set_module_data(registry: ModuleDataRegistry) {
    let shared = MODULE_DATA.get_or_init(|| RwLock::new(Arc::new(ModuleDataRegistry::default())));
    *shared.write().expect("module data lock poisoned") = Arc::new(registry);
    REGISTRY_EPOCH.fetch_add(1, Ordering::Release);
}

/// Access an immutable snapshot of the global module data registry.
///
/// If `set_module_data` was never called, the registry is lazily initialized
/// from the embedded seed JSON (no DB overrides). This keeps unit tests and
/// early call sites working without an explicit init step.
pub fn module_data() -> Arc<ModuleDataRegistry> {
    let shared = MODULE_DATA.get_or_init(|| {
        let registry = ModuleDataRegistry::from_seed_and_overrides(
            embedded_module_data_seed(),
            &ModuleDataOverrides::default(),
        )
        .unwrap_or_else(|e| {
            warn!("Failed to parse embedded seed JSON: {e} — using empty registry");
            ModuleDataRegistry::default()
        });
        RwLock::new(Arc::new(registry))
    });

    Arc::clone(&shared.read().expect("module data lock poisoned"))
}

// ── Registry ────────────────────────────────────────────────────────

/// In-memory registry of all configurable module data lists.
///
/// Populated from `engine_module_data_seed` (config table) merged with
/// `engine_module_data_overrides` (admin customizations).
#[derive(Debug, Clone, Default)]
pub struct ModuleDataRegistry {
    /// Fast set lookups (lowercase): `contains("suspicious_tlds", "tk")`.
    sets: HashMap<String, HashSet<String>>,
    /// Ordered lists (original case): iteration order preserved from seed.
    lists: HashMap<String, Vec<String>>,
    /// Structured / complex data (brand mappings, etc.) — accessed via JSON Value.
    structured: HashMap<String, serde_json::Value>,
    /// Canonical compound suffix -> number of labels, for mailbox/domain alignment.
    compound_suffixes: HashMap<String, usize>,
    pub(crate) impersonation_targets: DomainImpersonationTargets,
}

impl ModuleDataRegistry {
    /// Build from seed JSON and optional user overrides.
    pub fn from_seed_and_overrides(
        seed_json: &str,
        overrides: &ModuleDataOverrides,
    ) -> Result<Self, String> {
        let seed: serde_json::Value =
            serde_json::from_str(seed_json).map_err(|e| format!("seed JSON parse: {e}"))?;

        let lists_obj = seed
            .get("lists")
            .and_then(|v| v.as_object())
            .ok_or("seed JSON missing 'lists' object")?;

        let mut registry = Self::default();

        for (key, value) in lists_obj {
            let items = match value.get("items") {
                Some(v) => v,
                None => {
                    warn!(list = %key, "seed list missing 'items' — skipping");
                    continue;
                }
            };

            // Determine if items is a simple string array or structured data
            if let Some(arr) = items.as_array() {
                let is_simple_strings = arr.first().map(|v| v.is_string()).unwrap_or(true); // empty arrays are fine

                if is_simple_strings {
                    // Simple string list → build both Vec and HashSet
                    let mut list: Vec<String> = arr
                        .iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string()))
                        .collect();
                    let mut set: HashSet<String> = list.iter().map(|s| s.to_lowercase()).collect();

                    // Apply user overrides (add/remove)
                    if let Some(ovr) = overrides.overrides.get(key) {
                        for added in &ovr.added {
                            if !set.contains(&added.to_lowercase()) {
                                set.insert(added.to_lowercase());
                                list.push(added.clone());
                            }
                        }
                        for removed in &ovr.removed {
                            set.remove(&removed.to_lowercase());
                            list.retain(|s| s.to_lowercase() != removed.to_lowercase());
                        }
                    }

                    registry.sets.insert(key.clone(), set);
                    registry.lists.insert(key.clone(), list);
                } else {
                    // Structured data (objects/arrays of objects) — store as-is
                    // Overrides for structured data are applied at the JSON level
                    registry.structured.insert(key.clone(), items.clone());
                }
            } else {
                // Non-array items (e.g., object maps) — store as structured
                registry.structured.insert(key.clone(), items.clone());
            }
        }

        info!(
            sets = registry.sets.len(),
            structured = registry.structured.len(),
            overrides_applied = overrides.overrides.len(),
            "Module data registry built from seed"
        );

        registry.index_compound_suffixes();
        registry.impersonation_targets = DomainImpersonationTargets::from_registry(&registry);
        Ok(registry)
    }

    // ── Accessors ───────────────────────────────────────────────────

    fn index_compound_suffixes(&mut self) {
        self.compound_suffixes = self
            .get_list("compound_tlds")
            .iter()
            .map(|item| {
                let suffix = item.trim_start_matches('.').to_ascii_lowercase();
                let labels = suffix.split('.').count();
                (suffix, labels)
            })
            .collect();
    }

    /// Longest configured match, considering only complete labels in the
    /// already normalized input. Keep the index with the policy snapshot so
    /// a reload publishes overrides and lookup behavior together.
    pub(crate) fn public_suffix_labels(&self, mut domain: &str) -> usize {
        loop {
            if let Some(count) = self.compound_suffixes.get(domain) {
                return *count;
            }
            match domain.split_once('.') {
                Some((_, parent)) => domain = parent,
                None => return 1,
            }
        }
    }

    /// Check if a value exists in a named set (case-insensitive).
    #[inline]
    pub fn contains(&self, list_name: &str, value: &str) -> bool {
        self.sets
            .get(list_name)
            .map(|set| set.contains(&value.to_lowercase()))
            .unwrap_or(false)
    }

    /// Get a list by name (original case, ordered).
    pub fn get_list(&self, list_name: &str) -> &[String] {
        self.lists
            .get(list_name)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }

    /// Get a set reference by name (lowercase keys).
    pub fn get_set(&self, list_name: &str) -> Option<&HashSet<String>> {
        self.sets.get(list_name)
    }

    /// Get structured data by name.
    pub fn get_structured(&self, list_name: &str) -> Option<&serde_json::Value> {
        self.structured.get(list_name)
    }

    /// Get an iterator over all list names.
    pub fn list_names(&self) -> impl Iterator<Item = &String> {
        self.sets.keys().chain(self.structured.keys())
    }

    /// Total number of registered lists (sets + structured).
    pub fn len(&self) -> usize {
        self.sets.len() + self.structured.len()
    }

    /// Whether the registry is empty.
    pub fn is_empty(&self) -> bool {
        self.sets.is_empty() && self.structured.is_empty()
    }

    /// Replace (or insert) a list under `name`. Used by unit tests in
    /// sibling modules (e.g. [`crate::matcher`]) that need to inject a
    /// known-shape registry for hot-reload assertions.
    #[cfg(test)]
    pub fn replace_list_for_test(&mut self, name: &str, items: Vec<String>) {
        let set: HashSet<String> = items.iter().map(|s| s.to_lowercase()).collect();
        self.sets.insert(name.to_string(), set);
        self.lists.insert(name.to_string(), items);
        if name == "compound_tlds" {
            self.index_compound_suffixes();
            self.impersonation_targets = DomainImpersonationTargets::from_registry(self);
        }
    }

    /// Serialize the effective (merged) data back to JSON for the API response.
    pub fn to_effective_json(&self) -> serde_json::Value {
        let mut map = serde_json::Map::new();
        for (key, list) in &self.lists {
            map.insert(key.clone(), serde_json::json!(list));
        }
        for (key, val) in &self.structured {
            map.insert(key.clone(), val.clone());
        }
        serde_json::Value::Object(map)
    }
}

// ── Overrides ───────────────────────────────────────────────────────

/// Per-list add/remove overrides (admin customizations stored in config table).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ModuleDataOverrides {
    #[serde(default)]
    pub overrides: HashMap<String, ListOverride>,
}

/// Add/remove entries for a single list.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ListOverride {
    #[serde(default)]
    pub added: Vec<String>,
    #[serde(default)]
    pub removed: Vec<String>,
}

// ── DB helpers (called from registry.rs / engine binary) ────────────

fn backfill_compiled_json_defaults(compiled: &serde_json::Value, merged: &mut serde_json::Value) {
    match (compiled, merged) {
        (serde_json::Value::Object(compiled_map), serde_json::Value::Object(merged_map)) => {
            for (key, compiled_value) in compiled_map {
                match merged_map.get_mut(key) {
                    Some(merged_value) => {
                        backfill_compiled_json_defaults(compiled_value, merged_value)
                    }
                    None => {
                        merged_map.insert(key.clone(), compiled_value.clone());
                    }
                }
            }
        }
        (serde_json::Value::Array(compiled_items), serde_json::Value::Array(merged_items))
            if compiled_items.iter().all(serde_json::Value::is_string)
                && merged_items.iter().all(serde_json::Value::is_string) =>
        {
            let mut existing: HashSet<String> = merged_items
                .iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_lowercase)
                .collect();
            for compiled_item in compiled_items.iter().filter_map(serde_json::Value::as_str) {
                if existing.insert(compiled_item.to_lowercase()) {
                    merged_items.push(serde_json::Value::String(compiled_item.to_string()));
                }
            }
        }
        (serde_json::Value::Array(compiled_items), serde_json::Value::Array(merged_items)) => {
            // Structured seed arrays use a stable `brand` identifier. Preserve
            // existing DB values, backfill new fields into matching profiles,
            // and append profiles introduced by a newer binary.
            for compiled_item in compiled_items {
                let compiled_brand = compiled_item
                    .get("brand")
                    .and_then(serde_json::Value::as_str);
                let Some(compiled_brand) = compiled_brand else {
                    continue;
                };
                if let Some(merged_item) = merged_items.iter_mut().find(|item| {
                    item.get("brand").and_then(serde_json::Value::as_str) == Some(compiled_brand)
                }) {
                    backfill_compiled_json_defaults(compiled_item, merged_item);
                } else {
                    merged_items.push(compiled_item.clone());
                }
            }
        }
        _ => {}
    }
}

fn merge_seed_json(compiled_seed_json: &str, db_seed_json: &str) -> String {
    let Ok(compiled_seed) = serde_json::from_str::<serde_json::Value>(compiled_seed_json) else {
        return db_seed_json.to_string();
    };
    let Ok(mut merged_seed) = serde_json::from_str::<serde_json::Value>(db_seed_json) else {
        return compiled_seed_json.to_string();
    };

    let Some(compiled_lists) = compiled_seed
        .get("lists")
        .and_then(|value| value.as_object())
    else {
        return db_seed_json.to_string();
    };
    let Some(merged_lists) = merged_seed
        .get_mut("lists")
        .and_then(|value| value.as_object_mut())
    else {
        return compiled_seed_json.to_string();
    };

    for (list_name, compiled_entry) in compiled_lists {
        let Some(merged_entry) = merged_lists.get_mut(list_name) else {
            merged_lists.insert(list_name.clone(), compiled_entry.clone());
            continue;
        };
        backfill_compiled_json_defaults(compiled_entry, merged_entry);
    }

    serde_json::to_string(&merged_seed).unwrap_or_else(|_| db_seed_json.to_string())
}

/// Load module data seed JSON from config table.
pub async fn load_module_data_seed(db: &vigilyx_db::VigilDb) -> String {
    match db.get_config("engine_module_data_seed").await {
        Ok(Some(json)) => merge_seed_json(embedded_module_data_seed(), &json),
        Ok(None) => {
            warn!("engine_module_data_seed not found in config table — using compiled fallback");
            embedded_module_data_seed().to_string()
        }
        Err(e) => {
            warn!("Failed to load engine_module_data_seed: {e} — using compiled fallback");
            embedded_module_data_seed().to_string()
        }
    }
}

/// Load module data overrides from config table.
pub async fn load_module_data_overrides(db: &vigilyx_db::VigilDb) -> ModuleDataOverrides {
    match db.get_config("engine_module_data_overrides").await {
        Ok(Some(json)) => serde_json::from_str(&json).unwrap_or_else(|e| {
            warn!("engine_module_data_overrides parse failed: {e} — using empty overrides");
            ModuleDataOverrides::default()
        }),
        _ => ModuleDataOverrides::default(),
    }
}

/// Build and install the global module data registry from DB.
pub async fn init_module_data_from_db(db: &vigilyx_db::VigilDb) {
    let seed_json = load_module_data_seed(db).await;
    let overrides = load_module_data_overrides(db).await;

    match ModuleDataRegistry::from_seed_and_overrides(&seed_json, &overrides) {
        Ok(registry) => {
            info!(
                lists = registry.len(),
                "Module data registry initialized from DB"
            );
            set_module_data(registry);
        }
        Err(e) => {
            warn!("Failed to build module data registry: {e} — modules will use empty data");
            set_module_data(ModuleDataRegistry::default());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semantic_datasets_use_the_shared_registry_and_administrator_overrides() {
        let overrides = ModuleDataOverrides {
            overrides: HashMap::from([(
                "semantic_request_markers_v1".to_string(),
                ListOverride {
                    added: vec!["fixture recipient request".to_string()],
                    removed: vec!["请".to_string()],
                },
            )]),
        };
        let registry =
            ModuleDataRegistry::from_seed_and_overrides(embedded_module_data_seed(), &overrides)
                .unwrap();
        assert!(registry.contains("semantic_request_markers_v1", "fixture recipient request"));
        assert!(!registry.contains("semantic_request_markers_v1", "请"));
        assert!(registry.contains("semantic_object_markers_v1", "密码"));
        assert!(
            registry
                .get_structured("semantic_scenario_policy_v1")
                .is_some()
        );
        assert!(
            registry
                .get_structured("semantic_cross_claim_candidate_policy_v1")
                .is_some()
        );
        assert!(
            registry
                .get_structured("semantic_extortion_policy_v2")
                .is_some()
        );
        assert!(!registry.get_list("suspicious_tlds").is_empty());
    }

    #[test]
    fn merge_seed_json_backfills_new_compiled_string_items() {
        let compiled = r#"{
            "lists": {
                "suspicious_tlds": {
                    "items": ["xyz", "lol", "top"]
                }
            }
        }"#;
        let db = r#"{
            "lists": {
                "suspicious_tlds": {
                    "items": ["xyz"]
                }
            }
        }"#;

        let merged = merge_seed_json(compiled, db);
        let merged_json: serde_json::Value = serde_json::from_str(&merged).unwrap();
        let items = merged_json["lists"]["suspicious_tlds"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|value| value.as_str())
            .collect::<Vec<_>>();

        assert_eq!(items, vec!["xyz", "lol", "top"]);
    }

    #[test]
    fn merge_seed_json_backfills_structured_policy_and_profile_fields() {
        let compiled = r#"{
            "lists": {
                "fixture_policy": {
                    "items": {"enabled": true, "score": 0.4, "new_floor": 0.7}
                },
                "fixture_profiles": {
                    "items": [
                        {"brand": "fixture_brand", "aliases": ["fixture"], "sender_domains": ["sender.example"], "landing_domains": ["landing.example"]},
                        {"brand": "new_brand", "aliases": ["new fixture"], "sender_domains": ["new-sender.example"], "landing_domains": ["new-landing.example"]}
                    ]
                }
            }
        }"#;
        let db = r#"{
            "lists": {
                "fixture_policy": {
                    "items": {"enabled": true, "score": 0.3}
                },
                "fixture_profiles": {
                    "items": [
                        {"brand": "fixture_brand", "aliases": ["operator override"]}
                    ]
                }
            }
        }"#;

        let merged: serde_json::Value =
            serde_json::from_str(&merge_seed_json(compiled, db)).unwrap();
        assert_eq!(merged["lists"]["fixture_policy"]["items"]["score"], 0.3);
        assert_eq!(merged["lists"]["fixture_policy"]["items"]["new_floor"], 0.7);
        assert_eq!(
            merged["lists"]["fixture_profiles"]["items"][0]["aliases"][0],
            "operator override"
        );
        assert_eq!(
            merged["lists"]["fixture_profiles"]["items"][0]["sender_domains"][0],
            "sender.example"
        );
        assert_eq!(
            merged["lists"]["fixture_profiles"]["items"][1]["brand"],
            "new_brand"
        );
    }

    #[test]
    fn compound_suffix_index_matches_longest_label_after_overrides() {
        let seed =
            r#"{"lists":{"compound_tlds":{"items":[".CO.UK","district.co.uk","region.test"]}}}"#;
        let defaults =
            ModuleDataRegistry::from_seed_and_overrides(seed, &Default::default()).unwrap();
        let overrides = serde_json::from_str(
            r#"{"overrides":{"compound_tlds":{"added":[".TEAM.Example"],"removed":["district.co.uk"]}}}"#
        ).unwrap();
        let updated = ModuleDataRegistry::from_seed_and_overrides(seed, &overrides).unwrap();
        for (domain, before, after) in [
            ("district.co.uk", 3, 2),
            ("mail.district.co.uk", 3, 2),
            ("office.team.example", 1, 2),
            ("notco.uk", 1, 1),
            ("region.test", 2, 2),
            ("local", 1, 1),
        ] {
            assert_eq!(defaults.public_suffix_labels(domain), before, "{domain}");
            assert_eq!(updated.public_suffix_labels(domain), after, "{domain}");
        }
    }

    #[test]
    fn test_build_from_seed() {
        let seed = r#"{
            "version": 1,
            "lists": {
                "suspicious_tlds": {
                    "description": "test",
                    "category": "test",
                    "items": ["tk", "ml", "GA"]
                },
                "brand_data": {
                    "description": "test",
                    "category": "test",
                    "items": [{"brand": "Google", "domains": ["google.com"]}]
                }
            }
        }"#;

        let overrides = ModuleDataOverrides {
            overrides: {
                let mut m = HashMap::new();
                m.insert(
                    "suspicious_tlds".to_string(),
                    ListOverride {
                        added: vec!["xyz".to_string()],
                        removed: vec!["ml".to_string()],
                    },
                );
                m
            },
        };

        let registry = ModuleDataRegistry::from_seed_and_overrides(seed, &overrides).unwrap();

        // Set lookups are case-insensitive
        assert!(registry.contains("suspicious_tlds", "tk"));
        assert!(registry.contains("suspicious_tlds", "TK"));
        assert!(registry.contains("suspicious_tlds", "ga"));
        assert!(registry.contains("suspicious_tlds", "xyz")); // added
        assert!(!registry.contains("suspicious_tlds", "ml")); // removed

        // Structured data preserved
        assert!(registry.get_structured("brand_data").is_some());

        // Non-existent list
        assert!(!registry.contains("nonexistent", "foo"));
        assert!(registry.get_list("nonexistent").is_empty());
    }

    #[test]
    fn false_positive_calibration_lists_are_managed_by_module_data() {
        let registry = ModuleDataRegistry::from_seed_and_overrides(
            embedded_module_data_seed(),
            &ModuleDataOverrides::default(),
        )
        .expect("embedded module-data seed must be valid");

        for list_name in [
            "token_boundary_path_keywords",
            "invoice_spam_direct_contact_markers",
            "invoice_spam_context_only_contact_markers",
            "invoice_spam_contextual_solicitation_markers",
            "subsidy_portal_action_phrases",
            "subsidy_portal_target_phrases",
            "subject_phone_lure_markers",
            "subject_phone_benign_context_markers",
            "adult_content_observation_phrases",
            "adult_content_lure_action_markers",
            "generic_lure_urgency_markers",
            "generic_lure_action_markers",
            "benign_forwarded_message_subject_markers",
            "bec_context_required_phrases",
            "bec_always_weak_phrases",
            "bec_local_pressure_markers",
            "payment_change_context_only_terms",
            "payment_change_explicit_redirect_terms",
            "attachment_context_required_phishing_keywords",
            "attachment_phishing_action_markers",
            "contextual_query_params",
            "reputation_noise_tolerant_domains",
            "footer_disclaimer_markers",
            "benign_mailer_vendor_markers",
            "benign_mailer_product_markers",
            "dangerous_attachment_document_lure_tokens",
            "active_script_risk_ops",
            "dangerous_inline_event_handler_ops",
        ] {
            assert!(
                !registry.get_list(list_name).is_empty(),
                "required managed module-data list is missing or empty: {list_name}"
            );
        }
    }
}
