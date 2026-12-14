//! T7 shared library module registry (`lib::<name>`) implementing [`tine_check::ModuleProvider`].

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use tine_check::ModuleProvider;

/// Computes the canonical `"blake3:<hex>"` digest of module source code.
pub fn compute_module_hash(source: &str) -> String {
    format!("blake3:{}", blake3::hash(source.as_bytes()).to_hex())
}

/// Versioned, content-hashed T7 shared library module entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleEntry {
    pub name: String,
    pub version: String,
    pub blake3_hash: String,
    pub source: String,
}

impl ModuleEntry {
    /// Creates a new [`ModuleEntry`], computing its `blake3_hash` from `source`.
    pub fn new(
        name: impl Into<String>,
        version: impl Into<String>,
        source: impl Into<String>,
    ) -> Self {
        let source = source.into();
        let blake3_hash = compute_module_hash(&source);
        Self {
            name: name.into(),
            version: version.into(),
            blake3_hash,
            source,
        }
    }

    /// Returns `true` if `self.blake3_hash` matches the digest of `self.source`.
    pub fn verify_hash(&self) -> bool {
        self.blake3_hash == compute_module_hash(&self.source)
    }
}

/// Callback invoked when a `lib::<name>` module is not yet present in [`ModuleRegistry`].
pub type ModuleFetchCallback =
    Arc<dyn Fn(&str) -> Result<Option<ModuleEntry>, String> + Send + Sync>;

/// Borrowed synchronous fetcher function signature for [`ModuleRegistry::resolve_with_fetcher`].
pub type ModuleFetchFn<'a> = &'a dyn Fn(&str) -> Result<Option<ModuleEntry>, String>;

type ScopedFetchBox<'a> = Box<dyn FnMut(&str) -> Result<Option<ModuleEntry>, String> + 'a>;

#[derive(Default)]
struct ModuleRegistryInner {
    modules: BTreeMap<String, ModuleEntry>,
    fetcher: Option<ModuleFetchCallback>,
}

/// Thread-safe, versioned registry for T7 shared library modules (`lib::<name>`).
#[derive(Clone, Default)]
pub struct ModuleRegistry {
    inner: Arc<RwLock<ModuleRegistryInner>>,
}

impl std::fmt::Debug for ModuleRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("ModuleRegistry")
            .field("modules", &guard.modules.keys().collect::<Vec<_>>())
            .field("has_fetcher", &guard.fetcher.is_some())
            .finish()
    }
}

impl ModuleRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attaches a full `module_get` callback returning a versioned [`ModuleEntry`].
    pub fn with_fetcher<F>(self, fetcher: F) -> Self
    where
        F: Fn(&str) -> Result<Option<ModuleEntry>, String> + Send + Sync + 'static,
    {
        self.set_fetcher(fetcher);
        self
    }

    /// Attaches a simplified `module_get` callback returning raw source text (version `"1"`).
    pub fn with_source_fetcher<F>(self, fetcher: F) -> Self
    where
        F: Fn(&str) -> Result<Option<String>, String> + Send + Sync + 'static,
    {
        self.set_fetcher(move |name| match fetcher(name)? {
            Some(src) => Ok(Some(ModuleEntry::new(name, "1", src))),
            None => Ok(None),
        });
        self
    }

    pub fn set_fetcher<F>(&self, fetcher: F)
    where
        F: Fn(&str) -> Result<Option<ModuleEntry>, String> + Send + Sync + 'static,
    {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.fetcher = Some(Arc::new(fetcher));
    }

    pub fn clear_fetcher(&self) {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.fetcher = None;
    }

    /// Registers or updates a versioned module in the local registry.
    pub fn register(
        &self,
        name: impl Into<String>,
        version: impl Into<String>,
        source: impl Into<String>,
    ) -> ModuleEntry {
        let entry = ModuleEntry::new(name, version, source);
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.modules.insert(entry.name.clone(), entry.clone());
        entry
    }

    /// Registers an existing [`ModuleEntry`] after verifying its `blake3_hash`.
    pub fn register_entry(&self, entry: ModuleEntry) -> Result<ModuleEntry, String> {
        if !entry.verify_hash() {
            return Err(format!(
                "module `{}` blake3_hash mismatch: expected `{}`, computed `{}`",
                entry.name,
                entry.blake3_hash,
                compute_module_hash(&entry.source)
            ));
        }
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.modules.insert(entry.name.clone(), entry.clone());
        Ok(entry)
    }

    /// Registers a module and optionally verifies `expected_hash`.
    pub fn register_checked(
        &self,
        name: impl Into<String>,
        version: impl Into<String>,
        source: impl Into<String>,
        expected_hash: Option<&str>,
    ) -> Result<ModuleEntry, String> {
        let entry = ModuleEntry::new(name, version, source);
        if let Some(exp) = expected_hash
            && entry.blake3_hash != exp
        {
            return Err(format!(
                "module `{}` blake3_hash mismatch: expected `{exp}`, got `{}`",
                entry.name, entry.blake3_hash
            ));
        }
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.modules.insert(entry.name.clone(), entry.clone());
        Ok(entry)
    }

    pub fn get(&self, name: &str) -> Option<ModuleEntry> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.modules.get(name).cloned()
    }

    pub fn contains(&self, name: &str) -> bool {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.modules.contains_key(name)
    }

    pub fn remove(&self, name: &str) -> Option<ModuleEntry> {
        let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
        guard.modules.remove(name)
    }

    pub fn list(&self) -> Vec<ModuleEntry> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard.modules.values().cloned().collect()
    }

    /// Returns a snapshot of `module_name -> source` for all registered modules.
    pub fn source_map(&self) -> BTreeMap<String, String> {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        guard
            .modules
            .iter()
            .map(|(k, v)| (k.clone(), v.source.clone()))
            .collect()
    }

    /// Computes a deterministic BLAKE3 fingerprint over sorted `(name, blake3_hash)` entries,
    /// invalidating cached bytecode whenever any `lib::*` module is registered or updated.
    pub fn fingerprint(&self) -> [u8; 32] {
        let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"tine-module-registry-v1\0");
        hasher.update(&(guard.modules.len() as u64).to_be_bytes());
        for (name, entry) in &guard.modules {
            hasher.update(&(name.len() as u64).to_be_bytes());
            hasher.update(name.as_bytes());
            hasher.update(&(entry.blake3_hash.len() as u64).to_be_bytes());
            hasher.update(entry.blake3_hash.as_bytes());
        }
        *hasher.finalize().as_bytes()
    }

    /// Resolves a module from the local registry or a provided fallback fetcher, caching hits.
    pub fn resolve_with_fetcher(
        &self,
        name: &str,
        fallback_fetcher: Option<ModuleFetchFn<'_>>,
    ) -> Result<Option<String>, String> {
        let registered_fetcher = {
            let guard = self.inner.read().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.modules.get(name) {
                return Ok(Some(entry.source.clone()));
            }
            guard.fetcher.clone()
        };

        let fetched = if let Some(cb) = fallback_fetcher {
            cb(name)?
        } else if let Some(ref cb) = registered_fetcher {
            cb(name)?
        } else {
            None
        };

        match fetched {
            Some(entry) => {
                if !entry.verify_hash() {
                    return Err(format!(
                        "fetched module `{name}` failed blake3_hash verification"
                    ));
                }
                let src = entry.source.clone();
                let mut guard = self.inner.write().unwrap_or_else(|e| e.into_inner());
                guard.modules.insert(entry.name.clone(), entry);
                Ok(Some(src))
            }
            None => Ok(None),
        }
    }
}

impl ModuleProvider for ModuleRegistry {
    fn load_module(&self, name: &str) -> Result<Option<String>, String> {
        self.resolve_with_fetcher(name, None)
    }
}

/// Interior-mutable request-scoped [`ModuleProvider`] for stream-backed `module_get`.
pub struct StreamModuleProvider<'a> {
    registry: &'a ModuleRegistry,
    fetcher: std::cell::RefCell<ScopedFetchBox<'a>>,
}

impl<'a> StreamModuleProvider<'a> {
    pub fn new<F>(registry: &'a ModuleRegistry, fetcher: F) -> Self
    where
        F: FnMut(&str) -> Result<Option<ModuleEntry>, String> + 'a,
    {
        Self {
            registry,
            fetcher: std::cell::RefCell::new(Box::new(fetcher)),
        }
    }
}

impl<'a> ModuleProvider for StreamModuleProvider<'a> {
    fn load_module(&self, name: &str) -> Result<Option<String>, String> {
        if let Some(entry) = self.registry.get(name) {
            return Ok(Some(entry.source));
        }
        let fetched = {
            let mut f = self.fetcher.borrow_mut();
            f(name)?
        };
        match fetched {
            Some(entry) => {
                if !entry.verify_hash() {
                    return Err(format!(
                        "module `{name}` failed blake3_hash verification"
                    ));
                }
                let src = entry.source.clone();
                self.registry.register_entry(entry)?;
                Ok(Some(src))
            }
            None => Ok(None),
        }
    }
}
