use std::collections::BTreeMap;

/// Provides source code for T7 shared library modules referenced via `lib::<module_name>`.
pub trait ModuleProvider {
    /// Loads the source text of shared module `name`.
    ///
    /// Returns `Ok(None)` if no module with that name exists, or `Err(reason)` if
    /// loading failed due to an I/O or policy error.
    fn load_module(&self, name: &str) -> Result<Option<String>, String>;
}

/// Default [`ModuleProvider`] that provides no shared `lib::` modules.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopModuleProvider;

impl ModuleProvider for NoopModuleProvider {
    fn load_module(&self, _name: &str) -> Result<Option<String>, String> {
        Ok(None)
    }
}

/// In-memory [`ModuleProvider`] backed by a deterministic `BTreeMap`.
#[derive(Debug, Default, Clone)]
pub struct MemoryModuleProvider {
    modules: BTreeMap<String, String>,
}

impl MemoryModuleProvider {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, name: impl Into<String>, source: impl Into<String>) {
        self.modules.insert(name.into(), source.into());
    }

    pub fn with_module(mut self, name: impl Into<String>, source: impl Into<String>) -> Self {
        self.insert(name, source);
        self
    }
}

impl ModuleProvider for MemoryModuleProvider {
    fn load_module(&self, name: &str) -> Result<Option<String>, String> {
        Ok(self.modules.get(name).cloned())
    }
}
