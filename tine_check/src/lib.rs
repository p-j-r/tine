//! `tine_check` — Tine T1 subset linter, T2 full type/trait/exhaustiveness checker,
//! local borrow checker, async lowering, T7 shared module resolver, and purity analyzer.

pub mod generated_caps;

pub mod borrow;
pub mod diag;
pub mod exhaust;
pub mod format;
pub mod hir;
pub mod infer;
pub mod lint;
pub mod modules;
pub mod mono;
pub mod resolve;
pub mod types;

use serde::{Deserialize, Serialize};
use tine_syntax::{SourceMap, ast::Program};

pub use diag::{Diagnostic, render_diagnostic, render_diagnostics, sort_diagnostics};
pub use hir::{
    CapTyKind, CheckedBlock, CheckedClosure, CheckedConst, CheckedEnum, CheckedExpr,
    CheckedExprKind, CheckedField, CheckedFn, CheckedFormatArg, CheckedFormatTemplate,
    CheckedLetStmt, CheckedLit, CheckedLocal, CheckedMatchArm, CheckedParam, CheckedPat,
    CheckedPatKind, CheckedProgram, CheckedStmt, CheckedStruct, CheckedStructKind, CheckedTrait,
    CheckedTraitMethodSig, CheckedTy, CheckedVariant, CheckedVtable, ClosureId, ClosureKind,
    ConstId, DeriveKind, EnumId, FnId, FormatMacroKind, FormatMode, FormatSegment, FormatSpec,
    IndexKind, IterKind, MethodReceiverKind, MethodTarget, PanicKind, StructId, TraitId, TryKind,
    UnsizeKind, VarId, VtableId,
};
pub use lint::{lint_program, lint_program_with_profile};
pub use modules::{MemoryModuleProvider, ModuleProvider, NoopModuleProvider};
pub use tine_proto::CapProfile;

/// Configuration options for [`check_source`] and [`check_program`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckOptions {
    /// Require `pub async fn run(cx: Cx) -> Result<()>` at crate root (default: `true`).
    pub require_entrypoint: bool,
    /// Capability profile governing allowed `cx` fields and VC write methods (default: `CapProfile::WOT`).
    #[serde(default)]
    pub profile: CapProfile,
}

impl CheckOptions {
    /// Creates options requiring an entrypoint under the given capability `profile`.
    pub const fn with_profile(profile: CapProfile) -> Self {
        Self {
            require_entrypoint: true,
            profile,
        }
    }

    /// Creates options for the local-repo profile (`cx.repo` enabled, `cx.vc` disabled).
    pub const fn local() -> Self {
        Self::with_profile(CapProfile::LOCAL)
    }

    /// Creates options with all capabilities enabled (both `cx.vc` and `cx.repo`).
    pub const fn all() -> Self {
        Self::with_profile(CapProfile::ALL)
    }
}

impl Default for CheckOptions {
    fn default() -> Self {
        Self {
            require_entrypoint: true,
            profile: CapProfile::default(),
        }
    }
}

/// Result of checking a Tine program.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckOutput {
    pub program: CheckedProgram,
    pub diagnostics: Vec<Diagnostic>,
    pub source_map: SourceMap,
}

impl CheckOutput {
    /// Returns `true` if any syntax, subset lint, type, exhaustiveness, or borrow errors occurred.
    #[inline]
    pub fn has_errors(&self) -> bool {
        !self.diagnostics.is_empty()
    }

    /// Deterministically renders all diagnostics in `rustc`-style compact format.
    pub fn render(&self, file_name: &str) -> String {
        render_diagnostics(&self.diagnostics, file_name, &self.source_map)
    }
}

/// Parses and checks a Tine source string using [`NoopModuleProvider`].
pub fn check_source(src: &str, options: CheckOptions) -> CheckOutput {
    check_source_with_provider(src, &NoopModuleProvider, options)
}

/// Parses and checks a Tine source string using a custom [`ModuleProvider`] for `lib::*`.
pub fn check_source_with_provider(
    src: &str,
    provider: &dyn ModuleProvider,
    options: CheckOptions,
) -> CheckOutput {
    let parsed = tine_syntax::parse(src);
    let mut diagnostics = Vec::new();
    for err in &parsed.errors {
        diagnostics.push(Diagnostic::new("T0000", err.message.clone(), err.span));
    }

    if !parsed.errors.is_empty() {
        lint::lint_program_with_profile(&parsed.program, options.profile, &mut diagnostics);
        sort_diagnostics(&mut diagnostics);
        return CheckOutput {
            program: empty_checked_program(),
            diagnostics,
            source_map: parsed.source_map,
        };
    }

    let mut out = check_program_with_provider(&parsed.program, parsed.source_map, provider, options);
    sort_diagnostics(&mut out.diagnostics);
    out
}

/// Checks an already-parsed AST [`Program`] using [`NoopModuleProvider`].
pub fn check_program(
    program: &Program,
    source_map: SourceMap,
    options: CheckOptions,
) -> CheckOutput {
    check_program_with_provider(program, source_map, &NoopModuleProvider, options)
}

/// Checks an already-parsed AST [`Program`] with a [`ModuleProvider`] for `lib::*` modules.
pub fn check_program_with_provider(
    program: &Program,
    source_map: SourceMap,
    provider: &dyn ModuleProvider,
    options: CheckOptions,
) -> CheckOutput {
    let mut diagnostics = Vec::new();
    let resolved =
        resolve::load_and_resolve_with_profile(program, provider, options.profile, &mut diagnostics);
    let inferred = infer::infer_program_with_profile(resolved, options.profile, &mut diagnostics);
    let checked = mono::monomorphize_and_verify(inferred, options.require_entrypoint, &mut diagnostics);
    diag::suppress_t0101_on_t0005_spans(&mut diagnostics);
    sort_diagnostics(&mut diagnostics);
    CheckOutput {
        program: checked,
        diagnostics,
        source_map,
    }
}

fn empty_checked_program() -> CheckedProgram {
    CheckedProgram {
        structs: Vec::new(),
        enums: Vec::new(),
        traits: Vec::new(),
        vtables: Vec::new(),
        functions: Vec::new(),
        closures: Vec::new(),
        consts: Vec::new(),
        entry_fn: None,
    }
}
