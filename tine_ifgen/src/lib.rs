#![forbid(unsafe_code)]

//! Interface generator for Tine (`tine_std/src/cx.rs` -> check tables, Erlang dispatch, and tool docs).

pub mod parser;
pub mod render_doc;
pub mod render_erlang;
pub mod render_rust;
pub mod render_wire;

pub use render_wire::{
    WIRE_METHODS_BEGIN_MARKER, WIRE_METHODS_END_MARKER, WIRE_PROTOCOL_REL_PATH,
};

use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// Relative path from workspace root to the single source of truth `cx.rs`.
pub const CX_SOURCE_REL_PATH: &str = "tine_std/src/cx.rs";
/// Relative path from workspace root to generated `tine_check` capability specs.
pub const GENERATED_CAPS_REL_PATH: &str = "tine_check/src/generated_caps.rs";
/// Relative path from workspace root to generated Erlang dispatch module.
pub const GENERATED_ERLANG_REL_PATH: &str = "docs/generated/eh_tine_dispatch.erl";
/// Relative path from workspace root to generated `rust(code)` tool API reference.
pub const GENERATED_TOOL_DOC_REL_PATH: &str = "docs/generated/rust_tool_doc.md";

/// Errors returned by parsing, rendering, or verifying generated artifacts.
#[derive(Debug)]
pub enum IfgenError {
    Io { path: PathBuf, source: std::io::Error },
    Parse { path: PathBuf, message: String },
    Schema(String),
}

impl fmt::Display for IfgenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IfgenError::Io { path, source } => {
                write!(f, "I/O error at {}: {source}", path.display())
            }
            IfgenError::Parse { path, message } => {
                write!(f, "failed to parse {}: {message}", path.display())
            }
            IfgenError::Schema(msg) => write!(f, "interface schema error: {msg}"),
        }
    }
}

impl std::error::Error for IfgenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            IfgenError::Io { source, .. } => Some(source),
            IfgenError::Parse { .. } | IfgenError::Schema(_) => None,
        }
    }
}

/// Capability execution routing target per Appendix A.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapRouting {
    /// Answered locally in Rust inside `tine_host`.
    Local,
    /// Forwarded over the wire protocol as a `host_call` to the Erlang brain.
    Brain,
}

impl CapRouting {
    /// Lowercase routing keyword (`"local"` or `"brain"`).
    pub fn as_str(self) -> &'static str {
        match self {
            CapRouting::Local => "local",
            CapRouting::Brain => "brain",
        }
    }
}

/// Method receiver form on capability and companion structs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiverKind {
    /// Associated function with no `self` parameter.
    None,
    /// Shared borrow receiver (`&self`).
    Ref,
    /// Exclusive borrow receiver (`&mut self`).
    RefMut,
    /// By-value receiver (`self` or `mut self`).
    Value,
}

/// Extracted parameter specification `(name, ty)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParamSpec {
    pub name: String,
    pub ty: String,
}

/// Extracted public field specification for `Cx` or a companion struct/variant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldSpec {
    pub name: String,
    pub ty: String,
    pub routing: Option<CapRouting>,
    pub doc: String,
}

/// Extracted enum variant specification (for example `Grant::Dir` / `Grant::File`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnumVariantSpec {
    pub name: String,
    pub doc: String,
    pub fields: Vec<FieldSpec>,
}

/// Extracted public method specification on a capability or companion type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MethodSpec {
    pub name: String,
    pub doc: String,
    pub is_async: bool,
    pub receiver: ReceiverKind,
    pub generics: Vec<String>,
    pub params: Vec<ParamSpec>,
    pub ret_ty: String,
    pub host_method: Option<String>,
}

/// Extracted public struct or enum specification from `cx.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapTypeSpec {
    pub name: String,
    pub doc: String,
    pub is_capability: bool,
    pub is_enum: bool,
    pub routing: Option<CapRouting>,
    pub fields: Vec<FieldSpec>,
    pub variants: Vec<EnumVariantSpec>,
    pub methods: Vec<MethodSpec>,
}

/// Extracted public free function specification (such as `join_all` and `join_any`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreeFnSpec {
    pub name: String,
    pub doc: String,
    pub is_async: bool,
    pub generics: Vec<String>,
    pub params: Vec<ParamSpec>,
    pub ret_ty: String,
    pub host_capability: Option<String>,
    pub host_method: Option<String>,
    pub routing: Option<CapRouting>,
}

/// Host dispatch capability entry linking a `Cx` capability name to its routed methods.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchSpec {
    pub capability: String,
    pub ty: String,
    pub routing: CapRouting,
    pub methods: Vec<String>,
}

/// Complete interface model parsed from `tine_std/src/cx.rs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CxInterface {
    pub cx_doc: String,
    pub cx_fields: Vec<FieldSpec>,
    pub cap_types: Vec<CapTypeSpec>,
    pub free_fns: Vec<FreeFnSpec>,
}

impl CxInterface {
    /// Look up a root `Cx` field by name.
    pub fn find_cx_field(&self, name: &str) -> Option<&FieldSpec> {
        self.cx_fields.iter().find(|field| field.name == name)
    }

    /// Look up a capability or companion type specification by name.
    pub fn find_cap_type(&self, name: &str) -> Option<&CapTypeSpec> {
        self.cap_types.iter().find(|ty| ty.name == name)
    }

    /// Look up a public method on `type_name` by method name.
    pub fn find_method(&self, type_name: &str, method_name: &str) -> Option<&MethodSpec> {
        self.find_cap_type(type_name)?
            .methods
            .iter()
            .find(|method| method.name == method_name)
    }

    /// Look up a public free function by name.
    pub fn find_free_fn(&self, name: &str) -> Option<&FreeFnSpec> {
        self.free_fns.iter().find(|func| func.name == name)
    }

    /// Build the ordered host dispatch specification for every `Cx` capability.
    pub fn dispatch_specs(&self) -> Result<Vec<DispatchSpec>, IfgenError> {
        let mut out = Vec::with_capacity(self.cx_fields.len());
        for field in &self.cx_fields {
            let routing = field.routing.ok_or_else(|| {
                IfgenError::Schema(format!("Cx field `{}` is missing routing", field.name))
            })?;
            let cap_ty = self.find_cap_type(&field.ty).ok_or_else(|| {
                IfgenError::Schema(format!(
                    "Cx field `{}` references unknown type `{}`",
                    field.name, field.ty
                ))
            })?;

            let mut methods = Vec::new();
            let mut visited_types: Vec<String> = vec![cap_ty.name.clone()];
            let mut cursor = 0;
            while cursor < visited_types.len() {
                let cur_name = visited_types[cursor].clone();
                cursor += 1;
                let Some(cur_ty) = self.find_cap_type(&cur_name) else {
                    continue;
                };
                for method in &cur_ty.methods {
                    if let Some(host_method) = &method.host_method
                        && !methods.contains(host_method)
                    {
                        methods.push(host_method.clone());
                    }
                    let inner = method
                        .ret_ty
                        .strip_prefix("Result<")
                        .and_then(|s| s.strip_suffix('>'))
                        .or_else(|| {
                            method
                                .ret_ty
                                .strip_prefix("Option<")
                                .and_then(|s| s.strip_suffix('>'))
                        })
                        .unwrap_or(method.ret_ty.as_str())
                        .trim();
                    if let Some(target_ty) = self.find_cap_type(inner)
                        && target_ty.is_capability
                        && !visited_types.contains(&target_ty.name)
                    {
                        visited_types.push(target_ty.name.clone());
                    }
                }
            }
            for free_fn in &self.free_fns {
                if free_fn.host_capability.as_deref() == Some(field.name.as_str())
                    && let Some(host_method) = &free_fn.host_method
                    && !methods.contains(host_method)
                {
                    methods.push(host_method.clone());
                }
            }

            out.push(DispatchSpec {
                capability: field.name.clone(),
                ty: field.ty.clone(),
                routing,
                methods,
            });
        }
        Ok(out)
    }
}

/// Parse a `cx.rs` source file using `syn::parse_file` into a [`CxInterface`].
pub fn parse_cx_file(path: &Path) -> Result<CxInterface, IfgenError> {
    parser::parse_cx_file(path)
}

/// Render all four deterministic artifacts from a parsed [`CxInterface`].
pub fn render_all(iface: &CxInterface) -> Result<RenderedArtifacts, IfgenError> {
    Ok(RenderedArtifacts {
        rust_caps: render_rust::render_rust_caps(iface),
        erlang_dispatch: render_erlang::render_erlang_dispatch(iface)?,
        rust_tool_doc: render_doc::render_rust_tool_doc(iface),
        wire_methods_block: render_wire::render_wire_methods_block(iface)?,
    })
}

/// Rendered text payloads for the generated workspace artifacts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedArtifacts {
    pub rust_caps: String,
    pub erlang_dispatch: String,
    pub rust_tool_doc: String,
    pub wire_methods_block: String,
}

/// Return the expected output paths under `workspace_root`.
pub fn artifact_paths(workspace_root: &Path) -> [PathBuf; 4] {
    [
        workspace_root.join(GENERATED_CAPS_REL_PATH),
        workspace_root.join(GENERATED_ERLANG_REL_PATH),
        workspace_root.join(GENERATED_TOOL_DOC_REL_PATH),
        workspace_root.join(WIRE_PROTOCOL_REL_PATH),
    ]
}

/// Update ONLY `<workspace_root>/docs/wire-protocol.md` delimited wire-method block
/// without touching `tine_check/src/generated_caps.rs` or other generated files.
pub fn generate_wire_doc(workspace_root: &Path) -> Result<PathBuf, IfgenError> {
    let cx_path = workspace_root.join(CX_SOURCE_REL_PATH);
    let iface = parse_cx_file(&cx_path)?;
    let block = render_wire::render_wire_methods_block(&iface)?;
    let wire_path = workspace_root.join(WIRE_PROTOCOL_REL_PATH);
    let existing_wire = match fs::read_to_string(&wire_path) {
        Ok(text) => Some(text),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(IfgenError::Io {
                path: wire_path,
                source,
            });
        }
    };
    let updated = render_wire::splice_wire_methods_doc(existing_wire.as_deref(), &block)?;
    if let Some(parent) = wire_path.parent() {
        fs::create_dir_all(parent).map_err(|source| IfgenError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    fs::write(&wire_path, updated).map_err(|source| IfgenError::Io {
        path: wire_path.clone(),
        source,
    })?;
    Ok(wire_path)
}

/// Parse `<workspace_root>/tine_std/src/cx.rs` and write all generated artifacts to disk
/// (splicing the delimited wire-method block inside `docs/wire-protocol.md` without
/// modifying surrounding documentation).
pub fn generate_all(workspace_root: &Path) -> Result<Vec<PathBuf>, IfgenError> {
    let cx_path = workspace_root.join(CX_SOURCE_REL_PATH);
    let iface = parse_cx_file(&cx_path)?;
    let rendered = render_all(&iface)?;
    let standalone_paths = [
        workspace_root.join(GENERATED_CAPS_REL_PATH),
        workspace_root.join(GENERATED_ERLANG_REL_PATH),
        workspace_root.join(GENERATED_TOOL_DOC_REL_PATH),
    ];
    let standalone_contents = [
        rendered.rust_caps,
        rendered.erlang_dispatch,
        rendered.rust_tool_doc,
    ];

    for (path, content) in standalone_paths.iter().zip(standalone_contents.iter()) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| IfgenError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        fs::write(path, content).map_err(|source| IfgenError::Io {
            path: path.clone(),
            source,
        })?;
    }

    let wire_path = workspace_root.join(WIRE_PROTOCOL_REL_PATH);
    let existing_wire = match fs::read_to_string(&wire_path) {
        Ok(text) => Some(text),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(source) => {
            return Err(IfgenError::Io {
                path: wire_path,
                source,
            });
        }
    };
    let updated_wire = render_wire::splice_wire_methods_doc(
        existing_wire.as_deref(),
        &rendered.wire_methods_block,
    )?;
    if let Some(parent) = wire_path.parent() {
        fs::create_dir_all(parent).map_err(|source| IfgenError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    fs::write(&wire_path, updated_wire).map_err(|source| IfgenError::Io {
        path: wire_path.clone(),
        source,
    })?;

    Ok(artifact_paths(workspace_root).to_vec())
}

/// Check whether all generated artifacts under `workspace_root` match `cx.rs` and
/// `tine_std::reply_schema`.
///
/// Returns a `Vec<PathBuf>` containing every missing or stale output file.
pub fn check_up_to_date(workspace_root: &Path) -> Result<Vec<PathBuf>, IfgenError> {
    let cx_path = workspace_root.join(CX_SOURCE_REL_PATH);
    let iface = parse_cx_file(&cx_path)?;
    let rendered = render_all(&iface)?;
    let standalone_paths = [
        workspace_root.join(GENERATED_CAPS_REL_PATH),
        workspace_root.join(GENERATED_ERLANG_REL_PATH),
        workspace_root.join(GENERATED_TOOL_DOC_REL_PATH),
    ];
    let expected_contents = [
        rendered.rust_caps,
        rendered.erlang_dispatch,
        rendered.rust_tool_doc,
    ];

    let mut out_of_date = Vec::new();
    for (path, expected) in standalone_paths.iter().zip(expected_contents.iter()) {
        match fs::read_to_string(path) {
            Ok(actual) if actual == *expected => {}
            Ok(_) => out_of_date.push(path.clone()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                out_of_date.push(path.clone());
            }
            Err(source) => {
                return Err(IfgenError::Io {
                    path: path.clone(),
                    source,
                });
            }
        }
    }

    let wire_path = workspace_root.join(WIRE_PROTOCOL_REL_PATH);
    match fs::read_to_string(&wire_path) {
        Ok(actual) => {
            if !render_wire::is_wire_methods_doc_up_to_date(
                &actual,
                &rendered.wire_methods_block,
            )? {
                out_of_date.push(wire_path);
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            out_of_date.push(wire_path);
        }
        Err(source) => {
            return Err(IfgenError::Io {
                path: wire_path,
                source,
            });
        }
    }

    Ok(out_of_date)
}
