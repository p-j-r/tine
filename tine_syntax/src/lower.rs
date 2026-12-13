use ra_ap_syntax::{
    AstNode, AstToken, Edition, NodeOrToken, SourceFile, SyntaxKind, SyntaxNode, T, TextRange,
    ast::{
        self, ArrayExprKind, ElseBranch, FieldKind, HasArgList, HasAttrs, HasGenericArgs,
        HasGenericParams, HasLoopBody, HasModuleItem, HasName, HasTypeBounds, HasVisibility,
        IsString, LiteralKind, RangeItem, SelfParamKind, StructKind as RaStructKind,
        VisibilityKind,
    },
};

use crate::{
    ParseOutput,
    ast::*,
    error::SyntaxError,
    span::{SourceMap, Span},
};

#[derive(Clone, Copy)]
struct SpanRemap {
    orig_inner_start: u32,
    inner_len: u32,
    prefix_len: u32,
}

impl SpanRemap {
    fn map_offset(self, offset: u32) -> u32 {
        let rel = offset.saturating_sub(self.prefix_len).min(self.inner_len);
        self.orig_inner_start + rel
    }

    fn map_range(self, range: TextRange) -> Span {
        let start = self.map_offset(u32::from(range.start()));
        let end = self.map_offset(u32::from(range.end()));
        Span::new(start, end.max(start))
    }
}

pub(crate) struct LowerCtx<'a> {
    remap: Option<SpanRemap>,
    errors: &'a mut Vec<SyntaxError>,
}

impl<'a> LowerCtx<'a> {
    pub(crate) fn new(errors: &'a mut Vec<SyntaxError>) -> Self {
        Self {
            remap: None,
            errors,
        }
    }

    fn with_remap(&mut self, remap: SpanRemap) -> LowerCtx<'_> {
        LowerCtx {
            remap: Some(remap),
            errors: self.errors,
        }
    }

    fn span(&self, range: TextRange) -> Span {
        if let Some(remap) = self.remap {
            remap.map_range(range)
        } else {
            Span::new(u32::from(range.start()), u32::from(range.end()))
        }
    }

    fn span_offsets(&self, start: u32, end: u32) -> Span {
        if let Some(remap) = self.remap {
            let s = remap.map_offset(start);
            let e = remap.map_offset(end);
            Span::new(s, e.max(s))
        } else {
            Span::new(start, end.max(start))
        }
    }

    pub(crate) fn push_ra_errors(&mut self, ra_errors: Vec<ra_ap_syntax::SyntaxError>) {
        for err in ra_errors {
            let message = humanize_ra_error_message(&err.to_string());
            self.errors.push(SyntaxError {
                message,
                span: self.span(err.range()),
            });
        }
    }

    pub(crate) fn lower_source_file(&mut self, file: &SourceFile) -> Program {
        let attrs = self.lower_attrs(file);
        let items = file.items().map(|it| self.lower_item(it)).collect();
        Program { attrs, items }
    }

    fn lower_attrs<N: HasAttrs>(&self, node: &N) -> Vec<Attr> {
        node.attrs().map(|a| self.lower_attr(&a)).collect()
    }

    fn lower_attr(&self, attr: &ast::Attr) -> Attr {
        let is_inner = attr.kind().is_inner();
        let raw_text = attr.syntax().text().to_string();
        let span = self.span(attr.syntax().text_range());

        let (name, tokens_text) = match attr.meta() {
            Some(ast::Meta::PathMeta(m)) => (
                m.path()
                    .map(|p| p.syntax().text().to_string())
                    .unwrap_or_default(),
                String::new(),
            ),
            Some(ast::Meta::TokenTreeMeta(m)) => (
                m.path()
                    .map(|p| p.syntax().text().to_string())
                    .unwrap_or_default(),
                m.token_tree()
                    .map(|tt| tt.syntax().text().to_string())
                    .unwrap_or_default(),
            ),
            Some(ast::Meta::KeyValueMeta(m)) => (
                m.path()
                    .map(|p| p.syntax().text().to_string())
                    .unwrap_or_default(),
                m.expr()
                    .map(|e| format!("= {}", e.syntax().text()))
                    .unwrap_or_else(|| "=".to_owned()),
            ),
            Some(ast::Meta::CfgMeta(m)) => {
                let text = m.syntax().text().to_string();
                let rest = text.strip_prefix("cfg").unwrap_or("").trim().to_owned();
                ("cfg".to_owned(), rest)
            }
            Some(ast::Meta::CfgAttrMeta(m)) => {
                let text = m.syntax().text().to_string();
                let rest = text
                    .strip_prefix("cfg_attr")
                    .unwrap_or("")
                    .trim()
                    .to_owned();
                ("cfg_attr".to_owned(), rest)
            }
            Some(ast::Meta::UnsafeMeta(m)) => {
                let inner = m
                    .meta()
                    .map(|inner| format!("({})", inner.syntax().text()))
                    .unwrap_or_default();
                ("unsafe".to_owned(), inner)
            }
            None => {
                let stripped = raw_text
                    .trim()
                    .strip_prefix("#!")
                    .or_else(|| raw_text.trim().strip_prefix('#'))
                    .unwrap_or(&raw_text)
                    .trim();
                let inner = stripped
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(stripped)
                    .trim()
                    .to_owned();
                (inner, String::new())
            }
        };

        Attr {
            is_inner,
            name,
            tokens_text,
            raw_text,
            span,
        }
    }

    fn lower_visibility<N: HasVisibility>(&self, node: &N) -> (bool, Visibility) {
        let Some(vis) = node.visibility() else {
            return (false, Visibility::Private);
        };
        let v = match vis.kind() {
            VisibilityKind::Pub => Visibility::Public,
            VisibilityKind::PubCrate => Visibility::PubCrate,
            VisibilityKind::PubSuper => Visibility::PubSuper,
            VisibilityKind::PubSelf => Visibility::PubSelf,
            VisibilityKind::In(path) => Visibility::PubIn(path.syntax().text().to_string()),
        };
        (true, v)
    }

    fn lower_abi(&self, abi: Option<ast::Abi>) -> Option<String> {
        let abi = abi?;
        if let Some(s) = abi.abi_string() {
            Some(
                s.value()
                    .map(|v| v.into_owned())
                    .unwrap_or_else(|_| s.text().to_owned()),
            )
        } else {
            Some(String::new())
        }
    }

    fn lower_item(&mut self, item: ast::Item) -> Item {
        match item {
            ast::Item::Fn(it) => Item::Fn(self.lower_fn(it)),
            ast::Item::Struct(it) => Item::Struct(self.lower_struct(it)),
            ast::Item::Enum(it) => Item::Enum(self.lower_enum(it)),
            ast::Item::Impl(it) => Item::Impl(self.lower_impl(it)),
            ast::Item::Trait(it) => Item::Trait(self.lower_trait(it)),
            ast::Item::Module(it) => Item::Mod(self.lower_mod(it)),
            ast::Item::Use(it) => Item::Use(self.lower_use(it)),
            ast::Item::Const(it) => Item::Const(self.lower_const(it)),
            ast::Item::Static(it) => Item::Static(self.lower_static(it)),
            ast::Item::TypeAlias(it) => Item::TypeAlias(self.lower_type_alias(it)),
            ast::Item::MacroCall(it) => Item::MacroCall(self.lower_macro_call(it)),
            ast::Item::ExternBlock(it) => Item::Extern(self.lower_extern_block(it)),
            ast::Item::ExternCrate(it) => Item::Extern(self.lower_extern_crate(it)),
            ast::Item::MacroRules(it) => Item::MacroRules(self.lower_macro_rules(it)),
            ast::Item::MacroDef(it) => Item::MacroRules(self.lower_macro_def(it)),
            ast::Item::Union(it) => Item::Union(self.lower_union(it)),
            ast::Item::AsmExpr(it) => Item::Unsupported {
                kind: "global_asm".to_owned(),
                text: it.syntax().text().to_string(),
                span: self.span(it.syntax().text_range()),
            },
        }
    }

    fn lower_assoc_item(&mut self, item: ast::AssocItem) -> Item {
        match item {
            ast::AssocItem::Fn(it) => Item::Fn(self.lower_fn(it)),
            ast::AssocItem::Const(it) => Item::Const(self.lower_const(it)),
            ast::AssocItem::TypeAlias(it) => Item::TypeAlias(self.lower_type_alias(it)),
            ast::AssocItem::MacroCall(it) => Item::MacroCall(self.lower_macro_call(it)),
        }
    }

    fn lower_extern_item(&mut self, item: ast::ExternItem) -> Item {
        match item {
            ast::ExternItem::Fn(it) => Item::Fn(self.lower_fn(it)),
            ast::ExternItem::Static(it) => Item::Static(self.lower_static(it)),
            ast::ExternItem::TypeAlias(it) => Item::TypeAlias(self.lower_type_alias(it)),
            ast::ExternItem::MacroCall(it) => Item::MacroCall(self.lower_macro_call(it)),
        }
    }

    fn lower_fn(&mut self, f: ast::Fn) -> FnDef {
        let span = self.span(f.syntax().text_range());
        let attrs = self.lower_attrs(&f);
        let (is_pub, visibility) = self.lower_visibility(&f);
        let is_async = f.async_token().is_some();
        let is_unsafe = f.unsafe_token().is_some();
        let is_safe = f.safe_token().is_some();
        let is_const = f.const_token().is_some();
        let is_default = f.default_token().is_some();
        let is_gen_fn = f.gen_token().is_some();
        let abi = self.lower_abi(f.abi());
        let (name, name_span) = self.lower_opt_name(f.name(), span);
        let generic_params = self.lower_generic_params(f.generic_param_list());
        let params = self.lower_fn_params(f.param_list());
        let ret_ty = f
            .ret_type()
            .map(|rt| self.lower_ty_opt(rt.ty(), rt.syntax().text_range()));
        let where_clause = self.lower_where_clause(f.where_clause());
        let body = f.body().map(|b| self.lower_block(b));

        FnDef {
            attrs,
            is_pub,
            visibility,
            is_async,
            is_unsafe,
            is_safe,
            is_const,
            is_default,
            is_gen_fn,
            abi,
            name,
            name_span,
            generic_params,
            params,
            ret_ty,
            where_clause,
            body,
            span,
        }
    }

    fn lower_fn_params(&mut self, list: Option<ast::ParamList>) -> Vec<FnParam> {
        let Some(list) = list else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(self_param) = list.self_param() {
            let p_span = self.span(self_param.syntax().text_range());
            let attrs = self.lower_attrs(&self_param);
            let is_ref = matches!(
                self_param.kind(),
                SelfParamKind::Ref | SelfParamKind::MutRef
            );
            let is_mut = self_param.mut_token().is_some();
            let lifetime = self_param.lifetime().map(|lt| lifetime_text(&lt));
            let explicit_ty = self_param.ty().map(|t| self.lower_ty(t));
            out.push(FnParam::Receiver(ReceiverParam {
                attrs,
                is_ref,
                is_mut,
                lifetime,
                explicit_ty,
                span: p_span,
            }));
        }
        for param in list.params() {
            let p_span = self.span(param.syntax().text_range());
            let attrs = self.lower_attrs(&param);
            let pat = self.lower_pat_opt(param.pat(), param.syntax().text_range());
            let is_variadic = param.dotdotdot_token().is_some();
            let ty = if is_variadic && param.ty().is_none() {
                Ty::Unsupported {
                    kind: "variadic".to_owned(),
                    text: "...".to_owned(),
                    span: p_span,
                }
            } else {
                self.lower_ty_opt(param.ty(), param.syntax().text_range())
            };
            out.push(FnParam::Typed(TypedParam {
                attrs,
                pat,
                ty,
                is_variadic,
                span: p_span,
            }));
        }
        out
    }

    fn lower_struct(&mut self, s: ast::Struct) -> StructDef {
        let span = self.span(s.syntax().text_range());
        let attrs = self.lower_attrs(&s);
        let (is_pub, visibility) = self.lower_visibility(&s);
        let (name, name_span) = self.lower_opt_name(s.name(), span);
        let generic_params = self.lower_generic_params(s.generic_param_list());
        let where_clause = self.lower_where_clause(s.where_clause());
        let kind = self.lower_struct_kind(s.kind());

        StructDef {
            attrs,
            is_pub,
            visibility,
            name,
            name_span,
            generic_params,
            where_clause,
            kind,
            span,
        }
    }

    fn lower_struct_kind(&mut self, kind: RaStructKind) -> StructKind {
        match kind {
            RaStructKind::Record(list) => {
                let fields = list.fields().map(|f| self.lower_record_field(f)).collect();
                StructKind::Named(fields)
            }
            RaStructKind::Tuple(list) => {
                let fields = list
                    .fields()
                    .map(|f| {
                        let f_span = self.span(f.syntax().text_range());
                        let attrs = self.lower_attrs(&f);
                        let (is_pub, visibility) = self.lower_visibility(&f);
                        let ty = self.lower_ty_opt(f.ty(), f.syntax().text_range());
                        TupleFieldDef {
                            attrs,
                            is_pub,
                            visibility,
                            ty,
                            span: f_span,
                        }
                    })
                    .collect();
                StructKind::Tuple(fields)
            }
            RaStructKind::Unit => StructKind::Unit,
        }
    }

    fn lower_record_field(&mut self, f: ast::RecordField) -> FieldDef {
        let span = self.span(f.syntax().text_range());
        let attrs = self.lower_attrs(&f);
        let (is_pub, visibility) = self.lower_visibility(&f);
        let (name, name_span) = self.lower_opt_name(f.name(), span);
        let ty = self.lower_ty_opt(f.ty(), f.syntax().text_range());
        FieldDef {
            attrs,
            is_pub,
            visibility,
            name,
            name_span,
            ty,
            span,
        }
    }

    fn lower_enum(&mut self, e: ast::Enum) -> EnumDef {
        let span = self.span(e.syntax().text_range());
        let attrs = self.lower_attrs(&e);
        let (is_pub, visibility) = self.lower_visibility(&e);
        let (name, name_span) = self.lower_opt_name(e.name(), span);
        let generic_params = self.lower_generic_params(e.generic_param_list());
        let where_clause = self.lower_where_clause(e.where_clause());
        let variants = e
            .variant_list()
            .into_iter()
            .flat_map(|vl| vl.variants())
            .map(|v| {
                let v_span = self.span(v.syntax().text_range());
                let v_attrs = self.lower_attrs(&v);
                let (v_name, v_name_span) = self.lower_opt_name(v.name(), v_span);
                let v_kind = self.lower_struct_kind(v.kind());
                let discriminant = v
                    .const_arg()
                    .map(|ca| self.lower_expr_opt(ca.expr(), ca.syntax().text_range()));
                VariantDef {
                    attrs: v_attrs,
                    name: v_name,
                    name_span: v_name_span,
                    kind: v_kind,
                    discriminant,
                    span: v_span,
                }
            })
            .collect();

        EnumDef {
            attrs,
            is_pub,
            visibility,
            name,
            name_span,
            generic_params,
            where_clause,
            variants,
            span,
        }
    }

    fn lower_union(&mut self, u: ast::Union) -> UnionDef {
        let span = self.span(u.syntax().text_range());
        let attrs = self.lower_attrs(&u);
        let (is_pub, visibility) = self.lower_visibility(&u);
        let (name, name_span) = self.lower_opt_name(u.name(), span);
        let generic_params = self.lower_generic_params(u.generic_param_list());
        let where_clause = self.lower_where_clause(u.where_clause());
        let fields = u
            .record_field_list()
            .into_iter()
            .flat_map(|rfl| rfl.fields())
            .map(|f| self.lower_record_field(f))
            .collect();
        UnionDef {
            attrs,
            is_pub,
            visibility,
            name,
            name_span,
            generic_params,
            where_clause,
            fields,
            span,
        }
    }

    fn lower_impl(&mut self, imp: ast::Impl) -> ImplBlock {
        let span = self.span(imp.syntax().text_range());
        let attrs = self.lower_attrs(&imp);
        let is_unsafe = imp.unsafe_token().is_some();
        let is_negative = imp.excl_token().is_some();
        let is_const = imp.const_token().is_some();
        let is_default = imp.default_token().is_some();
        let generic_params = self.lower_generic_params(imp.generic_param_list());
        let trait_path = imp.trait_().map(|t| match t {
            ast::Type::PathType(pt) => self.lower_path_opt(pt.path(), pt.syntax().text_range()),
            other => Path {
                leading_colon: false,
                qualified_self: None,
                segments: vec![PathSegment {
                    ident: other.syntax().text().to_string(),
                    args: None,
                    span: self.span(other.syntax().text_range()),
                }],
                span: self.span(other.syntax().text_range()),
            },
        });
        let self_ty = self.lower_ty_opt(imp.self_ty(), imp.syntax().text_range());
        let where_clause = self.lower_where_clause(imp.where_clause());
        let items = imp
            .assoc_item_list()
            .into_iter()
            .flat_map(|l| l.assoc_items())
            .map(|it| self.lower_assoc_item(it))
            .collect();

        ImplBlock {
            attrs,
            is_unsafe,
            is_negative,
            is_const,
            is_default,
            generic_params,
            trait_path,
            self_ty,
            where_clause,
            items,
            span,
        }
    }

    fn lower_trait(&mut self, tr: ast::Trait) -> TraitDef {
        let span = self.span(tr.syntax().text_range());
        let attrs = self.lower_attrs(&tr);
        let (is_pub, visibility) = self.lower_visibility(&tr);
        let is_unsafe = tr.unsafe_token().is_some();
        let is_auto = tr.auto_token().is_some();
        let (name, name_span) = self.lower_opt_name(tr.name(), span);
        let generic_params = self.lower_generic_params(tr.generic_param_list());
        let supertraits = self.lower_type_bound_list(tr.type_bound_list());
        let where_clause = self.lower_where_clause(tr.where_clause());
        let items = tr
            .assoc_item_list()
            .into_iter()
            .flat_map(|l| l.assoc_items())
            .map(|it| self.lower_assoc_item(it))
            .collect();

        TraitDef {
            attrs,
            is_pub,
            visibility,
            is_unsafe,
            is_auto,
            name,
            name_span,
            generic_params,
            supertraits,
            where_clause,
            items,
            span,
        }
    }

    fn lower_mod(&mut self, m: ast::Module) -> ModDef {
        let span = self.span(m.syntax().text_range());
        let attrs = self.lower_attrs(&m);
        let (is_pub, visibility) = self.lower_visibility(&m);
        let (name, name_span) = self.lower_opt_name(m.name(), span);
        let items = m
            .item_list()
            .map(|il| il.items().map(|it| self.lower_item(it)).collect());
        ModDef {
            attrs,
            is_pub,
            visibility,
            name,
            name_span,
            items,
            span,
        }
    }

    fn lower_use(&mut self, u: ast::Use) -> UseDecl {
        let span = self.span(u.syntax().text_range());
        let attrs = self.lower_attrs(&u);
        let (is_pub, visibility) = self.lower_visibility(&u);
        let tree = u
            .use_tree()
            .map(|ut| self.lower_use_tree(ut))
            .unwrap_or_else(|| UseTree {
                prefix: None,
                kind: UseTreeKind::Simple {
                    alias: None,
                    alias_span: None,
                },
                span,
            });
        UseDecl {
            attrs,
            is_pub,
            visibility,
            tree,
            span,
        }
    }

    fn lower_use_tree(&mut self, ut: ast::UseTree) -> UseTree {
        let span = self.span(ut.syntax().text_range());
        let prefix = ut.path().map(|p| self.lower_path(p));
        let kind = if let Some(list) = ut.use_tree_list() {
            let children = list
                .use_trees()
                .map(|child| self.lower_use_tree(child))
                .collect();
            UseTreeKind::Group(children)
        } else if ut.star_token().is_some() {
            UseTreeKind::Glob
        } else if let Some(rename) = ut.rename() {
            let r_span = self.span(rename.syntax().text_range());
            let alias = if let Some(n) = rename.name() {
                Some(name_text(&n))
            } else if rename.underscore_token().is_some() {
                Some("_".to_owned())
            } else {
                None
            };
            UseTreeKind::Simple {
                alias,
                alias_span: Some(r_span),
            }
        } else {
            UseTreeKind::Simple {
                alias: None,
                alias_span: None,
            }
        };
        UseTree { prefix, kind, span }
    }

    fn lower_const(&mut self, c: ast::Const) -> ConstDef {
        let span = self.span(c.syntax().text_range());
        let attrs = self.lower_attrs(&c);
        let (is_pub, visibility) = self.lower_visibility(&c);
        let (name, name_span) = if let Some(n) = c.name() {
            (name_text(&n), self.span(n.syntax().text_range()))
        } else if let Some(tok) = c.underscore_token() {
            ("_".to_owned(), self.span(tok.text_range()))
        } else {
            (String::new(), span)
        };
        let ty = self.lower_ty_opt(c.ty(), c.syntax().text_range());
        let value = c.body().map(|b| self.lower_expr(b));
        ConstDef {
            attrs,
            is_pub,
            visibility,
            name,
            name_span,
            ty,
            value,
            span,
        }
    }

    fn lower_static(&mut self, s: ast::Static) -> StaticDef {
        let span = self.span(s.syntax().text_range());
        let attrs = self.lower_attrs(&s);
        let (is_pub, visibility) = self.lower_visibility(&s);
        let is_mut = s.mut_token().is_some();
        let is_unsafe = s.unsafe_token().is_some();
        let is_safe = s.safe_token().is_some();
        let (name, name_span) = self.lower_opt_name(s.name(), span);
        let ty = self.lower_ty_opt(s.ty(), s.syntax().text_range());
        let value = s.body().map(|b| self.lower_expr(b));
        StaticDef {
            attrs,
            is_pub,
            visibility,
            is_mut,
            is_unsafe,
            is_safe,
            name,
            name_span,
            ty,
            value,
            span,
        }
    }

    fn lower_type_alias(&mut self, t: ast::TypeAlias) -> TypeAliasDef {
        let span = self.span(t.syntax().text_range());
        let attrs = self.lower_attrs(&t);
        let (is_pub, visibility) = self.lower_visibility(&t);
        let (name, name_span) = self.lower_opt_name(t.name(), span);
        let generic_params = self.lower_generic_params(t.generic_param_list());
        let bounds = self.lower_type_bound_list(t.type_bound_list());
        let where_clause = self.lower_where_clause(t.where_clause());
        let ty = t.ty().map(|ty| self.lower_ty(ty));
        TypeAliasDef {
            attrs,
            is_pub,
            visibility,
            name,
            name_span,
            generic_params,
            bounds,
            where_clause,
            ty,
            span,
        }
    }

    fn lower_extern_block(&mut self, eb: ast::ExternBlock) -> ExternDef {
        let span = self.span(eb.syntax().text_range());
        let attrs = self.lower_attrs(&eb);
        let is_unsafe = eb.unsafe_token().is_some();
        let abi = self.lower_abi(eb.abi());
        let items = eb
            .extern_item_list()
            .into_iter()
            .flat_map(|l| l.extern_items())
            .map(|it| self.lower_extern_item(it))
            .collect();
        ExternDef::Block {
            attrs,
            is_unsafe,
            abi,
            items,
            span,
        }
    }

    fn lower_extern_crate(&mut self, ec: ast::ExternCrate) -> ExternDef {
        let span = self.span(ec.syntax().text_range());
        let attrs = self.lower_attrs(&ec);
        let (is_pub, visibility) = self.lower_visibility(&ec);
        let name = ec
            .name_ref()
            .map(|n| name_ref_text(&n))
            .unwrap_or_default();
        let alias = ec.rename().and_then(|r| {
            r.name()
                .map(|n| name_text(&n))
                .or_else(|| r.underscore_token().map(|_| "_".to_owned()))
        });
        ExternDef::Crate {
            attrs,
            is_pub,
            visibility,
            name,
            alias,
            span,
        }
    }

    fn lower_macro_rules(&mut self, mr: ast::MacroRules) -> MacroRulesDef {
        let span = self.span(mr.syntax().text_range());
        let attrs = self.lower_attrs(&mr);
        let (is_pub, visibility) = self.lower_visibility(&mr);
        let (name, name_span) = self.lower_opt_name(mr.name(), span);
        let body_text = mr
            .token_tree()
            .map(|tt| tt.syntax().text().to_string())
            .unwrap_or_default();
        MacroRulesDef {
            attrs,
            is_pub,
            visibility,
            name,
            name_span,
            is_macro_2: false,
            body_text,
            span,
        }
    }

    fn lower_macro_def(&mut self, md: ast::MacroDef) -> MacroRulesDef {
        let span = self.span(md.syntax().text_range());
        let attrs = self.lower_attrs(&md);
        let (is_pub, visibility) = self.lower_visibility(&md);
        let (name, name_span) = self.lower_opt_name(md.name(), span);
        let body_text = md
            .body()
            .map(|tt| tt.syntax().text().to_string())
            .unwrap_or_default();
        MacroRulesDef {
            attrs,
            is_pub,
            visibility,
            name,
            name_span,
            is_macro_2: true,
            body_text,
            span,
        }
    }

    fn lower_generic_params(&mut self, list: Option<ast::GenericParamList>) -> Vec<GenericParam> {
        let Some(list) = list else {
            return Vec::new();
        };
        list.generic_params()
            .map(|gp| match gp {
                ast::GenericParam::TypeParam(tp) => {
                    let span = self.span(tp.syntax().text_range());
                    let attrs = self.lower_attrs(&tp);
                    let (name, name_span) = self.lower_opt_name(tp.name(), span);
                    let bounds = self.lower_type_bound_list(tp.type_bound_list());
                    let default = tp.default_type().map(|t| self.lower_ty(t));
                    GenericParam::Type(TypeParam {
                        attrs,
                        name,
                        name_span,
                        bounds,
                        default,
                        span,
                    })
                }
                ast::GenericParam::LifetimeParam(lp) => {
                    let span = self.span(lp.syntax().text_range());
                    let attrs = self.lower_attrs(&lp);
                    let name = lp
                        .lifetime()
                        .map(|lt| lifetime_text(&lt))
                        .unwrap_or_default();
                    let bounds = self
                        .lower_type_bound_list(lp.type_bound_list())
                        .into_iter()
                        .filter_map(|b| match b {
                            TypeBound::Lifetime { name, .. } => Some(name),
                            _ => None,
                        })
                        .collect();
                    GenericParam::Lifetime(LifetimeParam {
                        attrs,
                        name,
                        bounds,
                        span,
                    })
                }
                ast::GenericParam::ConstParam(cp) => {
                    let span = self.span(cp.syntax().text_range());
                    let attrs = self.lower_attrs(&cp);
                    let (name, name_span) = self.lower_opt_name(cp.name(), span);
                    let ty = self.lower_ty_opt(cp.ty(), cp.syntax().text_range());
                    let default = cp
                        .default_val()
                        .map(|ca| self.lower_expr_opt(ca.expr(), ca.syntax().text_range()));
                    GenericParam::Const(ConstParam {
                        attrs,
                        name,
                        name_span,
                        ty,
                        default,
                        span,
                    })
                }
            })
            .collect()
    }

    fn lower_where_clause(&mut self, wc: Option<ast::WhereClause>) -> Vec<WherePred> {
        let Some(wc) = wc else {
            return Vec::new();
        };
        wc.predicates()
            .map(|pred| {
                let span = self.span(pred.syntax().text_range());
                let for_lifetimes = pred
                    .for_binder()
                    .and_then(|fb| fb.generic_param_list())
                    .map(|gpl| {
                        gpl.lifetime_params()
                            .filter_map(|lp| lp.lifetime().map(|lt| lifetime_text(&lt)))
                            .collect()
                    })
                    .unwrap_or_default();
                let kind = if let Some(lt) = pred.lifetime() {
                    let bounds = self
                        .lower_type_bound_list(pred.type_bound_list())
                        .into_iter()
                        .filter_map(|b| match b {
                            TypeBound::Lifetime { name, .. } => Some(name),
                            _ => None,
                        })
                        .collect();
                    WherePredKind::Lifetime {
                        lifetime: lifetime_text(&lt),
                        bounds,
                    }
                } else {
                    let ty = self.lower_ty_opt(pred.ty(), pred.syntax().text_range());
                    let bounds = self.lower_type_bound_list(pred.type_bound_list());
                    WherePredKind::Type { ty, bounds }
                };
                WherePred {
                    for_lifetimes,
                    kind,
                    span,
                }
            })
            .collect()
    }

    fn lower_type_bound_list(&mut self, tbl: Option<ast::TypeBoundList>) -> Vec<TypeBound> {
        let Some(tbl) = tbl else {
            return Vec::new();
        };
        tbl.bounds().map(|b| self.lower_type_bound(b)).collect()
    }

    fn lower_type_bound(&mut self, b: ast::TypeBound) -> TypeBound {
        let span = self.span(b.syntax().text_range());
        let is_maybe = b.question_mark_token().is_some();

        // Use direct child accessors rather than `TypeBound::kind()` which can `unreachable!()` on broken CSTs.
        if let Some(args) = b.use_bound_generic_args() {
            let list = args
                .use_bound_generic_args()
                .map(|arg| match arg {
                    ast::UseBoundGenericArg::Lifetime(lt) => lifetime_text(&lt),
                    ast::UseBoundGenericArg::NameRef(nr) => name_ref_text(&nr),
                })
                .collect();
            return TypeBound::Use { args: list, span };
        }
        if let Some(lt) = b.lifetime() {
            return TypeBound::Lifetime {
                name: lifetime_text(&lt),
                span,
            };
        }
        let mut for_lifetimes = Self::extract_for_lifetimes(b.for_binder());
        match b.ty() {
            Some(ast::Type::PathType(pt)) => TypeBound::Trait {
                is_maybe,
                for_lifetimes,
                path: self.lower_path_opt(pt.path(), pt.syntax().text_range()),
                span,
            },
            Some(ast::Type::ForType(ft)) => {
                if for_lifetimes.is_empty() {
                    for_lifetimes = Self::extract_for_lifetimes(ft.for_binder());
                }
                match ft.ty() {
                    Some(ast::Type::PathType(pt)) => TypeBound::Trait {
                        is_maybe,
                        for_lifetimes,
                        path: self.lower_path_opt(pt.path(), pt.syntax().text_range()),
                        span,
                    },
                    _ => TypeBound::Error(span),
                }
            }
            _ => TypeBound::Error(span),
        }
    }

    fn extract_for_lifetimes(fb: Option<ast::ForBinder>) -> Vec<String> {
        fb.and_then(|b| b.generic_param_list())
            .map(|gpl| {
                gpl.lifetime_params()
                    .filter_map(|lp| lp.lifetime().map(|lt| lifetime_text(&lt)))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn lower_path_opt(&mut self, path: Option<ast::Path>, fallback: TextRange) -> Path {
        match path {
            Some(p) => self.lower_path(p),
            None => Path {
                leading_colon: false,
                qualified_self: None,
                segments: Vec::new(),
                span: self.span(fallback),
            },
        }
    }

    fn lower_path(&mut self, path: ast::Path) -> Path {
        let span = self.span(path.syntax().text_range());
        let mut leading_colon = false;
        let mut qualified_self = None;
        let mut segments = Vec::new();

        for (idx, seg) in path.segments().enumerate() {
            let seg_span = self.span(seg.syntax().text_range());
            if idx == 0 {
                if let Some(anchor) = seg.type_anchor() {
                    let anchor_span = self.span(anchor.syntax().text_range());
                    let ty = anchor
                        .self_ty()
                        .map(|t| self.lower_ty(t))
                        .unwrap_or_else(|| Ty::Error(anchor_span));
                    let as_trait = anchor
                        .trait_()
                        .and_then(|pt| pt.path())
                        .map(|p| Box::new(self.lower_path(p)));
                    qualified_self = Some(QualifiedSelf {
                        ty: Box::new(ty),
                        as_trait,
                        span: anchor_span,
                    });
                    continue;
                }
                if seg.coloncolon_token().is_some() {
                    leading_colon = true;
                }
            }

            let ident = if let Some(nr) = seg.name_ref() {
                name_ref_text(&nr)
            } else {
                String::new()
            };

            let args = self.lower_path_args(
                seg.generic_arg_list(),
                seg.parenthesized_arg_list(),
                seg.ret_type(),
            );

            segments.push(PathSegment {
                ident,
                args,
                span: seg_span,
            });
        }

        Path {
            leading_colon,
            qualified_self,
            segments,
            span,
        }
    }

    fn lower_path_args(
        &mut self,
        gal: Option<ast::GenericArgList>,
        pal: Option<ast::ParenthesizedArgList>,
        ret: Option<ast::RetType>,
    ) -> Option<PathArgs> {
        if let Some(gal) = gal {
            let span = self.span(gal.syntax().text_range());
            let has_turbofish = gal.coloncolon_token().is_some();
            let args = gal
                .generic_args()
                .map(|ga| self.lower_generic_arg(ga))
                .collect();
            Some(PathArgs::AngleBracketed {
                has_turbofish,
                args,
                span,
            })
        } else if let Some(pal) = pal {
            let pal_span = self.span(pal.syntax().text_range());
            let span = match &ret {
                Some(r) => pal_span.merge(self.span(r.syntax().text_range())),
                None => pal_span,
            };
            let inputs = pal
                .type_args()
                .map(|ta| self.lower_ty_opt(ta.ty(), ta.syntax().text_range()))
                .collect();
            let output = ret
                .map(|rt| Box::new(self.lower_ty_opt(rt.ty(), rt.syntax().text_range())));
            Some(PathArgs::Parenthesized {
                inputs,
                output,
                span,
            })
        } else {
            None
        }
    }

    fn lower_generic_arg(&mut self, arg: ast::GenericArg) -> GenericArg {
        match arg {
            ast::GenericArg::TypeArg(ta) => {
                GenericArg::Type(self.lower_ty_opt(ta.ty(), ta.syntax().text_range()))
            }
            ast::GenericArg::LifetimeArg(la) => {
                let span = self.span(la.syntax().text_range());
                let name = la
                    .lifetime()
                    .map(|lt| lifetime_text(&lt))
                    .unwrap_or_default();
                GenericArg::Lifetime { name, span }
            }
            ast::GenericArg::ConstArg(ca) => {
                let span = self.span(ca.syntax().text_range());
                let expr = self.lower_expr_opt(ca.expr(), ca.syntax().text_range());
                GenericArg::Const { expr, span }
            }
            ast::GenericArg::AssocTypeArg(ata) => {
                let span = self.span(ata.syntax().text_range());
                let name = ata
                    .name_ref()
                    .map(|nr| name_ref_text(&nr))
                    .unwrap_or_default();
                let args = self.lower_path_args(
                    ata.generic_arg_list(),
                    None,
                    ata.ret_type(),
                );
                let ty = ata.ty().map(|t| self.lower_ty(t));
                let bounds = self.lower_type_bound_list(ata.type_bound_list());
                GenericArg::AssocType {
                    name,
                    args,
                    ty,
                    bounds,
                    span,
                }
            }
        }
    }

    fn lower_block(&mut self, block: ast::BlockExpr) -> Block {
        let span = self.span(block.syntax().text_range());
        let attrs = self.lower_attrs(&block);
        let (label, label_span) = self.lower_label(block.label());
        let is_unsafe = block.unsafe_token().is_some();
        let is_async = block.async_token().is_some();
        let is_move = block.move_token().is_some();
        let is_const = block.const_token().is_some();
        let is_try = block.try_block_modifier().is_some();
        let is_gen_block = block.gen_token().is_some();

        let mut stmts = Vec::new();
        let mut tail_expr = None;

        if let Some(stmt_list) = block.stmt_list() {
            for s in stmt_list.statements() {
                stmts.push(self.lower_stmt(s));
            }
            if let Some(tail) = stmt_list.tail_expr() {
                tail_expr = Some(Box::new(self.lower_expr(tail)));
            }
        }

        Block {
            attrs,
            label,
            label_span,
            is_unsafe,
            is_async,
            is_move,
            is_const,
            is_try,
            is_gen_block,
            stmts,
            tail_expr,
            span,
        }
    }

    fn lower_stmt(&mut self, stmt: ast::Stmt) -> Stmt {
        match stmt {
            ast::Stmt::LetStmt(ls) => {
                let span = self.span(ls.syntax().text_range());
                let attrs = self.lower_attrs(&ls);
                let pat = self.lower_pat_opt(ls.pat(), ls.syntax().text_range());
                let ty = ls.ty().map(|t| self.lower_ty(t));
                let init = ls.initializer().map(|e| self.lower_expr(e));
                let else_branch = ls
                    .let_else()
                    .and_then(|le| le.block_expr())
                    .map(|b| self.lower_block(b));
                Stmt::Let(LetStmt {
                    attrs,
                    pat,
                    ty,
                    init,
                    else_branch,
                    span,
                })
            }
            ast::Stmt::ExprStmt(es) => {
                let has_semi = es.semicolon_token().is_some();
                match es.expr() {
                    Some(expr) => Stmt::Expr(self.lower_expr(expr), has_semi),
                    None => Stmt::Empty,
                }
            }
            ast::Stmt::Item(ast::Item::MacroCall(mc)) => {
                // `println!("...");` inside a block parses as `Item::MacroCall` in `ra_ap_syntax`;
                // normalize to `Stmt::Expr(Expr::MacroCall, has_semi)` for uniform expression-stmt handling.
                let has_semi = mc.semicolon_token().is_some();
                let lowered = self.lower_macro_call(mc);
                Stmt::Expr(Expr::MacroCall(lowered), has_semi)
            }
            ast::Stmt::Item(it) => Stmt::Item(Box::new(self.lower_item(it))),
        }
    }

    fn lower_expr_opt(&mut self, expr: Option<ast::Expr>, fallback: TextRange) -> Expr {
        match expr {
            Some(e) => self.lower_expr(e),
            None => Expr::Error(self.span(fallback)),
        }
    }

    fn lower_expr(&mut self, expr: ast::Expr) -> Expr {
        match expr {
            ast::Expr::Literal(lit) => self.lower_literal_expr(lit),
            ast::Expr::PathExpr(pe) => {
                Expr::Path(self.lower_path_opt(pe.path(), pe.syntax().text_range()))
            }
            ast::Expr::CallExpr(ce) => {
                let span = self.span(ce.syntax().text_range());
                let callee = Box::new(self.lower_expr_opt(ce.expr(), ce.syntax().text_range()));
                let args = ce
                    .arg_list()
                    .into_iter()
                    .flat_map(|al| al.args())
                    .map(|a| self.lower_expr(a))
                    .collect();
                Expr::Call { callee, args, span }
            }
            ast::Expr::MethodCallExpr(mce) => {
                let span = self.span(mce.syntax().text_range());
                let receiver =
                    Box::new(self.lower_expr_opt(mce.receiver(), mce.syntax().text_range()));
                let (method, method_span) = match mce.name_ref() {
                    Some(nr) => (name_ref_text(&nr), self.span(nr.syntax().text_range())),
                    None => (String::new(), span),
                };
                let (turbofish, has_turbofish) = if let Some(gal) = mce.generic_arg_list() {
                    (
                        gal.generic_args()
                            .map(|ga| self.lower_generic_arg(ga))
                            .collect(),
                        true,
                    )
                } else {
                    (Vec::new(), false)
                };
                let args = mce
                    .arg_list()
                    .into_iter()
                    .flat_map(|al| al.args())
                    .map(|a| self.lower_expr(a))
                    .collect();
                Expr::MethodCall {
                    receiver,
                    method,
                    method_span,
                    turbofish,
                    has_turbofish,
                    args,
                    span,
                }
            }
            ast::Expr::FieldExpr(fe) => {
                let span = self.span(fe.syntax().text_range());
                let base = Box::new(self.lower_expr_opt(fe.expr(), fe.syntax().text_range()));
                let (field, field_span) = match fe.field_access() {
                    Some(FieldKind::Name(nr)) => {
                        (name_ref_text(&nr), self.span(nr.syntax().text_range()))
                    }
                    Some(FieldKind::Index(tok)) => {
                        (tok.text().to_owned(), self.span(tok.text_range()))
                    }
                    None => (String::new(), span),
                };
                Expr::Field {
                    base,
                    field,
                    field_span,
                    span,
                }
            }
            ast::Expr::IndexExpr(ie) => {
                let span = self.span(ie.syntax().text_range());
                let base = Box::new(self.lower_expr_opt(ie.base(), ie.syntax().text_range()));
                let index = Box::new(self.lower_expr_opt(ie.index(), ie.syntax().text_range()));
                Expr::Index { base, index, span }
            }
            ast::Expr::TupleExpr(te) => {
                let span = self.span(te.syntax().text_range());
                let elems = te.fields().map(|f| self.lower_expr(f)).collect();
                Expr::Tuple { elems, span }
            }
            ast::Expr::ArrayExpr(ae) => {
                let span = self.span(ae.syntax().text_range());
                let kind = match ae.kind() {
                    ArrayExprKind::Repeat {
                        initializer,
                        repeat,
                    } => ArrayKind::Repeat {
                        value: Box::new(
                            self.lower_expr_opt(initializer, ae.syntax().text_range()),
                        ),
                        count: Box::new(self.lower_expr_opt(repeat, ae.syntax().text_range())),
                    },
                    ArrayExprKind::ElementList(exprs) => {
                        ArrayKind::List(exprs.map(|e| self.lower_expr(e)).collect())
                    }
                };
                Expr::Array { kind, span }
            }
            ast::Expr::RecordExpr(re) => {
                let span = self.span(re.syntax().text_range());
                let path = self.lower_path_opt(re.path(), re.syntax().text_range());
                let mut fields = Vec::new();
                let mut rest = None;
                if let Some(list) = re.record_expr_field_list() {
                    for f in list.fields() {
                        let f_span = self.span(f.syntax().text_range());
                        let f_attrs = self.lower_attrs(&f);
                        let is_shorthand = f.name_ref().is_none();
                        let (name, name_span) = match f.field_name() {
                            Some(nr) => (name_ref_text(&nr), self.span(nr.syntax().text_range())),
                            None => (String::new(), f_span),
                        };
                        let value = self.lower_expr_opt(f.expr(), f.syntax().text_range());
                        fields.push(StructLitField {
                            attrs: f_attrs,
                            name,
                            name_span,
                            value,
                            is_shorthand,
                            span: f_span,
                        });
                    }
                    rest = list.spread().map(|s| Box::new(self.lower_expr(s)));
                }
                Expr::StructLit {
                    path,
                    fields,
                    rest,
                    span,
                }
            }
            ast::Expr::PrefixExpr(pe) => {
                let span = self.span(pe.syntax().text_range());
                let inner = Box::new(self.lower_expr_opt(pe.expr(), pe.syntax().text_range()));
                match pe.op_kind() {
                    Some(ast::UnaryOp::Neg) => Expr::Unary {
                        op: UnaryOp::Neg,
                        expr: inner,
                        span,
                    },
                    Some(ast::UnaryOp::Not) => Expr::Unary {
                        op: UnaryOp::Not,
                        expr: inner,
                        span,
                    },
                    Some(ast::UnaryOp::Deref) => Expr::Unary {
                        op: UnaryOp::Deref,
                        expr: inner,
                        span,
                    },
                    None => Expr::Error(span),
                }
            }
            ast::Expr::RefExpr(re) => {
                let span = self.span(re.syntax().text_range());
                let inner = Box::new(self.lower_expr_opt(re.expr(), re.syntax().text_range()));
                let is_mut = re.mut_token().is_some();
                if re.raw_token().is_some() {
                    Expr::RawRef {
                        is_mut,
                        expr: inner,
                        span,
                    }
                } else {
                    Expr::Reference {
                        is_mut,
                        expr: inner,
                        span,
                    }
                }
            }
            ast::Expr::BinExpr(be) => {
                let span = self.span(be.syntax().text_range());
                let lhs = Box::new(self.lower_expr_opt(be.lhs(), be.syntax().text_range()));
                let rhs = Box::new(self.lower_expr_opt(be.rhs(), be.syntax().text_range()));
                match be.op_kind().and_then(convert_bin_op) {
                    Some(op) => Expr::Binary { op, lhs, rhs, span },
                    None => Expr::Error(span),
                }
            }
            ast::Expr::CastExpr(ce) => {
                let span = self.span(ce.syntax().text_range());
                let inner = Box::new(self.lower_expr_opt(ce.expr(), ce.syntax().text_range()));
                let ty = self.lower_ty_opt(ce.ty(), ce.syntax().text_range());
                Expr::Cast {
                    expr: inner,
                    ty,
                    span,
                }
            }
            ast::Expr::TryExpr(te) => {
                let span = self.span(te.syntax().text_range());
                let inner = Box::new(self.lower_expr_opt(te.expr(), te.syntax().text_range()));
                Expr::Try { expr: inner, span }
            }
            ast::Expr::AwaitExpr(ae) => {
                let span = self.span(ae.syntax().text_range());
                let inner = Box::new(self.lower_expr_opt(ae.expr(), ae.syntax().text_range()));
                Expr::Await { expr: inner, span }
            }
            ast::Expr::BlockExpr(be) => Expr::Block(self.lower_block(be)),
            ast::Expr::IfExpr(ie) => self.lower_if_expr(ie),
            ast::Expr::LetExpr(le) => {
                let span = self.span(le.syntax().text_range());
                let pat = Box::new(self.lower_pat_opt(le.pat(), le.syntax().text_range()));
                let inner = Box::new(self.lower_expr_opt(le.expr(), le.syntax().text_range()));
                Expr::Let {
                    pat,
                    expr: inner,
                    span,
                }
            }
            ast::Expr::MatchExpr(me) => {
                let span = self.span(me.syntax().text_range());
                let scrutinee = Box::new(self.lower_expr_opt(me.expr(), me.syntax().text_range()));
                let arms = me
                    .match_arm_list()
                    .into_iter()
                    .flat_map(|l| l.arms())
                    .map(|arm| {
                        let a_span = self.span(arm.syntax().text_range());
                        let a_attrs = self.lower_attrs(&arm);
                        let pat = self.lower_pat_opt(arm.pat(), arm.syntax().text_range());
                        let guard = arm.guard().map(|g| {
                            self.lower_expr_opt(g.condition(), g.syntax().text_range())
                        });
                        let body = self.lower_expr_opt(arm.expr(), arm.syntax().text_range());
                        MatchArm {
                            attrs: a_attrs,
                            pat,
                            guard,
                            body,
                            span: a_span,
                        }
                    })
                    .collect();
                Expr::Match {
                    expr: scrutinee,
                    arms,
                    span,
                }
            }
            ast::Expr::LoopExpr(le) => {
                let span = self.span(le.syntax().text_range());
                let (label, label_span) = self.lower_label(le.label());
                let body = self.lower_loop_body(le.loop_body(), le.syntax().text_range());
                Expr::Loop {
                    label,
                    label_span,
                    body,
                    span,
                }
            }
            ast::Expr::WhileExpr(we) => {
                let span = self.span(we.syntax().text_range());
                let (label, label_span) = self.lower_label(we.label());
                let cond = Box::new(self.lower_expr_opt(we.condition(), we.syntax().text_range()));
                let body = self.lower_loop_body(we.loop_body(), we.syntax().text_range());
                Expr::While {
                    label,
                    label_span,
                    cond,
                    body,
                    span,
                }
            }
            ast::Expr::ForExpr(fe) => {
                let span = self.span(fe.syntax().text_range());
                let (label, label_span) = self.lower_label(fe.label());
                let pat = self.lower_pat_opt(fe.pat(), fe.syntax().text_range());
                let iter = Box::new(self.lower_expr_opt(fe.iterable(), fe.syntax().text_range()));
                let body = self.lower_loop_body(fe.loop_body(), fe.syntax().text_range());
                Expr::For {
                    label,
                    label_span,
                    pat,
                    iter,
                    body,
                    span,
                }
            }
            ast::Expr::BreakExpr(be) => {
                let span = self.span(be.syntax().text_range());
                let (label, label_span) = match be.lifetime() {
                    Some(lt) => (
                        Some(lifetime_text(&lt)),
                        Some(self.span(lt.syntax().text_range())),
                    ),
                    None => (None, None),
                };
                let value = be.expr().map(|e| Box::new(self.lower_expr(e)));
                Expr::Break {
                    label,
                    label_span,
                    value,
                    span,
                }
            }
            ast::Expr::ContinueExpr(ce) => {
                let span = self.span(ce.syntax().text_range());
                let (label, label_span) = match ce.lifetime() {
                    Some(lt) => (
                        Some(lifetime_text(&lt)),
                        Some(self.span(lt.syntax().text_range())),
                    ),
                    None => (None, None),
                };
                Expr::Continue {
                    label,
                    label_span,
                    span,
                }
            }
            ast::Expr::ReturnExpr(re) => {
                let span = self.span(re.syntax().text_range());
                let value = re.expr().map(|e| Box::new(self.lower_expr(e)));
                Expr::Return { value, span }
            }
            ast::Expr::ClosureExpr(ce) => {
                let span = self.span(ce.syntax().text_range());
                let is_move = ce.move_token().is_some();
                let is_async = ce.async_token().is_some();
                let is_const = ce.const_token().is_some();
                let is_gen_closure = ce.gen_token().is_some();
                let params = ce
                    .param_list()
                    .into_iter()
                    .flat_map(|pl| pl.params())
                    .map(|p| {
                        let p_span = self.span(p.syntax().text_range());
                        let p_attrs = self.lower_attrs(&p);
                        let pat = self.lower_pat_opt(p.pat(), p.syntax().text_range());
                        let ty = p.ty().map(|t| self.lower_ty(t));
                        ClosureParam {
                            attrs: p_attrs,
                            pat,
                            ty,
                            span: p_span,
                        }
                    })
                    .collect();
                let ret_ty = ce
                    .ret_type()
                    .map(|rt| self.lower_ty_opt(rt.ty(), rt.syntax().text_range()));
                let body = Box::new(self.lower_expr_opt(ce.body(), ce.syntax().text_range()));
                Expr::Closure {
                    is_move,
                    is_async,
                    is_const,
                    is_gen_closure,
                    params,
                    ret_ty,
                    body,
                    span,
                }
            }
            ast::Expr::RangeExpr(re) => {
                let span = self.span(re.syntax().text_range());
                let start = re.start().map(|e| Box::new(self.lower_expr(e)));
                let end = re.end().map(|e| Box::new(self.lower_expr(e)));
                let inclusive = matches!(re.op_kind(), Some(ast::RangeOp::Inclusive));
                Expr::Range {
                    start,
                    end,
                    inclusive,
                    span,
                }
            }
            ast::Expr::MacroExpr(me) => match me.macro_call() {
                Some(mc) => Expr::MacroCall(self.lower_macro_call(mc)),
                None => Expr::Error(self.span(me.syntax().text_range())),
            },
            ast::Expr::ParenExpr(pe) => {
                let span = self.span(pe.syntax().text_range());
                let inner = Box::new(self.lower_expr_opt(pe.expr(), pe.syntax().text_range()));
                Expr::Paren { expr: inner, span }
            }
            ast::Expr::UnderscoreExpr(ue) => Expr::Underscore(self.span(ue.syntax().text_range())),
            ast::Expr::AsmExpr(it) => self.unsupported_expr("asm", &it),
            ast::Expr::BecomeExpr(it) => self.unsupported_expr("become", &it),
            ast::Expr::YieldExpr(it) => self.unsupported_expr("yield", &it),
            ast::Expr::YeetExpr(it) => self.unsupported_expr("yeet", &it),
            ast::Expr::OffsetOfExpr(it) => self.unsupported_expr("offset_of", &it),
            ast::Expr::FormatArgsExpr(it) => self.unsupported_expr("format_args", &it),
            ast::Expr::CfgPredExpr(it) => self.unsupported_expr("cfg_pred", &it),
            ast::Expr::IncludeBytesExpr(it) => self.unsupported_expr("include_bytes", &it),
        }
    }

    fn unsupported_expr(&self, kind: &str, node: &impl AstNode) -> Expr {
        Expr::Unsupported {
            kind: kind.to_owned(),
            text: node.syntax().text().to_string(),
            span: self.span(node.syntax().text_range()),
        }
    }

    fn lower_if_expr(&mut self, ie: ast::IfExpr) -> Expr {
        let span = self.span(ie.syntax().text_range());
        let cond = Box::new(self.lower_expr_opt(ie.condition(), ie.syntax().text_range()));
        let then_branch = match ie.then_branch() {
            Some(b) => self.lower_block(b),
            None => Block {
                attrs: Vec::new(),
                label: None,
                label_span: None,
                is_unsafe: false,
                is_async: false,
                is_move: false,
                is_const: false,
                is_try: false,
                is_gen_block: false,
                stmts: Vec::new(),
                tail_expr: None,
                span,
            },
        };
        let else_branch = ie.else_branch().map(|eb| match eb {
            ElseBranch::Block(b) => Box::new(Expr::Block(self.lower_block(b))),
            ElseBranch::IfExpr(nested) => Box::new(self.lower_if_expr(nested)),
        });
        Expr::If {
            cond,
            then_branch,
            else_branch,
            span,
        }
    }

    fn lower_loop_body(&mut self, body: Option<ast::BlockExpr>, fallback: TextRange) -> Block {
        match body {
            Some(b) => self.lower_block(b),
            None => Block {
                attrs: Vec::new(),
                label: None,
                label_span: None,
                is_unsafe: false,
                is_async: false,
                is_move: false,
                is_const: false,
                is_try: false,
                is_gen_block: false,
                stmts: Vec::new(),
                tail_expr: None,
                span: self.span(fallback),
            },
        }
    }

    fn lower_literal_expr(&self, lit: ast::Literal) -> Expr {
        let span = self.span(lit.syntax().text_range());
        match self.lower_lit_node(&lit) {
            Some(l) => Expr::Lit(l),
            None => Expr::Error(span),
        }
    }

    fn lower_lit_node(&self, lit: &ast::Literal) -> Option<Lit> {
        let token = lit
            .syntax()
            .children_with_tokens()
            .find(|e| e.kind() != SyntaxKind::ATTR && !e.kind().is_trivia())
            .and_then(|e| e.into_token())?;
        // Verify token is a recognized literal kind so `lit.kind()` cannot hit `unreachable!()`.
        let can_cast = ast::IntNumber::can_cast(token.kind())
            || ast::FloatNumber::can_cast(token.kind())
            || ast::String::can_cast(token.kind())
            || ast::ByteString::can_cast(token.kind())
            || ast::CString::can_cast(token.kind())
            || ast::Char::can_cast(token.kind())
            || ast::Byte::can_cast(token.kind())
            || matches!(token.kind(), T![true] | T![false]);
        if !can_cast {
            return None;
        }
        let span = self.span(lit.syntax().text_range());
        let l = match lit.kind() {
            LiteralKind::IntNumber(n) => Lit::Int(IntLit {
                raw: n.text().to_owned(),
                value: n.value().ok(),
                suffix: n.suffix().map(|s| s.to_owned()),
                radix: n.radix() as u8,
                span,
            }),
            LiteralKind::FloatNumber(n) => {
                let value_str = n.value_string();
                let value = value_str.parse::<f64>().ok().filter(|v| v.is_finite());
                Lit::Float(FloatLit {
                    raw: n.text().to_owned(),
                    value_str,
                    value,
                    suffix: n.suffix().map(|s| s.to_owned()),
                    span,
                })
            }
            LiteralKind::Bool(value) => Lit::Bool { value, span },
            LiteralKind::Char(c) => {
                let res = c.value();
                let valid = res.is_ok();
                Lit::Char {
                    value: res.unwrap_or('\0'),
                    raw: c.text().to_owned(),
                    valid,
                    span,
                }
            }
            LiteralKind::String(s) => {
                let res = s.value();
                let valid = res.is_ok();
                Lit::Str {
                    value: res
                        .as_ref()
                        .map(|v| v.to_string())
                        .unwrap_or_default(),
                    raw: s.text().to_owned(),
                    is_raw: s.is_raw(),
                    valid,
                    span,
                }
            }
            LiteralKind::Byte(b) => {
                let res = b.value();
                let valid = res.is_ok();
                Lit::Byte {
                    value: res.unwrap_or(0),
                    raw: b.text().to_owned(),
                    valid,
                    span,
                }
            }
            LiteralKind::ByteString(bs) => {
                let res = bs.value();
                Lit::ByteStr {
                    value: res.as_ref().map(|v| v.to_vec()).unwrap_or_default(),
                    raw: bs.text().to_owned(),
                    is_raw: bs.is_raw(),
                    valid: res.is_ok(),
                    span,
                }
            }
            LiteralKind::CString(cs) => {
                let res = cs.value();
                Lit::CStr {
                    value: res.as_ref().map(|v| v.to_vec()).unwrap_or_default(),
                    raw: cs.text().to_owned(),
                    is_raw: cs.is_raw(),
                    valid: res.is_ok(),
                    span,
                }
            }
        };
        Some(l)
    }

    fn lower_pat_opt(&mut self, pat: Option<ast::Pat>, fallback: TextRange) -> Pat {
        match pat {
            Some(p) => self.lower_pat(p),
            None => Pat::Error(self.span(fallback)),
        }
    }

    fn lower_pat(&mut self, pat: ast::Pat) -> Pat {
        match pat {
            ast::Pat::WildcardPat(wp) => Pat::Wildcard(self.span(wp.syntax().text_range())),
            ast::Pat::IdentPat(ip) => {
                let span = self.span(ip.syntax().text_range());
                let is_mut = ip.mut_token().is_some();
                let is_ref = ip.ref_token().is_some();
                let name = ip
                    .name()
                    .map(|n| name_text(&n))
                    .unwrap_or_default();
                let subpat = ip.pat().map(|p| Box::new(self.lower_pat(p)));
                Pat::Ident {
                    is_mut,
                    is_ref,
                    name,
                    subpat,
                    span,
                }
            }
            ast::Pat::LiteralPat(lp) => {
                let span = self.span(lp.syntax().text_range());
                let neg = lp.minus_token().is_some();
                match lp.literal().and_then(|l| self.lower_lit_node(&l)) {
                    Some(lit) => Pat::Lit { neg, lit, span },
                    None => Pat::Error(span),
                }
            }
            ast::Pat::TuplePat(tp) => {
                let span = self.span(tp.syntax().text_range());
                let elems = tp.fields().map(|p| self.lower_pat(p)).collect();
                Pat::Tuple { elems, span }
            }
            ast::Pat::SlicePat(sp) => {
                let span = self.span(sp.syntax().text_range());
                let elems = sp.pats().map(|p| self.lower_pat(p)).collect();
                Pat::Slice { elems, span }
            }
            ast::Pat::RecordPat(rp) => {
                let span = self.span(rp.syntax().text_range());
                let path = self.lower_path_opt(rp.path(), rp.syntax().text_range());
                let mut fields = Vec::new();
                let mut has_rest = false;
                if let Some(list) = rp.record_pat_field_list() {
                    has_rest = list.rest_pat().is_some();
                    for f in list.fields() {
                        let f_span = self.span(f.syntax().text_range());
                        let f_attrs = self.lower_attrs(&f);
                        let is_shorthand = f.name_ref().is_none();
                        let (name, name_span) = match f.field_name() {
                            Some(ast::NameOrNameRef::Name(n)) => {
                                (name_text(&n), self.span(n.syntax().text_range()))
                            }
                            Some(ast::NameOrNameRef::NameRef(nr)) => {
                                (name_ref_text(&nr), self.span(nr.syntax().text_range()))
                            }
                            None => (String::new(), f_span),
                        };
                        let f_pat = self.lower_pat_opt(f.pat(), f.syntax().text_range());
                        fields.push(StructPatField {
                            attrs: f_attrs,
                            name,
                            name_span,
                            pat: f_pat,
                            is_shorthand,
                            span: f_span,
                        });
                    }
                }
                Pat::Struct {
                    path,
                    fields,
                    has_rest,
                    span,
                }
            }
            ast::Pat::TupleStructPat(tsp) => {
                let span = self.span(tsp.syntax().text_range());
                let path = self.lower_path_opt(tsp.path(), tsp.syntax().text_range());
                let elems = tsp.fields().map(|p| self.lower_pat(p)).collect();
                Pat::TupleStruct { path, elems, span }
            }
            ast::Pat::PathPat(pp) => {
                let span = self.span(pp.syntax().text_range());
                let path = self.lower_path_opt(pp.path(), pp.syntax().text_range());
                Pat::Path { path, span }
            }
            ast::Pat::OrPat(op) => {
                let span = self.span(op.syntax().text_range());
                let pats = op.pats().map(|p| self.lower_pat(p)).collect();
                Pat::Or { pats, span }
            }
            ast::Pat::RestPat(rp) => Pat::Rest(self.span(rp.syntax().text_range())),
            ast::Pat::RangePat(rp) => {
                let span = self.span(rp.syntax().text_range());
                let start = rp.start().map(|p| Box::new(self.lower_pat(p)));
                let end = rp.end().map(|p| Box::new(self.lower_pat(p)));
                let inclusive = matches!(rp.op_kind(), Some(ast::RangeOp::Inclusive));
                Pat::Range {
                    start,
                    end,
                    inclusive,
                    span,
                }
            }
            ast::Pat::RefPat(rp) => {
                let span = self.span(rp.syntax().text_range());
                let is_mut = rp.mut_token().is_some();
                let inner = Box::new(self.lower_pat_opt(rp.pat(), rp.syntax().text_range()));
                Pat::Ref {
                    is_mut,
                    pat: inner,
                    span,
                }
            }
            ast::Pat::ParenPat(pp) => {
                let span = self.span(pp.syntax().text_range());
                let inner = Box::new(self.lower_pat_opt(pp.pat(), pp.syntax().text_range()));
                Pat::Paren { pat: inner, span }
            }
            ast::Pat::MacroPat(mp) => match mp.macro_call() {
                Some(mc) => Pat::MacroCall(self.lower_macro_call(mc)),
                None => Pat::Error(self.span(mp.syntax().text_range())),
            },
            ast::Pat::BoxPat(bp) => self.unsupported_pat("box_pat", &bp),
            ast::Pat::ConstBlockPat(cbp) => self.unsupported_pat("const_block_pat", &cbp),
            ast::Pat::CfgPredPat(it) => self.unsupported_pat("cfg_pred_pat", &it),
            ast::Pat::DerefPat(it) => self.unsupported_pat("deref_pat", &it),
            ast::Pat::NotNull(it) => self.unsupported_pat("not_null_pat", &it),
        }
    }

    fn unsupported_pat(&self, kind: &str, node: &impl AstNode) -> Pat {
        Pat::Unsupported {
            kind: kind.to_owned(),
            text: node.syntax().text().to_string(),
            span: self.span(node.syntax().text_range()),
        }
    }

    fn lower_ty_opt(&mut self, ty: Option<ast::Type>, fallback: TextRange) -> Ty {
        match ty {
            Some(t) => self.lower_ty(t),
            None => Ty::Error(self.span(fallback)),
        }
    }

    fn lower_ty(&mut self, ty: ast::Type) -> Ty {
        match ty {
            ast::Type::PathType(pt) => {
                Ty::Path(self.lower_path_opt(pt.path(), pt.syntax().text_range()))
            }
            ast::Type::RefType(rt) => {
                let span = self.span(rt.syntax().text_range());
                let is_mut = rt.mut_token().is_some();
                let lifetime = rt.lifetime().map(|lt| lifetime_text(&lt));
                let inner = Box::new(self.lower_ty_opt(rt.ty(), rt.syntax().text_range()));
                Ty::Ref {
                    is_mut,
                    lifetime,
                    inner,
                    span,
                }
            }
            ast::Type::PtrType(pt) => {
                let span = self.span(pt.syntax().text_range());
                let is_mut = pt.mut_token().is_some();
                let inner = Box::new(self.lower_ty_opt(pt.ty(), pt.syntax().text_range()));
                Ty::RawPtr {
                    is_mut,
                    inner,
                    span,
                }
            }
            ast::Type::TupleType(tt) => {
                let span = self.span(tt.syntax().text_range());
                let elems: Vec<Ty> = tt.fields().map(|t| self.lower_ty(t)).collect();
                if elems.is_empty() {
                    Ty::Unit(span)
                } else {
                    Ty::Tuple { elems, span }
                }
            }
            ast::Type::SliceType(st) => {
                let span = self.span(st.syntax().text_range());
                let inner = Box::new(self.lower_ty_opt(st.ty(), st.syntax().text_range()));
                Ty::Slice { inner, span }
            }
            ast::Type::ArrayType(at) => {
                let span = self.span(at.syntax().text_range());
                let inner = Box::new(self.lower_ty_opt(at.ty(), at.syntax().text_range()));
                let len = at
                    .const_arg()
                    .map(|ca| Box::new(self.lower_expr_opt(ca.expr(), ca.syntax().text_range())));
                Ty::Array { inner, len, span }
            }
            ast::Type::ImplTraitType(itt) => {
                let span = self.span(itt.syntax().text_range());
                let bounds = self.lower_type_bound_list(itt.type_bound_list());
                Ty::ImplTrait { bounds, span }
            }
            ast::Type::DynTraitType(dtt) => {
                let span = self.span(dtt.syntax().text_range());
                let bounds = self.lower_type_bound_list(dtt.type_bound_list());
                Ty::DynTrait { bounds, span }
            }
            ast::Type::FnPtrType(fpt) => {
                let span = self.span(fpt.syntax().text_range());
                let is_unsafe = fpt.unsafe_token().is_some();
                let is_async = fpt.async_token().is_some();
                let is_const = fpt.const_token().is_some();
                let abi = self.lower_abi(fpt.abi());
                let mut params = Vec::new();
                let mut is_variadic = false;
                if let Some(pl) = fpt.param_list() {
                    for p in pl.params() {
                        if p.dotdotdot_token().is_some() {
                            is_variadic = true;
                        }
                        if let Some(t) = p.ty() {
                            params.push(self.lower_ty(t));
                        } else if p.dotdotdot_token().is_none() {
                            params.push(Ty::Error(self.span(p.syntax().text_range())));
                        }
                    }
                }
                let ret = fpt
                    .ret_type()
                    .map(|rt| Box::new(self.lower_ty_opt(rt.ty(), rt.syntax().text_range())));
                Ty::FnPtr {
                    is_unsafe,
                    is_async,
                    is_const,
                    abi,
                    params,
                    is_variadic,
                    ret,
                    span,
                }
            }
            ast::Type::ForType(ft) => {
                let span = self.span(ft.syntax().text_range());
                let lifetimes = ft
                    .for_binder()
                    .and_then(|fb| fb.generic_param_list())
                    .map(|gpl| {
                        gpl.lifetime_params()
                            .map(|lp| {
                                let lp_span = self.span(lp.syntax().text_range());
                                let attrs = self.lower_attrs(&lp);
                                let name = lp
                                    .lifetime()
                                    .map(|lt| lifetime_text(&lt))
                                    .unwrap_or_default();
                                let bounds = self
                                    .lower_type_bound_list(lp.type_bound_list())
                                    .into_iter()
                                    .filter_map(|b| match b {
                                        TypeBound::Lifetime { name, .. } => Some(name),
                                        _ => None,
                                    })
                                    .collect();
                                LifetimeParam {
                                    attrs,
                                    name,
                                    bounds,
                                    span: lp_span,
                                }
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let inner = Box::new(self.lower_ty_opt(ft.ty(), ft.syntax().text_range()));
                Ty::For {
                    lifetimes,
                    inner,
                    span,
                }
            }
            ast::Type::ParenType(pt) => {
                let span = self.span(pt.syntax().text_range());
                let inner = Box::new(self.lower_ty_opt(pt.ty(), pt.syntax().text_range()));
                Ty::Paren { inner, span }
            }
            ast::Type::InferType(it) => Ty::Infer(self.span(it.syntax().text_range())),
            ast::Type::NeverType(nt) => Ty::Never(self.span(nt.syntax().text_range())),
            ast::Type::MacroType(mt) => match mt.macro_call() {
                Some(mc) => Ty::MacroCall(self.lower_macro_call(mc)),
                None => Ty::Error(self.span(mt.syntax().text_range())),
            },
            ast::Type::PatternType(it) => self.unsupported_ty("pattern_type", &it),
        }
    }

    fn unsupported_ty(&self, kind: &str, node: &impl AstNode) -> Ty {
        Ty::Unsupported {
            kind: kind.to_owned(),
            text: node.syntax().text().to_string(),
            span: self.span(node.syntax().text_range()),
        }
    }

    fn lower_macro_call(&mut self, mc: ast::MacroCall) -> MacroCall {
        let span = self.span(mc.syntax().text_range());
        let attrs = self.lower_attrs(&mc);
        let path = self.lower_path_opt(mc.path(), mc.syntax().text_range());

        let (delimiter, args_text, args_span, tt_opt) = if let Some(tt) = mc.token_tree() {
            let tt_range = tt.syntax().text_range();
            let left = tt.left_delimiter_token();
            let right = tt.right_delimiter_token();

            let delimiter = match left.as_ref().map(|t| t.kind()) {
                Some(T!['[']) => MacroDelimiter::Bracket,
                Some(T!['{']) => MacroDelimiter::Brace,
                _ => MacroDelimiter::Paren,
            };

            let inner_start = left
                .as_ref()
                .map(|t| t.text_range().end())
                .unwrap_or(tt_range.start());
            let inner_end = right
                .as_ref()
                .map(|t| t.text_range().start())
                .unwrap_or(tt_range.end())
                .max(inner_start);

            let tt_text = tt.syntax().text().to_string();
            let rel_start = u32::from(inner_start - tt_range.start()) as usize;
            let rel_end = u32::from(inner_end - tt_range.start()) as usize;
            let text = tt_text.get(rel_start..rel_end).unwrap_or("").to_owned();
            let a_span = self.span_offsets(u32::from(inner_start), u32::from(inner_end));
            (delimiter, text, a_span, Some((tt, u32::from(inner_start))))
        } else {
            (MacroDelimiter::Paren, String::new(), span, None)
        };

        let args = self.parse_macro_args(&path, &args_text, args_span, tt_opt.as_ref());

        MacroCall {
            attrs,
            path,
            delimiter,
            args_text,
            args_span,
            args,
            span,
        }
    }

    fn parse_macro_args(
        &mut self,
        path: &Path,
        args_text: &str,
        args_span: Span,
        tt_info: Option<&(ast::TokenTree, u32)>,
    ) -> MacroArgs {
        if let Some(name) = path.as_ident() {
            return match name {
                "vec" => self.parse_vec_macro(args_text, args_span),
                "matches" => self.parse_matches_macro(args_text, args_span, tt_info),
                "assert_matches" => {
                    self.parse_assert_matches_macro(args_text, args_span, tt_info)
                }
                "println" | "eprintln" | "print" | "format" | "panic" | "unreachable"
                | "todo" => self.parse_format_macro(args_text, args_span, false),
                "write" | "writeln" => self.parse_format_macro(args_text, args_span, true),
                "assert" => self.parse_assert_macro(args_text, args_span),
                "assert_eq" | "assert_ne" => self.parse_assert_eq_macro(args_text, args_span),
                _ => MacroArgs::Raw(args_text.to_owned()),
            };
        }

        if path.qualified_self.is_none()
            && path.segments.len() == 2
            && matches!(path.segments[0].ident.as_str(), "std" | "core")
            && path.segments[1].ident == "assert_matches"
            && path.segments.iter().all(|s| s.args.is_none())
        {
            return self.parse_assert_matches_macro(args_text, args_span, tt_info);
        }

        MacroArgs::Raw(args_text.to_owned())
    }

    fn parse_vec_macro(&mut self, args_text: &str, args_span: Span) -> MacroArgs {
        if args_text.trim().is_empty() {
            return MacroArgs::Exprs(Vec::new());
        }
        const PREFIX: &str = "fn __t() { [\n";
        let wrapped = format!("{PREFIX}{args_text}\n]; }}");
        let parsed = SourceFile::parse(&wrapped, Edition::Edition2024);
        let remap = SpanRemap {
            orig_inner_start: args_span.start,
            inner_len: args_text.len() as u32,
            prefix_len: PREFIX.len() as u32,
        };
        let mut sub_ctx = self.with_remap(remap);
        sub_ctx.push_ra_errors(parsed.errors());

        let array_expr = find_first_fn_stmt_expr(&parsed.tree()).and_then(|e| match e {
            ast::Expr::ArrayExpr(ae) => Some(ae),
            _ => None,
        });
        match array_expr.map(|ae| ae.kind()) {
            Some(ArrayExprKind::ElementList(exprs)) => {
                MacroArgs::Exprs(exprs.map(|e| sub_ctx.lower_expr(e)).collect())
            }
            Some(ArrayExprKind::Repeat {
                initializer,
                repeat,
            }) => {
                let fallback = TextRange::new(0.into(), (wrapped.len() as u32).into());
                let value = Box::new(sub_ctx.lower_expr_opt(initializer, fallback));
                let count = Box::new(sub_ctx.lower_expr_opt(repeat, fallback));
                MacroArgs::Repeat { value, count }
            }
            None => MacroArgs::Raw(args_text.to_owned()),
        }
    }

    fn lower_wrapped_expr(
        &mut self,
        parsed: &ra_ap_syntax::Parse<SourceFile>,
        remap: SpanRemap,
    ) -> Option<Expr> {
        let mut sub_ctx = self.with_remap(remap);
        sub_ctx.push_ra_errors(parsed.errors());
        let inner = find_first_fn_let_init(&parsed.tree()).map(|e| match e {
            ast::Expr::ParenExpr(pe) => pe.expr().unwrap_or(ast::Expr::ParenExpr(pe)),
            other => other,
        })?;
        Some(sub_ctx.lower_expr(inner))
    }

    fn lower_wrapped_pat_arm(
        &mut self,
        parsed: &ra_ap_syntax::Parse<SourceFile>,
        remap: SpanRemap,
        reject_let_guard: bool,
    ) -> Option<(Pat, Option<Box<Expr>>)> {
        let mut sub_ctx = self.with_remap(remap);
        sub_ctx.push_ra_errors(parsed.errors());
        let arm = find_first_fn_match_arm(&parsed.tree())?;
        let pat = sub_ctx.lower_pat_opt(arm.pat(), arm.syntax().text_range());
        let guard = arm.guard().map(|g| {
            if reject_let_guard && g.condition().is_some_and(|c| guard_contains_let_expr(&c)) {
                let g_span = sub_ctx.span(g.syntax().text_range());
                sub_ctx.errors.push(SyntaxError::new(
                    "`if let` guards are not supported in `assert_matches!`",
                    g_span,
                ));
            }
            Box::new(sub_ctx.lower_expr_opt(g.condition(), g.syntax().text_range()))
        });
        Some((pat, guard))
    }

    fn parse_matches_macro(
        &mut self,
        args_text: &str,
        args_span: Span,
        tt_info: Option<&(ast::TokenTree, u32)>,
    ) -> MacroArgs {
        let Some((tt, tt_inner_start)) = tt_info else {
            return MacroArgs::Raw(args_text.to_owned());
        };

        let (commas, last_non_trivia_is_comma) =
            extract_top_level_commas(tt, *tt_inner_start, args_text.len());

        // Remove trailing comma only when there is at least one earlier separator comma
        // and the trailing comma is not the sole comma in `matches!(x,)`.
        let (candidate_commas, right_end) = match last_non_trivia_is_comma {
            Some(tail_start) if commas.len() >= 2 => {
                (&commas[..commas.len() - 1], tail_start)
            }
            _ => (commas.as_slice(), args_text.len()),
        };

        if candidate_commas.is_empty() {
            self.errors.push(SyntaxError::new(
                "expected `,` separating expression and pattern in `matches!`",
                args_span,
            ));
            return MacroArgs::Raw(args_text.to_owned());
        }

        struct Candidate {
            c_start: usize,
            c_end: usize,
            expr_parse: ra_ap_syntax::Parse<SourceFile>,
            pat_parse: ra_ap_syntax::Parse<SourceFile>,
            err_count: usize,
        }

        let mut best: Option<Candidate> = None;

        for &(c_start, c_end) in candidate_commas {
            let left = &args_text[..c_start];
            let right = &args_text[c_end..right_end];

            if left.trim().is_empty() || right.trim().is_empty() {
                continue;
            }

            let expr_wrapped = format!("{MACRO_EXPR_PREFIX}{left}\n); }}");
            let expr_parse = SourceFile::parse(&expr_wrapped, Edition::Edition2024);
            let expr_errs = expr_parse.errors();

            let pat_wrapped = format!("{MACRO_PAT_PREFIX}{right}\n => () }} }}");
            let pat_parse = SourceFile::parse(&pat_wrapped, Edition::Edition2024);
            let pat_errs = pat_parse.errors();

            let err_count = expr_errs.len() + pat_errs.len();
            if err_count == 0 {
                best = Some(Candidate {
                    c_start,
                    c_end,
                    expr_parse,
                    pat_parse,
                    err_count: 0,
                });
                break;
            }

            if best.as_ref().is_none_or(|b| err_count < b.err_count) {
                best = Some(Candidate {
                    c_start,
                    c_end,
                    expr_parse,
                    pat_parse,
                    err_count,
                });
            }
        }

        let Some(chosen) = best else {
            self.errors.push(SyntaxError::new(
                "malformed arguments in `matches!`",
                args_span,
            ));
            return MacroArgs::Raw(args_text.to_owned());
        };

        let left_len = chosen.c_start as u32;
        let right_len = (right_end - chosen.c_end) as u32;

        let expr_remap = SpanRemap {
            orig_inner_start: args_span.start,
            inner_len: left_len,
            prefix_len: MACRO_EXPR_PREFIX.len() as u32,
        };
        let pat_remap = SpanRemap {
            orig_inner_start: args_span.start + chosen.c_end as u32,
            inner_len: right_len,
            prefix_len: MACRO_PAT_PREFIX.len() as u32,
        };

        let Some(lowered_expr) = self.lower_wrapped_expr(&chosen.expr_parse, expr_remap) else {
            return MacroArgs::Raw(args_text.to_owned());
        };
        let Some((lowered_pat, lowered_guard)) =
            self.lower_wrapped_pat_arm(&chosen.pat_parse, pat_remap, false)
        else {
            return MacroArgs::Raw(args_text.to_owned());
        };

        MacroArgs::Matches {
            expr: Box::new(lowered_expr),
            pat: Box::new(lowered_pat),
            guard: lowered_guard,
        }
    }

    fn parse_assert_matches_macro(
        &mut self,
        args_text: &str,
        args_span: Span,
        tt_info: Option<&(ast::TokenTree, u32)>,
    ) -> MacroArgs {
        let Some((tt, tt_inner_start)) = tt_info else {
            return MacroArgs::Raw(args_text.to_owned());
        };

        let (commas, last_non_trivia_is_comma) =
            extract_top_level_commas(tt, *tt_inner_start, args_text.len());

        if commas.is_empty() {
            self.errors.push(SyntaxError::new(
                "expected `,` separating expression and pattern in `assert_matches!`",
                args_span,
            ));
            return MacroArgs::Raw(args_text.to_owned());
        }

        // Strip a single trailing comma only when there is at least one earlier separator
        // comma so `assert_matches!(x,)` still diagnoses the missing pattern.
        let (candidate_commas, no_tail_pat_end) = match last_non_trivia_is_comma {
            Some(trail_start) if commas.len() >= 2 => {
                (&commas[..commas.len() - 1], trail_start)
            }
            _ => (commas.as_slice(), args_text.len()),
        };

        let Some(chosen) =
            find_assert_matches_split(args_text, candidate_commas, no_tail_pat_end)
        else {
            self.errors.push(SyntaxError::new(
                "malformed arguments in `assert_matches!`",
                args_span,
            ));
            return MacroArgs::Raw(args_text.to_owned());
        };

        let expr_remap = SpanRemap {
            orig_inner_start: args_span.start,
            inner_len: chosen.expr_end as u32,
            prefix_len: MACRO_EXPR_PREFIX.len() as u32,
        };
        let pat_remap = SpanRemap {
            orig_inner_start: args_span.start + chosen.pat_start as u32,
            inner_len: (chosen.pat_end - chosen.pat_start) as u32,
            prefix_len: MACRO_PAT_PREFIX.len() as u32,
        };

        let Some(lowered_expr) = self.lower_wrapped_expr(&chosen.expr_parse, expr_remap) else {
            return MacroArgs::Raw(args_text.to_owned());
        };
        let Some((lowered_pat, lowered_guard)) =
            self.lower_wrapped_pat_arm(&chosen.pat_parse, pat_remap, true)
        else {
            return MacroArgs::Raw(args_text.to_owned());
        };

        let pat_text = args_text[chosen.pat_start..chosen.pat_end]
            .trim()
            .to_owned();

        let (template, template_span, template_expr, args) =
            if let Some(tail_start) = chosen.tail_start {
                let tail_text = &args_text[tail_start..];
                let tail_abs_start = (args_span.start + tail_start as u32).min(args_span.end);
                let tail_span = Span::new(tail_abs_start, args_span.end);
                let Some(raw_tail) = self.parse_call_like_args(tail_text, tail_span) else {
                    return MacroArgs::Raw(args_text.to_owned());
                };
                self.lower_format_tail(&raw_tail)
            } else {
                (None, None, None, Vec::new())
            };

        MacroArgs::AssertMatches {
            expr: Box::new(lowered_expr),
            pat: Box::new(lowered_pat),
            guard: lowered_guard,
            pat_text,
            template,
            template_span,
            template_expr,
            args,
        }
    }

    fn parse_call_like_args(
        &mut self,
        args_text: &str,
        args_span: Span,
    ) -> Option<Vec<(ast::Expr, SpanRemap)>> {
        if args_text.trim().is_empty() {
            return Some(Vec::new());
        }
        let wrapped = format!("{CALL_LIKE_PREFIX}{args_text}\n); }}");
        let parsed = SourceFile::parse(&wrapped, Edition::Edition2024);
        let remap = SpanRemap {
            orig_inner_start: args_span.start,
            inner_len: args_text.len() as u32,
            prefix_len: CALL_LIKE_PREFIX.len() as u32,
        };
        {
            let mut err_ctx = self.with_remap(remap);
            err_ctx.push_ra_errors(parsed.errors());
        }

        let call_expr = find_first_fn_stmt_expr(&parsed.tree()).and_then(|e| match e {
            ast::Expr::CallExpr(ce) => Some(ce),
            _ => None,
        })?;
        let arg_list = call_expr.arg_list()?;
        Some(arg_list.args().map(|a| (a, remap)).collect())
    }

    fn lower_format_tail(
        &mut self,
        tail: &[(ast::Expr, SpanRemap)],
    ) -> (Option<String>, Option<Span>, Option<Box<Expr>>, Vec<FormatArg>) {
        if tail.is_empty() {
            return (None, None, None, Vec::new());
        }
        let (first_ra, first_remap) = &tail[0];
        let first_expr = {
            let mut sub_ctx = self.with_remap(*first_remap);
            sub_ctx.lower_expr(first_ra.clone())
        };
        let (template, template_span) = match &first_expr {
            Expr::Lit(Lit::Str {
                value,
                valid: true,
                span,
                ..
            }) => (Some(value.clone()), Some(*span)),
            _ => (None, None),
        };

        let mut args = Vec::new();
        for (ra_arg, remap) in &tail[1..] {
            let mut sub_ctx = self.with_remap(*remap);
            args.push(sub_ctx.lower_format_arg(ra_arg.clone()));
        }

        (template, template_span, Some(Box::new(first_expr)), args)
    }

    fn lower_format_arg(&mut self, expr: ast::Expr) -> FormatArg {
        let span = self.span(expr.syntax().text_range());
        if let ast::Expr::BinExpr(ref be) = expr
            && be.op_kind() == Some(ast::BinaryOp::Assignment { op: None })
            && let Some(ast::Expr::PathExpr(lhs_pe)) = be.lhs()
            && let Some(lhs_path) = lhs_pe.path()
            && let Some(seg) = lhs_path.as_single_segment()
            && seg.coloncolon_token().is_none()
            && seg.generic_arg_list().is_none()
            && seg.parenthesized_arg_list().is_none()
            && let Some(nr) = seg.name_ref()
            && nr.ident_token().is_some()
        {
            let name = name_ref_text(&nr);
            let name_span = self.span(nr.syntax().text_range());
            let value = self.lower_expr_opt(be.rhs(), be.syntax().text_range());
            return FormatArg {
                name: Some(name),
                name_span: Some(name_span),
                value,
                span,
            };
        }

        let value = self.lower_expr(expr);
        FormatArg {
            name: None,
            name_span: None,
            value,
            span,
        }
    }

    fn parse_format_macro(
        &mut self,
        args_text: &str,
        args_span: Span,
        has_writer: bool,
    ) -> MacroArgs {
        let Some(raw_args) = self.parse_call_like_args(args_text, args_span) else {
            return MacroArgs::Raw(args_text.to_owned());
        };
        if has_writer {
            if raw_args.is_empty() {
                self.errors.push(SyntaxError::new(
                    "expected destination writer argument in `write!`/`writeln!`",
                    args_span,
                ));
                return MacroArgs::Raw(args_text.to_owned());
            }
            let (w_expr, w_remap) = &raw_args[0];
            let writer = {
                let mut sub_ctx = self.with_remap(*w_remap);
                Box::new(sub_ctx.lower_expr(w_expr.clone()))
            };
            let (template, template_span, template_expr, args) =
                self.lower_format_tail(&raw_args[1..]);
            MacroArgs::Format {
                writer: Some(writer),
                template,
                template_span,
                template_expr,
                args,
            }
        } else {
            let (template, template_span, template_expr, args) =
                self.lower_format_tail(&raw_args);
            MacroArgs::Format {
                writer: None,
                template,
                template_span,
                template_expr,
                args,
            }
        }
    }

    fn parse_assert_macro(&mut self, args_text: &str, args_span: Span) -> MacroArgs {
        let Some(raw_args) = self.parse_call_like_args(args_text, args_span) else {
            return MacroArgs::Raw(args_text.to_owned());
        };
        if raw_args.is_empty() {
            self.errors.push(SyntaxError::new(
                "expected condition expression in `assert!`",
                args_span,
            ));
            return MacroArgs::Raw(args_text.to_owned());
        }
        let (c_expr, c_remap) = &raw_args[0];
        let cond = {
            let mut sub_ctx = self.with_remap(*c_remap);
            Box::new(sub_ctx.lower_expr(c_expr.clone()))
        };
        let (template, template_span, template_expr, args) = self.lower_format_tail(&raw_args[1..]);
        MacroArgs::Assert {
            cond,
            template,
            template_span,
            template_expr,
            args,
        }
    }

    fn parse_assert_eq_macro(&mut self, args_text: &str, args_span: Span) -> MacroArgs {
        let Some(raw_args) = self.parse_call_like_args(args_text, args_span) else {
            return MacroArgs::Raw(args_text.to_owned());
        };
        if raw_args.len() < 2 {
            self.errors.push(SyntaxError::new(
                "expected two expressions to compare in `assert_eq!`/`assert_ne!`",
                args_span,
            ));
            return MacroArgs::Raw(args_text.to_owned());
        }
        let (l_expr, l_remap) = &raw_args[0];
        let left = {
            let mut sub_ctx = self.with_remap(*l_remap);
            Box::new(sub_ctx.lower_expr(l_expr.clone()))
        };
        let (r_expr, r_remap) = &raw_args[1];
        let right = {
            let mut sub_ctx = self.with_remap(*r_remap);
            Box::new(sub_ctx.lower_expr(r_expr.clone()))
        };
        let (template, template_span, template_expr, args) = self.lower_format_tail(&raw_args[2..]);
        MacroArgs::AssertEq {
            left,
            right,
            template,
            template_span,
            template_expr,
            args,
        }
    }

    fn lower_opt_name(&self, name: Option<ast::Name>, fallback: Span) -> (String, Span) {
        match name {
            Some(n) => (name_text(&n), self.span(n.syntax().text_range())),
            None => (String::new(), fallback),
        }
    }

    fn lower_label(&self, label: Option<ast::Label>) -> (Option<String>, Option<Span>) {
        match label.and_then(|l| l.lifetime()) {
            Some(lt) => (
                Some(lifetime_text(&lt)),
                Some(self.span(lt.syntax().text_range())),
            ),
            None => (None, None),
        }
    }
}

const MACRO_EXPR_PREFIX: &str = "fn __t() { let _ = (\n";
const MACRO_PAT_PREFIX: &str = "fn __t() { match () { \n";
const CALL_LIKE_PREFIX: &str = "fn __t() { __f(\n";

fn extract_top_level_commas(
    tt: &ast::TokenTree,
    tt_inner_start: u32,
    args_len: usize,
) -> (Vec<(usize, usize)>, Option<usize>) {
    let mut commas = Vec::new();
    let mut last_non_trivia_is_comma = None;
    let tt_inner_end = tt_inner_start + args_len as u32;
    for el in tt.token_trees_and_tokens() {
        match el {
            NodeOrToken::Node(_) => {
                last_non_trivia_is_comma = None;
            }
            NodeOrToken::Token(tok) => {
                let t_start = u32::from(tok.text_range().start());
                let t_end = u32::from(tok.text_range().end());
                if t_start < tt_inner_start || t_end > tt_inner_end || tok.kind().is_trivia() {
                    continue;
                }
                let c_start = (t_start - tt_inner_start) as usize;
                let c_end = (t_end - tt_inner_start) as usize;
                if tok.kind() == T![,] && c_end <= args_len {
                    commas.push((c_start, c_end));
                    last_non_trivia_is_comma = Some(c_start);
                } else {
                    last_non_trivia_is_comma = None;
                }
            }
        }
    }
    (commas, last_non_trivia_is_comma)
}

fn guard_contains_let_expr(expr: &ast::Expr) -> bool {
    match expr {
        ast::Expr::LetExpr(_) => true,
        ast::Expr::BinExpr(be)
            if matches!(
                be.op_kind(),
                Some(ast::BinaryOp::LogicOp(
                    ast::LogicOp::And | ast::LogicOp::Or
                ))
            ) =>
        {
            be.lhs().is_some_and(|l| guard_contains_let_expr(&l))
                || be.rhs().is_some_and(|r| guard_contains_let_expr(&r))
        }
        ast::Expr::ParenExpr(pe) => pe.expr().is_some_and(|e| guard_contains_let_expr(&e)),
        ast::Expr::PrefixExpr(pe) => pe.expr().is_some_and(|e| guard_contains_let_expr(&e)),
        _ => false,
    }
}

struct AssertMatchesSplit {
    expr_end: usize,
    pat_start: usize,
    pat_end: usize,
    tail_start: Option<usize>,
    expr_parse: ra_ap_syntax::Parse<SourceFile>,
    pat_parse: ra_ap_syntax::Parse<SourceFile>,
}

fn find_assert_matches_split(
    args_text: &str,
    candidate_commas: &[(usize, usize)],
    no_tail_pat_end: usize,
) -> Option<AssertMatchesSplit> {
    enum ExprCache {
        Unparsed,
        Empty,
        Parsed {
            c_start: usize,
            c_end: usize,
            parse: ra_ap_syntax::Parse<SourceFile>,
            errs: usize,
        },
    }

    struct Candidate {
        expr_idx: usize,
        expr_end: usize,
        pat_start: usize,
        pat_end: usize,
        tail_start: Option<usize>,
        pat_parse: ra_ap_syntax::Parse<SourceFile>,
        err_count: usize,
    }

    let mut expr_cache: Vec<ExprCache> =
        (0..candidate_commas.len()).map(|_| ExprCache::Unparsed).collect();

    for zero_only in [true, false] {
        let mut best: Option<Candidate> = None;

        for (i, &(c_start, c_end)) in candidate_commas.iter().enumerate() {
            if matches!(expr_cache[i], ExprCache::Unparsed) {
                let left = &args_text[..c_start];
                expr_cache[i] = if left.trim().is_empty() {
                    ExprCache::Empty
                } else {
                    let expr_wrapped = format!("{MACRO_EXPR_PREFIX}{left}\n); }}");
                    let parse = SourceFile::parse(&expr_wrapped, Edition::Edition2024);
                    let has_init = find_first_fn_let_init(&parse.tree()).is_some();
                    let errs = parse.errors().len() + usize::from(!has_init);
                    ExprCache::Parsed {
                        c_start,
                        c_end,
                        parse,
                        errs,
                    }
                };
            }

            let ExprCache::Parsed {
                c_start: expr_end,
                c_end: pat_start,
                errs: expr_errs,
                ..
            } = expr_cache[i]
            else {
                continue;
            };

            let pat_and_tail_options = std::iter::once((no_tail_pat_end, None)).chain(
                candidate_commas[i + 1..]
                    .iter()
                    .map(|&(p_end, t_start)| (p_end, Some(t_start))),
            );

            for (pat_end, tail_start) in pat_and_tail_options {
                let limit = if zero_only {
                    1
                } else {
                    best.as_ref().map_or(usize::MAX, |b| b.err_count)
                };
                if expr_errs >= limit {
                    break;
                }

                let pat_raw = &args_text[pat_start..pat_end];
                if pat_raw.trim().is_empty() {
                    continue;
                }
                if let Some(t_start) = tail_start
                    && args_text[t_start..].trim().is_empty()
                {
                    continue;
                }

                let pat_wrapped = format!("{MACRO_PAT_PREFIX}{pat_raw}\n => () }} }}");
                let pat_parse = SourceFile::parse(&pat_wrapped, Edition::Edition2024);
                let has_arm = find_first_fn_match_arm(&pat_parse.tree()).is_some();
                let pat_errs = pat_parse.errors().len() + usize::from(!has_arm);
                if expr_errs + pat_errs >= limit {
                    continue;
                }

                let tail_errs = if let Some(t_start) = tail_start {
                    let tail_raw = &args_text[t_start..];
                    let tail_wrapped = format!("{CALL_LIKE_PREFIX}{tail_raw}\n); }}");
                    let tail_parse = SourceFile::parse(&tail_wrapped, Edition::Edition2024);
                    let has_call = find_first_fn_stmt_expr(&tail_parse.tree())
                        .is_some_and(|e| matches!(e, ast::Expr::CallExpr(_)));
                    tail_parse.errors().len() + usize::from(!has_call)
                } else {
                    0
                };

                let err_count = expr_errs + pat_errs + tail_errs;
                if err_count < limit {
                    best = Some(Candidate {
                        expr_idx: i,
                        expr_end,
                        pat_start,
                        pat_end,
                        tail_start,
                        pat_parse,
                        err_count,
                    });
                    if zero_only {
                        break;
                    }
                }
            }

            if zero_only && best.is_some() {
                break;
            }
        }

        if let Some(chosen) = best {
            let ExprCache::Parsed {
                parse: expr_parse, ..
            } = std::mem::replace(&mut expr_cache[chosen.expr_idx], ExprCache::Empty)
            else {
                return None;
            };
            return Some(AssertMatchesSplit {
                expr_end: chosen.expr_end,
                pat_start: chosen.pat_start,
                pat_end: chosen.pat_end,
                tail_start: chosen.tail_start,
                expr_parse,
                pat_parse: chosen.pat_parse,
            });
        }
    }

    None
}

fn find_first_fn_stmt_expr(file: &SourceFile) -> Option<ast::Expr> {
    let f = file.items().find_map(|it| match it {
        ast::Item::Fn(f) => Some(f),
        _ => None,
    })?;
    let stmt_list = f.body()?.stmt_list()?;
    stmt_list.tail_expr().or_else(|| {
        stmt_list.statements().find_map(|s| match s {
            ast::Stmt::ExprStmt(es) => es.expr(),
            _ => None,
        })
    })
}

fn find_first_fn_let_init(file: &SourceFile) -> Option<ast::Expr> {
    let f = file.items().find_map(|it| match it {
        ast::Item::Fn(f) => Some(f),
        _ => None,
    })?;
    let stmt_list = f.body()?.stmt_list()?;
    stmt_list.statements().find_map(|s| match s {
        ast::Stmt::LetStmt(ls) => ls.initializer(),
        _ => None,
    })
}

fn find_first_fn_match_arm(file: &SourceFile) -> Option<ast::MatchArm> {
    let expr = find_first_fn_stmt_expr(file)?;
    match expr {
        ast::Expr::MatchExpr(me) => me.match_arm_list()?.arms().next(),
        _ => None,
    }
}

fn first_token_text(syntax: &SyntaxNode) -> String {
    syntax
        .first_token()
        .map(|t| t.text().to_owned())
        .unwrap_or_default()
}

fn name_text(name: &ast::Name) -> String {
    first_token_text(name.syntax())
}

fn name_ref_text(nr: &ast::NameRef) -> String {
    first_token_text(nr.syntax())
}

fn lifetime_text(lt: &ast::Lifetime) -> String {
    first_token_text(lt.syntax())
}

fn convert_bin_op(op: ast::BinaryOp) -> Option<BinOp> {
    use ra_ap_syntax::ast::{ArithOp as RaArith, BinaryOp as RaBin, CmpOp as RaCmp, LogicOp as RaLog, Ordering as RaOrd};
    Some(match op {
        RaBin::LogicOp(RaLog::And) => BinOp::And,
        RaBin::LogicOp(RaLog::Or) => BinOp::Or,
        RaBin::CmpOp(RaCmp::Eq { negated: false }) => BinOp::Eq,
        RaBin::CmpOp(RaCmp::Eq { negated: true }) => BinOp::Ne,
        RaBin::CmpOp(RaCmp::Ord {
            ordering: RaOrd::Less,
            strict: true,
        }) => BinOp::Lt,
        RaBin::CmpOp(RaCmp::Ord {
            ordering: RaOrd::Less,
            strict: false,
        }) => BinOp::Le,
        RaBin::CmpOp(RaCmp::Ord {
            ordering: RaOrd::Greater,
            strict: true,
        }) => BinOp::Gt,
        RaBin::CmpOp(RaCmp::Ord {
            ordering: RaOrd::Greater,
            strict: false,
        }) => BinOp::Ge,
        RaBin::ArithOp(RaArith::Add) => BinOp::Add,
        RaBin::ArithOp(RaArith::Sub) => BinOp::Sub,
        RaBin::ArithOp(RaArith::Mul) => BinOp::Mul,
        RaBin::ArithOp(RaArith::Div) => BinOp::Div,
        RaBin::ArithOp(RaArith::Rem) => BinOp::Rem,
        RaBin::ArithOp(RaArith::BitAnd) => BinOp::BitAnd,
        RaBin::ArithOp(RaArith::BitOr) => BinOp::BitOr,
        RaBin::ArithOp(RaArith::BitXor) => BinOp::BitXor,
        RaBin::ArithOp(RaArith::Shl) => BinOp::Shl,
        RaBin::ArithOp(RaArith::Shr) => BinOp::Shr,
        RaBin::Assignment { op: None } => BinOp::Assign,
        RaBin::Assignment {
            op: Some(RaArith::Add),
        } => BinOp::AddAssign,
        RaBin::Assignment {
            op: Some(RaArith::Sub),
        } => BinOp::SubAssign,
        RaBin::Assignment {
            op: Some(RaArith::Mul),
        } => BinOp::MulAssign,
        RaBin::Assignment {
            op: Some(RaArith::Div),
        } => BinOp::DivAssign,
        RaBin::Assignment {
            op: Some(RaArith::Rem),
        } => BinOp::RemAssign,
        RaBin::Assignment {
            op: Some(RaArith::BitAnd),
        } => BinOp::BitAndAssign,
        RaBin::Assignment {
            op: Some(RaArith::BitOr),
        } => BinOp::BitOrAssign,
        RaBin::Assignment {
            op: Some(RaArith::BitXor),
        } => BinOp::BitXorAssign,
        RaBin::Assignment {
            op: Some(RaArith::Shl),
        } => BinOp::ShlAssign,
        RaBin::Assignment {
            op: Some(RaArith::Shr),
        } => BinOp::ShrAssign,
    })
}

/// Parses a complete Tine/Rust source file using Edition 2024.
pub fn parse(src: &str) -> ParseOutput {
    let source_map = SourceMap::new(src);
    let parsed = SourceFile::parse(src, Edition::Edition2024);
    let mut errors = Vec::new();
    let program = {
        let mut ctx = LowerCtx::new(&mut errors);
        ctx.push_ra_errors(parsed.errors());
        ctx.lower_source_file(&parsed.tree())
    };
    suppress_cascading_errors(Some(&parsed.tree()), Some(&source_map), &mut errors);
    ParseOutput {
        program,
        source_map,
        errors,
    }
}

/// Parses a standalone Rust expression fragment without exposing `ra_ap_syntax`.
pub fn parse_expr(src: &str) -> (Option<Expr>, Vec<SyntaxError>) {
    if src.trim().is_empty() {
        return (
            None,
            vec![SyntaxError::new("expected expression", Span::new(0, 0))],
        );
    }
    let wrapped = format!("{MACRO_EXPR_PREFIX}{src}\n); }}");
    let parsed = SourceFile::parse(&wrapped, Edition::Edition2024);
    let mut errors = Vec::new();
    let remap = SpanRemap {
        orig_inner_start: 0,
        inner_len: src.len() as u32,
        prefix_len: MACRO_EXPR_PREFIX.len() as u32,
    };
    let mut ctx = LowerCtx::new(&mut errors);
    let mut sub_ctx = ctx.with_remap(remap);
    sub_ctx.push_ra_errors(parsed.errors());
    let expr = find_first_fn_let_init(&parsed.tree())
        .map(|e| match e {
            ast::Expr::ParenExpr(pe) => pe.expr().unwrap_or(ast::Expr::ParenExpr(pe)),
            other => other,
        })
        .map(|e| sub_ctx.lower_expr(e));
    let sm = SourceMap::new(src);
    suppress_cascading_errors(None, Some(&sm), &mut errors);
    (expr, errors)
}

/// Parses a comma-separated list of expressions (useful for macro-like argument lists).
pub fn parse_expr_list(src: &str) -> (Vec<Expr>, Vec<SyntaxError>) {
    if src.trim().is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut errors = Vec::new();
    let mut ctx = LowerCtx::new(&mut errors);
    let exprs = match ctx.parse_call_like_args(src, Span::new(0, src.len() as u32)) {
        Some(list) => list
            .into_iter()
            .map(|(e, remap)| {
                let mut sub = ctx.with_remap(remap);
                sub.lower_expr(e)
            })
            .collect(),
        None => Vec::new(),
    };
    let sm = SourceMap::new(src);
    suppress_cascading_errors(None, Some(&sm), &mut errors);
    (exprs, errors)
}

/// Parses a standalone Rust pattern fragment without exposing `ra_ap_syntax`.
pub fn parse_pat(src: &str) -> (Option<Pat>, Vec<SyntaxError>) {
    if src.trim().is_empty() {
        return (
            None,
            vec![SyntaxError::new("expected pattern", Span::new(0, 0))],
        );
    }
    let wrapped = format!("{MACRO_PAT_PREFIX}{src}\n => () }} }}");
    let parsed = SourceFile::parse(&wrapped, Edition::Edition2024);
    let mut errors = Vec::new();
    let remap = SpanRemap {
        orig_inner_start: 0,
        inner_len: src.len() as u32,
        prefix_len: MACRO_PAT_PREFIX.len() as u32,
    };
    let mut ctx = LowerCtx::new(&mut errors);
    let mut sub_ctx = ctx.with_remap(remap);
    sub_ctx.push_ra_errors(parsed.errors());
    let pat = find_first_fn_match_arm(&parsed.tree())
        .and_then(|arm| arm.pat())
        .map(|p| sub_ctx.lower_pat(p));
    let sm = SourceMap::new(src);
    suppress_cascading_errors(None, Some(&sm), &mut errors);
    (pat, errors)
}

/// Parses a standalone Rust type fragment without exposing `ra_ap_syntax`.
pub fn parse_ty(src: &str) -> (Option<Ty>, Vec<SyntaxError>) {
    if src.trim().is_empty() {
        return (
            None,
            vec![SyntaxError::new("expected type", Span::new(0, 0))],
        );
    }
    const PREFIX: &str = "fn __t() { let _: \n";
    let wrapped = format!("{PREFIX}{src}\n; }}");
    let parsed = SourceFile::parse(&wrapped, Edition::Edition2024);
    let mut errors = Vec::new();
    let remap = SpanRemap {
        orig_inner_start: 0,
        inner_len: src.len() as u32,
        prefix_len: PREFIX.len() as u32,
    };
    let mut ctx = LowerCtx::new(&mut errors);
    let mut sub_ctx = ctx.with_remap(remap);
    sub_ctx.push_ra_errors(parsed.errors());
    let ty = parsed
        .tree()
        .items()
        .find_map(|it| match it {
            ast::Item::Fn(f) => f.body()?.stmt_list()?.statements().find_map(|s| match s {
                ast::Stmt::LetStmt(ls) => ls.ty(),
                _ => None,
            }),
            _ => None,
        })
        .map(|t| sub_ctx.lower_ty(t));
    let sm = SourceMap::new(src);
    suppress_cascading_errors(None, Some(&sm), &mut errors);
    (ty, errors)
}

fn humanize_ra_error_message(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        // Preserve quoted/backticked spans verbatim.
        if b == b'`' || b == b'"' {
            let quote = b;
            out.push(quote as char);
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                if quote == b'"' && c == b'\\' && i + 1 < bytes.len() {
                    out.push(c as char);
                    out.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                out.push(c as char);
                i += 1;
                if c == quote {
                    break;
                }
            }
            continue;
        }
        let is_word_start = b.is_ascii_uppercase()
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'));
        if is_word_start {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_uppercase() || bytes[i].is_ascii_digit() || bytes[i] == b'_')
            {
                i += 1;
            }
            // Only replace if the entire identifier is uppercase/digits/underscore (not e.g. CamelCase).
            let whole_ident = i >= bytes.len() || !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_');
            let word = &raw[start..i];
            if whole_ident && let Some(human) = humanize_syntax_kind_name(word) {
                out.push_str(&human);
                continue;
            }
            out.push_str(word);
            continue;
        }
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn humanize_syntax_kind_name(name: &str) -> Option<std::borrow::Cow<'static, str>> {
    use std::borrow::Cow;
    let static_str = match name {
        "EOF" => "end of file",
        "DOLLAR" => "'$'",
        "SEMICOLON" => "';'",
        "COMMA" => "','",
        "L_PAREN" => "'('",
        "R_PAREN" => "')'",
        "L_CURLY" | "L_BRACE" => "'{'",
        "R_CURLY" | "R_BRACE" => "'}'",
        "L_BRACK" => "'['",
        "R_BRACK" => "']'",
        "L_ANGLE" => "'<'",
        "R_ANGLE" => "'>'",
        "AT" => "'@'",
        "POUND" => "'#'",
        "TILDE" => "'~'",
        "QUESTION" => "'?'",
        "AMP" => "'&'",
        "PIPE" => "'|'",
        "PLUS" => "'+'",
        "STAR" => "'*'",
        "SLASH" => "'/'",
        "CARET" => "'^'",
        "PERCENT" => "'%'",
        "UNDERSCORE" => "'_'",
        "DOT" => "'.'",
        "DOT2" => "'..'",
        "DOT3" => "'...'",
        "DOT2EQ" => "'..='",
        "COLON" => "':'",
        "COLON2" => "'::'",
        "EQ" => "'='",
        "EQ2" => "'=='",
        "FAT_ARROW" => "'=>'",
        "BANG" => "'!'",
        "NEQ" => "'!='",
        "MINUS" => "'-'",
        "THIN_ARROW" => "'->'",
        "LTEQ" => "'<='",
        "GTEQ" => "'>='",
        "PLUSEQ" => "'+='",
        "MINUSEQ" => "'-='",
        "PIPEEQ" => "'|='",
        "AMPEQ" => "'&='",
        "CARETEQ" => "'^='",
        "SLASHEQ" => "'/='",
        "STAREQ" => "'*='",
        "PERCENTEQ" => "'%='",
        "AMP2" => "'&&'",
        "PIPE2" => "'||'",
        "SHL" => "'<<'",
        "SHR" => "'>>'",
        "SHLEQ" => "'<<='",
        "SHREQ" => "'>>='",
        "SELF_TYPE_KW" => "'Self'",
        "SELF_KW" => "'self'",
        "IDENT" => "identifier",
        "LIFETIME_IDENT" => "lifetime",
        "INT_NUMBER" => "integer literal",
        "FLOAT_NUMBER" => "float literal",
        "STRING" => "string literal",
        "CHAR" => "character literal",
        "BYTE" => "byte literal",
        "BYTE_STRING" => "byte string literal",
        "C_STRING" => "C string literal",
        "NEWLINE" => "newline",
        "WHITESPACE" => "whitespace",
        "COMMENT" | "INNER_DOC_COMMENT" | "OUTER_DOC_COMMENT" => "comment",
        "ERROR" => "invalid token",
        "SHEBANG" => "shebang",
        "FRONTMATTER" => "frontmatter",
        _ => {
            if let Some(prefix) = name.strip_suffix("_KW")
                && !prefix.is_empty()
            {
                return Some(Cow::Owned(format!("'{}'", prefix.to_ascii_lowercase())));
            }
            return None;
        }
    };
    Some(Cow::Borrowed(static_str))
}

fn enclosing_stmt_unit(tree: &SourceFile, span: Span) -> Option<TextRange> {
    let root = tree.syntax();
    let max_offset = u32::from(root.text_range().end());
    let offset = ra_ap_syntax::TextSize::from(span.start.min(max_offset));
    let token = match root.token_at_offset(offset) {
        ra_ap_syntax::TokenAtOffset::None => return None,
        ra_ap_syntax::TokenAtOffset::Single(t) => t,
        ra_ap_syntax::TokenAtOffset::Between(left, right) => {
            if right.kind().is_trivia() { left } else { right }
        }
    };
    let mut macro_call_range: Option<TextRange> = None;
    for anc in token.parent_ancestors() {
        let k = anc.kind();
        if k == SyntaxKind::MACRO_CALL && macro_call_range.is_none() {
            macro_call_range = Some(anc.text_range());
        }
        if matches!(
            k,
            SyntaxKind::LET_STMT
                | SyntaxKind::EXPR_STMT
                | SyntaxKind::PARAM_LIST
                | SyntaxKind::GENERIC_PARAM_LIST
                | SyntaxKind::WHERE_CLAUSE
                | SyntaxKind::RET_TYPE
                | SyntaxKind::RECORD_FIELD_LIST
                | SyntaxKind::VARIANT_LIST
                | SyntaxKind::USE
                | SyntaxKind::TYPE_ALIAS
                | SyntaxKind::CONST
                | SyntaxKind::STATIC
                | SyntaxKind::EXTERN_CRATE
                | SyntaxKind::MACRO_DEF
        ) {
            return Some(anc.text_range());
        }
        if matches!(
            k,
            SyntaxKind::BLOCK_EXPR
                | SyntaxKind::STMT_LIST
                | SyntaxKind::ITEM_LIST
                | SyntaxKind::SOURCE_FILE
        ) {
            break;
        }
    }
    macro_call_range
}

fn enclosing_block_or_fn_range(tree: &SourceFile, span: Span) -> Option<TextRange> {
    let root = tree.syntax();
    let max_offset = u32::from(root.text_range().end());
    let offset = ra_ap_syntax::TextSize::from(span.start.min(max_offset));
    let token = match root.token_at_offset(offset) {
        ra_ap_syntax::TokenAtOffset::None => return None,
        ra_ap_syntax::TokenAtOffset::Single(t) => t,
        ra_ap_syntax::TokenAtOffset::Between(left, right) => {
            if right.kind().is_trivia() { left } else { right }
        }
    };
    for anc in token.parent_ancestors() {
        if matches!(anc.kind(), SyntaxKind::FN | SyntaxKind::STRUCT | SyntaxKind::ENUM | SyntaxKind::IMPL | SyntaxKind::TRAIT) {
            return Some(anc.text_range());
        }
    }
    None
}

fn is_unclosed_delimiter_error(msg: &str) -> bool {
    msg.contains("expected ')'")
        || msg.contains("expected ']'")
        || msg.contains("expected '}'")
        || msg.contains("unclosed")
        || msg.contains("Missing trailing")
}

fn is_closing_cascade_error(msg: &str) -> bool {
    msg.starts_with("expected '}'")
        || msg.starts_with("expected ')'")
        || msg.starts_with("expected ']'")
        || msg.starts_with("expected ';'")
        || msg == "expected expression"
        || msg == "expected an item"
}

fn suppress_cascading_errors(
    tree: Option<&SourceFile>,
    source_map: Option<&SourceMap>,
    errors: &mut Vec<SyntaxError>,
) {
    if errors.len() <= 1 {
        return;
    }
    errors.sort_by_key(|e| (e.span.start, e.span.end));

    struct Kept {
        span: Span,
        line: Option<u32>,
        unit: Option<TextRange>,
        item: Option<TextRange>,
        unclosed_delim: bool,
    }

    let eof_start = source_map.map(|sm| sm.source().trim_end().len() as u32);
    let mut kept: Vec<Kept> = Vec::with_capacity(errors.len());
    let mut out = Vec::with_capacity(errors.len());

    for err in errors.drain(..) {
        let line = source_map.map(|sm| sm.line_col(err.span.start).line);
        let unit = tree.and_then(|t| enclosing_stmt_unit(t, err.span));
        let item = tree.and_then(|t| enclosing_block_or_fn_range(t, err.span));
        let is_eof = eof_start.is_some_and(|eof| err.span.start >= eof);

        let suppress = kept.iter().any(|prev| {
            // 1. Same offset or overlapping span.
            if err.span.start == prev.span.start
                || (prev.span.end > prev.span.start && err.span.start < prev.span.end)
            {
                return true;
            }
            // 2. Same enclosing statement/header/macro unit.
            if let (Some(u1), Some(u2)) = (prev.unit, unit)
                && u1 == u2
            {
                return true;
            }
            // 3. Same source line unless in clearly separate, non-overlapping statement units.
            if let (Some(l1), Some(l2)) = (prev.line, line)
                && l1 == l2
            {
                let separate_units = match (prev.unit, unit) {
                    (Some(u1), Some(u2)) => u1.end() <= u2.start() || u2.end() <= u1.start(),
                    _ => false,
                };
                if !separate_units {
                    return true;
                }
            }
            // 4. Cascading closing/EOF error after an unclosed delimiter in the same item (or at EOF).
            prev.unclosed_delim
                && is_closing_cascade_error(&err.message)
                && (is_eof || (prev.item.is_some() && prev.item == item))
        });

        if !suppress {
            kept.push(Kept {
                span: err.span,
                line,
                unit,
                item,
                unclosed_delim: is_unclosed_delimiter_error(&err.message),
            });
            out.push(err);
        }
    }

    *errors = out;
}
