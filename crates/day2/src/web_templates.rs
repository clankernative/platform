use crate::{digest, output_schema::Type};
use anyhow::{Context, Result, bail, ensure};
use day2_assets as assets;
use html5gum::{DefaultEmitter, Token, Tokenizer};
use minijinja::{AutoEscape, Environment, UndefinedBehavior, machinery::ast};
use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    path::Path,
    sync::{Arc, Mutex},
};

const MAX_FILE_BYTES: u64 = 256 * 1024;
const MAX_PACK_BYTES: u64 = 2 * 1024 * 1024;
const MAX_FILES: usize = 128;
const MAX_HTML_BYTES: usize = 512 * 1024;
const MAX_VARIANTS: usize = 256;
const MARKER: &str = "day2templatevalue";
const VOID: &[&str] = &["area", "br", "col", "hr", "img", "input", "wbr"];

pub type Catalog = BTreeMap<String, Template>;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Template {
    pub digest: String,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub presentations: crate::presentation::Catalog,
}

fn path_name(path: &str) -> Result<()> {
    ensure!(
        path.len() <= 512
            && path.ends_with(".html")
            && path.split('/').count() <= 8
            && path.split('/').all(|part| {
                !part.is_empty()
                    && part.len() <= 80
                    && !part.starts_with('.')
                    && part.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
                    })
            }),
        "template_path: expected a relative .html path inside ui/"
    );
    ensure!(
        path.starts_with("pages/") || path.starts_with("components/"),
        "template_path: place templates in ui/pages/ or ui/components/"
    );
    Ok(())
}

pub fn validate(catalog: &Catalog) -> Result<()> {
    ensure!(catalog.len() <= MAX_FILES, "template_count_budget");
    let mut total = 0;
    for (path, template) in catalog {
        path_name(path)?;
        assets::hash_part(&template.digest)?;
        crate::presentation::validate_catalog(&template.presentations)?;
        ensure!(template.bytes <= MAX_FILE_BYTES, "template_file_budget");
        total += template.bytes;
    }
    ensure!(total <= MAX_PACK_BYTES, "template_pack_budget");
    Ok(())
}

pub(crate) fn blob_name(template: &Template) -> Result<String> {
    Ok(format!("{}.html", assets::hash_part(&template.digest)?))
}

pub fn read_blob(directory: &Path, template: &Template) -> Result<String> {
    let directory = directory.join("web_templates");
    ensure!(
        fs::symlink_metadata(&directory)?.file_type().is_dir(),
        "template_directory_type"
    );
    let bytes = assets::read_regular(&directory.join(blob_name(template)?), MAX_FILE_BYTES)?;
    ensure!(
        bytes.len() as u64 == template.bytes && digest(&bytes) == template.digest,
        "template_digest_mismatch"
    );
    String::from_utf8(bytes).context("template_utf8")
}

fn sources(directory: &Path, catalog: &Catalog) -> Result<BTreeMap<String, String>> {
    validate(catalog)?;
    catalog
        .iter()
        .map(|(path, template)| Ok((path.clone(), read_blob(directory, template)?)))
        .collect()
}

pub fn validate_blobs(directory: &Path, catalog: &Catalog) -> Result<()> {
    for (path, source) in sources(directory, catalog)? {
        parse(&source, &path)?;
    }
    Ok(())
}

pub fn package(source: &Path, target: &Path) -> Result<Catalog> {
    match fs::symlink_metadata(source) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Catalog::new()),
        metadata => ensure!(metadata?.file_type().is_dir(), "template_source_directory"),
    }
    let mut sources = BTreeMap::new();
    collect(source, "", &mut sources)?;
    let presentations = crate::presentation::read_declarations(source)?;
    let catalog: Catalog = sources
        .iter()
        .map(|(path, source)| {
            (
                path.clone(),
                Template {
                    digest: digest(source.as_bytes()),
                    bytes: source.len() as u64,
                    presentations: presentations.clone(),
                },
            )
        })
        .collect();
    validate(&catalog)?;
    for (path, source) in &sources {
        parse(source, path)?;
    }
    if !catalog.is_empty() {
        fs::create_dir_all(target.join("web_templates"))?;
        for (path, template) in &catalog {
            fs::write(
                target.join("web_templates").join(blob_name(template)?),
                &sources[path],
            )?;
        }
    }
    Ok(catalog)
}

fn collect(directory: &Path, prefix: &str, output: &mut BTreeMap<String, String>) -> Result<()> {
    ensure!(
        prefix.split('/').count() <= 8 && fs::symlink_metadata(directory)?.file_type().is_dir(),
        "template_directory_depth_or_type"
    );
    let mut entries = fs::read_dir(directory)?.collect::<io::Result<Vec<_>>>()?;
    ensure!(entries.len() <= MAX_FILES, "template_directory_budget");
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("template_filename"))?;
        let path = format!("{prefix}{name}");
        let kind = entry.file_type()?;
        ensure!(!kind.is_symlink(), "template_symlink_forbidden");
        if kind.is_dir() {
            collect(&entry.path(), &format!("{path}/"), output)?;
        } else {
            ensure!(kind.is_file(), "template_special_file_forbidden");
            if !name.ends_with(".html") {
                continue;
            }
            path_name(&path)?;
            ensure!(output.len() < MAX_FILES, "template_count_budget");
            let source = String::from_utf8(assets::read_regular(&entry.path(), MAX_FILE_BYTES)?)?;
            ensure!(
                output.values().map(String::len).sum::<usize>() + source.len()
                    <= MAX_PACK_BYTES as usize,
                "template_pack_budget"
            );
            output.insert(path, source);
        }
    }
    Ok(())
}

pub fn copy_blobs(source: &Path, target: &Path, catalog: &Catalog) -> Result<()> {
    validate_blobs(source, catalog)?;
    if !catalog.is_empty() {
        fs::create_dir_all(target.join("web_templates"))?;
        for template in catalog.values() {
            fs::write(
                target.join("web_templates").join(blob_name(template)?),
                read_blob(source, template)?,
            )?;
        }
    }
    Ok(())
}

fn handles(catalog: &Catalog) -> Result<BTreeMap<String, String>> {
    validate(catalog)?;
    let mut handles = BTreeMap::new();
    for path in catalog.keys().filter(|path| path.starts_with("pages/")) {
        let stem = path
            .strip_prefix("pages/")
            .and_then(|path| path.strip_suffix(".html"))
            .context("template_handle_path")?;
        for part in stem.split('/') {
            day2_contracts::names::identifier(part)
                .context("template_handle_requires_snake_case_page_path")?;
        }
        let handle = stem.replace('/', "_");
        day2_contracts::names::identifier(&handle)?;
        ensure!(
            handle != "path" && handles.insert(handle.clone(), path.clone()).is_none(),
            "template_handle_collision_or_reserved: {handle}"
        );
    }
    Ok(handles)
}

pub fn validate_handles(catalog: &Catalog) -> Result<()> {
    handles(catalog)?;
    Ok(())
}

pub fn roc_module(catalog: &Catalog) -> Result<String> {
    let mut code = "import pf.Template\n\nTemplates :: [].{\n".to_owned();
    for handle in handles(catalog)?.keys() {
        code.push_str(&format!(
            "    {handle} : Template\n    {handle} = Template.{handle}\n"
        ));
    }
    code.push_str("}\n");
    Ok(code)
}

pub fn roc_sdk_module(catalog: &Catalog) -> Result<String> {
    let mut code =
        "Template :: { file : Str }.{\n    path : Template -> Str\n    path = |template| template.file\n"
            .to_owned();
    for (handle, path) in handles(catalog)? {
        code.push_str(&format!(
            "    {handle} : Template\n    {handle} = {{ file: {} }}\n",
            serde_json::to_string(&path)?
        ));
    }
    code.push_str("}\n");
    Ok(code)
}

fn parse<'a>(source: &'a str, path: &'a str) -> Result<ast::Stmt<'a>> {
    ensure!(!source.contains(MARKER), "template_reserved_marker");
    minijinja::machinery::parse(source, path, Default::default(), Default::default())
        .with_context(|| format!("ui/{path}: template syntax"))
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RootFieldPath(Vec<String>);

#[derive(Clone, Debug)]
struct Variant {
    markup: String,
    cases: BTreeMap<RootFieldPath, bool>,
}

#[derive(Clone)]
struct Dynamic {
    shape: Type,
    asset: bool,
    navigation: bool,
    image: bool,
    literal: Option<String>,
}

struct Analysis<'a> {
    sources: &'a BTreeMap<String, String>,
    assets: &'a assets::Catalog,
    stack: Vec<String>,
    dynamic: BTreeMap<String, Dynamic>,
    routes: Option<&'a crate::routing::Catalog>,
    repeated_live_regions: bool,
    repeated_live_forms: bool,
    presentations: crate::presentation::Catalog,
    root_fields: BTreeSet<String>,
}

fn integer_literal(value: &minijinja::Value) -> bool {
    let raw = value.to_string();
    value.kind() == minijinja::value::ValueKind::Number
        && raw
            .strip_prefix('-')
            .unwrap_or(&raw)
            .bytes()
            .all(|b| b.is_ascii_digit())
        && !raw.is_empty()
}

fn scalar(shape: &Type) -> bool {
    matches!(
        shape,
        Type::String
            | Type::Integer
            | Type::Boolean
            | Type::ModelReference { .. }
            | Type::RowVersion
            | Type::StandardText { .. }
    )
}

impl Analysis<'_> {
    fn navigation(&self, expr: &ast::Expr<'_>, context: &Type) -> Result<bool> {
        let ast::Expr::Call(call) = expr else {
            return Ok(false);
        };
        let ast::Expr::GetAttr(method) = &call.expr else {
            return Ok(false);
        };
        let ast::Expr::Var(namespace) = &method.expr else {
            return Ok(false);
        };
        if !["routes", "platform"].contains(&namespace.id) {
            return Ok(false);
        }
        let catalog = self
            .routes
            .context("template_routes_require_explicit_routing")?;
        if namespace.id == "platform" {
            if method.name == "freetool_credentials" {
                let [ast::CallArg::Kwarg("resource_id", value)] = call.args.as_slice() else {
                    bail!("template_freetool_credentials_resource_argument_required")
                };
                ensure!(
                    self.expression(value, context)? == Type::String,
                    "template_freetool_credentials_resource_string_required"
                );
                return Ok(true);
            }
            ensure!(
                ["audit", "docs", "openapi"].contains(&method.name) && call.args.is_empty(),
                "template_unknown_platform_navigation"
            );
            return Ok(true);
        }
        let route = catalog
            .navigation_input(method.name)
            .with_context(|| format!("template_unknown_route: {}", method.name))?;
        let mut supplied = BTreeSet::new();
        for argument in &call.args {
            let ast::CallArg::Kwarg(name, value) = argument else {
                bail!("template_route_keyword_arguments_required")
            };
            ensure!(
                supplied.insert(*name),
                "template_duplicate_route_argument: {name}"
            );
            let kind = route.input.fields.get(*name).with_context(|| {
                format!("template_unknown_route_argument: {}.{name}", method.name)
            })?;
            ensure!(
                self.expression(value, context)? == input_type(kind)?,
                "template_route_argument_type: {}.{name}",
                method.name
            );
        }
        for name in route.required {
            ensure!(
                supplied.contains(name),
                "template_missing_route_argument: {}.{name}",
                method.name
            );
        }
        Ok(true)
    }

    fn expression(&self, expr: &ast::Expr<'_>, context: &Type) -> Result<Type> {
        use ast::{BinOpKind as B, Expr as E, UnaryOpKind as U};
        match expr {
            E::Var(var) => match context {
                Type::Record(fields) => fields
                    .get(var.id)
                    .cloned()
                    .with_context(|| format!("template_unknown_field: {}", var.id)),
                _ => bail!("template_context_record_required"),
            },
            E::GetAttr(attr) => match self.expression(&attr.expr, context)? {
                Type::Record(fields) => fields
                    .get(attr.name)
                    .cloned()
                    .with_context(|| format!("template_unknown_field: {}", attr.name)),
                _ => bail!("template_field_access_requires_record: {}", attr.name),
            },
            E::Const(value) if value.value.as_str().is_some() => Ok(Type::String),
            E::Const(value) if value.value.kind() == minijinja::value::ValueKind::Bool => {
                Ok(Type::Boolean)
            }
            E::Const(value) if value.value.as_i64().is_some() => Ok(Type::Integer),
            E::Map(record) => {
                ensure!(record.keys.len() <= 64, "template_record_field_budget");
                let mut fields = BTreeMap::new();
                for (key, value) in record.keys.iter().zip(&record.values) {
                    let E::Const(key) = key else {
                        bail!("template_record_key_literal")
                    };
                    let key = key.value.as_str().context("template_record_key_literal")?;
                    ensure!(
                        !key.is_empty()
                            && key.len() <= 64
                            && key
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'),
                        "template_record_key"
                    );
                    ensure!(
                        fields
                            .insert(key.into(), self.expression(value, context)?)
                            .is_none(),
                        "template_record_duplicate_key"
                    );
                }
                Ok(Type::Record(fields))
            }
            E::Call(call) => {
                let E::Var(function) = &call.expr else {
                    bail!("template_function_not_admitted")
                };
                match function.id {
                    "ui_scene" => {
                        let [ast::CallArg::Pos(E::Const(id)), ast::CallArg::Pos(data)] =
                            call.args.as_slice()
                        else {
                            bail!("template_ui_scene_arguments")
                        };
                        let id = id.value.as_str().context("template_ui_scene_id_literal")?;
                        let contract = self
                            .presentations
                            .get(id)
                            .context("template_ui_scene_not_declared")?;
                        ensure!(
                            self.expression(data, context)? == contract.input,
                            "template_ui_scene_input_type"
                        );
                        Ok(contract.output.clone())
                    }
                    "ui_text" => {
                        let [
                            ast::CallArg::Pos(value),
                            ast::CallArg::Pos(E::Const(policy)),
                            ast::CallArg::Pos(E::Const(minimum)),
                            ast::CallArg::Pos(E::Const(maximum)),
                        ] = call.args.as_slice()
                        else {
                            bail!("template_ui_text_arguments")
                        };
                        let policy = policy
                            .value
                            .as_str()
                            .context("template_ui_text_policy_literal")?;
                        ensure!(
                            matches!(policy, "nonblank" | "plain" | "multiline"),
                            "template_ui_text_policy"
                        );
                        ensure!(
                            matches!(value, E::Const(_) | E::Var(_) | E::GetAttr(_)),
                            "template_ui_text_value_operand"
                        );
                        let value_type = self.expression(value, context)?;
                        ensure!(
                            scalar(&value_type) || matches!(value_type, Type::Unsigned(_)),
                            "template_ui_text_value_type"
                        );
                        let min = minimum
                            .value
                            .as_i64()
                            .context("template_ui_text_minimum_literal")?;
                        let max = maximum
                            .value
                            .as_i64()
                            .context("template_ui_text_maximum_literal")?;
                        ensure!(
                            min >= 0 && max >= 0 && (max == 0 || max >= min),
                            "template_ui_text_grapheme_bounds"
                        );
                        Ok(Type::String)
                    }
                    "ui_key" => {
                        let [ast::CallArg::Pos(value)] = call.args.as_slice() else {
                            bail!("template_ui_key_arguments")
                        };
                        ensure!(
                            matches!(value, E::Var(_) | E::GetAttr(_))
                                && matches!(
                                    self.expression(value, context)?,
                                    Type::String
                                        | Type::Integer
                                        | Type::Unsigned(_)
                                        | Type::ModelReference { .. }
                                ),
                            "template_ui_key_field_required"
                        );
                        Ok(Type::String)
                    }
                    "ui_integer" => {
                        let [
                            ast::CallArg::Pos(value),
                            ast::CallArg::Pos(E::Const(minimum)),
                            ast::CallArg::Pos(E::Const(maximum)),
                        ] = call.args.as_slice()
                        else {
                            bail!("template_ui_integer_arguments")
                        };
                        ensure!(
                            matches!(value, E::Var(_) | E::GetAttr(_))
                                && matches!(
                                    self.expression(value, context)?,
                                    Type::Integer | Type::Unsigned(_)
                                ),
                            "template_ui_integer_field_required"
                        );
                        ensure!(
                            integer_literal(&minimum.value) && integer_literal(&maximum.value),
                            "template_ui_integer_bounds_literal"
                        );
                        ensure!(
                            crate::ui_values::compare_number_literals(
                                &minimum.value.to_string(),
                                &maximum.value.to_string()
                            )? <= 0,
                            "template_ui_integer_bounds_order"
                        );
                        Ok(Type::String)
                    }
                    "ui_number" => {
                        let [
                            ast::CallArg::Pos(value),
                            ast::CallArg::Pos(minimum),
                            ast::CallArg::Pos(maximum),
                            ast::CallArg::Pos(E::Const(exclusive)),
                        ] = call.args.as_slice()
                        else {
                            bail!("template_ui_number_arguments")
                        };
                        ensure!(
                            matches!(value, E::Var(_) | E::GetAttr(_))
                                && matches!(
                                    self.expression(value, context)?,
                                    Type::Integer | Type::Unsigned(_) | Type::String
                                ),
                            "template_ui_number_field_required"
                        );
                        for bound in [minimum, maximum] {
                            match bound {
                                E::Const(value) if value.value.is_none() => {}
                                E::Const(value) => ensure!(
                                    crate::ui_values::valid_number_literal(
                                        &value.value.to_string()
                                    ),
                                    "template_ui_number_bound_literal"
                                ),
                                E::Var(_) | E::GetAttr(_) => ensure!(
                                    matches!(
                                        self.expression(bound, context)?,
                                        Type::Integer | Type::Unsigned(_)
                                    ),
                                    "template_ui_number_bound_type"
                                ),
                                _ => bail!("template_ui_number_bound_type"),
                            }
                        }
                        if let (E::Const(min), E::Const(max)) = (minimum, maximum)
                            && !min.value.is_none()
                            && !max.value.is_none()
                        {
                            ensure!(
                                crate::ui_values::compare_number_literals(
                                    &min.value.to_string(),
                                    &max.value.to_string()
                                )? <= 0,
                                "template_ui_number_bounds_order"
                            );
                        }
                        ensure!(
                            exclusive.value.kind() == minijinja::value::ValueKind::Bool,
                            "template_ui_number_exclusive_literal"
                        );
                        Ok(Type::String)
                    }
                    "ui_compare" => {
                        let [ast::CallArg::Pos(left), ast::CallArg::Pos(right)] =
                            call.args.as_slice()
                        else {
                            bail!("template_ui_compare_arguments")
                        };
                        for operand in [left, right] {
                            ensure!(
                                matches!(operand, E::Var(_) | E::GetAttr(_))
                                    && matches!(
                                        self.expression(operand, context)?,
                                        Type::Integer | Type::Unsigned(_)
                                    ),
                                "template_ui_compare_operand_type"
                            );
                        }
                        Ok(Type::Integer)
                    }
                    "ui_image" => {
                        let [ast::CallArg::Pos(value)] = call.args.as_slice() else {
                            bail!("template_ui_image_arguments")
                        };
                        ensure!(
                            matches!(value, E::Var(_) | E::GetAttr(_) | E::Const(_))
                                && self.expression(value, context)? == Type::String,
                            "template_ui_image_string_required"
                        );
                        if let E::Const(literal) = value {
                            crate::ui_values::validate_remote_image_source(
                                literal
                                    .value
                                    .as_str()
                                    .context("template_ui_image_literal")?,
                            )?;
                        }
                        Ok(Type::String)
                    }
                    "asset" => {
                        let [ast::CallArg::Pos(E::Const(key))] = call.args.as_slice() else {
                            bail!("template_asset_literal_required");
                        };
                        let key = key
                            .value
                            .as_str()
                            .context("template_asset_literal_required")?;
                        ensure!(
                            self.assets.contains_key(key),
                            "template_unknown_asset: {key}"
                        );
                        Ok(Type::String)
                    }
                    _ => bail!("template_function_not_admitted"),
                }
            }
            E::Filter(filter) => {
                ensure!(
                    filter.name == "length" && filter.args.is_empty(),
                    "template_filter_not_admitted: {}",
                    filter.name
                );
                let shape = self.expression(
                    filter.expr.as_ref().context("template_filter_value")?,
                    context,
                )?;
                ensure!(
                    matches!(shape, Type::String | Type::List(_)),
                    "template_length_requires_list_or_string"
                );
                Ok(Type::Integer)
            }
            E::UnaryOp(op) => {
                let shape = self.expression(&op.expr, context)?;
                match op.op {
                    U::Not => {
                        ensure!(shape == Type::Boolean, "template_not_requires_boolean");
                        Ok(Type::Boolean)
                    }
                    U::Neg => {
                        ensure!(shape == Type::Integer, "template_neg_requires_integer");
                        Ok(Type::Integer)
                    }
                }
            }
            E::BinOp(op) => {
                let left = self.expression(&op.left, context)?;
                let right = self.expression(&op.right, context)?;
                ensure!(
                    left == right && scalar(&left),
                    "template_operator_type_mismatch"
                );
                match op.op {
                    B::Eq | B::Ne => Ok(Type::Boolean),
                    B::Lt | B::Lte | B::Gt | B::Gte => {
                        ensure!(
                            matches!(left, Type::String | Type::Integer),
                            "template_comparison_type"
                        );
                        Ok(Type::Boolean)
                    }
                    B::ScAnd | B::ScOr => {
                        ensure!(left == Type::Boolean, "template_boolean_operator_type");
                        Ok(Type::Boolean)
                    }
                    B::Add | B::Sub | B::Mul | B::FloorDiv | B::Rem => {
                        ensure!(
                            left == Type::Integer,
                            "template_arithmetic_requires_integer"
                        );
                        Ok(Type::Integer)
                    }
                    _ => bail!("template_operator_not_admitted"),
                }
            }
            E::IfExpr(branch) => {
                ensure!(
                    self.expression(&branch.test_expr, context)? == Type::Boolean,
                    "template_condition_requires_boolean"
                );
                let yes = self.expression(&branch.true_expr, context)?;
                let no = self.expression(
                    branch
                        .false_expr
                        .as_ref()
                        .context("template_expression_else_required")?,
                    context,
                )?;
                ensure!(yes == no && scalar(&yes), "template_branch_type_mismatch");
                Ok(yes)
            }
            _ => bail!("template_expression_not_admitted: {}", expr.description()),
        }
    }

    fn template(&mut self, path: &str, context: &Type) -> Result<Vec<Variant>> {
        path_name(path)?;
        ensure!(
            self.stack.len() < 16 && !self.stack.iter().any(|name| name == path),
            "template_include_cycle_or_depth: {path}"
        );
        let source = self
            .sources
            .get(path)
            .with_context(|| format!("template_include_not_found: {path}"))?;
        let ast = parse(source, path)?;
        self.stack.push(path.into());
        let result = self
            .statement(&ast, context)
            .with_context(|| format!("ui/{path}"));
        self.stack.pop();
        result
    }

    fn statements(&mut self, statements: &[ast::Stmt<'_>], context: &Type) -> Result<Vec<Variant>> {
        let mut variants = vec![Variant {
            markup: String::new(),
            cases: BTreeMap::new(),
        }];
        for statement in statements {
            variants = combine(variants, self.statement(statement, context)?)?;
        }
        Ok(variants)
    }

    fn statement(&mut self, statement: &ast::Stmt<'_>, context: &Type) -> Result<Vec<Variant>> {
        use ast::{Expr as E, Stmt as S};
        match statement {
            S::Template(template) => self.statements(&template.children, context),
            S::EmitRaw(raw) => Ok(vec![Variant {
                markup: raw.raw.into(),
                cases: BTreeMap::new(),
            }]),
            S::EmitExpr(emit) => {
                let navigation = self.navigation(&emit.expr, context)?;
                let shape = if navigation {
                    Type::String
                } else {
                    self.expression(&emit.expr, context)?
                };
                ensure!(scalar(&shape), "template_output_requires_scalar");
                ensure!(self.dynamic.len() < 4096, "template_expression_budget");
                let marker = format!("{MARKER}{:06}end", self.dynamic.len());
                self.dynamic.insert(
                    marker.clone(),
                    Dynamic {
                        shape,
                        asset: !navigation && matches!(&emit.expr, E::Call(call) if matches!(&call.expr, E::Var(var) if var.id == "asset")),
                        navigation,
                        image: matches!(&emit.expr, E::Call(call) if matches!(&call.expr, E::Var(var) if var.id == "ui_image")),
                        literal: match &emit.expr {
                            E::Const(value) => value.value.as_str().map(str::to_owned),
                            _ => None,
                        },
                    },
                );
                Ok(vec![Variant {
                    markup: marker,
                    cases: BTreeMap::new(),
                }])
            }
            S::IfCond(branch) => {
                ensure!(
                    self.expression(&branch.expr, context)? == Type::Boolean,
                    "template_condition_requires_boolean"
                );
                let mut variants = self.statements(&branch.true_body, context)?;
                variants.extend(self.statements(&branch.false_body, context)?);
                ensure!(variants.len() <= MAX_VARIANTS, "template_branch_budget");
                Ok(variants)
            }
            S::ForLoop(loop_) => {
                ensure!(
                    !loop_.recursive && loop_.filter_expr.is_none(),
                    "template_recursive_or_filtered_loop_not_admitted"
                );
                let Type::List(item) = self.expression(&loop_.iter, context)? else {
                    bail!("template_loop_requires_list")
                };
                let E::Var(target) = &loop_.target else {
                    bail!("template_loop_variable_required")
                };
                let Type::Record(mut fields) = context.clone() else {
                    bail!("template_context_record_required")
                };
                ensure!(
                    ![
                        "loop",
                        "ui_text",
                        "ui_key",
                        "ui_integer",
                        "ui_number",
                        "ui_compare",
                        "ui_image",
                        "ui_scene",
                        "asset"
                    ]
                    .contains(&target.id)
                        && (self.routes.is_none() || !["routes", "platform"].contains(&target.id))
                        && !fields.contains_key(target.id),
                    "template_loop_variable_shadowing"
                );
                fields.insert(target.id.into(), *item);
                fields.insert(
                    "loop".into(),
                    Type::Record(BTreeMap::from([
                        ("index".into(), Type::Integer),
                        ("index0".into(), Type::Integer),
                        ("first".into(), Type::Boolean),
                        ("last".into(), Type::Boolean),
                        ("length".into(), Type::Integer),
                    ])),
                );
                let variants = self.statements(&loop_.body, &Type::Record(fields))?;
                // A repeated body must return to the same HTML element stack.
                // Checking this independently makes the invariant hold for every iteration.
                for variant in &variants {
                    balanced(&variant.markup)?;
                    let html = Html::parse_fragment(&variant.markup);
                    if html
                        .select(&Selector::parse("[data-live]").expect("static selector"))
                        .next()
                        .is_some()
                    {
                        self.repeated_live_regions = true;
                    }
                    if html
                        .select(&Selector::parse("form[data-command]").expect("static selector"))
                        .next()
                        .is_some()
                    {
                        self.repeated_live_forms = true;
                    }
                }
                let else_variants = self.statements(&loop_.else_body, context)?;
                let path = root_field_path(&loop_.iter)
                    .filter(|path| self.root_fields.contains(&path.0[0]));
                let mut projected = Vec::new();
                for mut variant in variants {
                    if let Some(path) = &path
                        && !constrain(&mut variant.cases, path.clone(), true)
                    {
                        continue;
                    }
                    projected.push(variant);
                }
                for mut variant in else_variants {
                    if let Some(path) = &path
                        && !constrain(&mut variant.cases, path.clone(), false)
                    {
                        continue;
                    }
                    projected.push(variant);
                }
                ensure!(projected.len() <= MAX_VARIANTS, "template_branch_budget");
                Ok(projected)
            }
            S::Include(include) => {
                ensure!(
                    !include.ignore_missing,
                    "template_optional_include_not_admitted"
                );
                let E::Const(name) = &include.name else {
                    bail!("template_include_literal_required")
                };
                self.template(
                    name.value
                        .as_str()
                        .context("template_include_literal_required")?,
                    context,
                )
            }
            _ => bail!(
                "template_statement_not_admitted: use interpolation, if, for and literal include"
            ),
        }
    }
}

fn combine(left: Vec<Variant>, right: Vec<Variant>) -> Result<Vec<Variant>> {
    const MAX_PAIR_WORK: usize = MAX_VARIANTS * MAX_VARIANTS;
    ensure!(
        left.len().saturating_mul(right.len()) <= MAX_PAIR_WORK,
        "template_variant_pair_budget"
    );
    let mut variants = Vec::new();
    for a in &left {
        for b in &right {
            let mut cases = a.cases.clone();
            if !merge_cases(&mut cases, &b.cases) {
                continue;
            }
            ensure!(
                a.markup.len() + b.markup.len() <= MAX_HTML_BYTES,
                "template_markup_budget"
            );
            variants.push(Variant {
                markup: format!("{}{}", a.markup, b.markup),
                cases,
            });
            ensure!(
                variants.len() <= MAX_VARIANTS,
                "template_branch_budget: simplify independently conditional HTML (maximum {MAX_VARIANTS} structural variants)"
            );
        }
    }
    Ok(variants)
}

fn constrain(
    cases: &mut BTreeMap<RootFieldPath, bool>,
    path: RootFieldPath,
    present: bool,
) -> bool {
    match cases.get(&path) {
        Some(existing) => *existing == present,
        None => {
            cases.insert(path, present);
            true
        }
    }
}

fn merge_cases(
    target: &mut BTreeMap<RootFieldPath, bool>,
    source: &BTreeMap<RootFieldPath, bool>,
) -> bool {
    source
        .iter()
        .all(|(path, present)| constrain(target, path.clone(), *present))
}

fn root_field_path(expr: &ast::Expr<'_>) -> Option<RootFieldPath> {
    match expr {
        ast::Expr::Var(var) => Some(RootFieldPath(vec![var.id.to_owned()])),
        ast::Expr::GetAttr(attr) => {
            let mut path = root_field_path(&attr.expr)?;
            path.0.push(attr.name.to_owned());
            Some(path)
        }
        _ => None,
    }
}

#[cfg(test)]
fn analyze<'a>(
    sources: &'a BTreeMap<String, String>,
    path: &str,
    context: &Type,
    assets: &'a assets::Catalog,
    routes: Option<&'a crate::routing::Catalog>,
) -> Result<(Analysis<'a>, Vec<String>)> {
    analyze_with_presentations(sources, path, context, assets, routes, BTreeMap::new())
}

pub fn presentation_catalog(catalog: &Catalog) -> Result<crate::presentation::Catalog> {
    let mut declarations = BTreeMap::new();
    for template in catalog.values() {
        for (id, contract) in &template.presentations {
            if let Some(previous) = declarations.insert(id.clone(), contract.clone()) {
                ensure!(
                    previous == *contract,
                    "template_presentation_contract_conflict"
                );
            }
        }
    }
    crate::presentation::validate_catalog(&declarations)?;
    Ok(declarations)
}

fn analyze_with_presentations<'a>(
    sources: &'a BTreeMap<String, String>,
    path: &str,
    context: &Type,
    assets: &'a assets::Catalog,
    routes: Option<&'a crate::routing::Catalog>,
    presentations: crate::presentation::Catalog,
) -> Result<(Analysis<'a>, Vec<String>)> {
    if let Type::Record(fields) = context {
        ensure!(
            ![
                "ui_text",
                "ui_key",
                "ui_integer",
                "ui_number",
                "ui_compare",
                "ui_image",
                "ui_scene",
                "asset"
            ]
            .iter()
            .any(|name| fields.contains_key(*name)),
            "template_reserved_context_name"
        );
    }
    if routes.is_some() {
        let Type::Record(fields) = context else {
            bail!("template_context_record_required")
        };
        ensure!(
            !["asset", "routes", "platform"]
                .iter()
                .any(|name| fields.contains_key(*name)),
            "template_reserved_context_name"
        );
    }
    let mut analysis = Analysis {
        sources,
        assets,
        stack: Vec::new(),
        dynamic: BTreeMap::new(),
        routes,
        repeated_live_regions: false,
        repeated_live_forms: false,
        presentations,
        root_fields: match context {
            Type::Record(fields) => fields.keys().cloned().collect(),
            _ => BTreeSet::new(),
        },
    };
    let variants = analysis.template(path, context)?;
    for variant in &variants {
        check_html_policy(
            &variant.markup,
            Some(&analysis.dynamic),
            routes.is_some(),
            false,
        )?;
    }
    Ok((
        analysis,
        variants.into_iter().map(|variant| variant.markup).collect(),
    ))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StartupShell {
    Cached,
    RenderBlocking,
}

pub fn validate_page(
    directory: &Path,
    catalog: &Catalog,
    path: &str,
    context: &Type,
    assets: &assets::Catalog,
) -> Result<Option<StartupShell>> {
    let sources = sources(directory, catalog)?;
    let (_, variants) = analyze_with_presentations(
        &sources,
        path,
        context,
        assets,
        None,
        presentation_catalog(catalog)?,
    )?;
    validate_startup_shell(&sources, path, assets, None, &variants)
}

pub fn validate_routed_page(
    directory: &Path,
    catalog: &Catalog,
    path: &str,
    context: &Type,
    assets: &assets::Catalog,
    routes: &crate::routing::Catalog,
) -> Result<Option<StartupShell>> {
    let sources = sources(directory, catalog)?;
    let (_, variants) = analyze_with_presentations(
        &sources,
        path,
        context,
        assets,
        Some(routes),
        presentation_catalog(catalog)?,
    )?;
    validate_startup_shell(&sources, path, assets, Some(routes), &variants)
}

// HTTP-cached documents must not carry a query result, actor, input or native
// credentials. Check the entire include/branch graph again with public branding
// as its only context. This also runs when an older builder produced the artifact.
fn validate_startup_shell(
    sources: &BTreeMap<String, String>,
    path: &str,
    assets: &assets::Catalog,
    routes: Option<&crate::routing::Catalog>,
    variants: &[String],
) -> Result<Option<StartupShell>> {
    let marker = Selector::parse("[data-ui-startup-cache], [data-ui-startup-render]").unwrap();
    if !variants.iter().any(|markup| {
        Html::parse_fragment(markup)
            .select(&marker)
            .next()
            .is_some()
    }) {
        return Ok(None);
    }
    let context = Type::Record(BTreeMap::from([(
        "company".into(),
        Type::Record(BTreeMap::from([("name".into(), Type::String)])),
    )]));
    let (_, anonymous) =
        analyze_with_presentations(sources, path, &context, assets, routes, BTreeMap::new())
            .context("startup shell must use only public branding, assets and routes")?;
    let forbidden =
        Selector::parse("form, [data-live], [data-query], [data-ui-presentation]").unwrap();
    let mut mode = None;
    for markup in &anonymous {
        let html = Html::parse_fragment(markup);
        let markers = html.select(&marker).collect::<Vec<_>>();
        ensure!(
            markers.len() == 1
                && markers[0].value().attr("data-ui-startup-cache") == Some("anonymous"),
            "startup shell requires exactly one literal anonymous marker in every branch"
        );
        ensure!(
            html.select(&forbidden).next().is_none(),
            "startup shell cannot contain forms, live queries or presentations"
        );
        let branch = match markers[0].value().attr("data-ui-startup-render") {
            None => StartupShell::Cached,
            Some("app") => StartupShell::RenderBlocking,
            Some(_) => bail!("startup shell render mode must be the literal app"),
        };
        ensure!(
            mode.replace(branch)
                .is_none_or(|previous| previous == branch),
            "startup shell render mode must be the same in every branch"
        );
    }
    Ok(mode)
}

/// Live regions keep the same targets in every admitted template branch. Their
/// contents may change, but form drafts and their original versions stay outside.
pub fn validate_live_page(
    directory: &Path,
    catalog: &Catalog,
    path: &str,
    context: &Type,
    assets: &assets::Catalog,
    routes: Option<&crate::routing::Catalog>,
) -> Result<()> {
    let sources = sources(directory, catalog)?;
    let (analysis, variants) = analyze_with_presentations(
        &sources,
        path,
        context,
        assets,
        routes,
        presentation_catalog(catalog)?,
    )?;
    validate_live_variants(&analysis, &variants)
}

fn validate_live_variants(analysis: &Analysis<'_>, variants: &[String]) -> Result<()> {
    ensure!(
        !analysis.repeated_live_regions,
        "template_live_region_in_loop: place data-live outside the loop"
    );
    ensure!(
        !analysis.repeated_live_forms,
        "template_live_form_in_loop: place command forms outside the loop"
    );
    let mut expected = None;
    let mut expected_forms = None;
    for markup in variants {
        let html = check_html_policy(
            markup,
            Some(&analysis.dynamic),
            analysis.routes.is_some(),
            false,
        )?;
        let regions = checked_live_regions(&html)?;
        let ids: BTreeSet<_> = regions.keys().cloned().collect();
        ensure!(
            ids.iter().all(|id| !id.contains(MARKER)),
            "template_live_region_id_must_be_literal"
        );
        if let Some(expected) = &expected {
            ensure!(
                &ids == expected,
                "template_live_regions_must_exist_in_every_branch"
            );
        } else {
            expected = Some(ids);
        }
        let mut forms = BTreeMap::new();
        for form in html.select(&Selector::parse("form[data-command]").expect("static selector")) {
            let id = form
                .value()
                .attr("id")
                .context("template_live_form_id_required")?;
            ensure!(
                !id.contains(MARKER),
                "template_live_form_id_must_be_literal"
            );
            ensure!(
                literal_html_id(id),
                "template_live_form_id: expected a literal HTML identifier"
            );
            ensure!(
                html.select(&Selector::parse("[id]").expect("static selector"))
                    .filter(|element| element.value().attr("id") == Some(id))
                    .count()
                    == 1,
                "template_live_form_id_not_unique: {id}"
            );
            forms.insert(
                id.to_owned(),
                form.value().attr("data-command").unwrap().to_owned(),
            );
        }
        if let Some(expected) = &expected_forms {
            ensure!(
                &forms == expected,
                "template_live_forms_must_exist_in_every_branch"
            );
        } else {
            expected_forms = Some(forms);
        }
    }
    Ok(())
}

/// Extract admitted, rendered application regions, including after platform form
/// binding. Only the regions are rechecked against app HTML policy: the surrounding
/// page can contain the platform's generated form attributes and reserved IDs.
pub fn live_regions(markup: &str) -> Result<BTreeMap<String, String>> {
    ensure!(markup.len() <= MAX_HTML_BYTES, "template_markup_budget");
    balanced(markup)?;
    let html = Html::parse_fragment(markup);
    ensure!(html.errors.is_empty(), "template_live_html_parse_error");
    ensure!(
        html.tree.nodes().count() <= 8192,
        "template_html_node_budget"
    );
    let regions = checked_live_regions(&html)?;
    for region in regions.values() {
        // The page renderer has already checked exact helper provenance. Region
        // serialization no longer retains emission spans, so validate the
        // concrete HTTPS URL here without re-admitting untrusted templates.
        check_html_policy(region, None, false, true)?;
    }
    Ok(regions)
}

fn literal_html_id(id: &str) -> bool {
    id.len() <= 128
        && id.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn checked_live_regions(html: &Html) -> Result<BTreeMap<String, String>> {
    let live = Selector::parse("[data-live]").expect("static selector");
    let editable =
        Selector::parse("form,input,textarea,select,button,option,optgroup,[contenteditable]")
            .expect("static selector");
    let mut all_ids = BTreeMap::<_, usize>::new();
    for element in html.select(&Selector::parse("[id]").expect("static selector")) {
        *all_ids
            .entry(element.value().attr("id").unwrap())
            .or_default() += 1;
    }
    let mut regions = BTreeMap::new();
    for region in html.select(&live) {
        let element = region.value();
        ensure!(
            element.attr("data-live") == Some(""),
            "template_live_marker_must_be_empty: use data-live"
        );
        let id = element
            .attr("id")
            .context("template_live_region_id_required")?;
        ensure!(
            literal_html_id(id),
            "template_live_region_id: expected a literal HTML identifier"
        );
        ensure!(
            all_ids.get(id) == Some(&1),
            "template_live_region_id_not_unique: {id}"
        );
        ensure!(
            !editable.matches(&region) && region.select(&editable).next().is_none(),
            "template_live_region_contains_editable: {id}"
        );
        for ancestor in region.ancestors().filter_map(scraper::ElementRef::wrap) {
            ensure!(
                ancestor.value().attr("data-live").is_none(),
                "template_live_regions_must_not_nest: {id}"
            );
            ensure!(
                ancestor.value().name() != "form"
                    && ancestor.value().attr("contenteditable").is_none(),
                "template_live_region_inside_editable: {id}"
            );
        }
        regions.insert(id.to_owned(), region.html());
    }
    ensure!(!regions.is_empty(), "template_live_region_required");
    ensure!(regions.len() <= 32, "template_live_region_budget");
    Ok(regions)
}

fn input_type(kind: &crate::schema::Kind) -> Result<Type> {
    Ok(match kind {
        crate::schema::Kind::Integer
        | crate::schema::Kind::PageSize
        | crate::schema::Kind::Unsigned(_) => Type::Integer,
        crate::schema::Kind::RowVersion => Type::RowVersion,
        crate::schema::Kind::StandardText { domain } => Type::StandardText {
            domain: domain.clone(),
        },
        crate::schema::Kind::ModelReference { prefix, .. } => Type::ModelReference {
            roc_type: String::new(),
            prefix: prefix.clone(),
        },
        crate::schema::Kind::Boolean => Type::Boolean,
        crate::schema::Kind::OptionalText
        | crate::schema::Kind::OptionalInteger
        | crate::schema::Kind::OptionalUnsigned(_) => {
            bail!("template_optional_route_argument_not_supported")
        }
        crate::schema::Kind::InputShape { .. } => {
            bail!("template_structured_route_argument_not_supported")
        }
        _ => Type::String,
    })
}

fn tokenizer(
    markup: &str,
) -> impl Iterator<Item = Result<Token<usize>, std::convert::Infallible>> + '_ {
    let mut emitter = DefaultEmitter::<usize>::new_with_span();
    emitter.naively_switch_states(true);
    Tokenizer::new_with_emitter(markup, emitter)
}

fn name(bytes: &[u8]) -> Result<&str> {
    std::str::from_utf8(bytes).context("template_html_utf8")
}

fn balanced(markup: &str) -> Result<()> {
    let mut stack = Vec::new();
    for token in tokenizer(markup) {
        match token? {
            Token::StartTag(tag) => {
                let tag_name = name(&tag.name)?;
                ensure!(
                    !tag.self_closing
                        || VOID.contains(&tag_name)
                        || stack.iter().any(|tag| tag == "svg"),
                    "template_html_self_closing: {tag_name}"
                );
                if !VOID.contains(&tag_name) && !tag.self_closing {
                    stack.push(tag_name.to_owned());
                }
                ensure!(stack.len() <= 48, "template_html_depth_budget");
            }
            Token::EndTag(tag) => {
                let tag_name = name(&tag.name)?;
                ensure!(
                    stack.pop().as_deref() == Some(tag_name),
                    "template_html_unbalanced: {tag_name}"
                );
            }
            Token::Error(error) => bail!("template_html_token_error: {:?}", error.value),
            _ => {}
        }
    }
    ensure!(stack.is_empty(), "template_html_unclosed_element");
    Ok(())
}

fn executable_attribute(name: &str) -> bool {
    // These are the plugins in the pinned Datastar 1.0.1 release. Ordinary
    // app data attributes remain data, not executable expression contexts.
    [
        "attr",
        "bind",
        "class",
        "computed",
        "effect",
        "indicator",
        "init",
        "json-signals",
        "on",
        "ref",
        "show",
        "signals",
        "style",
        "text",
    ]
    .iter()
    .any(|plugin| {
        name.strip_prefix(&format!("data-{plugin}"))
            .is_some_and(|suffix| {
                suffix.is_empty()
                    || suffix.starts_with(':')
                    || suffix.starts_with('-')
                    || suffix.starts_with("__")
            })
    })
}

fn check_html(markup: &str, dynamic: Option<&BTreeMap<String, Dynamic>>) -> Result<Html> {
    check_html_policy(markup, dynamic, false, false)
}

fn check_html_policy(
    markup: &str,
    dynamic: Option<&BTreeMap<String, Dynamic>>,
    routed: bool,
    allow_remote_images: bool,
) -> Result<Html> {
    ensure!(markup.len() <= MAX_HTML_BYTES, "template_markup_budget");
    balanced(markup)?;
    let mut seen = BTreeSet::new();
    for token in tokenizer(markup) {
        match token? {
            Token::StartTag(tag) => {
                let tag_name = name(&tag.name)?;
                validate_tag(tag_name)?;
                ensure!(tag.attributes.len() <= 64, "template_attribute_budget");
                for (attr, value) in &tag.attributes {
                    let attr = name(attr)?;
                    let value_text = name(value)?;
                    let markers: Vec<_> = dynamic
                        .into_iter()
                        .flat_map(BTreeMap::iter)
                        .filter(|(marker, _)| value_text.contains(marker.as_str()))
                        .collect();
                    if [
                        "data-ui-choice-set",
                        "data-ui-choice-value",
                        "data-ui-placeholder",
                        "data-ui-navigation",
                        "data-ui-navigation-minimum-items",
                        "data-ui-navigation-current-last",
                        "data-ui-navigation-ancestor-links",
                    ]
                    .contains(&attr)
                    {
                        ensure!(markers.is_empty(), "template_ui_constraint_must_be_literal");
                        match attr {
                            "data-ui-choice-set" => ensure!(
                                tag_name == "select" && value_text == "true",
                                "template_ui_choice_set_target_or_value"
                            ),
                            "data-ui-choice-value" => {
                                ensure!(tag_name == "select", "template_ui_choice_value_target")
                            }
                            "data-ui-placeholder" => ensure!(
                                tag_name == "option" && value_text.is_empty(),
                                "template_ui_placeholder_target_or_value"
                            ),
                            "data-ui-navigation" => ensure!(
                                tag_name == "nav" && value_text == "true",
                                "template_ui_navigation_target_or_value"
                            ),
                            "data-ui-navigation-minimum-items" => ensure!(
                                tag_name == "nav" && value_text.parse::<usize>().is_ok(),
                                "template_ui_navigation_minimum_literal"
                            ),
                            "data-ui-navigation-current-last"
                            | "data-ui-navigation-ancestor-links" => ensure!(
                                tag_name == "nav" && matches!(value_text, "true" | "false"),
                                "template_ui_navigation_constraint_literal"
                            ),
                            _ => unreachable!(),
                        }
                    }
                    if matches!(
                        attr,
                        "data-ui-selected-flag" | "data-ui-checked-flag" | "data-ui-hidden-flag"
                    ) {
                        ensure!(
                            match attr {
                                "data-ui-selected-flag" => tag_name == "option",
                                "data-ui-checked-flag" =>
                                    tag_name == "input"
                                        && tag.attributes.iter().any(|(key, value)| key.as_slice()
                                            == b"type"
                                            && matches!(value.as_slice(), b"checkbox" | b"radio")),
                                "data-ui-hidden-flag" => matches!(tag_name, "fieldset" | "div"),
                                _ => false,
                            },
                            "template_boolean_attribute_target"
                        );
                        if dynamic.is_some() && !markers.is_empty() {
                            ensure!(
                                markers.len() == 1
                                    && value_text == markers[0].0
                                    && markers[0].1.shape == Type::Boolean,
                                "template_boolean_attribute_requires_whole_boolean"
                            );
                        } else {
                            ensure!(
                                matches!(value_text, "true" | "false"),
                                "template_boolean_attribute_value"
                            );
                        }
                    }
                    if attr == "src" && dynamic.is_some() {
                        ensure!(
                            markers.len() == 1
                                && (markers[0].1.asset || markers[0].1.image)
                                && value_text == markers[0].0,
                            "template_image_src_requires_asset_or_ui_image_helper"
                        );
                    }
                    if routed
                        && (attr == "href" || attr == "xlink:href")
                        && ["a", "area"].contains(&tag_name)
                    {
                        if markers.is_empty() {
                            ensure!(
                                value_text.starts_with('#') || absolute_web_url(value_text).is_ok(),
                                "template_internal_href_requires_route_helper"
                            );
                        } else {
                            ensure!(
                                markers.len() == 1
                                    && value_text == markers[0].0
                                    && markers[0].1.shape == Type::String
                                    && !markers[0].1.asset,
                                "template_href_requires_whole_url: use routes.page(arguments) or a complete external URL value"
                            );
                            if let Some(literal) = &markers[0].1.literal {
                                absolute_web_url(literal)
                                    .context("template_internal_href_requires_route_helper")?;
                            }
                        }
                    }
                    for (marker, binding) in &markers {
                        if binding.image {
                            ensure!(
                                tag_name == "img" && attr == "src" && value_text == marker.as_str(),
                                "template_ui_image_requires_exact_img_src"
                            );
                        }
                        if binding.navigation {
                            ensure!(
                                routed
                                    && ["a", "area"].contains(&tag_name)
                                    && attr == "href"
                                    && value_text == marker.as_str(),
                                "template_route_helper_requires_exact_href"
                            );
                        }
                        let raw = markup
                            .get(value.span.start..value.span.end)
                            .context("template_attribute_span")?;
                        let suffix = raw
                            .get(attr.len()..)
                            .context("template_attribute_span")?
                            .trim_start();
                        let suffix = suffix
                            .strip_prefix('=')
                            .context("template_interpolation_requires_quoted_attribute")?
                            .trim_start();
                        ensure!(
                            suffix.starts_with(['\'', '"']),
                            "template_interpolation_requires_quoted_attribute: {attr}"
                        );
                        ensure!(
                            !executable_attribute(attr)
                                && !attr.starts_with("on")
                                && ![
                                    "style",
                                    "data-command",
                                    "data-platform",
                                    "data-page",
                                    "name",
                                    "type",
                                    "form",
                                    "action",
                                    "method",
                                    "srcset",
                                    "fill",
                                    "stroke",
                                    "filter",
                                    "clip-path",
                                    "mask",
                                    "cursor",
                                    "marker",
                                    "marker-start",
                                    "marker-mid",
                                    "marker-end"
                                ]
                                .contains(&attr),
                            "template_interpolation_context_forbidden: {attr}"
                        );
                        if attr == "src" {
                            ensure!(
                                (binding.asset || binding.image) && value_text == marker.as_str(),
                                "template_image_src_requires_asset_or_ui_image_helper"
                            );
                        }
                        seen.insert(marker.to_string());
                    }
                    validate_attribute(
                        tag_name,
                        attr,
                        value_text,
                        !markers.is_empty(),
                        allow_remote_images,
                    )?;
                }
            }
            Token::String(value) => {
                if let Some(dynamic) = dynamic {
                    let value = name(&value)?;
                    for marker in dynamic
                        .keys()
                        .filter(|marker| value.contains(marker.as_str()))
                    {
                        ensure!(
                            !dynamic[marker].navigation,
                            "template_route_helper_requires_exact_href"
                        );
                        ensure!(
                            !dynamic[marker].image,
                            "template_ui_image_requires_exact_img_src"
                        );
                        seen.insert(marker.clone());
                    }
                }
            }
            Token::Doctype(_) => bail!("template_body_fragment_required"),
            Token::Error(error) => bail!("template_html_token_error: {:?}", error.value),
            _ => {}
        }
    }
    if let Some(dynamic) = dynamic {
        for marker in dynamic
            .keys()
            .filter(|marker| markup.contains(marker.as_str()))
        {
            ensure!(
                seen.contains(marker),
                "template_interpolation_context_forbidden: tags, attribute names and comments must be literal"
            );
        }
    }
    let html = Html::parse_fragment(markup);
    ensure!(
        html.errors.is_empty(),
        "template_html_parse_error: {:?}",
        html.errors
    );
    ensure!(
        html.tree.nodes().count() <= 8192,
        "template_html_node_budget"
    );
    Ok(html)
}

fn validate_tag(tag: &str) -> Result<()> {
    // Assembly declarations are not browser elements. Their package adapter
    // must have expanded them before ordinary template admission.
    ensure!(
        !tag.starts_with("cui-"),
        "template_unexpanded_ui_package_declaration"
    );
    ensure!(
        tag.len() <= 80
            && tag
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
        "template_html_tag_name"
    );
    ensure!(
        ![
            "script",
            "style",
            "link",
            "meta",
            "base",
            "iframe",
            "frame",
            "frameset",
            "object",
            "embed",
            "html",
            "head",
            "body",
            "foreignobject",
            "animate",
            "animatemotion",
            "animatetransform",
            "set",
            "math",
            "noscript",
            "plaintext",
            "xmp",
            "listing"
        ]
        .contains(&tag),
        "template_html_tag_not_admitted: {tag}"
    );
    Ok(())
}

fn validate_attribute(
    tag: &str,
    attr: &str,
    value: &str,
    interpolated: bool,
    allow_remote_images: bool,
) -> Result<()> {
    ensure!(
        attr.len() <= 128 && value.len() <= 16_384,
        "template_attribute_budget"
    );
    if attr == "data-ui-image-policy" {
        ensure!(value == "https", "ui_image_policy_invalid");
    }
    if attr == "data-ui-startup-render" {
        ensure!(
            !interpolated && value == "app",
            "startup shell render mode must be the literal app"
        );
    }
    ensure!(
        !attr.starts_with("on")
            && ![
                "srcset",
                "imagesrcset",
                "imagesizes",
                "poster",
                "srcdoc",
                "data",
                "background",
                "ping",
                "formaction",
                "formmethod",
                "formenctype",
                "formtarget",
                "action",
                "method",
                "form",
                "http-equiv",
                "xmlns:xlink",
                "xml:base",
                "nonce",
                "integrity",
                "is"
            ]
            .contains(&attr),
        "template_html_attribute_not_admitted: {attr}"
    );
    if tag == "form" {
        ensure!(
            !["enctype", "target"].contains(&attr)
                && !attr.starts_with("data-on:submit")
                && !attr.starts_with("data-on-submit")
                && !attr.starts_with("data-day2-")
                && !attr.starts_with("data-attr:action")
                && !attr.starts_with("data-attr:method"),
            "template_reserved_form_transport_attribute"
        );
    }
    if attr == "src" {
        ensure!(
            tag == "img"
                && (interpolated
                    || value.starts_with("/assets/app/")
                    || value.starts_with("/assets/instance/")
                    || (allow_remote_images
                        && crate::ui_values::validate_remote_image_source(value).is_ok())),
            "template_image_src_requires_asset_helper"
        );
    }
    if attr == "href" || attr == "xlink:href" {
        if tag == "a" || tag == "area" {
            if !interpolated {
                validate_href(value)?;
            }
        } else {
            ensure!(
                value.starts_with('#') && !interpolated,
                "template_resource_href_forbidden"
            );
        }
    }
    if attr == "style" {
        crate::web_resources::validate_inline_style(value)?;
    }
    if [
        "fill",
        "stroke",
        "filter",
        "clip-path",
        "mask",
        "cursor",
        "marker",
        "marker-start",
        "marker-mid",
        "marker-end",
    ]
    .contains(&attr)
    {
        crate::web_resources::validate_inline_style(&format!("{attr}:{value}"))?;
    }
    if attr == "xmlns" {
        ensure!(
            tag == "svg" && value == "http://www.w3.org/2000/svg",
            "template_namespace_not_admitted"
        );
    }
    if attr == "id" {
        ensure!(!value.starts_with("day2-"), "template_reserved_id");
    }
    Ok(())
}

fn validate_href(value: &str) -> Result<()> {
    ensure!(
        !value
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
            && !value.contains('\\'),
        "template_invalid_href"
    );
    if value.starts_with('#') || (value.starts_with('/') && !value.starts_with("//")) {
        return Ok(());
    }
    absolute_web_url(value)?;
    Ok(())
}

fn absolute_web_url(value: &str) -> Result<url::Url> {
    ensure!(
        !value
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
            && !value.contains('\\'),
        "template_invalid_href"
    );
    let url = url::Url::parse(value).context("template_invalid_href")?;
    ensure!(
        matches!(url.scheme(), "https" | "http")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none(),
        "template_invalid_href"
    );
    Ok(url)
}

pub fn parse_checked(markup: &str) -> Result<Html> {
    check_html(markup, None)
}

pub fn validate_bindings(
    directory: &Path,
    catalog: &Catalog,
    path: &str,
    context: &Type,
    assets: &assets::Catalog,
    operations: &[crate::artifact::Operation],
    schema: &crate::schema::Schema,
) -> Result<()> {
    let sources = sources(directory, catalog)?;
    let (analysis, variants) = analyze_with_presentations(
        &sources,
        path,
        context,
        assets,
        None,
        presentation_catalog(catalog)?,
    )?;
    validate_forms(&analysis, &variants, operations, schema, None)
}

pub fn validate_routed_bindings(
    directory: &Path,
    catalog: &Catalog,
    page: &crate::artifact::Page,
    context: &Type,
    assets: &assets::Catalog,
    routes: &crate::routing::Catalog,
    artifact: &crate::artifact::Artifact,
) -> Result<()> {
    let sources = sources(directory, catalog)?;
    let (analysis, variants) = analyze_with_presentations(
        &sources,
        &page.template,
        context,
        assets,
        Some(routes),
        presentation_catalog(catalog)?,
    )?;
    validate_forms(
        &analysis,
        &variants,
        &artifact.operations,
        &artifact.schema,
        Some(page),
    )
}

fn validate_forms(
    analysis: &Analysis<'_>,
    variants: &[String],
    operations: &[crate::artifact::Operation],
    schema: &crate::schema::Schema,
    appearance: Option<&crate::artifact::Page>,
) -> Result<()> {
    let forms = Selector::parse("form").expect("static selector");
    for markup in variants {
        let html = check_html_policy(
            markup,
            Some(&analysis.dynamic),
            analysis.routes.is_some(),
            false,
        )?;
        for form in html.select(&forms) {
            if let Some(page) = form.value().attr("data-page") {
                ensure!(
                    form.value().attr("data-command").is_none()
                        && form.value().attr("data-platform").is_none(),
                    "template_page_form_mixed_binding"
                );
                let routes = analysis
                    .routes
                    .context("template_page_form_requires_registered_routes")?;
                if form.value().attr("data-query-on").is_some() {
                    let appearance = appearance.context("reactive_query_page_metadata_required")?;
                    crate::web_query_bindings::validate_page_appearance(
                        appearance.live,
                        appearance.live_refresh_ms,
                    )?;
                    for (name, value) in form.value().attrs() {
                        if name == "id" || name.starts_with("data-query-") {
                            ensure!(
                                !analysis.dynamic.keys().any(|marker| value.contains(marker)),
                                "template_query_binding_requires_literal: {name}"
                            );
                        }
                    }
                }
                crate::web_forms::validate_query_form_source(form, routes, page)?;
                continue;
            }
            let controls = crate::web_forms::controls(form)?;
            if form.value().attr("data-platform") == Some("sign-out") {
                ensure!(
                    form.value().attr("data-command").is_none() && controls.is_empty(),
                    "template_sign_out_binding"
                );
                continue;
            }
            let command = form
                .value()
                .attr("data-command")
                .context("template_form_command_required")?;
            ensure!(
                form.value().attr("data-platform").is_none(),
                "template_unknown_platform_form"
            );
            let operation = operations
                .iter()
                .find(|op| op.kind == "command" && op.name == command)
                .with_context(|| format!("template_unknown_command: {command}"))?;
            let input = schema
                .inputs
                .get(&operation.input_type)
                .context("template_unknown_input_contract")?;
            let mut names = BTreeSet::new();
            let mut keyed = BTreeSet::new();
            let mut groups: BTreeMap<&str, Vec<&crate::web_forms::Control>> = BTreeMap::new();
            for control in &controls {
                groups
                    .entry(crate::web_forms::split_control(&control.name).0)
                    .or_default()
                    .push(control);
            }
            let native_fields: BTreeSet<&str> = groups
                .iter()
                .filter_map(|(field, group)| {
                    let kind = input.fields.get(*field)?;
                    crate::web_forms::native_field(group, kind)
                        .ok()
                        .flatten()
                        .map(|_| *field)
                })
                .collect();
            // Run validation again without swallowing errors (the set above only
            // distinguishes an admitted repeated carrier from ordinary scalars).
            for (field, group) in &groups {
                let kind = input.fields.get(*field).with_context(|| {
                    format!("template_unknown_command_field: {command}.{field}")
                })?;
                crate::web_forms::native_field(group, kind)?;
            }
            for control in &controls {
                let (field, key) = crate::web_forms::split_control(&control.name);
                let kind = input.fields.get(field).with_context(|| {
                    format!("template_unknown_command_field: {command}.{field}")
                })?;
                let carried = crate::web_forms::carrier(kind);
                // A declared collection may contribute several controls; every other
                // field keeps the one-control rule, so a repeated name cannot
                // silently become a collection.
                match carried {
                    crate::web_forms::Carrier::Scalar => {
                        if !native_fields.contains(field) {
                            ensure!(
                                names.insert(field),
                                "template_duplicate_form_field: {field}"
                            );
                        } else {
                            names.insert(field);
                        }
                    }
                    crate::web_forms::Carrier::Map => {
                        let key = key.with_context(|| {
                            format!("template_map_form_field_requires_key: {command}.{field}")
                        })?;
                        day2_contracts::names::identifier(key)?;
                        ensure!(
                            keyed.insert((field, key)),
                            "template_duplicate_form_field: {field}.{key}"
                        );
                        names.insert(field);
                    }
                    _ => {
                        names.insert(field);
                    }
                }
                ensure!(
                    carried == crate::web_forms::Carrier::Map || key.is_none(),
                    "template_unexpected_form_field_key: {field}"
                );
                ensure!(
                    !matches!(
                        kind,
                        crate::schema::Kind::OptionalText
                            | crate::schema::Kind::OptionalInteger
                            | crate::schema::Kind::OptionalUnsigned(_)
                    ) && (!matches!(kind, crate::schema::Kind::InputShape { .. })
                        || carried != crate::web_forms::Carrier::Scalar),
                    "template_optional_or_structured_form_field_unsupported"
                );
                // A collection is authored as editable controls; a hidden row binding
                // is moved into the signed ticket, which carries one value per field.
                ensure!(
                    carried == crate::web_forms::Carrier::Scalar || !control.hidden,
                    "template_hidden_collection_form_field_unsupported"
                );
                if control.hidden {
                    let value = control.value.as_str();
                    let bindings: Vec<_> = analysis
                        .dynamic
                        .iter()
                        .filter(|(marker, _)| value.contains(marker.as_str()))
                        .collect();
                    if !bindings.is_empty() {
                        let expected = input_type(kind)?;
                        for (_, binding) in &bindings {
                            ensure!(
                                binding.shape == expected,
                                "template_hidden_binding_type: {command}.{field}"
                            );
                        }
                        ensure!(
                            expected == Type::String
                                || (bindings.len() == 1 && value == bindings[0].0),
                            "template_hidden_binding_scalar_required: {field}"
                        );
                    } else {
                        let value = crate::web_security::field_value(kind, value)?;
                        crate::schema::Record {
                            fields: BTreeMap::from([(field.to_owned(), kind.clone())]),
                            roc_type: None,
                            identity: None,
                        }
                        .validate_input(&serde_json::json!({field: value}))?;
                    }
                }
            }
            ensure!(
                names == input.fields.keys().map(String::as_str).collect(),
                "template_incomplete_command_fields: {command}"
            );
        }
    }
    Ok(())
}

#[derive(Default)]
struct Emissions {
    bytes: usize,
    values: Vec<Emission>,
}

struct Emission {
    start: usize,
    end: usize,
    navigation: bool,
    image: bool,
}

fn install_formatter(environment: &mut Environment<'_>, emissions: Arc<Mutex<Emissions>>) {
    environment.set_formatter(move |output, state, value| {
        let start = emissions.lock().map_err(template_error)?.bytes;
        let navigation = value.downcast_object_ref::<Navigation>();
        let image = value.downcast_object_ref::<crate::ui_values::ImageSource>();
        if let Some(value) = navigation {
            minijinja::escape_formatter(output, state, &minijinja::Value::from(value.0.as_str()))?;
        } else if let Some(value) = image {
            minijinja::escape_formatter(output, state, &minijinja::Value::from(value.0.as_str()))?;
        } else {
            minijinja::escape_formatter(output, state, value)?;
        }
        let mut state = emissions.lock().map_err(template_error)?;
        if state.values.len() >= 8192 {
            return Err(template_error("template_emission_budget"));
        }
        let end = state.bytes;
        state.values.push(Emission {
            start,
            end,
            navigation: navigation.is_some(),
            image: image.is_some(),
        });
        Ok(())
    });
}

fn check_image_emissions(markup: &str, emissions: &[Emission]) -> Result<()> {
    let mut used = BTreeSet::new();
    for token in tokenizer(markup) {
        let Token::StartTag(tag) = token? else {
            continue;
        };
        if name(&tag.name)? != "img" {
            continue;
        }
        for (attribute, value) in &tag.attributes {
            if name(attribute)? != "src" {
                continue;
            }
            let src = name(value)?;
            let local_asset =
                src.starts_with("/assets/app/") || src.starts_with("/assets/instance/");
            let remote = !local_asset;
            let relevant: Vec<_> = emissions
                .iter()
                .enumerate()
                .filter(|(_, e)| e.start >= value.span.start && e.end <= value.span.end)
                .collect();
            let exact = if let [(index, emission)] = relevant.as_slice() {
                if quoted_value_span(markup, "src", value.span)?
                    == Some(emission.start..emission.end)
                {
                    Some((*index, emission))
                } else {
                    None
                }
            } else {
                None
            };
            if remote {
                ensure!(
                    exact.is_some_and(|(_, emission)| emission.image),
                    "template_remote_image_requires_ui_image_helper"
                );
            }
            ensure!(
                !relevant.iter().any(|(_, emission)| emission.image) || exact.is_some(),
                "template_ui_image_requires_exact_img_src"
            );
            if let Some((index, _)) = exact {
                used.insert(index);
            }
        }
    }
    ensure!(
        emissions
            .iter()
            .enumerate()
            .all(|(i, e)| !e.image || used.contains(&i)),
        "template_ui_image_requires_exact_img_src"
    );
    Ok(())
}

pub fn validate_remote_image_source(value: &str) -> Result<()> {
    crate::ui_values::validate_remote_image_source(value)
}

pub fn remote_image_origins(markup: &str) -> Result<Vec<String>> {
    crate::ui_values::remote_image_origins(markup)
}

struct BoundedOutput(Vec<u8>, Option<Arc<Mutex<Emissions>>>);

impl Write for BoundedOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.0.len().saturating_add(bytes.len()) > MAX_HTML_BYTES {
            return Err(io::Error::other("template_render_budget"));
        }
        self.0.extend_from_slice(bytes);
        if let Some(emissions) = &self.1 {
            emissions
                .lock()
                .map_err(|_| io::Error::other("template_emission_state"))?
                .bytes = self.0.len();
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn validate_runtime_context_names(context: &serde_json::Value, routed: bool) -> Result<()> {
    if let Some(fields) = context.as_object() {
        ensure!(
            ![
                "ui_text",
                "ui_key",
                "ui_integer",
                "ui_number",
                "ui_compare",
                "ui_image",
                "ui_scene",
                "asset"
            ]
            .iter()
            .any(|name| fields.contains_key(*name))
                && (!routed
                    || !["routes", "platform"]
                        .iter()
                        .any(|name| fields.contains_key(*name))),
            "template_reserved_context_name"
        );
    }
    Ok(())
}

pub fn render(
    directory: &Path,
    catalog: &Catalog,
    path: &str,
    context: serde_json::Value,
    asset_urls: BTreeMap<String, String>,
) -> Result<String> {
    render_with_presentations(directory, catalog, path, context, asset_urls, None)
}

pub fn render_with_presentations(
    directory: &Path,
    catalog: &Catalog,
    path: &str,
    context: serde_json::Value,
    asset_urls: BTreeMap<String, String>,
    port: Option<Arc<dyn crate::presentation::Port>>,
) -> Result<String> {
    validate_runtime_context_names(&context, false)?;
    let sources = sources(directory, catalog)?;
    let mut environment = environment(&sources, asset_urls)?;
    install_presentations(&mut environment, presentation_catalog(catalog)?, port)?;
    let emissions = Arc::new(Mutex::new(Emissions::default()));
    install_formatter(&mut environment, emissions.clone());
    let mut output = BoundedOutput(Vec::new(), Some(emissions.clone()));
    environment
        .get_template(path)?
        .render_to_write(context, &mut output)?;
    let markup = String::from_utf8(output.0)?;
    let mut html = check_html_policy(&markup, None, false, true)?;
    let recorded = emissions
        .lock()
        .map_err(|_| anyhow::anyhow!("template_emission_state"))?;
    // Provenance spans refer to the formatter's bytes, before trusted DOM
    // materialization can reorder attributes or change their serialized length.
    check_image_emissions(&markup, &recorded.values)?;
    validate_fragments(&html)?;
    drop(recorded);
    let markup = if crate::web_forms::materialize_control_flags(&mut html)? {
        html.root_element().inner_html()
    } else {
        markup
    };
    crate::ui_values::validate_selects(&markup)?;
    crate::ui_values::validate_navigation(&markup)?;
    Ok(markup)
}

fn install_presentations(
    environment: &mut Environment<'_>,
    contracts: crate::presentation::Catalog,
    port: Option<Arc<dyn crate::presentation::Port>>,
) -> Result<()> {
    crate::presentation::validate_catalog(&contracts)?;
    // Owned by this template evaluation, never a cross-request/application cache.
    let memo = Arc::new(Mutex::new(BTreeMap::<String, serde_json::Value>::new()));
    environment.add_function("ui_scene", move |id: String, value: minijinja::Value| {
        let contract = contracts
            .get(&id)
            .ok_or_else(|| template_error("presentation_not_declared"))?;
        let data = serde_json::to_value(value).map_err(template_error)?;
        contract
            .input
            .validate_value(&data)
            .map_err(template_error)?;
        let key = format!(
            "{id}:{}",
            digest(&serde_json::to_vec(&data).map_err(template_error)?)
        );
        let cached = memo.lock().map_err(template_error)?.get(&key).cloned();
        let result = if let Some(result) = cached {
            result
        } else {
            if memo.lock().map_err(template_error)?.len() >= 8 {
                return Err(template_error("presentation_request_budget"));
            }
            let result = port
                .as_ref()
                .ok_or_else(|| template_error("presentation_approval_required"))?
                .render(&id, &data)
                .map_err(template_error)?;
            // Test/simulation ports cross exactly the same checked output boundary.
            contract
                .output
                .validate_value(&result)
                .map_err(template_error)?;
            memo.lock()
                .map_err(template_error)?
                .insert(key, result.clone());
            result
        };
        Ok(minijinja::Value::from_serialize(result))
    });
    Ok(())
}

fn environment<'a>(
    sources: &'a BTreeMap<String, String>,
    asset_urls: BTreeMap<String, String>,
) -> Result<Environment<'a>> {
    let mut environment = Environment::empty();
    environment.set_auto_escape_callback(|_| AutoEscape::Html);
    environment.set_undefined_behavior(UndefinedBehavior::Strict);
    environment.set_fuel(Some(200_000));
    environment.set_recursion_limit(32);
    environment.add_filter("length", |value: minijinja::Value| {
        value.len().ok_or_else(|| {
            minijinja::Error::new(
                minijinja::ErrorKind::InvalidOperation,
                "length requires a list or string",
            )
        })
    });
    environment.add_function(
        "ui_text",
        |value: minijinja::Value, policy: String, minimum: u64, maximum: u64| {
            crate::ui_values::ui_text(&value, &policy, minimum, maximum).map_err(template_error)
        },
    );
    environment.add_function("ui_key", |value: minijinja::Value| {
        crate::ui_values::ui_key(&value).map_err(template_error)
    });
    environment.add_function(
        "ui_integer",
        |value: minijinja::Value, minimum: minijinja::Value, maximum: minijinja::Value| {
            crate::ui_values::ui_integer(&value, &minimum.to_string(), &maximum.to_string())
                .map_err(template_error)
        },
    );
    environment.add_function(
        "ui_number",
        |value: minijinja::Value,
         minimum: minijinja::Value,
         maximum: minijinja::Value,
         exclusive: bool| {
            let min = (!minimum.is_none()).then(|| minimum.to_string());
            let max = (!maximum.is_none()).then(|| maximum.to_string());
            crate::ui_values::ui_number(&value, min.as_deref(), max.as_deref(), exclusive)
                .map_err(template_error)
        },
    );
    environment.add_function(
        "ui_compare",
        |left: minijinja::Value, right: minijinja::Value| {
            crate::ui_values::ui_compare(&left, &right).map_err(template_error)
        },
    );
    environment.add_function("ui_image", |value: minijinja::Value| {
        crate::ui_values::ui_image(&value)
            .map(minijinja::Value::from_object)
            .map_err(template_error)
    });
    environment.add_function("asset", move |key: String| {
        asset_urls.get(&key).cloned().ok_or_else(|| {
            minijinja::Error::new(
                minijinja::ErrorKind::InvalidOperation,
                "asset is not admitted",
            )
        })
    });
    for (name, source) in sources {
        environment.add_template(name, source)?;
    }
    Ok(environment)
}

#[derive(Debug)]
struct Navigation(String);
impl minijinja::value::Object for Navigation {}

#[derive(Debug)]
struct Routes(crate::routing::Catalog);

fn template_error(error: impl std::fmt::Display) -> minijinja::Error {
    minijinja::Error::new(minijinja::ErrorKind::InvalidOperation, error.to_string())
}

impl minijinja::value::Object for Routes {
    fn call_method(
        self: &Arc<Self>,
        _state: &minijinja::State<'_, '_>,
        method: &str,
        args: &[minijinja::Value],
    ) -> std::result::Result<minijinja::Value, minijinja::Error> {
        let (kwargs,): (minijinja::value::Kwargs,) = minijinja::value::from_args(args)?;
        let mut input = serde_json::Map::new();
        for name in kwargs.args() {
            let value: minijinja::Value = kwargs.get(name)?;
            input.insert(
                name.into(),
                serde_json::to_value(value).map_err(template_error)?,
            );
        }
        kwargs.assert_all_used()?;
        let url = self
            .0
            .build_url(method, &serde_json::Value::Object(input))
            .map_err(template_error)?;
        Ok(minijinja::Value::from_object(Navigation(url)))
    }
}

#[derive(Debug)]
struct Platform;

impl minijinja::value::Object for Platform {
    fn call_method(
        self: &Arc<Self>,
        _state: &minijinja::State<'_, '_>,
        method: &str,
        args: &[minijinja::Value],
    ) -> std::result::Result<minijinja::Value, minijinja::Error> {
        if method == "freetool_credentials" {
            let (kwargs,): (minijinja::value::Kwargs,) = minijinja::value::from_args(args)?;
            let resource: String = kwargs.get("resource_id")?;
            kwargs.assert_all_used()?;
            let path = crate::freetool_executor::credential_management_path(&resource)
                .map_err(template_error)?;
            return Ok(minijinja::Value::from_object(Navigation(path)));
        }
        if !args.is_empty() {
            return Err(template_error("template_unknown_platform_navigation"));
        }
        let path = match method {
            "audit" => "/audit",
            "docs" => crate::openapi::DOCS_PATH,
            "openapi" => crate::openapi::SPEC_PATH,
            _ => return Err(template_error("template_unknown_platform_navigation")),
        };
        Ok(minijinja::Value::from_object(Navigation(path.into())))
    }
}

pub fn render_routed(
    directory: &Path,
    catalog: &Catalog,
    path: &str,
    context: serde_json::Value,
    asset_urls: BTreeMap<String, String>,
    routes: &crate::routing::Catalog,
    origin: &str,
) -> Result<String> {
    render_routed_with_presentations(
        RoutedRender {
            directory,
            catalog,
            path,
            context,
            asset_urls,
            routes,
            origin,
        },
        None,
    )
}

pub struct RoutedRender<'a> {
    pub directory: &'a Path,
    pub catalog: &'a Catalog,
    pub path: &'a str,
    pub context: serde_json::Value,
    pub asset_urls: BTreeMap<String, String>,
    pub routes: &'a crate::routing::Catalog,
    pub origin: &'a str,
}

pub fn render_routed_with_presentations(
    request: RoutedRender<'_>,
    port: Option<Arc<dyn crate::presentation::Port>>,
) -> Result<String> {
    let RoutedRender {
        directory,
        catalog,
        path,
        context,
        asset_urls,
        routes,
        origin,
    } = request;
    let sources = sources(directory, catalog)?;
    context
        .as_object()
        .context("template_context_record_required")?;
    validate_runtime_context_names(&context, true)?;
    let mut environment = environment(&sources, asset_urls)?;
    install_presentations(&mut environment, presentation_catalog(catalog)?, port)?;
    environment.add_global(
        "routes",
        minijinja::Value::from_object(Routes(routes.clone())),
    );
    environment.add_global("platform", minijinja::Value::from_object(Platform));
    let emissions = Arc::new(Mutex::new(Emissions::default()));
    install_formatter(&mut environment, emissions.clone());
    let mut output = BoundedOutput(Vec::new(), Some(emissions.clone()));
    environment
        .get_template(path)?
        .render_to_write(context, &mut output)?;
    let markup = String::from_utf8(output.0)?;
    let mut html = check_html_policy(&markup, None, false, true)?;
    let recorded = emissions
        .lock()
        .map_err(|_| anyhow::anyhow!("template_emission_state"))?;
    // Keep exact route/image provenance checks on the original emitted bytes.
    check_image_emissions(&markup, &recorded.values)?;
    check_navigation(&markup, &html, &recorded.values, origin)?;
    drop(recorded);
    let markup = if crate::web_forms::materialize_control_flags(&mut html)? {
        html.root_element().inner_html()
    } else {
        markup
    };
    crate::ui_values::validate_selects(&markup)?;
    crate::ui_values::validate_navigation(&markup)?;
    Ok(markup)
}

fn quoted_value_span(
    markup: &str,
    attr: &str,
    span: html5gum::Span<usize>,
) -> Result<Option<std::ops::Range<usize>>> {
    let raw = markup
        .get(span.start..span.end)
        .context("template_attribute_span")?;
    let suffix = raw
        .get(attr.len()..)
        .context("template_attribute_span")?
        .trim_start();
    let Some(suffix) = suffix.strip_prefix('=') else {
        return Ok(None);
    };
    let suffix = suffix.trim_start();
    let Some(quote @ (b'\'' | b'"')) = suffix.as_bytes().first().copied() else {
        return Ok(None);
    };
    let start = span.end - suffix.len() + 1;
    let length = markup[start..span.end]
        .find(char::from(quote))
        .context("template_attribute_quote")?;
    Ok(Some(start..start + length))
}

fn check_navigation(markup: &str, html: &Html, emissions: &[Emission], origin: &str) -> Result<()> {
    let origin = absolute_web_url(origin)?.origin();
    let mut used = BTreeSet::new();
    for token in tokenizer(markup) {
        let Token::StartTag(tag) = token? else {
            continue;
        };
        if !["a", "area"].contains(&name(&tag.name)?) {
            continue;
        }
        for (attribute, value) in &tag.attributes {
            let attribute = name(attribute)?;
            if attribute != "href" && attribute != "xlink:href" {
                continue;
            }
            let value_text = name(value)?;
            let relevant: Vec<_> = emissions
                .iter()
                .enumerate()
                .filter(|(_, emission)| {
                    emission.start >= value.span.start && emission.end <= value.span.end
                })
                .collect();
            if let [(index, emission)] = relevant.as_slice()
                && emission.navigation
                && quoted_value_span(markup, attribute, value.span)?
                    == Some(emission.start..emission.end)
            {
                used.insert(*index);
                continue;
            }
            ensure!(
                !relevant.iter().any(|(_, emission)| emission.navigation),
                "template_route_helper_requires_exact_href"
            );
            if value_text.starts_with('#') {
                ensure!(
                    relevant.is_empty(),
                    "template_dynamic_internal_href_requires_route_helper"
                );
            } else {
                let destination = absolute_web_url(value_text)
                    .context("template_internal_href_requires_route_helper")?;
                ensure!(
                    destination.origin() != origin,
                    "template_same_origin_href_requires_route_helper"
                );
            }
        }
    }
    ensure!(
        emissions
            .iter()
            .enumerate()
            .all(|(index, emission)| !emission.navigation || used.contains(&index)),
        "template_route_helper_requires_exact_href"
    );
    validate_fragments(html)
}

pub(crate) fn validate_fragments(html: &Html) -> Result<()> {
    let ids: BTreeSet<_> = html
        .select(&Selector::parse("[id]").expect("static selector"))
        .filter_map(|element| element.value().attr("id"))
        .collect();
    for element in html.select(&Selector::parse("a,area").expect("static selector")) {
        for attribute in ["href", "xlink:href"] {
            let Some(fragment) = element
                .value()
                .attr(attribute)
                .and_then(|value| value.strip_prefix('#'))
            else {
                continue;
            };
            let target = percent_encoding::percent_decode_str(fragment).decode_utf8()?;
            ensure!(
                target.is_empty() || target == "day2-main" || ids.contains(target.as_ref()),
                "template_fragment_target_missing: {fragment}"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn startup(source: &str, included: &str) -> Result<Option<StartupShell>> {
        let sources = BTreeMap::from([
            ("pages/shell.html".into(), source.into()),
            ("components/child.html".into(), included.into()),
        ]);
        let context = Type::Record(BTreeMap::from([
            ("private".into(), Type::String),
            ("ready".into(), Type::Boolean),
            (
                "company".into(),
                Type::Record(BTreeMap::from([("name".into(), Type::String)])),
            ),
        ]));
        let assets = assets::Catalog::new();
        let (_, variants) = analyze(&sources, "pages/shell.html", &context, &assets, None)?;
        validate_startup_shell(&sources, "pages/shell.html", &assets, None, &variants)
    }

    #[test]
    fn startup_shells_are_anonymous_across_the_entire_template_graph() -> Result<()> {
        let shell = r#"<section data-ui-startup-cache="anonymous">{{ company.name }}{% include "components/child.html" %}</section>"#;
        assert_eq!(
            startup(shell, "<p>Public shell</p>")?,
            Some(StartupShell::Cached)
        );
        assert_eq!(startup("<p>{{ private }}</p>", "")?, None);
        for (source, included) in [
            (shell, "<p>{{ private }}</p>"),
            (shell, "{% if ready %}<p>Private branch</p>{% endif %}"),
            (shell, "<form><input name=secret></form>"),
            (
                shell,
                "<template><form><input name=secret></form></template>",
            ),
            (shell, "<section id=live data-live>Live</section>"),
            (
                r#"<p data-ui-startup-cache="{{ private }}">Dynamic marker</p>"#,
                "",
            ),
            (
                r#"<p data-ui-startup-cache="anonymous"></p><p data-ui-startup-cache="anonymous"></p>"#,
                "",
            ),
            (
                r#"{% if ready %}<p data-ui-startup-cache="anonymous"></p>{% else %}<p>No marker</p>{% endif %}"#,
                "",
            ),
        ] {
            assert!(
                startup(source, included).is_err(),
                "must reject {source}: {included}"
            );
        }
        Ok(())
    }

    #[test]
    fn startup_render_blocking_is_a_literal_choice_on_the_anonymous_shell() -> Result<()> {
        let shell =
            r#"<p data-ui-startup-cache="anonymous" data-ui-startup-render="app">Welcome</p>"#;
        assert_eq!(startup(shell, "")?, Some(StartupShell::RenderBlocking));
        for source in [
            r#"<p data-ui-startup-render="app">Welcome</p>"#,
            r#"<p data-ui-startup-cache="anonymous" data-ui-startup-render="other">Welcome</p>"#,
            r#"<p data-ui-startup-cache="anonymous" data-ui-startup-render="{{ company.name }}">Welcome</p>"#,
            r#"<p data-ui-startup-cache="anonymous"><span data-ui-startup-render="app">Welcome</span></p>"#,
            r#"{% if company.name %}<p data-ui-startup-cache="anonymous" data-ui-startup-render="app"></p>{% else %}<p data-ui-startup-cache="anonymous"></p>{% endif %}"#,
        ] {
            assert!(startup(source, "").is_err(), "must reject {source}");
        }
        Ok(())
    }

    fn admit_live(source: &str) -> Result<()> {
        let sources = BTreeMap::from([("pages/live.html".into(), source.into())]);
        let context = Type::Record(BTreeMap::from([
            ("ready".into(), Type::Boolean),
            ("title".into(), Type::String),
            ("items".into(), Type::List(Box::new(Type::String))),
        ]));
        let assets = assets::Catalog::new();
        let (analysis, variants) = analyze(&sources, "pages/live.html", &context, &assets, None)?;
        validate_live_variants(&analysis, &variants)
    }

    #[test]
    fn reactive_query_source_admission_owns_page_appearance_and_literal_configuration() -> Result<()>
    {
        let page = crate::artifact::Page {
            name: "search".into(),
            title: "Search".into(),
            operation: "search".into(),
            defaults: r#"{"term":""}"#.into(),
            path: "/".into(),
            template: "pages/search.html".into(),
            input_type: "Search".into(),
            output_type: "Search".into(),
            live: false,
            live_refresh_ms: 0,
            preparation: vec![],
            prepare_failure_operation: String::new(),
            failure_page: String::new(),
            query_aliases: Vec::new(),
        };
        let operations = vec![crate::artifact::Operation {
            name: "search".into(),
            kind: "query".into(),
            input_type: "Search".into(),
            output_type: "Search".into(),
        }];
        let schema = crate::schema::Schema {
            models: BTreeMap::new(),
            inputs: BTreeMap::from([(
                "Search".into(),
                crate::schema::Record {
                    fields: BTreeMap::from([("term".into(), crate::schema::Kind::Text)]),
                    roc_type: None,
                    identity: None,
                },
            )]),
            foreign_keys: vec![],
            page_indexes: Vec::new(),
            indexes: vec![],
            rollups: vec![],
            domains: BTreeMap::new(),
            owners: Default::default(),
        };
        let routes =
            crate::routing::Catalog::compile(std::slice::from_ref(&page), &operations, &schema)?;
        let markup = r#"<form id="search" data-page="search" data-query-on="input" data-query-results="results" data-query-status="status"><input type="search" name="term" value="{{ term }}"><section id="results"></section><p id="status" role="status"></p></form>"#;
        let context = Type::Record(BTreeMap::from([("term".into(), Type::String)]));
        let assets = assets::Catalog::new();
        for (live, interval, dynamic) in [
            (false, 0, false),
            (true, 0, false),
            (true, 5_000, false),
            (false, 0, true),
        ] {
            let mut appearance = page.clone();
            appearance.live = live;
            appearance.live_refresh_ms = interval;
            let source = if dynamic {
                markup.replace(
                    "data-query-status=\"status\"",
                    "data-query-status=\"{{ term }}\"",
                )
            } else {
                markup.into()
            };
            let sources = BTreeMap::from([(page.template.clone(), source)]);
            let (analysis, variants) = analyze_with_presentations(
                &sources,
                &page.template,
                &context,
                &assets,
                Some(&routes),
                BTreeMap::new(),
            )?;
            let result = validate_forms(
                &analysis,
                &variants,
                &operations,
                &schema,
                Some(&appearance),
            );
            match (live, dynamic) {
                (true, _) => assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("reactive_query_live_page_unsupported")
                ),
                (_, true) => assert!(
                    result
                        .unwrap_err()
                        .to_string()
                        .contains("template_query_binding_requires_literal")
                ),
                _ => result?,
            }
        }
        Ok(())
    }

    #[test]
    fn generic_ui_helpers_render_checked_values_without_component_callbacks() {
        let sources = BTreeMap::from([("pages/helpers.html".into(), "{{ ui_text(name, 'nonblank', 2, 2) }}|{{ ui_integer(count, 0, 9007199254740994) }}|{{ ui_number(count, none, none, false) }}|{{ ui_compare(count, real) }}".into())]);
        let env = environment(&sources, BTreeMap::new()).unwrap();
        let rendered = env
            .get_template("pages/helpers.html")
            .unwrap()
            .render(serde_json::json!({
                "name": "A👩‍🚀", "count": 9007199254740993u64, "real": 9007199254740992.0
            }))
            .unwrap();
        assert_eq!(rendered, "A👩‍🚀|9007199254740993|9007199254740993|1");
        let rejected = BTreeMap::from([(
            "pages/bad.html".into(),
            "{{ ui_integer(value, 0, 10) }}".into(),
        )]);
        let env = environment(&rejected, BTreeMap::new()).unwrap();
        assert!(
            env.get_template("pages/bad.html")
                .unwrap()
                .render(serde_json::json!({"value": 1.5}))
                .is_err()
        );
    }

    #[test]
    fn repeated_root_collection_loops_share_structural_presence_cases() {
        let repeated = (0..14)
            .map(|index| format!("<select>{{% for row in rows %}}<option>{index}:{{{{ row }}}}</option>{{% else %}}<option>Empty</option>{{% endfor %}}</select>"))
            .collect::<String>();
        let sources = BTreeMap::from([("pages/repeated.html".into(), repeated)]);
        let context = Type::Record(BTreeMap::from([(
            "rows".into(),
            Type::List(Box::new(Type::String)),
        )]));
        let (_, variants) = analyze(
            &sources,
            "pages/repeated.html",
            &context,
            &assets::Catalog::new(),
            None,
        )
        .unwrap();
        assert_eq!(variants.len(), 2);
    }

    #[test]
    fn independent_root_collections_remain_bounded_by_variant_budget() {
        let loops = (0..9)
            .map(|index| format!("{{% for row in rows_{index} %}}<p>{{{{ row }}}}</p>{{% else %}}<p>Empty</p>{{% endfor %}}"))
            .collect::<String>();
        let sources = BTreeMap::from([("pages/independent.html".into(), loops)]);
        let context = Type::Record(
            (0..9)
                .map(|index| (format!("rows_{index}"), Type::List(Box::new(Type::String))))
                .collect(),
        );
        let error = analyze(
            &sources,
            "pages/independent.html",
            &context,
            &assets::Catalog::new(),
            None,
        )
        .err()
        .expect("nine independent collections exceed the structural variant budget");
        assert!(format!("{error:#}").contains("template_branch_budget"));
    }

    #[test]
    fn projection_does_not_correlate_distinct_fields_or_loop_local_aliases() {
        let sources = BTreeMap::from([("pages/independent.html".into(), "{% for row in rows %}<p>{{ row }}</p>{% else %}<p>Rows empty</p>{% endfor %}{% for item in other %}<p>{{ item }}</p>{% else %}<p>Other empty</p>{% endfor %}".into())]);
        let context = Type::Record(BTreeMap::from([
            ("rows".into(), Type::List(Box::new(Type::String))),
            ("other".into(), Type::List(Box::new(Type::String))),
        ]));
        let (_, variants) = analyze(
            &sources,
            "pages/independent.html",
            &context,
            &assets::Catalog::new(),
            None,
        )
        .unwrap();
        assert_eq!(variants.len(), 4);

        let nested = BTreeMap::from([("pages/local.html".into(), "{% for row in rows %}{% for child in row.children %}<p>{{ child }}</p>{% else %}<p>No children</p>{% endfor %}{% else %}<p>No rows</p>{% endfor %}".into())]);
        let child = Type::Record(BTreeMap::from([(
            "children".into(),
            Type::List(Box::new(Type::String)),
        )]));
        let nested_context = Type::Record(BTreeMap::from([(
            "rows".into(),
            Type::List(Box::new(child)),
        )]));
        let (_, variants) = analyze(
            &nested,
            "pages/local.html",
            &nested_context,
            &assets::Catalog::new(),
            None,
        )
        .unwrap();
        assert_eq!(variants.len(), 3);
    }

    #[test]
    fn contradictory_projection_cases_are_pruned_but_reachable_branches_remain_checked() {
        let source = "{% for row in rows %}{% for again in rows %}<p>Present</p>{% else %}<p>Impossible</p>{% endfor %}{% else %}<p>Empty</p>{% endfor %}";
        let sources = BTreeMap::from([("pages/contradictory.html".into(), source.into())]);
        let context = Type::Record(BTreeMap::from([(
            "rows".into(),
            Type::List(Box::new(Type::String)),
        )]));
        let (_, variants) = analyze(
            &sources,
            "pages/contradictory.html",
            &context,
            &assets::Catalog::new(),
            None,
        )
        .unwrap();
        assert_eq!(variants.len(), 2);
        assert!(variants.iter().all(|markup| !markup.contains("Impossible")));
        assert!(variants.iter().any(|markup| markup.contains("Present")));
        assert!(variants.iter().any(|markup| markup.contains("Empty")));

        let reachable_bad = BTreeMap::from([(
            "pages/reachable.html".into(),
            "{% if ready %}<p>Good</p>{% else %}<p><div>Bad</p>{% endif %}".into(),
        )]);
        let branch_context = Type::Record(BTreeMap::from([("ready".into(), Type::Boolean)]));
        assert!(
            analyze(
                &reachable_bad,
                "pages/reachable.html",
                &branch_context,
                &assets::Catalog::new(),
                None
            )
            .is_err()
        );
    }

    #[test]
    fn boolean_control_flags_are_checked_without_structural_branching() {
        let sources = BTreeMap::from([("pages/controls.html".into(), "<select><option value=\"0\" data-ui-selected-flag=\"{{ not ready }}\">Zero</option><option value=\"1\" data-ui-selected-flag=\"{{ ready }}\">One</option></select><input type=\"checkbox\" data-ui-checked-flag=\"{{ ready }}\"><fieldset data-ui-hidden-flag=\"{{ not ready }}\"></fieldset>".into())]);
        let context = Type::Record(BTreeMap::from([("ready".into(), Type::Boolean)]));
        let assets = assets::Catalog::new();
        let (_, variants) =
            analyze(&sources, "pages/controls.html", &context, &assets, None).unwrap();
        assert_eq!(variants.len(), 1);
        for variant in &variants {
            check_html_policy(
                variant,
                Some(
                    &analyze(&sources, "pages/controls.html", &context, &assets, None)
                        .unwrap()
                        .0
                        .dynamic,
                ),
                false,
                false,
            )
            .unwrap();
        }
        let wrong = Type::Record(BTreeMap::from([("ready".into(), Type::String)]));
        assert!(analyze(&sources, "pages/controls.html", &wrong, &assets, None).is_err());
    }

    #[test]
    fn live_regions_admit_empty_lists_and_conditional_contents_with_stable_targets() {
        admit_live(
            "<section id=\"results\" data-live>{% for item in items %}<p>{{ item }}</p>{% else %}<p>Empty</p>{% endfor %}</section><div id=\"status\" data-live>{% if ready %}Ready{% else %}Pending{% endif %}</div><form id=\"revise\" data-command=\"reports.revise\"><textarea name=\"text\">{{ title }}</textarea></form>",
        ).unwrap();
    }

    #[test]
    fn live_region_admission_rejects_unstable_targets() {
        for (source, error) in [
            ("<p>No regions</p>", "template_live_region_required"),
            (
                "<p data-live>Missing ID</p>",
                "template_live_region_id_required",
            ),
            (
                "<p id=\"{{ title }}\" data-live>Dynamic ID</p>",
                "template_live_region_id_must_be_literal",
            ),
            (
                "<p id=\"result\" data-live=\"true\">Invalid marker</p>",
                "template_live_marker_must_be_empty",
            ),
            (
                "<p id=\"result\" data-live>Result</p><p id=\"result\">Duplicate ID</p>",
                "template_live_region_id_not_unique",
            ),
            (
                "{% if ready %}<p id=\"ready\" data-live>Ready</p>{% else %}<p id=\"pending\" data-live>Pending</p>{% endif %}",
                "template_live_regions_must_exist_in_every_branch",
            ),
            (
                "{% for item in items %}<p id=\"result\" data-live>{{ item }}</p>{% else %}<p id=\"result\" data-live>Empty</p>{% endfor %}",
                "template_live_region_in_loop",
            ),
            (
                "<section id=\"outer\" data-live><p id=\"inner\" data-live>Nested</p></section>",
                "template_live_regions_must_not_nest",
            ),
        ] {
            let failure = admit_live(source).expect_err(source);
            assert!(
                format!("{failure:#}").contains(error),
                "{source}: {failure:#}"
            );
        }
    }

    #[test]
    fn live_regions_cannot_replace_drafts_or_their_expected_versions() {
        for contents in [
            "<form data-command=\"reports.revise\"></form>",
            "<input type=\"hidden\" name=\"expected_version\" value=\"1\">",
            "<input name=\"title\">",
            "<textarea name=\"text\">Draft</textarea>",
            "<select name=\"choice\"><option>First</option></select>",
            "<button type=\"button\">Act</button>",
            "<p contenteditable=\"true\">Draft</p>",
        ] {
            let source = format!("<section id=\"result\" data-live>{contents}</section>");
            assert!(
                format!("{:#}", admit_live(&source).unwrap_err())
                    .contains("template_live_region_contains_editable")
            );
            assert!(live_regions(&source).is_err());
        }
        for source in [
            "<textarea id=\"draft\" data-live>Draft</textarea>",
            "<form data-command=\"reports.revise\"><p id=\"result\" data-live>Result</p></form>",
            "<section contenteditable=\"true\"><p id=\"result\" data-live>Draft</p></section>",
        ] {
            assert!(admit_live(source).is_err(), "{source}");
            assert!(live_regions(source).is_err(), "{source}");
        }
    }

    #[test]
    fn live_command_forms_require_stable_unique_literal_ids() {
        for (form, error) in [
            (
                "<form data-command=\"reports.submit\"></form>",
                "template_live_form_id_required",
            ),
            (
                "<form id=\"{{ title }}\" data-command=\"reports.submit\"></form>",
                "template_live_form_id_must_be_literal",
            ),
            (
                "<form id=\"submit\" data-command=\"reports.submit\"></form><p id=\"submit\">Collision</p>",
                "template_live_form_id_not_unique",
            ),
            (
                "{% if ready %}<form id=\"submit\" data-command=\"reports.submit\"></form>{% endif %}",
                "template_live_forms_must_exist_in_every_branch",
            ),
            (
                "{% if ready %}<form id=\"submit\" data-command=\"reports.submit\"></form>{% else %}<form id=\"submit\" data-command=\"reports.revise\"></form>{% endif %}",
                "template_live_forms_must_exist_in_every_branch",
            ),
            (
                "{% for item in items %}<form id=\"submit\" data-command=\"reports.submit\"></form>{% endfor %}",
                "template_live_form_in_loop",
            ),
        ] {
            let source = format!("<p id=\"result\" data-live>Result</p>{form}");
            let failure = admit_live(&source).unwrap_err();
            assert!(
                format!("{failure:#}").contains(error),
                "{source}: {failure:#}"
            );
        }
    }

    #[test]
    fn live_extraction_accepts_already_rendered_https_images_without_relaxing_source_admission() {
        let rendered = "<div id=\"photos\" data-live><img src=\"https://cdn.example.test/a.png\" alt=\"\"></div>";
        assert!(
            live_regions(rendered).unwrap()["photos"].contains("https://cdn.example.test/a.png")
        );
        assert!(parse_checked(rendered).is_err());
        assert!(live_regions("<div id=\"photos\" data-live><img src=\"http://cdn.example.test/a.png\" alt=\"\"></div>").is_err());
        assert!(live_regions("<div id=\"photos\" data-live><img src=\"https://user@cdn.example.test/a.png\" alt=\"\"></div>").is_err());
    }

    #[test]
    fn control_flags_preserve_exact_route_and_image_provenance() {
        let temporary = tempfile::tempdir().unwrap();
        let source_directory = temporary.path().join("ui");
        let artifact_directory = temporary.path().join("artifact");
        fs::create_dir_all(source_directory.join("pages")).unwrap();
        let path = "pages/flags.html";
        let routes = crate::routing::Catalog::default();
        for routed in [false, true] {
            let href = if routed {
                "{{ platform.docs() }}"
            } else {
                "#target"
            };
            let source = format!(
                "<select id=\"preference\"><option value=\"1\" data-ui-selected-flag=\"{{{{ enabled }}}}\">One</option><option value=\"0\" data-ui-selected-flag=\"{{{{ not enabled }}}}\">Zero</option></select><input type=\"checkbox\" data-ui-checked-flag=\"{{{{ enabled }}}}\"><a href=\"{href}\">Docs</a><div id=\"target\"></div><img src=\"{{{{ ui_image(photo) }}}}\" alt=\"Photo\">"
            );
            fs::write(source_directory.join(path), &source).unwrap();
            let catalog = package(&source_directory, &artifact_directory).unwrap();
            for enabled in [false, true] {
                let data = serde_json::json!({"enabled":enabled,"photo":"https://cdn.example.test/photo.png"});
                let rendered = if routed {
                    render_routed(
                        &artifact_directory,
                        &catalog,
                        path,
                        data,
                        BTreeMap::new(),
                        &routes,
                        "https://app.example.test",
                    )
                } else {
                    render(&artifact_directory, &catalog, path, data, BTreeMap::new())
                }
                .unwrap();
                assert!(!rendered.contains("data-ui-selected-flag"));
                assert!(!rendered.contains("data-ui-checked-flag"));
                let html = Html::parse_fragment(&rendered);
                let selected = html
                    .select(&Selector::parse("option[selected]").unwrap())
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), 1);
                assert_eq!(
                    selected[0].value().attr("value"),
                    Some(if enabled { "1" } else { "0" })
                );
                assert_eq!(
                    html.select(&Selector::parse("input[checked]").unwrap())
                        .count(),
                    usize::from(enabled)
                );
            }
            if routed {
                for unsafe_source in [
                    source.replace("{{ platform.docs() }}", "/docs"),
                    source.replace(
                        "{{ ui_image(photo) }}",
                        "https://cdn.example.test/photo.png",
                    ),
                ] {
                    fs::write(source_directory.join(path), unsafe_source).unwrap();
                    let catalog = package(&source_directory, &artifact_directory).unwrap();
                    assert!(render_routed(&artifact_directory, &catalog, path, serde_json::json!({"enabled":true,"photo":"https://cdn.example.test/photo.png"}), BTreeMap::new(), &routes, "https://app.example.test").is_err());
                }
            }
        }
    }

    #[test]
    fn live_images_require_source_admission_and_runtime_helper_provenance() {
        let temporary = tempfile::tempdir().unwrap();
        let source_directory = temporary.path().join("ui");
        let artifact_directory = temporary.path().join("artifact");
        fs::create_dir_all(source_directory.join("pages")).unwrap();
        let path = "pages/photos.html";
        let context = Type::Record(BTreeMap::from([("photo".into(), Type::String)]));
        let assets = assets::Catalog::new();
        let routes = crate::routing::Catalog::default();
        for (source, admitted) in [
            (
                "<div id=\"photos\" data-live><img src=\"https://cdn.example.test/a.png\" alt=\"\"></div>",
                false,
            ),
            (
                "<div id=\"photos\" data-live><img src=\"{{ photo }}\" alt=\"\"></div>",
                false,
            ),
            (
                "<div id=\"photos\" data-live><img src=\"{{ ui_image(photo) }}\" alt=\"\"></div>",
                true,
            ),
        ] {
            let sources = BTreeMap::from([(path.into(), source.into())]);
            let admission = analyze(&sources, path, &context, &assets, None);
            assert_eq!(admission.is_ok(), admitted, "{source}");
            if let Ok((analysis, variants)) = admission {
                validate_live_variants(&analysis, &variants).unwrap();
            }
            fs::write(source_directory.join(path), source).unwrap();
            let catalog = package(&source_directory, &artifact_directory).unwrap();
            for routed in [false, true] {
                let data = serde_json::json!({"photo": "https://cdn.example.test/a.png"});
                let rendered = if routed {
                    render_routed(
                        &artifact_directory,
                        &catalog,
                        path,
                        data,
                        BTreeMap::new(),
                        &routes,
                        "https://app.example.test",
                    )
                } else {
                    render(&artifact_directory, &catalog, path, data, BTreeMap::new())
                };
                assert_eq!(rendered.is_ok(), admitted, "routed={routed}: {source}");
                if let Ok(markup) = rendered {
                    let regions = live_regions(&markup).unwrap();
                    let html = Html::parse_fragment(&regions["photos"]);
                    let image = html
                        .select(&Selector::parse("img").unwrap())
                        .next()
                        .unwrap();
                    assert_eq!(
                        image.value().attr("src"),
                        Some("https://cdn.example.test/a.png")
                    );
                }
            }
        }
    }

    #[test]
    fn live_extraction_rechecks_region_ids_and_preserves_platform_form_boundaries() {
        let markup = "<main id=\"day2-main\"><p id=\"result\" data-live>Ready &amp; current</p><form id=\"day2-form-revise\" method=\"post\" action=\"/_command\"><textarea name=\"text\">Draft</textarea><input type=\"hidden\" name=\"_ticket\" value=\"private\"></form></main>";
        let regions = live_regions(markup).unwrap();
        assert_eq!(regions.len(), 1);
        let fragment = parse_checked(&regions["result"]).unwrap();
        let result = fragment
            .select(&Selector::parse("#result[data-live]").unwrap())
            .next()
            .unwrap();
        assert_eq!(result.text().collect::<String>(), "Ready & current");
        assert!(!regions["result"].contains("Draft"));
        assert!(!regions["result"].contains("private"));
        assert!(
            live_regions(
                "<p id=\"result\" data-live>Result</p><p id=\"result\">Runtime collision</p>"
            )
            .is_err()
        );
    }

    #[test]
    fn nominal_reference_keys_preserve_wire_validation() {
        let reference = Type::ModelReference {
            roc_type: "ProjectRef".into(),
            prefix: "project".into(),
        };
        let valid = crate::identity::example("project");
        assert!(reference.validate_value(&serde_json::json!(valid)).is_ok());
        assert_eq!(
            crate::ui_values::ui_key(&minijinja::Value::from(valid.clone())).unwrap(),
            valid
        );
        let wrong_model = crate::identity::example("other");
        // Generic key syntax is not a nominal model witness. Output validation
        // must reject a well-formed identity belonging to a different model.
        assert!(crate::ui_values::ui_key(&minijinja::Value::from(wrong_model.clone())).is_ok());
        for invalid in [
            serde_json::json!(wrong_model),
            serde_json::json!("project_00000000000000000000000000"),
            serde_json::json!("project_invalid"),
            serde_json::json!(""),
            serde_json::json!(0),
            serde_json::json!({}),
            serde_json::json!(null),
        ] {
            assert!(reference.validate_value(&invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn generic_ui_helpers_have_narrow_ast_admission_and_image_provenance() {
        let reference = Type::ModelReference {
            roc_type: "ProjectRef".into(),
            prefix: "project".into(),
        };
        let context = Type::Record(BTreeMap::from([
            ("photo".into(), Type::String),
            ("count".into(), Type::Integer),
            (
                "ordinal".into(),
                Type::Unsigned(day2_contracts::numeric::Unsigned::U64),
            ),
            ("reference".into(), reference.clone()),
            (
                "nested".into(),
                Type::Record(BTreeMap::from([("reference".into(), reference.clone())])),
            ),
            ("references".into(), Type::List(Box::new(reference))),
            ("text_value".into(), Type::String),
        ]));
        let admit = |source: &str| {
            let sources = BTreeMap::from([("pages/test.html".into(), source.into())]);
            analyze(
                &sources,
                "pages/test.html",
                &context,
                &assets::Catalog::new(),
                None,
            )
            .map(|_| ())
        };
        assert!(admit("<img src=\"{{ ui_image(photo) }}\" alt=\"Photo\">").is_ok());
        assert!(
            admit("<img src=\"{{ ui_image('https://cdn.example.test/a.png') }}\" alt=\"Photo\">")
                .is_ok()
        );
        assert!(
            admit("<img src=\"{{ ui_image('http://cdn.example.test/a.png') }}\" alt=\"Photo\">")
                .is_err()
        );
        assert!(admit("<p>{{ ui_image(photo) }}</p>").is_err());
        assert!(admit("<p>{{ ui_text(text_value, 'nonblank', 0, 30) }}</p>").is_ok());
        assert!(admit("<p>{{ ui_integer(count, 0, 10) }}</p>").is_ok());
        assert!(admit("<p>{{ ui_key(ordinal) }}</p>").is_ok());
        // Checked nominal references are scalar identities, not arbitrary strings
        // fabricated by a producer. Runtime key validation still checks the bytes.
        assert!(admit("<p>{{ ui_key(reference) }}</p>").is_ok());
        assert!(admit("<p>{{ ui_key(nested.reference) }}</p>").is_ok());
        assert!(admit("{% for item in references %}<p>{{ ui_key(item) }}</p>{% endfor %}").is_ok());
        assert!(admit("<p>{{ ui_key('project_1') }}</p>").is_err());
        assert!(admit("<p>{{ ui_key(reference ~ '-suffix') }}</p>").is_err());
        assert!(admit("<p>{{ ui_integer(reference, 0, 10) }}</p>").is_err());
        assert!(admit("<p>{{ ui_compare(count, ordinal) }}</p>").is_ok());
        assert!(admit("<p>{{ ui_number(count, none, 10, false) }}</p>").is_ok());
        assert!(admit("<p>{{ ui_text(photo, 'unknown', 0, 0) }}</p>").is_err());
        assert!(admit("<p>{{ ui_integer(text_value, 0, 10) }}</p>").is_err());
        assert!(admit("<p>{{ ui_key(count + 1) }}</p>").is_err());
        let boolean_context = Type::Record(BTreeMap::from([("enabled".into(), Type::Boolean)]));
        assert!(
            analyze(
                &BTreeMap::from([(
                    "pages/test.html".into(),
                    "<p>{{ ui_key(enabled) }}</p>".into()
                )]),
                "pages/test.html",
                &boolean_context,
                &assets::Catalog::new(),
                None
            )
            .is_err()
        );
        assert!(admit("<p>{{ ui_text(input, 'plain', 0, 0) }}</p>").is_err());
        assert!(admit("<p>{{ ui_number(text_value, none, 10, false) }}</p>").is_ok());
        assert!(admit("<p>{{ unknown_builtin(photo) }}</p>").is_err());
        assert!(
            admit("<div data-cui-component=opaque data-cui-state=producer-owned>Opaque</div>")
                .is_ok()
        );
        for helper in [
            "ui_text",
            "ui_key",
            "ui_integer",
            "ui_number",
            "ui_compare",
            "ui_image",
        ] {
            let shadowed = Type::Record(BTreeMap::from([(helper.into(), Type::String)]));
            assert!(
                analyze(
                    &BTreeMap::from([(
                        "pages/test.html".into(),
                        format!("<p>{{{{ {helper}('ok') }}}}</p>"),
                    )]),
                    "pages/test.html",
                    &shadowed,
                    &assets::Catalog::new(),
                    None
                )
                .is_err()
            );
        }
        let shadowed = Type::Record(BTreeMap::from([("ui_text".into(), Type::String)]));
        assert!(
            analyze(
                &BTreeMap::from([(
                    "pages/test.html".into(),
                    "<p>{{ ui_text('ok', 'plain', 0, 0) }}</p>".into()
                )]),
                "pages/test.html",
                &shadowed,
                &assets::Catalog::new(),
                None
            )
            .is_err()
        );
    }

    #[test]
    fn image_output_requires_exact_runtime_img_src_provenance() {
        let markup = "<img src=\"https://cdn.example.test/a.png\">";
        let token = tokenizer(markup).next().unwrap().unwrap();
        let Token::StartTag(tag) = token else {
            panic!("expected img")
        };
        let span = tag
            .attributes
            .iter()
            .find_map(|(attribute, value)| {
                (name(attribute).ok() == Some("src")).then_some(value.span)
            })
            .unwrap();
        let source = quoted_value_span(markup, "src", span).unwrap().unwrap();
        let image = Emission {
            start: source.start,
            end: source.end,
            navigation: false,
            image: true,
        };
        assert!(check_image_emissions(markup, &[image]).is_ok());
        let wrong_context = "<p>https://cdn.example.test/a.png</p>";
        let start = wrong_context.find("https://").unwrap();
        let emission = Emission {
            start,
            end: wrong_context.len() - 4,
            navigation: false,
            image: true,
        };
        assert!(check_image_emissions(wrong_context, &[emission]).is_err());
        assert!(check_image_emissions(markup, &[]).is_err());

        let asset_markup = "<img src=\"/assets/app/logo\">";
        let token = tokenizer(asset_markup).next().unwrap().unwrap();
        let Token::StartTag(tag) = token else {
            panic!("expected img")
        };
        let span = tag
            .attributes
            .iter()
            .find_map(|(attribute, value)| {
                (name(attribute).ok() == Some("src")).then_some(value.span)
            })
            .unwrap();
        assert!(
            quoted_value_span(asset_markup, "src", span)
                .unwrap()
                .is_some()
        );
        assert!(check_image_emissions(asset_markup, &[]).is_ok());
    }

    #[test]
    fn image_catalog_reference_cannot_be_bypassed_by_literal_platform_url() {
        let markup = "<img src=\"/assets/app/typo\" alt=\"Logo\">";
        assert!(check_html(markup, Some(&BTreeMap::new())).is_err());
        assert!(parse_checked(markup).is_ok());
    }

    #[test]
    fn runtime_context_cannot_shadow_helper_or_routing_names() {
        for name in [
            "ui_text",
            "ui_key",
            "ui_integer",
            "ui_number",
            "ui_compare",
            "ui_image",
            "asset",
        ] {
            let context = serde_json::Value::Object(serde_json::Map::from_iter([(
                name.to_owned(),
                serde_json::Value::String("shadow".into()),
            )]));
            assert!(validate_runtime_context_names(&context, false).is_err());
        }
        assert!(validate_runtime_context_names(&serde_json::json!({"routes": {}}), true).is_err());
        assert!(validate_runtime_context_names(&serde_json::json!({"name": "safe"}), true).is_ok());
    }

    #[test]
    fn public_remote_image_source_validator_rejects_unsafe_sources() {
        assert!(validate_remote_image_source("https://cdn.example.test/a.png").is_ok());
        for source in [
            "http://cdn.example.test/a",
            "https://user@cdn.example.test/a",
            "https://x.test/a\\b",
            "https://x.test/a\n",
        ] {
            assert!(validate_remote_image_source(source).is_err(), "{source:?}");
        }
    }

    #[test]
    fn loop_variable_cannot_shadow_platform_helpers() {
        let context = Type::Record(BTreeMap::from([(
            "items".into(),
            Type::List(Box::new(Type::String)),
        )]));
        for helper in [
            "asset",
            "ui_text",
            "ui_key",
            "ui_integer",
            "ui_number",
            "ui_compare",
            "ui_image",
        ] {
            let sources = BTreeMap::from([(
                "pages/links.html".into(),
                format!("{{% for {helper} in items %}}<p>{{{{ {helper} }}}}</p>{{% endfor %}}"),
            )]);
            let error = analyze(
                &sources,
                "pages/links.html",
                &context,
                &assets::Catalog::new(),
                None,
            )
            .err()
            .expect("platform helper must not be shadowed");
            assert!(format!("{error:#}").contains("template_loop_variable_shadowing"));
        }
    }

    #[test]
    fn submitters_cannot_override_platform_form_transport() {
        for (attribute, value) in [
            ("formaction", "/other"),
            ("formmethod", "get"),
            ("formenctype", "text/plain"),
            ("formtarget", "_blank"),
        ] {
            let markup = format!(
                "<form data-command=\"links.create\"><button type=\"submit\" {attribute}=\"{value}\">Create</button></form>"
            );
            assert!(check_html(&markup, Some(&BTreeMap::new())).is_err());
            assert!(parse_checked(&markup).is_err());
        }
    }

    #[test]
    fn fragment_targets_are_rechecked_after_form_suppression() {
        let mut html =
            Html::parse_fragment("<a href=\"#create\">Create</a><form id=\"create\"></form>");
        validate_fragments(&html).unwrap();
        let form = html
            .select(&Selector::parse("form").unwrap())
            .next()
            .unwrap()
            .id();
        html.tree.get_mut(form).unwrap().detach();
        assert!(validate_fragments(&html).is_err());
    }
}
