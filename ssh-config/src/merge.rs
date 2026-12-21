//! Resolution engine: templates + inheritance + per-machine facts → [`ResolvedConfig`].
//!
//! Resolution order for each host (most-specific wins):
//! 1. `defaults` (global `Host *`) as the base,
//! 2. each inherited template in list order (later wins),
//! 3. the host's own fields (win over inherited),
//! 4. gateways → `ProxyJump` (L2 single-hop),
//! 5. per-host `overrides` from the machine file (highest precedence),
//! 6. variable substitution (`{{ vars.x }}` / `{{ hostvars.h.f }}` / `{{ machine.x }}`).
//!
//! Each host collapses to a single resolved block, so OpenSSH's first-value-wins rule is
//! satisfied by construction (we never concatenate competing blocks). `IdentityFile` and
//! other list-valued keywords accumulate across the layers, matching ssh semantics.

use std::collections::HashMap;
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{anyhow, bail, Context, Result};

use crate::model::{HostDef, MachineSource, SshConfigSource};

/// A normalized SSH keyword value: a scalar (most keywords) or a list (IdentityFile,
/// CertificateFile, LocalForward, ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue {
    Scalar(String),
    List(Vec<String>),
}

/// A fully-resolved host: the names it answers to plus its merged fields.
#[derive(Debug, Clone)]
pub struct ResolvedHost {
    pub names: Vec<String>,
    pub fields: BTreeMap<String, FieldValue>,
}

/// The fully-resolved config: global `Host *` fields plus each resolved host, in order.
#[derive(Debug, Clone, Default)]
pub struct ResolvedConfig {
    /// Fields for the `Host *` block.
    pub globals: BTreeMap<String, FieldValue>,
    /// Resolved hosts, in declaration order.
    pub hosts: Vec<ResolvedHost>,
    /// Non-fatal notices (e.g. L3 features encountered in an L2 render).
    pub warnings: Vec<String>,
}

/// Resolve a full config from the shared source and this machine's facts.
pub fn resolve(source: &SshConfigSource, machine: &MachineSource) -> Result<ResolvedConfig> {
    let mut warnings = Vec::new();

    // Merged variables: machine overrides source.
    let mut vars: BTreeMap<String, toml::Value> = source.vars.clone();
    for (k, v) in &machine.vars {
        vars.insert(k.clone(), v.clone());
    }

    let ctx = SubstCtx {
        vars: &vars,
        hostvars: &machine.hostvars,
        machine: &machine.machine,
    };

    // Template lookup table.
    let templates: HashMap<String, &HostDef> = source
        .templates
        .iter()
        .map(|t| (t.name.clone(), t))
        .collect();

    // Globals (Host *) — substituted once.
    let mut globals: BTreeMap<String, FieldValue> = BTreeMap::new();
    merge_raw(&mut globals, &source.defaults);
    substitute_fields(&mut globals, &ctx, "*")?;

    let mut hosts = Vec::with_capacity(source.hosts.len());
    for host in &source.hosts {
        let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();

        // Global defaults are emitted in the trailing Host * block. This lets
        // OpenSSH's first-value-wins behavior preserve host-specific values.

        // 1. inherited templates (path-based cycle detection)
        // 2. inherited templates (path-based cycle detection)
        let mut path: BTreeSet<String> = BTreeSet::new();
        if !path.insert(host.name.clone()) {
            bail!("duplicate host name '{}'", host.name);
        }
        for tmpl_name in &host.inherits {
            let tf = resolve_template(tmpl_name, &templates, &mut path)
                .with_context(|| format!("host '{}' inherits '{}'", host.name, tmpl_name))?;
            merge_fields(&mut fields, &tf);
        }
        path.remove(&host.name);

        // 2. host's own fields
        merge_raw(&mut fields, &host.fields);

        // 3. gateways → ProxyJump (L2)
        if let Err(msg) = apply_gateways(&mut fields, &host.gateways) {
            warnings.push(format!("host '{}': {}", host.name, msg));
        }

        // 4. per-host overrides (highest precedence)
        if let Some(ov) = machine.overrides.get(&host.name) {
            merge_raw(&mut fields, ov);
        }

        // 5. variable substitution
        substitute_fields(&mut fields, &ctx, &host.name)?;

        // names: primary + aliases share one resolved block
        let mut names = vec![host.name.clone()];
        names.extend(host.aliases.iter().cloned());

        if host.resolve_command.is_some() {
            warnings.push(format!(
                "host '{}' has resolve_command (L3 dynamic resolution) — ignored in L2",
                host.name
            ));
        }

        hosts.push(ResolvedHost { names, fields });
    }

    Ok(ResolvedConfig {
        globals,
        hosts,
        warnings,
    })
}

/// Recursively resolve a template's fields (without globals). `path` is the current
/// resolution chain, used for cycle detection; nodes are removed on the way out so that
/// diamond inheritance (two parents sharing a grandparent) is allowed.
fn resolve_template(
    name: &str,
    templates: &HashMap<String, &HostDef>,
    path: &mut BTreeSet<String>,
) -> Result<BTreeMap<String, FieldValue>> {
    if !path.insert(name.to_string()) {
        bail!("inheritance cycle detected at template '{}'", name);
    }
    let tmpl = templates
        .get(name)
        .ok_or_else(|| anyhow!("template '{}' not found", name))?;

    let mut fields: BTreeMap<String, FieldValue> = BTreeMap::new();
    for parent in &tmpl.inherits {
        let pf = resolve_template(parent, templates, path)?;
        merge_fields(&mut fields, &pf);
    }
    merge_raw(&mut fields, &tmpl.fields);

    path.remove(name);
    Ok(fields)
}

/// Translate a gateway chain into a `ProxyJump` (L2 semantics).
///
/// - Empty → nothing.
/// - First entry `direct` → direct connection, no `ProxyJump`. Any further entries are
///   runtime fallback (L3) and are flagged.
/// - First entry a named host → single-hop `ProxyJump = <host>`. Multi-hop chains are L3.
fn apply_gateways(
    fields: &mut BTreeMap<String, FieldValue>,
    gateways: &[String],
) -> std::result::Result<(), String> {
    if gateways.is_empty() {
        return Ok(());
    }
    let first = &gateways[0];
    if first == "direct" {
        if gateways.len() > 1 {
            return Err(format!(
                "gateways {:?} use direct+fallback; runtime fallback is L3 — only direct emitted",
                gateways
            ));
        }
        return Ok(());
    }
    fields.insert("ProxyJump".to_string(), FieldValue::Scalar(first.clone()));
    if gateways.len() > 1 {
        return Err(format!(
            "gateways {:?} are a multi-hop chain; only first hop '{}' emitted (full chain is L3)",
            gateways, first
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Field merging
// ---------------------------------------------------------------------------

/// Merge raw TOML values (normalized) into a fields map.
fn merge_raw(dst: &mut BTreeMap<String, FieldValue>, src: &BTreeMap<String, toml::Value>) {
    for (k, v) in src {
        merge_field(dst, k.clone(), normalize_field(v.clone()));
    }
}

/// Merge an already-normalized fields map into another.
fn merge_fields(dst: &mut BTreeMap<String, FieldValue>, src: &BTreeMap<String, FieldValue>) {
    for (k, v) in src {
        merge_field(dst, k.clone(), v.clone());
    }
}

/// Apply a single field with ssh-correct merge semantics:
/// - list + list → append (dedup, preserve order),
/// - otherwise → the incoming value replaces.
fn merge_field(dst: &mut BTreeMap<String, FieldValue>, key: String, value: FieldValue) {
    match (dst.get_mut(&key), value) {
        (Some(FieldValue::List(existing)), FieldValue::List(incoming)) => {
            for item in incoming {
                if !existing.contains(&item) {
                    existing.push(item);
                }
            }
        }
        (_, value) => {
            dst.insert(key, value);
        }
    }
}

/// Normalize a TOML value into a field value.
fn normalize_field(v: toml::Value) -> FieldValue {
    match v {
        toml::Value::Array(items) => FieldValue::List(items.iter().map(value_to_string).collect()),
        other => FieldValue::Scalar(value_to_string(&other)),
    }
}

/// Coerce any scalar TOML value into its ssh string form. Booleans become `yes`/`no`,
/// matching OpenSSH keyword values.
pub(crate) fn value_to_string(v: &toml::Value) -> String {
    match v {
        toml::Value::String(s) => s.clone(),
        toml::Value::Boolean(b) => {
            if *b {
                "yes".to_string()
            } else {
                "no".to_string()
            }
        }
        toml::Value::Integer(i) => i.to_string(),
        toml::Value::Float(f) => f.to_string(),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Variable substitution
// ---------------------------------------------------------------------------

struct SubstCtx<'a> {
    vars: &'a BTreeMap<String, toml::Value>,
    hostvars: &'a BTreeMap<String, BTreeMap<String, toml::Value>>,
    machine: &'a BTreeMap<String, toml::Value>,
}

fn substitute_fields(
    fields: &mut BTreeMap<String, FieldValue>,
    ctx: &SubstCtx,
    self_host: &str,
) -> Result<()> {
    for v in fields.values_mut() {
        match v {
            FieldValue::Scalar(s) => *s = substitute(s, ctx, self_host)?,
            FieldValue::List(items) => {
                for item in items.iter_mut() {
                    *item = substitute(item, ctx, self_host)?;
                }
            }
        }
    }
    Ok(())
}

/// Replace `{{ expr }}` occurrences in a string.
fn substitute(s: &str, ctx: &SubstCtx, self_host: &str) -> Result<String> {
    if !s.contains("{{") {
        return Ok(s.to_string());
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after
            .find("}}")
            .ok_or_else(|| anyhow!("unterminated {{{{ in value: {}", s))?;
        let expr = after[..end].trim();
        out.push_str(&resolve_expr(expr, ctx, self_host)?);
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

fn resolve_expr(expr: &str, ctx: &SubstCtx, self_host: &str) -> Result<String> {
    let (ns, rest) = expr
        .split_once('.')
        .ok_or_else(|| anyhow!("invalid variable '{}': expected '<ns>.<path>'", expr))?;

    match ns {
        "vars" => ctx
            .vars
            .get(rest)
            .map(value_to_string)
            .ok_or_else(|| anyhow!("undefined var 'vars.{}'", rest)),
        "machine" => ctx
            .machine
            .get(rest)
            .map(value_to_string)
            .ok_or_else(|| anyhow!("undefined machine fact 'machine.{}'", rest)),
        "hostvars" => {
            let (host_seg, field) = rest.split_once('.').ok_or_else(|| {
                anyhow!(
                    "invalid hostvars reference '{}': expected 'hostvars.<host>.<field>'",
                    expr
                )
            })?;
            let host = if host_seg == "self" {
                self_host
            } else {
                host_seg
            };
            ctx.hostvars
                .get(host)
                .and_then(|m| m.get(field))
                .map(value_to_string)
                .ok_or_else(|| anyhow!("undefined hostvar 'hostvars.{}.{}'", host, field))
        }
        other => bail!("unknown variable namespace '{}'", other),
    }
}
