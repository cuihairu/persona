//! Render a [`ResolvedConfig`] into ssh config text.
//!
//! Output is a fully self-contained snippet meant to be `Include`d from `~/.ssh/config`.
//! It is wrapped in managed markers for documentation; the snippet file itself is owned
//! by persona and overwritten wholesale on each render (idempotent: deterministic field
//! ordering makes repeated renders byte-identical).

use std::collections::BTreeMap;

use crate::merge::{FieldValue, ResolvedConfig, ResolvedHost};

/// Marker placed at the top of the generated snippet.
pub const BEGIN_MARKER: &str =
    "# BEGIN persona (managed - do not edit; regenerate: `persona ssh config render --write`)";

/// Marker placed at the bottom of the generated snippet.
pub const END_MARKER: &str = "# END persona";

/// Render the resolved config into ssh config text.
pub fn render(cfg: &ResolvedConfig) -> String {
    let mut out = String::new();
    out.push_str(BEGIN_MARKER);
    out.push('\n');

    for host in &cfg.hosts {
        render_host(&mut out, host);
        out.push('\n');
    }

    // Global Host * block (only if there are global fields).
    if !cfg.globals.is_empty() {
        out.push_str("Host *\n");
        render_fields(&mut out, &cfg.globals);
        out.push('\n');
    }

    out.push_str(END_MARKER);
    out.push('\n');
    out
}

fn render_host(out: &mut String, host: &ResolvedHost) {
    out.push_str("Host ");
    out.push_str(&host.names.join(" "));
    out.push('\n');
    render_fields(out, &host.fields);
}

fn render_fields(out: &mut String, fields: &BTreeMap<String, FieldValue>) {
    for (key, value) in fields {
        match value {
            FieldValue::Scalar(s) => push_kv(out, key, s),
            FieldValue::List(items) => {
                for item in items {
                    push_kv(out, key, item);
                }
            }
        }
    }
}

fn push_kv(out: &mut String, key: &str, value: &str) {
    out.push_str("    ");
    out.push_str(key);
    out.push(' ');
    out.push_str(value);
    out.push('\n');
}
