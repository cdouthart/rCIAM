use rciam_client::{ForwardedAuth, RciamClient};
use reqwest::Method;
use serde_json::{Map, Value, json};

use crate::io::{CliError, print_json};

const OPENAPI_HTTP_METHODS: &[&str] = &[
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// Fetches `/openapi.json` from the live `rciam-server` and outputs either a compact endpoint
/// summary (ideal for agentic discovery) or filtered raw OpenAPI JSON.
pub async fn cmd_schema(
    client: &RciamClient,
    filter: Option<&str>,
    summary: bool,
    schemas: bool,
    dry_run: bool,
    compact: bool,
) -> Result<(), CliError> {
    let url = client.build_url("/openapi.json").map_err(CliError::usage)?;
    if dry_run {
        return print_json(
            &json!({
                "dry_run": true,
                "method": "GET",
                "url": url,
                "body": Value::Null,
            }),
            compact,
        );
    }
    let doc = client
        .request_json_typed(
            Method::GET,
            &url,
            &ForwardedAuth::default(),
            Option::<&Value>::None,
        )
        .await?;

    let needle = filter.map(|s| s.trim().to_ascii_lowercase());

    if schemas {
        let mut matched = Map::new();
        if let Some(obj) = doc
            .get("components")
            .and_then(|c| c.get("schemas"))
            .and_then(Value::as_object)
        {
            for (name, schema) in obj {
                if needle
                    .as_deref()
                    .is_none_or(|n| name.to_ascii_lowercase().contains(n))
                {
                    matched.insert(name.clone(), schema.clone());
                }
            }
        }
        return print_json(&Value::Object(matched), compact);
    }

    if summary {
        let mut endpoints = Vec::new();
        if let Some(paths) = doc.get("paths").and_then(Value::as_object) {
            for (path, item) in paths {
                let Some(methods) = item.as_object() else {
                    continue;
                };
                for (method, op) in methods {
                    let method_lc = method.to_ascii_lowercase();
                    if !OPENAPI_HTTP_METHODS.contains(&method_lc.as_str()) {
                        continue;
                    }
                    let summary_text = op
                        .get("summary")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let matches = needle.as_deref().is_none_or(|n| {
                        path.to_ascii_lowercase().contains(n)
                            || method.to_ascii_lowercase().contains(n)
                            || summary_text.to_ascii_lowercase().contains(n)
                    });
                    if matches {
                        endpoints.push(json!({
                            "method": method.to_ascii_uppercase(),
                            "path": path,
                            "summary": summary_text,
                        }));
                    }
                }
            }
        }
        return print_json(
            &json!({
                "openapi": doc.get("openapi"),
                "count": endpoints.len(),
                "endpoints": endpoints,
            }),
            compact,
        );
    }

    if let Some(n) = needle.as_deref() {
        let mut matched_paths = Map::new();
        if let Some(paths) = doc.get("paths").and_then(Value::as_object) {
            for (path, item) in paths {
                if path.to_ascii_lowercase().contains(n) {
                    matched_paths.insert(path.clone(), item.clone());
                }
            }
        }
        return print_json(
            &json!({
                "openapi": doc.get("openapi"),
                "filter": n,
                "paths": matched_paths,
            }),
            compact,
        );
    }

    print_json(&doc, compact)
}
