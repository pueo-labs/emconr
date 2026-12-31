//! Synchronous, read-only-by-default stdio MCP server (JSON-RPC 2.0).
//!
//! Speaks newline-delimited JSON-RPC over stdin/stdout (MCP 2025-06-18 stdio
//! transport). Running a declared scenario via `run_scenario` is strictly
//! gated behind `--allow-run`; arbitrary shell commands are never accepted.

use std::io::{self, BufRead, Write};
use std::path::Path;

use serde_json::{Value, json};

use crate::model::{
    Manifest, diff_receipt_maps, diff_receipts, lint_manifest, sha256_file, verify_receipt,
    verify_receipt_map,
};
use crate::report::format_explain_event;
use crate::runner::{load_receipt_file, load_receipt_map_from_dir, run_named_scenario};
use crate::supervise::doctor::run_doctor;

const PROTOCOL_VERSION: &str = "2025-06-18";
const MAX_LINE_BYTES: usize = 1024 * 1024;

enum LineRead {
    Line(Vec<u8>),
    TooLong,
    Eof,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, limit: usize) -> io::Result<LineRead> {
    let mut out = Vec::new();
    let mut exceeded = false;
    loop {
        let buf = reader.fill_buf()?;
        if buf.is_empty() {
            if exceeded {
                return Ok(LineRead::TooLong);
            }
            if out.is_empty() {
                return Ok(LineRead::Eof);
            }
            return Ok(LineRead::Line(out));
        }
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            if !exceeded {
                if out.len().saturating_add(pos) > limit {
                    exceeded = true;
                } else {
                    out.extend_from_slice(&buf[..pos]);
                }
            }
            reader.consume(pos + 1);
            return if exceeded {
                Ok(LineRead::TooLong)
            } else {
                Ok(LineRead::Line(out))
            };
        }
        let len = buf.len();
        if !exceeded {
            if out.len().saturating_add(len) > limit {
                exceeded = true;
                out.clear();
            } else {
                out.extend_from_slice(buf);
            }
        }
        reader.consume(len);
    }
}

pub fn serve_stdio(allow_run: bool) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    serve(stdin.lock(), stdout.lock(), allow_run)
}

pub fn serve<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    allow_run: bool,
) -> io::Result<()> {
    loop {
        match read_bounded_line(&mut reader, MAX_LINE_BYTES)? {
            LineRead::Eof => break,
            LineRead::TooLong => {
                write_json(
                    &mut writer,
                    &rpc_error(Value::Null, -32600, "request line exceeds 1 MiB limit"),
                )?;
            }
            LineRead::Line(bytes) => {
                let text = match std::str::from_utf8(&bytes) {
                    Ok(s) => s.trim(),
                    Err(_) => {
                        write_json(
                            &mut writer,
                            &rpc_error(Value::Null, -32700, "request is not valid UTF-8"),
                        )?;
                        continue;
                    }
                };
                if text.is_empty() {
                    continue;
                }
                let req: Value = match serde_json::from_str(text) {
                    Ok(v) => v,
                    Err(_) => {
                        write_json(
                            &mut writer,
                            &rpc_error(Value::Null, -32700, "parse error: invalid JSON"),
                        )?;
                        continue;
                    }
                };
                if let Some(resp) = handle_message(&req, allow_run) {
                    write_json(&mut writer, &resp)?;
                }
            }
        }
    }
    Ok(())
}

fn write_json<W: Write>(writer: &mut W, val: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, val).map_err(io::Error::other)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

fn rpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn tool_text(text: String, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error,
    })
}

fn handle_message(req: &Value, allow_run: bool) -> Option<Value> {
    let Some(obj) = req.as_object() else {
        return Some(rpc_error(
            Value::Null,
            -32600,
            "invalid request: expected JSON object",
        ));
    };
    let id = obj.get("id").cloned();
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(rpc_error(
            id.unwrap_or(Value::Null),
            -32600,
            "invalid request: missing string method",
        ));
    };
    let params = obj.get("params").cloned().unwrap_or(Value::Null);

    // Notifications carry no id and expect no reply.
    let id = id?;

    match method {
        "initialize" => Some(rpc_result(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "emconr",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }),
        )),
        "ping" => Some(rpc_result(id, json!({}))),
        "tools/list" => Some(rpc_result(id, json!({ "tools": list_tools(allow_run) }))),
        "tools/call" => Some(handle_tools_call(id, &params, allow_run)),
        _ => Some(rpc_error(id, -32601, "method not found")),
    }
}

fn list_tools(allow_run: bool) -> Vec<Value> {
    let mut tools = vec![
        json!({
            "name": "doctor",
            "description": "Inspect kernel, seccomp, pidfd_getfd, user namespace, and run canary self-test.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }
        }),
        json!({
            "name": "explain_receipt",
            "description": "Read a local receipt JSON file (or in-toto Statement) and return a plain-language explanation.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "path": { "type": "string" },
                    "event": { "type": "integer", "minimum": 1 }
                }
            }
        }),
        json!({
            "name": "inspect_manifest",
            "description": "Parse and validate an EGRESS.toml manifest, reporting syntax and strict TODO checks.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "path": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "diff_receipts",
            "description": "Compare canonical destinations between two local receipt JSON files or two receipt directories.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["old_path", "new_path"],
                "properties": {
                    "old_path": { "type": "string" },
                    "new_path": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "lint_manifest",
            "description": "Run static policy hygiene checks on an EGRESS.toml manifest and optionally flag unused rules against a receipt directory.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "path": { "type": "string" },
                    "receipt_dir": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "verify_receipt",
            "description": "Verify a local receipt JSON file (or in-toto Statement) or a receipt directory for internal consistency, optional manifest parity, and binary SHA-256.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "path": { "type": "string" },
                    "manifest_path": { "type": "string" },
                    "binary_path": { "type": "string" }
                }
            }
        }),
    ];
    if allow_run {
        tools.push(json!({
            "name": "run_scenario",
            "description": "Execute a named [[scenario]] from a strictly validated EGRESS.toml manifest (argv redacted).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["manifest_path", "scenario"],
                "properties": {
                    "manifest_path": { "type": "string" },
                    "scenario": { "type": "string" }
                }
            }
        }));
    }
    tools
}

fn handle_tools_call(id: Value, params: &Value, allow_run: bool) -> Value {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return rpc_error(id, -32602, "invalid params: missing string tool name");
    };
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    match name {
        "doctor" => {
            let report = run_doctor();
            match serde_json::to_string_pretty(&report) {
                Ok(text) => rpc_result(id, tool_text(text, false)),
                Err(e) => rpc_result(id, tool_text(format!("serialization error: {e}"), true)),
            }
        }
        "explain_receipt" => {
            let Some(path) = non_empty_str(&args, "path") else {
                return rpc_error(
                    id,
                    -32602,
                    "invalid params: 'path' must be a non-empty string",
                );
            };
            let event = match args.get("event") {
                None | Some(Value::Null) => None,
                Some(Value::Number(n)) => match n.as_u64() {
                    Some(seq) => Some(seq),
                    None => {
                        return rpc_error(
                            id,
                            -32602,
                            "invalid params: 'event' must be a positive integer",
                        );
                    }
                },
                Some(_) => {
                    return rpc_error(
                        id,
                        -32602,
                        "invalid params: 'event' must be a positive integer",
                    );
                }
            };
            match load_receipt_file(Path::new(path)).and_then(|r| format_explain_event(&r, event)) {
                Ok(text) => rpc_result(id, tool_text(text, false)),
                Err(err) => rpc_result(id, tool_text(err, true)),
            }
        }
        "inspect_manifest" => {
            let Some(path) = non_empty_str(&args, "path") else {
                return rpc_error(
                    id,
                    -32602,
                    "invalid params: 'path' must be a non-empty string",
                );
            };
            let (manifest, _raw) = match Manifest::from_file(Path::new(path)) {
                Ok(pair) => pair,
                Err(e) => return rpc_result(id, tool_text(e.to_string(), true)),
            };
            let strict_error = manifest.validate(true).err().map(|e| e.to_string());
            let summary = json!({
                "path": path,
                "valid_syntax": true,
                "strict_valid": strict_error.is_none(),
                "strict_error": strict_error,
                "subject": manifest.subject.name,
                "defaults": manifest.defaults,
                "allow": manifest.allow,
                "scenarios": manifest.scenario.iter().map(|s| json!({
                    "name": s.name,
                    "expect": s.expect,
                    "mode": s.mode,
                    "duration": s.duration,
                    "summary_interval": s.summary_interval,
                    "has_workflow": s.workflow.is_some(),
                })).collect::<Vec<_>>(),
            });
            match serde_json::to_string_pretty(&summary) {
                Ok(text) => rpc_result(id, tool_text(text, false)),
                Err(e) => rpc_result(id, tool_text(format!("serialization error: {e}"), true)),
            }
        }
        "diff_receipts" => {
            let (Some(old_path), Some(new_path)) = (
                non_empty_str(&args, "old_path"),
                non_empty_str(&args, "new_path"),
            ) else {
                return rpc_error(
                    id,
                    -32602,
                    "invalid params: 'old_path' and 'new_path' must be non-empty strings",
                );
            };
            let op = Path::new(old_path);
            let np = Path::new(new_path);
            let serialized = match (op.is_dir(), np.is_dir()) {
                (true, true) => load_receipt_map_from_dir(op).and_then(|old_m| {
                    load_receipt_map_from_dir(np).and_then(|new_m| {
                        serde_json::to_string_pretty(&diff_receipt_maps(&old_m, &new_m))
                            .map_err(|e| format!("serialization error: {e}"))
                    })
                }),
                (false, false) => load_receipt_file(op).and_then(|old| {
                    load_receipt_file(np).and_then(|new| {
                        serde_json::to_string_pretty(&diff_receipts(&old, &new))
                            .map_err(|e| format!("serialization error: {e}"))
                    })
                }),
                _ => Err("cannot diff a directory against a single file".to_string()),
            };
            match serialized {
                Ok(text) => rpc_result(id, tool_text(text, false)),
                Err(err) => rpc_result(id, tool_text(err, true)),
            }
        }
        "lint_manifest" => {
            let Some(path) = non_empty_str(&args, "path") else {
                return rpc_error(
                    id,
                    -32602,
                    "invalid params: 'path' must be a non-empty string",
                );
            };
            let receipt_dir = match optional_non_empty_str(&args, "receipt_dir") {
                Ok(v) => v,
                Err(msg) => return rpc_error(id, -32602, &msg),
            };
            let (manifest, _raw) = match Manifest::from_file(Path::new(path)) {
                Ok(pair) => pair,
                Err(e) => return rpc_result(id, tool_text(e.to_string(), true)),
            };
            let receipts = match receipt_dir {
                Some(dir) => match load_receipt_map_from_dir(Path::new(dir)) {
                    Ok(map) => map.into_values().collect::<Vec<_>>(),
                    Err(e) => return rpc_result(id, tool_text(e, true)),
                },
                None => Vec::new(),
            };
            let strict_error = manifest.validate(true).err().map(|e| e.to_string());
            let lint_report = lint_manifest(&manifest, &receipts);
            let payload = json!({
                "path": path,
                "valid_syntax": true,
                "strict_valid": strict_error.is_none(),
                "strict_error": strict_error,
                "report": lint_report,
            });
            match serde_json::to_string_pretty(&payload) {
                Ok(text) => rpc_result(id, tool_text(text, false)),
                Err(e) => rpc_result(id, tool_text(format!("serialization error: {e}"), true)),
            }
        }
        "verify_receipt" => {
            let Some(path) = non_empty_str(&args, "path") else {
                return rpc_error(
                    id,
                    -32602,
                    "invalid params: 'path' must be a non-empty string",
                );
            };
            let manifest_path = match optional_non_empty_str(&args, "manifest_path") {
                Ok(v) => v,
                Err(msg) => return rpc_error(id, -32602, &msg),
            };
            let binary_path = match optional_non_empty_str(&args, "binary_path") {
                Ok(v) => v,
                Err(msg) => return rpc_error(id, -32602, &msg),
            };
            let loaded_manifest = match manifest_path {
                Some(mp) => match Manifest::from_file(Path::new(mp)) {
                    Ok(pair) => Some(pair),
                    Err(err) => return rpc_result(id, tool_text(err.to_string(), true)),
                },
                None => None,
            };
            let manifest_ref = loaded_manifest.as_ref().map(|(m, raw)| (m, raw.as_slice()));
            let target = Path::new(path);
            if target.is_dir() {
                if binary_path.is_some() {
                    return rpc_result(
                        id,
                        tool_text(
                            "binary_path applies to a single receipt file, not a directory"
                                .to_string(),
                            true,
                        ),
                    );
                }
                let receipt_map = match load_receipt_map_from_dir(target) {
                    Ok(map) => map,
                    Err(err) => return rpc_result(id, tool_text(err, true)),
                };
                let verification = verify_receipt_map(&receipt_map, manifest_ref);
                return match serde_json::to_string_pretty(&verification) {
                    Ok(text) => rpc_result(id, tool_text(text, false)),
                    Err(e) => rpc_result(id, tool_text(format!("serialization error: {e}"), true)),
                };
            }
            let receipt = match load_receipt_file(target) {
                Ok(r) => r,
                Err(err) => return rpc_result(id, tool_text(err, true)),
            };
            let binary_sha = match binary_path {
                Some(bp) => match sha256_file(Path::new(bp)) {
                    Ok(s) => Some(s),
                    Err(err) => {
                        return rpc_result(
                            id,
                            tool_text(format!("failed to hash {bp}: {err}"), true),
                        );
                    }
                },
                None => None,
            };
            let verification = verify_receipt(&receipt, manifest_ref, binary_sha.as_deref());
            match serde_json::to_string_pretty(&verification) {
                Ok(text) => rpc_result(id, tool_text(text, false)),
                Err(e) => rpc_result(id, tool_text(format!("serialization error: {e}"), true)),
            }
        }
        "run_scenario" => {
            if !allow_run {
                return rpc_result(
                    id,
                    tool_text(
                        "run_scenario is disabled; start emconr mcp with --allow-run".to_string(),
                        true,
                    ),
                );
            }
            let (Some(manifest_path), Some(scenario)) = (
                non_empty_str(&args, "manifest_path"),
                non_empty_str(&args, "scenario"),
            ) else {
                return rpc_error(
                    id,
                    -32602,
                    "invalid params: 'manifest_path' and 'scenario' must be non-empty strings",
                );
            };
            match run_named_scenario(
                Path::new(manifest_path),
                scenario,
                false,
                false,
                true,
                false,
            ) {
                Ok(receipt) => match serde_json::to_string_pretty(&receipt) {
                    Ok(text) => rpc_result(id, tool_text(text, false)),
                    Err(e) => rpc_result(id, tool_text(format!("serialization error: {e}"), true)),
                },
                Err(err) => rpc_result(id, tool_text(err, true)),
            }
        }
        _ => rpc_error(id, -32602, "invalid params: unknown tool name"),
    }
}

fn non_empty_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
}

fn optional_non_empty_str<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, String> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(Some(s.as_str())),
        Some(_) => Err(format!(
            "invalid params: '{key}' must be a non-empty string"
        )),
    }
}
