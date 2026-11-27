use serde_json::Value;
use std::{env, fs, path::Path};

// Inline local refs for type generation, retaining the original schemas for
// validation. Constraints not expressible in Rust are checked by jsonschema.
fn inline(value: &Value, base: &Path, root: &Path) -> Value {
    match value {
        Value::Object(map) => {
            if let Some(reference) = map.get("$ref").and_then(Value::as_str) {
                let (file, pointer) = reference.split_once('#').unwrap_or((reference, ""));
                let path = if file.starts_with("../v1/") {
                    root.join(file.trim_start_matches("../v1/"))
                } else {
                    base.join(file)
                };
                println!("cargo:rerun-if-changed={}", path.display());
                let source: Value =
                    serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
                let selected = if pointer.is_empty() {
                    &source
                } else {
                    source.pointer(pointer).unwrap()
                };
                return inline(selected, path.parent().unwrap(), root);
            }
            // Conditional requirements are runtime constraints. Typify does not
            // support if/then/else, while the unchanged bundled schema does.
            Value::Object(
                map.iter()
                    .filter(|(key, _)| {
                        !matches!(key.as_str(), "$id" | "$schema" | "title" | "allOf")
                    })
                    .map(|(key, value)| (key.clone(), inline(value, base, root)))
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(items.iter().map(|v| inline(v, base, root)).collect()),
        _ => value.clone(),
    }
}

fn main() {
    let root = Path::new(&env::var("CARGO_MANIFEST_DIR").unwrap()).join("../../../schemas");
    let root = root.canonicalize().unwrap();
    println!("cargo:rerun-if-changed={}", root.display());
    let out = env::var("OUT_DIR").unwrap();
    let mut bundled = Vec::new();
    for directory in [
        &root,
        &root.join("v2"),
        &root.join("v3"),
        &root.join("v4"),
        &root.join("v5"),
    ] {
        let mut paths: Vec<_> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        paths.sort();
        for path in paths {
            if path
                .file_name()
                .and_then(|v| v.to_str())
                .is_some_and(|name| name.ends_with(".schema.json"))
            {
                println!("cargo:rerun-if-changed={}", path.display());
                let value: Value =
                    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
                bundled.push(value);
            }
        }
    }
    fs::write(
        Path::new(&out).join("schemas.json"),
        serde_json::to_string(&bundled).unwrap(),
    )
    .unwrap();
    let mut tools = serde_json::Map::new();
    for (kind, file) in [
        ("exec.request", "exec-request.schema.json"),
        ("file.request", "v3/file-read.schema.json"),
        ("file.list", "v3/file-list.schema.json"),
        ("file.submit", "v3/file-write.schema.json"),
        ("file.delete", "v3/file-delete.schema.json"),
        ("host.request", "host-request.schema.json"),
        ("net.connect", "net-connect.schema.json"),
        ("http", "v3/http-tool.schema.json"),
    ] {
        let path = root.join(file);
        let value: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        tools.insert(kind.into(), inline(&value, path.parent().unwrap(), &root));
    }
    fs::write(
        Path::new(&out).join("tools.json"),
        serde_json::to_string(&tools).unwrap(),
    )
    .unwrap();
    for (module, name, file) in [
        ("model_request", "ModelRequest", "model-request.schema.json"),
        ("heartbeat", "Heartbeat", "heartbeat.schema.json"),
        ("verdict", "Verdict", "verdict.schema.json"),
        ("task", "Task", "v4/task.schema.json"),
        (
            "model_response",
            "ModelResponse",
            "v2/model-response.schema.json",
        ),
    ] {
        let path = root.join(file);
        let value: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let schema: schemars::schema::Schema =
            serde_json::from_value(inline(&value, path.parent().unwrap(), &root)).unwrap();
        let mut types = typify::TypeSpace::default();
        types
            .add_type_with_name(&schema, Some(name.into()))
            .unwrap();
        fs::write(
            Path::new(&out).join(format!("{module}.rs")),
            types.to_stream().to_string(),
        )
        .unwrap();
    }
}
