//! The shared door vectors (`conformance/door_vectors/v1`): every CVE fixture call, sent
//! through this client to a real `airlock serve` over both transports, must get the
//! verdict the Python suite asserts.
#![cfg(unix)]

mod common;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;

use agent_airlock_client::{CheckRequest, Client, Verdict};
use common::{repo_root, serve};
use serde_json::{Map, Value};

fn vectors_dir() -> PathBuf {
    repo_root()
        .join("conformance")
        .join("door_vectors")
        .join("v1")
}

fn read_json(path: &std::path::Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Drops object members that are null or empty objects, which the client omits and the
/// server reads as absent.
fn without_nulls(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(_, item)| {
                    !item.is_null() && item.as_object().is_none_or(|o| !o.is_empty())
                })
                .map(|(key, item)| (key.clone(), without_nulls(item)))
                .collect::<Map<String, Value>>(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(without_nulls).collect()),
        other => other.clone(),
    }
}

/// The vector's request in the client's own type, refusing a field the type does not
/// carry, and checked to lose nothing on its way back to JSON.
fn typed(raw: &Value) -> CheckRequest {
    let request: CheckRequest = serde_json::from_value(raw.clone())
        .unwrap_or_else(|error| panic!("the vector's request does not fit CheckRequest: {error}"));
    let back = serde_json::to_value(&request).unwrap();
    assert_eq!(
        without_nulls(raw),
        without_nulls(&back),
        "the request changed in CheckRequest"
    );
    request
}

fn compare(verdict: &Verdict, key: &str, want: &Value) -> Option<String> {
    let got = match key {
        "decision" => Value::from(verdict.decision.as_str()),
        "block_reason" => Value::from(verdict.block_reason.clone()),
        other => return Some(format!("an expectation this test does not read: {other}")),
    };
    (got != *want).then(|| {
        format!(
            "{key} got {got}, want {want} ({})",
            verdict.reason.as_deref().unwrap_or("")
        )
    })
}

#[test]
fn every_door_vector_through_both_transports() {
    let index = read_json(&vectors_dir().join("index.json"));
    let total = index["total"].as_u64().unwrap();
    assert!(total > 100, "index.json lists {total} vectors");
    let mut paths: Vec<PathBuf> = std::fs::read_dir(vectors_dir())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            let name = path.file_name().unwrap().to_string_lossy();
            name.starts_with("cve_") && name.ends_with(".json")
        })
        .collect();
    paths.sort();
    assert!(paths.len() >= 10, "the door vectors are not there");

    let checked = [AtomicU64::new(0), AtomicU64::new(0)];
    let failures = Mutex::new(Vec::<String>::new());
    let documents: Vec<(String, Value)> = paths
        .iter()
        .map(|path| {
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            (name, read_json(path))
        })
        .collect();
    thread::scope(|scope| {
        for (name, document) in &documents {
            for configuration in document["configurations"].as_array().unwrap() {
                for (transport, tcp) in [(0usize, true), (1usize, false)] {
                    let (checked, failures) = (&checked, &failures);
                    scope.spawn(move || {
                        let served = serve(&configuration["policy"], tcp);
                        let mut client = Client::new().with_url(&served.url);
                        if let Some(path) = &served.token_file {
                            client = client.with_token_file(path);
                        }
                        let label = format!(
                            "{}/{name}/{}",
                            if tcp { "tcp" } else { "unix" },
                            configuration["id"].as_str().unwrap()
                        );
                        for vector in configuration["vectors"].as_array().unwrap() {
                            let verdict = client.check(&typed(&vector["request"]));
                            checked[transport].fetch_add(1, Ordering::SeqCst);
                            for (key, want) in vector["expect"].as_object().unwrap() {
                                if let Some(problem) = compare(&verdict, key, want) {
                                    let id = vector["id"].as_str().unwrap_or("?");
                                    failures
                                        .lock()
                                        .unwrap()
                                        .push(format!("{label} {id}: {problem}"));
                                }
                            }
                        }
                    });
                }
            }
        }
    });
    let failures = failures.into_inner().unwrap();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    for (transport, count) in checked.iter().enumerate() {
        assert_eq!(
            count.load(Ordering::SeqCst),
            total,
            "transport {transport} checked a different number of vectors than index.json lists"
        );
    }
}
