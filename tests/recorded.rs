//! Our builders against the recorded output of the official operator: `recorded/inputs` holds the
//! resources, `recorded/outputs` what the release builds for them (`recorded/record/record.sh`).
//! Intent: plan step 7, "Render the same inputs with our builders and compare ... with a structural
//! diff".

use std::collections::BTreeMap;
use std::path::Path;

use k8s_openapi::api::apps::v1::StatefulSet;
use kube::ResourceExt;
use oxidized_key_operator::builders::{
    Hashes, build_admin_secret, build_import_job, build_ingress, build_network_policy,
    build_services, build_statefulset,
};
use oxidized_key_operator::crd::{Keycloak, KeycloakRealmImport};
use serde::Serialize;
use serde_json::{Value, json};
use similar::TextDiff;

/// The fields not compared, as the plan names them: the object's kind, the object that holds the
/// field, and the field. A Job's pod template is its StatefulSet's, annotations included.
const IGNORED: [(&str, &str, &str); 7] = [
    // Random.
    ("Secret", "/data", "password"),
    // Hashes of text that Java serialized.
    (
        "StatefulSet",
        "/metadata/annotations",
        "operator.keycloak.org/update-hash",
    ),
    (
        "StatefulSet",
        "/spec/template/metadata/annotations",
        "operator.keycloak.org/watched-secret-hash",
    ),
    (
        "Job",
        "/spec/template/metadata/annotations",
        "operator.keycloak.org/watched-secret-hash",
    ),
    // Ours: see `build_statefulset`.
    ("StatefulSet", "/spec", "podManagementPolicy"),
    (
        "StatefulSet",
        "/spec/template/metadata/annotations",
        "operator.keycloak.org/cache-hash",
    ),
    (
        "Job",
        "/spec/template/metadata/annotations",
        "operator.keycloak.org/cache-hash",
    ),
];

/// A third hash of Java's text. Only its value is skipped: the annotation has to be on both sides.
const WATCHED_CONFIG_MAPS: &str = "operator.keycloak.org/watched-configmap-hash";

/// The variables whose `key=value` entries are compared in any order: upstream writes them in the
/// order of a Java `HashMap`.
const ATTRIBUTES: [&str; 2] = [
    "KC_TELEMETRY_RESOURCE_ATTRIBUTES",
    "KC_TRACING_RESOURCE_ATTRIBUTES",
];

/// Objects by kind and name.
type Objects = BTreeMap<(String, String), Value>;

fn documents(path: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(path).unwrap();
    serde_saphyr::from_multiple(&text).unwrap()
}

fn objects(all: impl IntoIterator<Item = Value>) -> Objects {
    all.into_iter()
        .map(|mut object| {
            let text = |pointer| object.pointer(pointer).and_then(Value::as_str).unwrap();
            let kind = text("/kind").to_string();
            let name = text("/metadata/name").to_string();
            for (of, holder, field) in IGNORED {
                if of != kind {
                    continue;
                }
                if let Some(holder) = object.pointer_mut(holder).and_then(Value::as_object_mut) {
                    holder.remove(field);
                }
            }
            let annotations = object.pointer_mut("/spec/template/metadata/annotations");
            if let Some(hash) = annotations.and_then(|a| a.get_mut(WATCHED_CONFIG_MAPS)) {
                *hash = json!("any");
            }
            let containers = object.pointer_mut("/spec/template/spec/containers");
            for container in containers
                .and_then(Value::as_array_mut)
                .into_iter()
                .flatten()
            {
                let env = container.get_mut("env").and_then(Value::as_array_mut);
                env.into_iter().flatten().for_each(sort_attributes);
            }
            ((kind, name), object)
        })
        .collect()
}

fn sort_attributes(variable: &mut Value) {
    let name = variable["name"].as_str().unwrap_or_default();
    if !ATTRIBUTES.contains(&name) {
        return;
    }
    if let Some(value) = variable.get_mut("value") {
        let mut entries: Vec<_> = value.as_str().unwrap().split(',').collect();
        entries.sort();
        *value = json!(entries.join(","));
    }
}

fn value(object: impl Serialize) -> Value {
    serde_json::to_value(object).unwrap()
}

/// What we build for an input: its `Keycloak`, then any imports of it.
fn build(input: &Path) -> Vec<Value> {
    let mut documents = documents(input).into_iter();
    let kc: Keycloak = serde_json::from_value(documents.next().unwrap()).unwrap();
    // The annotations for watched ConfigMaps come from the hashes, which the controller reads from
    // the cluster. Their content changes only the ignored hashes.
    let draft = build_statefulset(&kc, &Hashes::default(), None, &[]).unwrap();
    let pod = draft.spec.template.spec.unwrap();
    let hashes = Hashes {
        config_maps: pod
            .volumes
            .into_iter()
            .flatten()
            .filter_map(|volume| Some((volume.config_map?.name, String::new())))
            .collect(),
        ..Default::default()
    };
    let set: StatefulSet = build_statefulset(&kc, &hashes, None, &[]).unwrap();

    let (http, discovery) = build_services(&kc);
    let mut built = vec![
        value(build_admin_secret(&kc)),
        value(&set),
        value(http),
        value(discovery),
        value(build_network_policy(&kc)),
    ];
    built.extend(build_ingress(&kc).map(value));
    for document in documents {
        let import: KeycloakRealmImport = serde_json::from_value(document).unwrap();
        assert_eq!(import.spec.keycloak_cr_name, kc.name_any());
        built.push(value(build_import_job(&import, &set).unwrap()));
    }
    built
}

#[test]
fn builders_match_the_official_operator() {
    let recorded = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/recorded");
    let mut inputs: Vec<_> = std::fs::read_dir(recorded.join("inputs"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    inputs.sort();
    assert!(!inputs.is_empty());

    let mut differences = String::new();
    for input in inputs {
        let name = input.file_name().unwrap().to_str().unwrap();
        let official = objects(documents(&recorded.join("outputs").join(name)));
        let ours = objects(build(&input));
        let mut keys: Vec<_> = official.keys().chain(ours.keys()).collect();
        keys.sort();
        keys.dedup();
        for key in keys {
            let (official, ours) = (official.get(key), ours.get(key));
            if official == ours {
                continue;
            }
            let text = |object: Option<&Value>| {
                serde_json::to_string_pretty(&object.unwrap_or(&json!(null))).unwrap() + "\n"
            };
            let (official, ours) = (text(official), text(ours));
            let diff = TextDiff::from_lines(&official, &ours);
            let diff = diff.unified_diff().header("official", "ours").to_string();
            differences += &format!("\n{name}: {} {}\n{diff}", key.0, key.1);
        }
    }
    assert!(differences.is_empty(), "{differences}");
}
