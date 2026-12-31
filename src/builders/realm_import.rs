//! The objects of a `KeycloakRealmImport`, ported from `KeycloakRealmImportSecretDependentResource`
//! and `KeycloakRealmImportJobDependentResource`.

use std::collections::BTreeMap;

use k8s_openapi::ByteString;
use k8s_openapi::api::apps::v1::StatefulSet;
use k8s_openapi::api::batch::v1::{Job, JobSpec};
use k8s_openapi::api::core::v1::{
    EnvVar, EnvVarSource, Secret, SecretVolumeSource, Volume, VolumeMount,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::ResourceExt;

use crate::crd::KeycloakRealmImport;
use crate::options::{ConfigError, env_name};

const MOUNT_PATH: &str = "/mnt/realm-import/";

/// The realm as the file the Job imports.
pub fn build_realm_secret(import: &KeycloakRealmImport) -> Result<Secret, ConfigError> {
    let file = file_name(import)?;
    let realm = ByteString(import.spec.realm.to_string().into_bytes());
    Ok(Secret {
        metadata: metadata(import, secret_name(import)?),
        data: Some(BTreeMap::from([(file, realm)])),
        ..Default::default()
    })
}

/// A Job that runs `kc.sh import` in the pod of `set`, the server's StatefulSet, so that it reaches
/// the same database with the same image.
pub fn build_import_job(
    import: &KeycloakRealmImport,
    set: &StatefulSet,
) -> Result<Job, ConfigError> {
    let file = file_name(import)?;
    let secret = secret_name(import)?;
    let volume = sanitize(&format!("{secret}-volume"));

    let mut template = set.spec.template.clone();
    // Not `keycloak`: the Services must not send requests to this pod.
    let labels = &mut template.metadata.get_or_insert_default().labels;
    labels
        .get_or_insert_default()
        .insert("app".into(), "keycloak-realm-import".into());

    let pod = template.spec.get_or_insert_default();
    pod.restart_policy = Some("Never".into());
    // As upstream: they spread servers apart, and this is none.
    pod.topology_spread_constraints = None;
    pod.volumes.get_or_insert_default().push(Volume {
        name: volume.clone(),
        secret: Some(SecretVolumeSource {
            secret_name: Some(secret),
            ..Default::default()
        }),
        ..Default::default()
    });
    for server in pod.containers.iter_mut().take(1) {
        server.command = Some(vec!["/opt/keycloak/bin/kc.sh".into()]);
        server.args = Some(vec![
            "--verbose".into(),
            "import".into(),
            format!("--file={MOUNT_PATH}{file}"),
            // A realm that exists is left as it is.
            "--override=false".into(),
        ]);
        server.readiness_probe = None;
        server.liveness_probe = None;
        server.startup_probe = None;
        server
            .volume_mounts
            .get_or_insert_default()
            .push(VolumeMount {
                name: volume.clone(),
                mount_path: MOUNT_PATH.into(),
                read_only: Some(true),
                ..Default::default()
            });
        // The Job is no member of the servers' cluster.
        let env = server.env.get_or_insert_default();
        let replaced = ["cache", "health-enabled", "cache-stack"].map(env_name);
        env.retain(|variable| !replaced.contains(&variable.name));
        env.push(EnvVar {
            name: env_name("cache"),
            value: Some("local".into()),
            ..Default::default()
        });
        // Keycloak fills `${NAME}` in the realm from these, so the operator never reads them.
        env.extend(import.spec.placeholders.iter().map(|(name, placeholder)| {
            let mut key = placeholder.secret.clone();
            // A missing value must stop the import, not leave `${NAME}` in the realm.
            key.optional = Some(false);
            EnvVar {
                name: name.clone(),
                value_from: Some(EnvVarSource {
                    secret_key_ref: Some(key),
                    ..Default::default()
                }),
                ..Default::default()
            }
        }));
    }

    Ok(Job {
        metadata: metadata(import, import.name_any()),
        spec: Some(JobSpec {
            template,
            ..Default::default()
        }),
        ..Default::default()
    })
}

/// Upstream's file name, except that a character no Secret key takes, such as a space, becomes `-`.
fn file_name(import: &KeycloakRealmImport) -> Result<String, ConfigError> {
    let kept = |c: char| c.is_ascii_alphanumeric() || "-._".contains(c);
    let name: String = realm_name(import)?
        .chars()
        .map(|c| if kept(c) { c } else { '-' })
        .collect();
    Ok(format!("{name}-realm.json"))
}

fn secret_name(import: &KeycloakRealmImport) -> Result<String, ConfigError> {
    let keycloak = &import.spec.keycloak_cr_name;
    Ok(sanitize(&format!(
        "{keycloak}-{}-realm",
        realm_name(import)?
    )))
}

fn realm_name(import: &KeycloakRealmImport) -> Result<&str, ConfigError> {
    let name = import
        .spec
        .realm
        .get("realm")
        .and_then(|name| name.as_str());
    name.filter(|name| !name.is_empty())
        .ok_or(ConfigError::UnnamedRealm)
}

/// fabric8's `sanitizeName`, which upstream names these objects with: lowercase letters, digits and
/// `-`, at most 63, starting and ending with a letter or digit.
fn sanitize(name: &str) -> String {
    let mut clean = String::new();
    // Each run of other characters becomes one `-`, even beside a `-` of the name.
    let mut in_run = false;
    for c in name.chars() {
        let kept = c.is_ascii_alphanumeric() || c == '-';
        if kept {
            clean.push(c.to_ascii_lowercase());
        } else if !in_run {
            clean.push('-');
        }
        in_run = !kept;
    }
    if !clean.starts_with(|c: char| c.is_ascii_alphanumeric()) {
        clean.insert(0, 'a');
    }
    clean.truncate(63);
    if clean.ends_with('-') {
        clean.truncate(clean.len().saturating_sub(2));
        clean.push('a');
    }
    clean
}

/// Upstream labels these objects with the name of the import, not of the `Keycloak`.
fn metadata(import: &KeycloakRealmImport, name: String) -> ObjectMeta {
    ObjectMeta {
        name: Some(name),
        namespace: import.namespace(),
        labels: Some(BTreeMap::from([
            ("app".into(), "keycloak".into()),
            (
                "app.kubernetes.io/managed-by".into(),
                "keycloak-operator".into(),
            ),
            ("app.kubernetes.io/instance".into(), import.name_any()),
        ])),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use hegel::TestCase;
    use hegel::generators::{self as gs, Generator, PrintableGenerator};
    use serde_json::{Map, Value};

    use super::*;
    use crate::builders::tests::{any_keycloak, typed};
    use crate::builders::{Hashes, build_services, build_statefulset};
    use crate::crd::Keycloak;

    fn json() -> impl PrintableGenerator<Value> {
        let leaf = gs::one_of(vec![
            gs::just(Value::Null).boxed(),
            gs::booleans().map(Value::from).boxed(),
            gs::integers::<i64>().map(Value::from).boxed(),
            gs::integers::<u64>().map(Value::from).boxed(),
            gs::floats::<f64>()
                .allow_nan(false)
                .allow_infinity(false)
                .map(Value::from)
                .boxed(),
            gs::text().map(Value::from).boxed(),
        ]);
        gs::recursive(leaf, |child| {
            gs::one_of(vec![
                gs::vecs(child.clone()).map(Value::from).boxed(),
                gs::hashmaps(gs::text(), child)
                    .map(|fields| Value::Object(fields.into_iter().collect()))
                    .boxed(),
            ])
        })
        .print_as_debug()
    }

    fn import(keycloak: &str, realm: Value) -> KeycloakRealmImport {
        let spec = serde_json::json!({ "keycloakCRName": keycloak, "realm": realm });
        let mut import = KeycloakRealmImport::new("demo", serde_json::from_value(spec).unwrap());
        import.metadata.namespace = Some("sso".into());
        import
    }

    /// A realm with any other properties.
    #[hegel::composite]
    fn any_realm(tc: &TestCase) -> Value {
        let mut realm: Map<String, Value> = tc
            .draw(gs::hashmaps(gs::text(), json()))
            .into_iter()
            .collect();
        let name: String = tc.draw(gs::text().min_size(1));
        realm.insert("realm".into(), name.into());
        realm.into()
    }

    /// The StatefulSet of any `Keycloak` that has one.
    #[hegel::composite]
    fn any_server(tc: &TestCase) -> (Keycloak, StatefulSet) {
        let kc = tc.draw(any_keycloak());
        let set = build_statefulset(&kc, &Hashes::default(), None, &[]);
        tc.assume(set.is_ok());
        (kc, set.unwrap())
    }

    // Intent: plan step 6, the realm "keeps all its content" on its way to the import, under a key
    // the API server takes: `[-._a-zA-Z0-9]+`.
    #[hegel::test]
    fn realm_secret_holds_the_whole_realm(tc: TestCase) {
        let realm = tc.draw(any_realm());

        let data = build_realm_secret(&import("example", realm.clone()))
            .unwrap()
            .data
            .unwrap();

        let [(key, file)] = data.iter().collect::<Vec<_>>()[..] else {
            panic!("one file, not {}", data.len());
        };
        assert!(
            key.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-._".contains(c)),
            "{key}"
        );
        assert_eq!(serde_json::from_slice::<Value>(&file.0).unwrap(), realm);
    }

    // Intent: plan step 6, the Job runs `kc.sh import` on the generated file; upstream leaves an
    // existing realm as it is and runs no probe.
    #[hegel::test]
    fn job_imports_the_generated_file_once(tc: TestCase) {
        let (_, set) = tc.draw(any_server());
        let import = import("example", tc.draw(any_realm()));
        let secret = build_realm_secret(&import).unwrap();
        let file = secret.data.unwrap().into_keys().next().unwrap();

        let pod = build_import_job(&import, &set).unwrap().spec.unwrap();
        let pod = pod.template.spec.unwrap();
        let server = &pod.containers[0];

        assert_eq!(server.command, Some(vec!["/opt/keycloak/bin/kc.sh".into()]));
        assert_eq!(
            server.args.as_deref().unwrap(),
            [
                "--verbose".to_string(),
                "import".into(),
                format!("--file=/mnt/realm-import/{file}"),
                "--override=false".into(),
            ]
        );
        let mount = server.volume_mounts.as_ref().unwrap().last().unwrap();
        let volume = pod.volumes.as_ref().unwrap().last().unwrap();
        assert_eq!(
            (&mount.name, mount.mount_path.as_str()),
            (&volume.name, "/mnt/realm-import/")
        );
        assert_eq!(pod.restart_policy.as_deref(), Some("Never"));
        assert_eq!(
            (
                &server.readiness_probe,
                &server.liveness_probe,
                &server.startup_probe
            ),
            (&None, &None, &None)
        );
    }

    // Intent: plan step 6, realm content goes into the generated Secret; the Job's arguments need
    // the realm's name alone.
    #[hegel::test]
    fn job_carries_nothing_of_the_realm_but_its_name(tc: TestCase) {
        let (_, set) = tc.draw(any_server());
        let realm = tc.draw(any_realm());
        let bare = serde_json::json!({ "realm": realm["realm"] });

        assert_eq!(
            build_import_job(&import("example", realm), &set).unwrap(),
            build_import_job(&import("example", bare), &set).unwrap()
        );
    }

    // Intent: plan step 6, the Job runs `kc.sh import` against the server's database; upstream
    // keeps it out of the cache cluster.
    #[hegel::test]
    fn job_has_the_servers_settings_outside_its_cluster(tc: TestCase) {
        let (_, set) = tc.draw(any_server());
        let job = build_import_job(&import("example", tc.draw(any_realm())), &set).unwrap();

        let env = |pod: &k8s_openapi::api::core::v1::PodTemplateSpec| {
            pod.spec.as_ref().unwrap().containers[0]
                .env
                .clone()
                .unwrap()
        };
        let cluster = ["KC_CACHE", "KC_CACHE_STACK", "KC_HEALTH_ENABLED"];
        let (mut theirs, ours): (Vec<_>, Vec<_>) = env(&job.spec.unwrap().template)
            .into_iter()
            .partition(|v| cluster.contains(&v.name.as_str()));
        let mut server = env(&set.spec.template);
        server.retain(|v| !cluster.contains(&v.name.as_str()));

        assert_eq!(ours, server);
        let local = theirs.pop().unwrap();
        assert_eq!(
            (local.name.as_str(), local.value.as_deref()),
            ("KC_CACHE", Some("local"))
        );
        assert_eq!(theirs, []);
    }

    // Intent: plan step 6, placeholders map a name to a key in a Secret, which Keycloak gets as a
    // variable of that name, as upstream gives it; a missing one stops the pod.
    #[hegel::test]
    fn job_gets_each_placeholder_from_its_secret(tc: TestCase) {
        let (_, set) = tc.draw(any_server());
        let drawn: std::collections::HashMap<String, (String, String, Option<bool>)> =
            tc.draw(gs::hashmaps(
                gs::text(),
                gs::tuples!(gs::text(), gs::text(), gs::optional(gs::booleans())),
            ));
        let mut import = import("example", tc.draw(any_realm()));
        let without = build_import_job(&import, &set).unwrap();
        for (name, (secret, key, optional)) in &drawn {
            let placeholder = serde_json::json!(
                { "secret": { "name": secret, "key": key, "optional": optional } }
            );
            let placeholder = serde_json::from_value(placeholder).unwrap();
            import.spec.placeholders.insert(name.clone(), placeholder);
        }

        let env = |job: Job| {
            let pod = job.spec.unwrap().template.spec.unwrap();
            pod.containers[0].env.clone().unwrap()
        };
        let mut all = env(build_import_job(&import, &set).unwrap());
        let before = env(without);
        let added = all.split_off(before.len());
        assert_eq!(all, before);
        // A map would hide a variable given twice.
        assert_eq!(added.len(), drawn.len());

        let added: std::collections::HashMap<_, _> = added
            .into_iter()
            .map(|variable| {
                let key = variable.value_from.unwrap().secret_key_ref.unwrap();
                assert_eq!(key.optional, Some(false));
                (variable.name, (key.name, key.key))
            })
            .collect();
        let expected = drawn
            .into_iter()
            .map(|(name, (secret, key, _))| (name, (secret, key)))
            .collect();
        assert_eq!(added, expected);
    }

    // Intent: upstream, "The Job should not be selected with app=keycloak".
    #[hegel::test]
    fn no_service_sends_requests_to_the_job(tc: TestCase) {
        let (kc, set) = tc.draw(any_server());
        let job = build_import_job(&import("example", tc.draw(any_realm())), &set).unwrap();
        let labels = job.spec.unwrap().template.metadata.unwrap().labels.unwrap();

        for service in <[_; 2]>::from(build_services(&kc)) {
            let selector = service.spec.unwrap().selector.unwrap();
            assert!(
                selector
                    .iter()
                    .any(|(key, value)| labels.get(key) != Some(value))
            );
        }
    }

    // Intent: the generated objects are named as upstream names them, with names Kubernetes takes
    // for a volume, whatever the realm is called.
    #[hegel::test(test_cases = 500)]
    fn generated_names_are_kubernetes_labels(tc: TestCase) {
        let keycloak: String = tc.draw(gs::from_regex("[a-z0-9]([-a-z0-9.]{0,80}[a-z0-9])?"));
        let (_, set) = tc.draw(any_server());
        let import = import(&keycloak, tc.draw(any_realm()));

        let secret = build_realm_secret(&import).unwrap().metadata.name.unwrap();
        let pod = build_import_job(&import, &set)
            .unwrap()
            .spec
            .unwrap()
            .template
            .spec
            .unwrap();
        let volume = pod.volumes.unwrap().pop().unwrap();

        assert_eq!(volume.secret.unwrap().secret_name.unwrap(), secret);
        for name in [secret, volume.name] {
            let alphanumeric = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
            assert!(name.len() <= 63, "{name}");
            assert!(name.chars().all(|c| alphanumeric(c) || c == '-'), "{name}");
            assert!(
                name.starts_with(alphanumeric) && name.ends_with(alphanumeric),
                "{name}"
            );
        }
    }

    // Intent: plan step 6, a realm import names its realm, as upstream's schema requires.
    #[hegel::test]
    fn realm_without_a_name_is_refused(tc: TestCase) {
        let mut realm = tc.draw(json());
        if let Value::Object(fields) = &mut realm {
            // The empty text is drawn on its own: any text rarely is it.
            let not_a_name = gs::one_of(vec![
                gs::just(Value::from("")).print_as_debug().boxed_printable(),
                json().filter(|value| !value.is_string()).boxed_printable(),
            ]);
            match tc.draw(gs::optional(not_a_name)) {
                None => drop(fields.remove("realm")),
                Some(other) => drop(fields.insert("realm".into(), other)),
            }
        }
        let set: StatefulSet = typed("{spec: {selector: {}, template: {}}}");
        let import = import("example", realm);

        assert!(matches!(
            build_realm_secret(&import),
            Err(ConfigError::UnnamedRealm)
        ));
        assert!(matches!(
            build_import_job(&import, &set),
            Err(ConfigError::UnnamedRealm)
        ));
    }

    // Intent: upstream's names, from fabric8's `sanitizeName`.
    #[test]
    fn names_are_sanitized_as_upstream_does() {
        let cases = [
            (
                "example-My Realm!!-realm",
                "example-my-realm--realm".to_string(),
            ),
            ("a- b", "a--b".to_string()),
            ("kc-_x_", "kc--a".to_string()),
            (&"a".repeat(70), "a".repeat(63)),
            (&("a".repeat(62) + ".b"), "a".repeat(61) + "a"),
        ];
        for (name, expected) in cases {
            assert_eq!(sanitize(name), expected, "{name}");
        }
    }
}
