//! The objects of a `KeycloakRealmImport`, ported from `KeycloakRealmImportSecretDependentResource`.

use std::collections::BTreeMap;

use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::ResourceExt;

use crate::crd::KeycloakRealmImport;
use crate::options::ConfigError;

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

    // Intent: the Secret is named as upstream names it, with a name Kubernetes takes for the
    // volume that will mount it, whatever the realm is called.
    #[hegel::test(test_cases = 500)]
    fn secret_name_is_a_kubernetes_label(tc: TestCase) {
        let keycloak: String = tc.draw(gs::from_regex("[a-z0-9]([-a-z0-9.]{0,80}[a-z0-9])?"));
        let import = import(&keycloak, tc.draw(any_realm()));

        let name = build_realm_secret(&import).unwrap().metadata.name.unwrap();

        let alphanumeric = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
        assert!(name.len() <= 63, "{name}");
        assert!(name.chars().all(|c| alphanumeric(c) || c == '-'), "{name}");
        assert!(
            name.starts_with(alphanumeric) && name.ends_with(alphanumeric),
            "{name}"
        );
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
        let import = import("example", realm);

        assert!(matches!(
            build_realm_secret(&import),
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
