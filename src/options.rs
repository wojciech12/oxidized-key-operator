//! The server options of a `Keycloak`, which its pods get as environment variables.
//! Ports `KeycloakDistConfigurator` and the option merge of `KeycloakDeploymentDependentResource`
//! from the release in `hack/upstream-watch/release`.

use std::collections::BTreeSet;

use k8s_openapi::api::core::v1::{EnvVar, EnvVarSource};
use serde::Deserialize;

use crate::crd::{KeycloakSpec, ValueSource};

/// One option, in the form Keycloak receives it.
pub type KcOption = EnvVar;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("unsupported.podTemplate: cannot read the env of the first container")]
    PodTemplateEnv(#[from] serde_json::Error),
}

/// Set unless `additionalOptions` names them. They rank with `additionalOptions`, above `env`.
const DEFAULT_OPTIONS: [(&str, &str); 2] = [("health-enabled", "true"), ("cache", "ispn")];

/// Lists every option once. Where two levels set one variable, the higher level wins:
/// `unsupported.podTemplate`, then the first-class fields, then `additionalOptions`, then `env`.
pub fn build_options(spec: &KeycloakSpec) -> Result<Vec<KcOption>, ConfigError> {
    let mut options = pod_template_env(spec)?;
    options.extend(first_class_options(spec));
    options.extend(additional_options(spec));
    options.extend(
        spec.env
            .iter()
            .map(|entry| env_var(entry.name.clone(), &entry.source)),
    );

    // Highest level first, so keeping the first of each name applies the precedence.
    let mut names = BTreeSet::new();
    options.retain(|option| names.insert(option.name.clone()));
    Ok(options)
}

fn pod_template_env(spec: &KeycloakSpec) -> Result<Vec<EnvVar>, ConfigError> {
    let template = spec
        .unsupported
        .as_ref()
        .and_then(|unsupported| unsupported.pod_template.as_ref());
    let Some(env) = template.and_then(|template| template.pointer("/spec/containers/0/env")) else {
        return Ok(Vec::new());
    };
    // `Option`, because `env:` with nothing after it is `null`.
    Ok(Option::deserialize(env)?.unwrap_or_default())
}

/// The fields with their own place in the resource, in the order upstream registers them.
fn first_class_options(spec: &KeycloakSpec) -> impl Iterator<Item = EnvVar> {
    let hostname = spec.hostname.as_ref();
    let features = spec.features.as_ref();
    let db = spec.db.as_ref();
    let http = spec.http.as_ref();
    let tls = http
        .and_then(|http| http.tls_secret.as_deref())
        .is_some_and(|secret| !secret.is_empty());
    let cache_file = spec
        .cache
        .as_ref()
        .and_then(|cache| cache.config_map_file.as_ref());

    [
        ("hostname", hostname.and_then(|h| value(&h.hostname))),
        ("hostname-admin", hostname.and_then(|h| value(&h.admin))),
        (
            "hostname-admin-url",
            hostname.and_then(|h| value(&h.admin_url)),
        ),
        ("hostname-strict", hostname.and_then(|h| value(&h.strict))),
        (
            "hostname-strict-backchannel",
            hostname.and_then(|h| value(&h.strict_backchannel)),
        ),
        (
            "hostname-backchannel-dynamic",
            hostname.and_then(|h| value(&h.backchannel_dynamic)),
        ),
        (
            "features",
            features.map(|f| ValueSource::Value(f.enabled.join(","))),
        ),
        (
            "features-disabled",
            features.map(|f| ValueSource::Value(f.disabled.join(","))),
        ),
        // Upstream's `HttpSpec` starts with these ports, so any `http` object sets them.
        ("http-port", http.map(|_| ValueSource::Value("8080".into()))),
        (
            "https-port",
            http.map(|_| ValueSource::Value("8443".into())),
        ),
        (
            "https-certificate-file",
            tls.then(|| ValueSource::Value("/mnt/certificates/tls.crt".into())),
        ),
        (
            "https-certificate-key-file",
            tls.then(|| ValueSource::Value("/mnt/certificates/tls.key".into())),
        ),
        ("db", db.and_then(|db| value(&db.vendor))),
        (
            "db-username",
            db.and_then(|db| db.username_secret.clone())
                .map(ValueSource::Secret),
        ),
        (
            "db-password",
            db.and_then(|db| db.password_secret.clone())
                .map(ValueSource::Secret),
        ),
        ("db-url-database", db.and_then(|db| value(&db.database))),
        ("db-url-host", db.and_then(|db| value(&db.host))),
        ("db-url-port", db.and_then(|db| value(&db.port))),
        (
            "cache-config-file",
            cache_file.map(|file| ValueSource::Value(format!("cache/{}", file.key))),
        ),
    ]
    .into_iter()
    .filter_map(|(name, source)| Some(env_var(env_name(name), &source?)))
    // Upstream leaves out a blank value. Blank is Java's `trim`: nothing above the space character.
    .filter(|option| {
        option
            .value
            .as_ref()
            .is_none_or(|value| !value.trim_matches(|c| c <= ' ').is_empty())
    })
}

/// The defaults that the resource does not name, then `additionalOptions`, each of the latter
/// followed by a `KCKEY_` variable that keeps its name as written.
fn additional_options(spec: &KeycloakSpec) -> impl Iterator<Item = EnvVar> {
    let defaults = DEFAULT_OPTIONS
        .into_iter()
        .filter(|(name, _)| !spec.additional_options.iter().any(|o| o.name == *name))
        .map(|(name, value)| env_var(env_name(name), &ValueSource::Value(value.into())));
    let given = spec.additional_options.iter().flat_map(|option| {
        let variable = env_var(env_name(&option.name), &option.source);
        // Upstream gives the default names no companion, even when the resource sets them.
        let is_default = DEFAULT_OPTIONS.iter().any(|(name, _)| *name == option.name);
        let companion = (!is_default).then(|| {
            env_var(
                variable.name.replacen("KC_", "KCKEY_", 1),
                &ValueSource::Value(option.name.clone()),
            )
        });
        [Some(variable), companion].into_iter().flatten()
    });
    defaults.chain(given)
}

fn value<T: ToString>(field: &Option<T>) -> Option<ValueSource> {
    field
        .as_ref()
        .map(|field| ValueSource::Value(field.to_string()))
}

/// Upstream's `getKeycloakOptionEnvVarName`.
fn env_name(option: &str) -> String {
    let mut name: String = option
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    // SmallRye, which upstream calls here, adds one more `_` for a name that ends in a quote.
    if option.ends_with('"') {
        name.push('_');
    }
    format!("KC_{}", name.to_ascii_uppercase())
}

fn env_var(name: String, source: &ValueSource) -> EnvVar {
    match source {
        ValueSource::Value(value) => EnvVar {
            name,
            value: Some(value.clone()),
            ..Default::default()
        },
        ValueSource::Secret(secret) => EnvVar {
            name,
            value_from: Some(EnvVarSource {
                secret_key_ref: Some(secret.clone()),
                ..Default::default()
            }),
            ..Default::default()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rendered(options: &[KcOption]) -> Vec<String> {
        options
            .iter()
            .map(|option| match &option.value_from {
                None => format!("{}={}", option.name, option.value.as_deref().unwrap_or("")),
                Some(source) => match &source.secret_key_ref {
                    Some(secret) => format!("{}<-{}/{}", option.name, secret.name, secret.key),
                    None => format!("{}<-field", option.name),
                },
            })
            .collect()
    }

    // Intent: plan step 2, "Table tests: `db.vendor: postgres` produces `KC_DB=postgres`", and its
    // port of upstream's option names, order and `KCKEY_` companions.
    #[test]
    fn spec_maps_to_upstreams_variables() {
        let cases: [(&str, &[&str]); 7] = [
            (
                "{db: {vendor: postgres}}",
                &["KC_DB=postgres", "KC_HEALTH_ENABLED=true", "KC_CACHE=ispn"],
            ),
            // Every first-class field, in upstream's order.
            (
                "
                cache: {configMapFile: {name: keycloak-cache, key: cache-ispn.xml}}
                db:
                  vendor: postgres
                  usernameSecret: {name: keycloak-db, key: username}
                  passwordSecret: {name: keycloak-db, key: password}
                  database: keycloak
                  host: postgres
                  port: 5432
                http: {tlsSecret: keycloak-tls}
                features: {enabled: [token-exchange, docker], disabled: [impersonation]}
                hostname:
                  hostname: keycloak.example.test
                  admin: admin.example.test
                  adminUrl: https://admin.example.test
                  strict: true
                  strictBackchannel: false
                  backchannelDynamic: false
                ",
                &[
                    "KC_HOSTNAME=keycloak.example.test",
                    "KC_HOSTNAME_ADMIN=admin.example.test",
                    "KC_HOSTNAME_ADMIN_URL=https://admin.example.test",
                    "KC_HOSTNAME_STRICT=true",
                    "KC_HOSTNAME_STRICT_BACKCHANNEL=false",
                    "KC_HOSTNAME_BACKCHANNEL_DYNAMIC=false",
                    "KC_FEATURES=token-exchange,docker",
                    "KC_FEATURES_DISABLED=impersonation",
                    "KC_HTTP_PORT=8080",
                    "KC_HTTPS_PORT=8443",
                    "KC_HTTPS_CERTIFICATE_FILE=/mnt/certificates/tls.crt",
                    "KC_HTTPS_CERTIFICATE_KEY_FILE=/mnt/certificates/tls.key",
                    "KC_DB=postgres",
                    "KC_DB_USERNAME<-keycloak-db/username",
                    "KC_DB_PASSWORD<-keycloak-db/password",
                    "KC_DB_URL_DATABASE=keycloak",
                    "KC_DB_URL_HOST=postgres",
                    "KC_DB_URL_PORT=5432",
                    "KC_CACHE_CONFIG_FILE=cache/cache-ispn.xml",
                    "KC_HEALTH_ENABLED=true",
                    "KC_CACHE=ispn",
                ],
            ),
            // Blank first-class values are left out. The ports do not come from a value in the spec.
            (
                r#"{db: {vendor: " "}, features: {enabled: []}, http: {tlsSecret: ""}}"#,
                &[
                    "KC_HTTP_PORT=8080",
                    "KC_HTTPS_PORT=8443",
                    "KC_HEALTH_ENABLED=true",
                    "KC_CACHE=ispn",
                ],
            ),
            (
                r#"
                additionalOptions:
                  - {name: log-level, value: ""}
                  - {name: cache, value: local}
                  - {name: 'log-level-category."org.infinispan"', value: debug}
                  - {name: db-password, secret: {name: keycloak-options, key: password}}
                env:
                  - {name: JAVA_OPTS_APPEND, value: -Dexample=true}
                "#,
                &[
                    "KC_HEALTH_ENABLED=true",
                    "KC_LOG_LEVEL=",
                    "KCKEY_LOG_LEVEL=log-level",
                    "KC_CACHE=local",
                    "KC_LOG_LEVEL_CATEGORY__ORG_INFINISPAN__=debug",
                    r#"KCKEY_LOG_LEVEL_CATEGORY__ORG_INFINISPAN__=log-level-category."org.infinispan""#,
                    "KC_DB_PASSWORD<-keycloak-options/password",
                    "KCKEY_DB_PASSWORD=db-password",
                    "JAVA_OPTS_APPEND=-Dexample=true",
                ],
            ),
            (
                "
                unsupported:
                  podTemplate:
                    spec:
                      containers:
                        - env:
                            - {name: POD_NAMESPACE, valueFrom: {fieldRef: {fieldPath: metadata.namespace}}}
                ",
                &[
                    "POD_NAMESPACE<-field",
                    "KC_HEALTH_ENABLED=true",
                    "KC_CACHE=ispn",
                ],
            ),
            // A companion and a name without `KC_` collide like any other variable.
            (
                "
                additionalOptions: [{name: log-level, value: info}]
                env: [{name: KCKEY_LOG_LEVEL, value: env}, {name: JAVA_OPTS_APPEND, value: env}]
                unsupported:
                  podTemplate:
                    spec: {containers: [{env: [{name: JAVA_OPTS_APPEND, value: template}]}]}
                ",
                &[
                    "JAVA_OPTS_APPEND=template",
                    "KC_HEALTH_ENABLED=true",
                    "KC_CACHE=ispn",
                    "KC_LOG_LEVEL=info",
                    "KCKEY_LOG_LEVEL=log-level",
                ],
            ),
            (
                "{unsupported: {podTemplate: {spec: {containers: [{env: null}]}}}}",
                &["KC_HEALTH_ENABLED=true", "KC_CACHE=ispn"],
            ),
        ];

        for (spec, expected) in cases {
            let parsed: KeycloakSpec = serde_saphyr::from_str(spec).unwrap();
            assert_eq!(
                rendered(&build_options(&parsed).unwrap()),
                expected,
                "{spec}"
            );
        }
    }

    // Intent: plan step 2, `build_options` returns a `ConfigError`; `podTemplate` is raw JSON that
    // the API server does not check.
    #[test]
    fn unreadable_pod_template_env_is_an_error() {
        let spec: KeycloakSpec = serde_saphyr::from_str(
            "{unsupported: {podTemplate: {spec: {containers: [{env: {KC_DB: postgres}}]}}}}",
        )
        .unwrap();

        assert!(matches!(
            build_options(&spec),
            Err(ConfigError::PodTemplateEnv(_))
        ));
    }
}
