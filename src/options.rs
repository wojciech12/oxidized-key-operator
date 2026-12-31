//! The server options of a `Keycloak`, which its pods get as environment variables.
//! Ports `KeycloakDistConfigurator` and the option merge of `KeycloakDeploymentDependentResource`
//! from the release in `hack/upstream-watch/release`.

use std::collections::BTreeSet;

use k8s_openapi::api::core::v1::{EnvVar, EnvVarSource};
use serde::Deserialize;

use crate::crd::{KeycloakSpec, ValueSource};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("unsupported.podTemplate: cannot read the env of the first container")]
    PodTemplateEnv(#[from] serde_json::Error),
    #[error("unsupported.podTemplate: not a pod template")]
    PodTemplate(#[source] serde_json::Error),
    #[error("unsupported.podTemplate: unknown fields {0}")]
    PodTemplateUnknownFields(String),
    #[error("additionalOptions: {0} sets the probes, so it needs a `value`, not a `secret`")]
    ProbeOptionWithoutValue(String),
    #[error("cache.configMapFile: needs both a name and a key")]
    IncompleteCacheFile,
    #[error("realm: needs its name in the field `realm`")]
    UnnamedRealm,
}

/// Set unless `additionalOptions` names them. They rank with `additionalOptions`, above `env`.
const DEFAULT_OPTIONS: [(&str, &str); 2] = [("health-enabled", "true"), ("cache", "ispn")];

/// Lists every option once. Where two levels set one variable, the higher level wins:
/// `unsupported.podTemplate`, then the first-class fields, then `additionalOptions`, then `env`.
/// `first_class` and `pod` are the variables upstream adds for a pod: `first_class` ones rank with
/// the first-class fields, and `pod` ones below `additionalOptions` and above `env`.
pub(crate) fn build_env<const F: usize, const P: usize>(
    spec: &KeycloakSpec,
    first_class: [EnvVar; F],
    pod: [EnvVar; P],
) -> Result<Vec<EnvVar>, ConfigError> {
    let mut options = pod_template_env(spec)?;
    options.extend(first_class_options(spec));
    options.extend(first_class);
    options.extend(additional_options(spec));
    options.extend(pod);
    options.extend(
        spec.env
            .iter()
            .map(|entry| env_var(entry.name.clone(), entry.source.as_ref())),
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
    .filter_map(|(name, source)| Some(env_var(env_name(name), Some(&source?))))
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
        .map(|(name, value)| env_var(env_name(name), Some(&ValueSource::Value(value.into()))));
    let given = spec.additional_options.iter().flat_map(|option| {
        let variable = env_var(env_name(&option.name), option.source.as_ref());
        // Upstream gives the default names no companion, even when the resource sets them.
        let is_default = DEFAULT_OPTIONS.iter().any(|(name, _)| *name == option.name);
        let companion = (!is_default).then(|| {
            env_var(
                variable.name.replacen("KC_", "KCKEY_", 1),
                Some(&ValueSource::Value(option.name.clone())),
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
pub(crate) fn env_name(option: &str) -> String {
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

/// As upstream, an entry with only a name gives a variable without a value, which the pod reads as
/// empty.
fn env_var(name: String, source: Option<&ValueSource>) -> EnvVar {
    match source {
        None => EnvVar {
            name,
            ..Default::default()
        },
        Some(ValueSource::Value(value)) => EnvVar {
            name,
            value: Some(value.clone()),
            ..Default::default()
        },
        Some(ValueSource::Secret(secret)) => EnvVar {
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
pub(crate) mod tests {
    use hegel::TestCase;
    use hegel::generators as gs;
    use k8s_openapi::api::core::v1::{ConfigMapKeySelector, SecretKeySelector};
    use serde_json::{Value, json};

    use super::*;
    use crate::crd::{
        CacheSpec, DatabaseSpec, FeatureSpec, HostnameSpec, HttpSpec, UnsupportedSpec,
        ValueOrSecret,
    };

    fn rendered(options: &[EnvVar]) -> Vec<String> {
        options
            .iter()
            .map(|option| match &option.value_from {
                None => match &option.value {
                    Some(value) => format!("{}={value}", option.name),
                    None => option.name.clone(),
                },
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
        let cases: [(&str, &[&str]); 8] = [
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
            // Only a name: upstream sets the variable without a value, a default's too.
            (
                "{additionalOptions: [{name: log-level}, {name: cache}], env: [{name: TZ}]}",
                &[
                    "KC_HEALTH_ENABLED=true",
                    "KC_LOG_LEVEL",
                    "KCKEY_LOG_LEVEL=log-level",
                    "KC_CACHE",
                    "TZ",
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
                rendered(&build_env(&parsed, [], []).unwrap()),
                expected,
                "{spec}"
            );
        }
    }

    // Intent: plan step 2, `build_env` returns a `ConfigError`; `podTemplate` is raw JSON that
    // the API server does not check.
    #[test]
    fn unreadable_pod_template_env_is_an_error() {
        let spec: KeycloakSpec = serde_saphyr::from_str(
            "{unsupported: {podTemplate: {spec: {containers: [{env: {KC_DB: postgres}}]}}}}",
        )
        .unwrap();

        assert!(matches!(
            build_env(&spec, [], []),
            Err(ConfigError::PodTemplateEnv(_))
        ));
    }

    /// Option names that meet across the levels, and any other text.
    #[hegel::composite]
    fn option_name(tc: &TestCase) -> String {
        if tc.draw(gs::booleans()) {
            tc.draw(gs::sampled_from(vec![
                "db",
                "hostname",
                "log-level",
                "cache",
                "health-enabled",
            ]))
            .to_string()
        } else {
            tc.draw(gs::text())
        }
    }

    #[hegel::composite]
    fn entry(tc: &TestCase, names_variables: bool) -> ValueOrSecret {
        let mut name = tc.draw(option_name());
        if names_variables && tc.draw(gs::booleans()) {
            name = env_name(&name);
        }
        let source = tc.draw(gs::booleans()).then(|| {
            if tc.draw(gs::booleans()) {
                ValueSource::Value(tc.draw(gs::text()))
            } else {
                ValueSource::Secret(SecretKeySelector {
                    name: tc.draw(gs::text()),
                    key: tc.draw(gs::text()),
                    optional: None,
                })
            }
        });
        ValueOrSecret { name, source }
    }

    /// Any spec, as far as options go: the fields that yield none stay unset.
    #[hegel::composite]
    pub(crate) fn keycloak_spec(tc: &TestCase) -> KeycloakSpec {
        // The switches first, then the fields that belong to each, so a failure shrinks cleanly.
        let tls_enabled = tc.draw(gs::booleans());
        let db_set = tc.draw(gs::booleans());

        let secret = |key: &str| SecretKeySelector {
            name: "keycloak-db".into(),
            key: key.into(),
            optional: None,
        };
        let db = db_set.then(|| DatabaseSpec {
            vendor: tc.draw(gs::optional(gs::text())),
            host: tc.draw(gs::optional(gs::text())),
            port: tc.draw(gs::optional(gs::integers())),
            database: tc.draw(gs::optional(gs::text())),
            username_secret: tc.draw(gs::booleans()).then(|| secret("username")),
            password_secret: tc.draw(gs::booleans()).then(|| secret("password")),
        });
        let http = tls_enabled.then(|| HttpSpec {
            tls_secret: Some(tc.draw(gs::text())),
        });
        let hostname = tc.draw(gs::booleans()).then(|| HostnameSpec {
            hostname: tc.draw(gs::optional(gs::text())),
            admin: tc.draw(gs::optional(gs::text())),
            admin_url: tc.draw(gs::optional(gs::text())),
            strict: tc.draw(gs::optional(gs::booleans())),
            strict_backchannel: tc.draw(gs::optional(gs::booleans())),
            backchannel_dynamic: tc.draw(gs::optional(gs::booleans())),
        });
        let features = tc.draw(gs::booleans()).then(|| FeatureSpec {
            enabled: tc.draw(gs::vecs(gs::text())),
            disabled: tc.draw(gs::vecs(gs::text())),
        });
        let cache = tc.draw(gs::booleans()).then(|| CacheSpec {
            config_map_file: tc.draw(gs::booleans()).then(|| ConfigMapKeySelector {
                name: "keycloak-cache".into(),
                key: tc.draw(gs::text()),
                optional: None,
            }),
        });
        let template_env: Vec<EnvVar> = tc
            .draw(gs::vecs(entry(true)))
            .iter()
            .map(|entry| env_var(entry.name.clone(), entry.source.as_ref()))
            .collect();

        KeycloakSpec {
            instances: None,
            image: None,
            start_optimized: None,
            db,
            http,
            hostname,
            ingress: None,
            features,
            cache,
            truststores: Default::default(),
            additional_options: tc.draw(gs::vecs(entry(false))),
            env: tc.draw(gs::vecs(entry(true))),
            unsupported: tc.draw(gs::booleans()).then(|| UnsupportedSpec {
                pod_template: Some(json!({"spec": {"containers": [{"env": template_env}]}})),
            }),
        }
    }

    type Collision = (
        &'static str,
        &'static str,
        Option<(&'static str, &'static str)>,
    );

    /// An option name, its variable, and the first-class fields that set it with what they give.
    #[rustfmt::skip]
    const COLLISIONS: [Collision; 22] = [
        ("hostname", "KC_HOSTNAME",
            Some((r#"{"hostname": {"hostname": "a.test"}}"#, "KC_HOSTNAME=a.test"))),
        ("hostname-admin", "KC_HOSTNAME_ADMIN",
            Some((r#"{"hostname": {"admin": "b.test"}}"#, "KC_HOSTNAME_ADMIN=b.test"))),
        ("hostname-admin-url", "KC_HOSTNAME_ADMIN_URL",
            Some((r#"{"hostname": {"adminUrl": "https://b.test"}}"#, "KC_HOSTNAME_ADMIN_URL=https://b.test"))),
        ("hostname-strict", "KC_HOSTNAME_STRICT",
            Some((r#"{"hostname": {"strict": true}}"#, "KC_HOSTNAME_STRICT=true"))),
        ("hostname-strict-backchannel", "KC_HOSTNAME_STRICT_BACKCHANNEL",
            Some((r#"{"hostname": {"strictBackchannel": true}}"#, "KC_HOSTNAME_STRICT_BACKCHANNEL=true"))),
        ("hostname-backchannel-dynamic", "KC_HOSTNAME_BACKCHANNEL_DYNAMIC",
            Some((r#"{"hostname": {"backchannelDynamic": true}}"#, "KC_HOSTNAME_BACKCHANNEL_DYNAMIC=true"))),
        ("features", "KC_FEATURES",
            Some((r#"{"features": {"enabled": ["docker"]}}"#, "KC_FEATURES=docker"))),
        ("features-disabled", "KC_FEATURES_DISABLED",
            Some((r#"{"features": {"disabled": ["docker"]}}"#, "KC_FEATURES_DISABLED=docker"))),
        ("http-port", "KC_HTTP_PORT",
            Some((r#"{"http": {}}"#, "KC_HTTP_PORT=8080"))),
        ("https-port", "KC_HTTPS_PORT",
            Some((r#"{"http": {}}"#, "KC_HTTPS_PORT=8443"))),
        ("https-certificate-file", "KC_HTTPS_CERTIFICATE_FILE",
            Some((r#"{"http": {"tlsSecret": "tls"}}"#, "KC_HTTPS_CERTIFICATE_FILE=/mnt/certificates/tls.crt"))),
        ("https-certificate-key-file", "KC_HTTPS_CERTIFICATE_KEY_FILE",
            Some((r#"{"http": {"tlsSecret": "tls"}}"#, "KC_HTTPS_CERTIFICATE_KEY_FILE=/mnt/certificates/tls.key"))),
        ("db", "KC_DB",
            Some((r#"{"db": {"vendor": "postgres"}}"#, "KC_DB=postgres"))),
        ("db-username", "KC_DB_USERNAME",
            Some((r#"{"db": {"usernameSecret": {"name": "db", "key": "user"}}}"#, "KC_DB_USERNAME<-db/user"))),
        ("db-password", "KC_DB_PASSWORD",
            Some((r#"{"db": {"passwordSecret": {"name": "db", "key": "password"}}}"#, "KC_DB_PASSWORD<-db/password"))),
        ("db-url-database", "KC_DB_URL_DATABASE",
            Some((r#"{"db": {"database": "keycloak"}}"#, "KC_DB_URL_DATABASE=keycloak"))),
        ("db-url-host", "KC_DB_URL_HOST",
            Some((r#"{"db": {"host": "postgres"}}"#, "KC_DB_URL_HOST=postgres"))),
        ("db-url-port", "KC_DB_URL_PORT",
            Some((r#"{"db": {"port": 5432}}"#, "KC_DB_URL_PORT=5432"))),
        ("cache-config-file", "KC_CACHE_CONFIG_FILE",
            Some((r#"{"cache": {"configMapFile": {"name": "c", "key": "ispn.xml"}}}"#, "KC_CACHE_CONFIG_FILE=cache/ispn.xml"))),
        ("log-level", "KC_LOG_LEVEL", None),
        ("cache", "KC_CACHE", None),
        ("health-enabled", "KC_HEALTH_ENABLED", None),
    ];

    // Intent: plan step 2, "the precedence holds for any collision": `unsupported.podTemplate` >
    // first-class fields > `additionalOptions` > `env`.
    #[hegel::test(test_cases = 1000)]
    fn highest_level_wins_a_collision(tc: TestCase) {
        let (option, variable, first_class) = tc.draw(gs::sampled_from(COLLISIONS.to_vec()));
        let in_template = tc.draw(gs::booleans());
        let in_first_class = first_class.filter(|_| tc.draw(gs::booleans()));
        // `Some(None)` is an entry with only a name.
        let level = |value: &'static str| {
            tc.draw(gs::booleans())
                .then(|| tc.draw(gs::booleans()).then_some(value))
        };
        let in_additional = level("additional");
        let in_env = level("env");
        let entry = |name: &str, value: Option<&str>| ValueOrSecret {
            name: name.into(),
            source: value.map(|value| ValueSource::Value(value.into())),
        };

        // A random spec in which only the drawn levels set the variable.
        let mut spec = tc.draw(keycloak_spec());
        spec.additional_options
            .retain(|e| env_name(&e.name) != variable);
        spec.env.retain(|e| e.name != variable);
        let mut template_env: Vec<Value> = spec
            .unsupported
            .take()
            .and_then(|u| u.pod_template)
            .and_then(|t| t.pointer("/spec/containers/0/env")?.as_array().cloned())
            .unwrap_or_default();
        template_env.retain(|e| e["name"] != variable);
        (spec.db, spec.http, spec.hostname) = (None, None, None);
        (spec.features, spec.cache) = (None, None);
        if let Some((fields, _)) = in_first_class {
            let mut json = serde_json::to_value(&spec).unwrap();
            let fields: Value = serde_json::from_str(fields).unwrap();
            json.as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            spec = serde_json::from_value(json).unwrap();
        }
        if in_template {
            template_env.push(json!({"name": variable, "value": "template"}));
        }
        if let Some(value) = in_additional {
            spec.additional_options.push(entry(option, value));
        }
        if let Some(value) = in_env {
            spec.env.push(entry(variable, value));
        }
        spec.unsupported = Some(UnsupportedSpec {
            pod_template: Some(json!({"spec": {"containers": [{"env": template_env}]}})),
        });

        let default = DEFAULT_OPTIONS.iter().find(|(name, _)| *name == option);
        let shown = |value: Option<&str>| match value {
            Some(value) => format!("{variable}={value}"),
            None => variable.into(),
        };
        let expected = if in_template {
            Some(format!("{variable}=template"))
        } else if let Some((_, rendered)) = in_first_class {
            Some(rendered.to_string())
        } else if let Some(value) = in_additional {
            Some(shown(value))
        } else if let Some((_, value)) = default {
            Some(format!("{variable}={value}"))
        } else {
            in_env.map(shown)
        };

        let options = build_env(&spec, [], []).unwrap();
        let found: Vec<EnvVar> = options.into_iter().filter(|o| o.name == variable).collect();
        tc.note(&format!(
            "expected: {expected:?}\nfound: {:?}",
            rendered(&found)
        ));
        assert_eq!(rendered(&found), Vec::from_iter(expected));
    }
}
