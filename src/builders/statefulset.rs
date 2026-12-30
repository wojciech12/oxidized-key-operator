//! The StatefulSet, ported from `KeycloakDeploymentDependentResource`: `unsupported.podTemplate` is
//! its base, over which some values are forced and others only fill a gap.

use std::collections::BTreeMap;

use k8s_openapi::api::apps::v1::{StatefulSet, StatefulSetSpec};
use k8s_openapi::api::core::v1::{
    ConfigMapVolumeSource, Container, ContainerPort, EnvVar, EnvVarSource, HTTPGetAction,
    ObjectFieldSelector, PodTemplateSpec, Probe, ResourceRequirements, Secret, SecretKeySelector,
    SecretVolumeSource, TopologySpreadConstraint, Volume, VolumeMount,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kube::ResourceExt;
use sha2::{Digest, Sha256};

use super::{
    HTTP_PORT, HTTPS_PORT, MANAGEMENT_PORT, admin_secret_name, application_port,
    discovery_service_name, instance_labels, metadata, tls_configured,
};
use crate::crd::{Keycloak, KeycloakSpec, ValueSource};
use crate::options::{ConfigError, build_env};

/// SHA-256 of a Secret's data, as hex.
pub fn secret_hash(secret: &Secret) -> String {
    // JSON keeps each key and value apart, so different data cannot give the same bytes.
    let data: BTreeMap<_, _> = secret.data.iter().flatten().collect();
    sha256(&serde_json::to_vec(&data).expect("a map of strings is valid JSON"))
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// `secret_hashes` holds the [`secret_hash`] of each referenced Secret, by name. A change in one
/// changes the pod template, which rolls the pods.
pub fn build_statefulset(
    kc: &Keycloak,
    secret_hashes: &BTreeMap<String, String>,
) -> Result<StatefulSet, ConfigError> {
    let name = kc.name_any();
    let mut template = pod_template(&kc.spec)?;
    let mut pod_labels = instance_labels(kc);
    pod_labels.insert("app.kubernetes.io/component".into(), "server".into());

    let template_metadata = template.metadata.get_or_insert_default();
    template_metadata
        .labels
        .get_or_insert_default()
        .extend(pod_labels.clone());
    // The admin Secret is always referenced, so upstream always marks the Secrets as watched, even
    // before any of them exists.
    let hashes = serde_json::to_vec(secret_hashes).expect("a map of strings is valid JSON");
    template_metadata
        .annotations
        .get_or_insert_default()
        .insert(
            "operator.keycloak.org/watched-secret-hash".into(),
            sha256(&hashes),
        );
    let mut set_metadata = metadata(kc, name.clone());
    set_metadata.annotations = Some(BTreeMap::from([
        ("operator.keycloak.org/migrating".into(), "false".into()),
        (
            "operator.keycloak.org/watching-secrets".into(),
            "true".into(),
        ),
    ]));

    let mut pod = template.spec.unwrap_or_default();
    // Upstream replaces these with the resource's own list, a field this operator does not have.
    pod.image_pull_secrets = None;
    pod.restart_policy.get_or_insert("Always".into());
    pod.termination_grace_period_seconds.get_or_insert(30);
    pod.dns_policy.get_or_insert("ClusterFirst".into());
    pod.automount_service_account_token = Some(true);
    if pod.topology_spread_constraints.iter().flatten().count() == 0 {
        let spread = |key: &str| TopologySpreadConstraint {
            max_skew: 1,
            topology_key: key.into(),
            when_unsatisfiable: "ScheduleAnyway".into(),
            label_selector: Some(LabelSelector {
                match_labels: Some(pod_labels.clone()),
                ..Default::default()
            }),
            ..Default::default()
        };
        pod.topology_spread_constraints = Some(vec![
            spread("topology.kubernetes.io/zone"),
            spread("kubernetes.io/hostname"),
        ]);
    }

    if pod.containers.is_empty() {
        pod.containers.push(Container::default());
    }
    let cache_file = kc
        .spec
        .cache
        .as_ref()
        .and_then(|c| c.config_map_file.as_ref());
    // The Kubernetes type reads a missing name or key as empty.
    if cache_file.is_some_and(|file| file.name.is_empty() || file.key.is_empty()) {
        return Err(ConfigError::IncompleteCacheFile);
    }
    let (volumes, mounts): (Vec<_>, Vec<_>) = volumes(&kc.spec).into_iter().unzip();
    if !volumes.is_empty() {
        // Ahead of the template's own, as upstream orders them.
        prepend(pod.volumes.get_or_insert_default(), volumes);
        prepend(
            pod.containers[0].volume_mounts.get_or_insert_default(),
            mounts,
        );
    }
    keycloak_container(kc, &mut pod.containers[0])?;
    template.spec = Some(pod);

    Ok(StatefulSet {
        metadata: set_metadata,
        spec: StatefulSetSpec {
            replicas: kc.spec.instances,
            selector: LabelSelector {
                match_labels: Some(instance_labels(kc)),
                ..Default::default()
            },
            service_name: Some(discovery_service_name(&name)),
            template,
            ..Default::default()
        },
        ..Default::default()
    })
}

/// `unsupported.podTemplate` as the Kubernetes type. A field the type does not have is an error,
/// because dropping it would ignore what the resource asks for.
fn pod_template(spec: &KeycloakSpec) -> Result<PodTemplateSpec, ConfigError> {
    let Some(json) = spec
        .unsupported
        .as_ref()
        .and_then(|unsupported| unsupported.pod_template.as_ref())
    else {
        return Ok(PodTemplateSpec::default());
    };
    let mut unknown = Vec::new();
    // `?` marks an `Option` in serde_ignored's paths, which the resource does not show.
    let template = serde_ignored::deserialize(json, |path| {
        unknown.push(path.to_string().replace("?.", ""))
    })
    .map_err(ConfigError::PodTemplate)?;
    if unknown.is_empty() {
        Ok(template)
    } else {
        Err(ConfigError::PodTemplateUnknownFields(unknown.join(", ")))
    }
}

fn prepend<T>(list: &mut Vec<T>, first: Vec<T>) {
    list.splice(0..0, first);
}

/// The volumes for the files the resource refers to, each with where the container sees it.
fn volumes(spec: &KeycloakSpec) -> Vec<(Volume, VolumeMount)> {
    let mounted = |volume: Volume, path: String| {
        let mount = VolumeMount {
            name: volume.name.clone(),
            mount_path: path,
            ..Default::default()
        };
        (volume, mount)
    };
    let secret = |name: String, secret: &str, optional| Volume {
        name,
        secret: Some(SecretVolumeSource {
            secret_name: Some(secret.into()),
            optional,
            ..Default::default()
        }),
        ..Default::default()
    };
    let config_map = |name: String, config_map: &str, optional| Volume {
        name,
        config_map: Some(ConfigMapVolumeSource {
            name: config_map.into(),
            optional,
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut volumes = Vec::new();

    if let Some(file) = spec.cache.iter().find_map(|c| c.config_map_file.as_ref()) {
        let volume = config_map(
            "cache-config-file-configmap".into(),
            &file.name,
            file.optional,
        );
        volumes.push(mounted(volume, "/opt/keycloak/conf/cache".into()));
    }
    // Upstream puts each truststore ahead of the last one.
    for truststore in spec.truststores.values().rev() {
        let (kind, source) = match (&truststore.secret, &truststore.config_map) {
            (Some(source), _) => ("secret", source),
            (None, Some(source)) => ("configmap", source),
            (None, None) => continue,
        };
        let name = format!("truststore-{kind}-{}", source.name);
        let volume = if kind == "secret" {
            secret(name, &source.name, source.optional)
        } else {
            config_map(name, &source.name, source.optional)
        };
        let path = format!("/opt/keycloak/conf/truststores/{kind}-{}", source.name);
        volumes.push(mounted(volume, path));
    }
    if tls_configured(spec) {
        let tls = spec.http.as_ref().and_then(|h| h.tls_secret.as_deref());
        let volume = secret(
            "keycloak-tls-certificates".into(),
            tls.unwrap_or_default(),
            Some(false),
        );
        volumes.push(mounted(volume, "/mnt/certificates".into()));
    }
    volumes
}

fn keycloak_container(kc: &Keycloak, container: &mut Container) -> Result<(), ConfigError> {
    container.name = "keycloak".into();
    container.image = Some(kc.spec.image.clone().unwrap_or_else(|| {
        let release = include_str!("../../hack/upstream-watch/release").trim();
        format!("quay.io/keycloak/keycloak:{release}")
    }));
    container.image_pull_policy.get_or_insert("Always".into());

    let args = container.args.get_or_insert_default();
    if args.is_empty() {
        args.extend(["--verbose".into(), "start".into()]);
    }
    // A custom image is taken to be built already.
    if kc.spec.image.is_some() {
        args.push("--optimized".into());
    }
    // JGroups needs the address to form a cluster over IPv6.
    args.insert(0, "-Djgroups.bind.address=$(POD_IP)".into());

    let probe = probe(&kc.spec)?;
    let check = |path: &str, period, failures| Probe {
        period_seconds: Some(period),
        failure_threshold: Some(failures),
        http_get: Some(HTTPGetAction {
            path: probe.path.as_ref().map(|base| format!("{base}{path}")),
            ..probe.clone()
        }),
        ..Default::default()
    };
    container
        .readiness_probe
        .get_or_insert_with(|| check("health/ready", 10, 3));
    container
        .liveness_probe
        .get_or_insert_with(|| check("health/live", 10, 3));
    container
        .startup_probe
        .get_or_insert_with(|| check("health/started", 1, 600));

    let port = |name: &str, port| ContainerPort {
        name: Some(name.into()),
        container_port: port,
        protocol: Some("TCP".into()),
        ..Default::default()
    };
    container.ports.get_or_insert_default().extend([
        port("https", HTTPS_PORT),
        port("http", HTTP_PORT),
        port("management", MANAGEMENT_PORT),
    ]);

    // Upstream's defaults, which also replace any `resources` of the template.
    let memory = |value: &str| Some(BTreeMap::from([("memory".into(), Quantity(value.into()))]));
    container.resources = Some(ResourceRequirements {
        requests: memory("1700Mi"),
        limits: memory("2Gi"),
        ..Default::default()
    });
    container.env = Some(env(kc)?);
    Ok(())
}

/// Where the probes call, without the last part of each path: the management port, or the
/// application port when health is not served there.
fn probe(spec: &KeycloakSpec) -> Result<HTTPGetAction, ConfigError> {
    // Upstream reads an option kept in a Secret from the cluster, which a builder cannot do.
    let option = |name: &str| match spec.additional_options.iter().find(|o| o.name == name) {
        Some(option) => match &option.source {
            ValueSource::Value(value) => Ok(Some(value.as_str())),
            ValueSource::Secret(_) => Err(ConfigError::ProbeOptionFromSecret(name.into())),
        },
        None => Ok(None),
    };
    let is = |name: &str, default: bool| {
        option(name).map(|v| v.map_or(default, |v| v.eq_ignore_ascii_case("true")))
    };
    let mut scheme = if tls_configured(spec) {
        "HTTPS"
    } else {
        "HTTP"
    };
    let port = if !is("legacy-observability-interface", false)?
        && is("http-management-health-enabled", true)?
    {
        if option("http-management-scheme")? == Some("http") {
            scheme = "HTTP";
        }
        MANAGEMENT_PORT
    } else {
        application_port(spec).1
    };
    let path = match option("http-management-relative-path")? {
        Some(path) => path,
        None => option("http-relative-path")?.unwrap_or("/"),
    };
    let slash = if path.ends_with('/') { "" } else { "/" };
    Ok(HTTPGetAction {
        scheme: Some(scheme.into()),
        port: IntOrString::Int(port),
        path: Some(format!("{path}{slash}")),
        ..Default::default()
    })
}

/// The server options, with what upstream adds from the resource's name and from the pod.
fn env(kc: &Keycloak) -> Result<Vec<EnvVar>, ConfigError> {
    let name = kc.name_any();
    let admin = |option: &str, key: &str| EnvVar {
        name: format!("KC_BOOTSTRAP_ADMIN_{option}"),
        value_from: Some(EnvVarSource {
            secret_key_ref: Some(SecretKeySelector {
                name: admin_secret_name(&name),
                key: key.into(),
                optional: None,
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let field = |variable: &str, path: &str| EnvVar {
        name: variable.into(),
        value_from: Some(EnvVarSource {
            field_ref: Some(ObjectFieldSelector {
                api_version: Some("v1".into()),
                field_path: path.into(),
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut env = build_env(
        &kc.spec,
        [admin("USERNAME", "username"), admin("PASSWORD", "password")],
        [
            field("POD_IP", "status.podIP"),
            field(
                "KC_SPI_CACHE_EMBEDDED_DEFAULT_MACHINE_NAME",
                "spec.nodeName",
            ),
            field("KC_CACHE_EMBEDDED_NODE_NAME", "metadata.name"),
        ],
    )?;
    add_telemetry(&mut env, &name, &kc.namespace().unwrap_or_default());
    Ok(env)
}

/// Names the server and its namespace in what it reports, keeping what the resource set.
fn add_telemetry(env: &mut Vec<EnvVar>, name: &str, namespace: &str) {
    let plain = |variable: &str, value: String| EnvVar {
        name: variable.into(),
        value: Some(value),
        ..Default::default()
    };
    if !env.iter().any(|v| v.name == "KC_TELEMETRY_SERVICE_NAME") {
        env.push(plain("KC_TELEMETRY_SERVICE_NAME", name.into()));
    }

    let key = "k8s.namespace.name";
    let given = [
        "KC_TELEMETRY_RESOURCE_ATTRIBUTES",
        "KC_TRACING_RESOURCE_ATTRIBUTES",
    ]
    .iter()
    .find_map(|variable| env.iter().position(|v| v.name == *variable));
    let Some(given) = given else {
        env.push(plain(
            "KC_TELEMETRY_RESOURCE_ATTRIBUTES",
            format!("{key}={namespace}"),
        ));
        return;
    };
    let variable = &mut env[given];
    // A value read from elsewhere cannot be added to.
    if variable.value_from.is_some() {
        return;
    }
    let mut attributes: Vec<String> = variable
        .value
        .iter()
        .flat_map(|value| value.split(','))
        .filter(|entry| entry.contains('='))
        .map(Into::into)
        .collect();
    if !attributes.iter().any(|a| a.split('=').next() == Some(key)) {
        attributes.push(format!("{key}={namespace}"));
    }
    variable.value = Some(attributes.join(","));
}

#[cfg(test)]
mod tests {
    use hegel::TestCase;
    use hegel::generators as gs;
    use k8s_openapi::ByteString;

    use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;

    use super::*;
    use crate::builders::tests::{keycloak, typed};

    const FULL: &str = "
        instances: 2
        image: registry.example.test/keycloak:custom
        http: {tlsSecret: keycloak-tls}
        cache: {configMapFile: {name: keycloak-cache, key: cache-ispn.xml}}
        truststores:
          company-ca: {secret: {name: company-ca}}
          cluster-ca: {configMap: {name: cluster-ca, optional: true}}
        additionalOptions: [{name: http-relative-path, value: /auth}]
        env:
          - {name: KC_TRACING_RESOURCE_ATTRIBUTES, value: team=identity}
          - {name: KC_BOOTSTRAP_ADMIN_USERNAME, value: ignored}
        unsupported:
          podTemplate:
            metadata: {labels: {team: identity, app: replaced}}
            spec:
              terminationGracePeriodSeconds: 90
              imagePullSecrets: [{name: dropped}]
              topologySpreadConstraints:
                - {maxSkew: 2, topologyKey: rack, whenUnsatisfiable: DoNotSchedule}
              volumes: [{name: own, emptyDir: {}}]
              containers:
                - name: replaced
                  image: replaced
                  imagePullPolicy: IfNotPresent
                  args: [start-dev]
                  env: [{name: KC_CACHE_EMBEDDED_NODE_NAME, value: template}]
                  volumeMounts: [{name: own, mountPath: /own}]
                  ports: [{containerPort: 5005}]
                  readinessProbe: {periodSeconds: 7}
                  resources: {limits: {cpu: '1'}}
    ";

    // Intent: plan step 3, "Snapshot tests over typed expected output", with upstream's names,
    // ports and labels, and the variables it sets outside the option mapping.
    #[test]
    fn statefulsets_match_the_snapshots() {
        let plain: StatefulSet = typed(include_str!("snapshots/statefulset-plain.yaml"));
        let built = build_statefulset(&keycloak("{}"), &BTreeMap::new()).unwrap();
        assert_eq!(built, plain);

        let hashes = BTreeMap::from([("keycloak-tls".to_string(), "abc".to_string())]);
        // SHA-256 of `{"keycloak-tls":"abc"}`, computed outside this code.
        let hash = "260d967ee58ee96fc3c0e134fb7a77feb1cfc46ff40ea8fdaf6e04a6bebb3690";
        let full: StatefulSet =
            typed(&include_str!("snapshots/statefulset-full.yaml").replace("HASH", hash));
        let built = build_statefulset(&keycloak(FULL), &hashes).unwrap();
        assert_eq!(built, full);
    }

    // Intent: upstream's `managementEndpoint`, which decides where the probes call.
    #[test]
    fn probes_follow_the_management_options() {
        let cases = [
            ("[]", "HTTP 9000 /health/ready"),
            (
                "[{name: legacy-observability-interface, value: 'true'}]",
                "HTTP 8080 /health/ready",
            ),
            (
                "[{name: http-management-health-enabled, value: 'false'}]",
                "HTTP 8080 /health/ready",
            ),
            (
                "[{name: http-management-scheme, value: http}]",
                "HTTP 9000 /health/ready",
            ),
            (
                "[{name: http-relative-path, value: /a}, \
                 {name: http-management-relative-path, value: /m/}]",
                "HTTP 9000 /m/health/ready",
            ),
        ];
        for (options, expected) in cases {
            let kc = keycloak(&format!("{{additionalOptions: {options}}}"));
            let set = build_statefulset(&kc, &BTreeMap::new()).unwrap();
            let pod = set.spec.template.spec.unwrap();
            let get = pod.containers[0]
                .readiness_probe
                .clone()
                .unwrap()
                .http_get
                .unwrap();
            let IntOrString::Int(port) = get.port else {
                panic!("a named port")
            };
            let found = format!("{} {port} {}", get.scheme.unwrap(), get.path.unwrap());

            assert_eq!(found, expected, "{options}");
        }
    }

    // Intent: the plan step's facts, "return an error for a template that does not fit, never
    // ignore it"; and no probe is built from a value the builder cannot read.
    #[test]
    fn what_cannot_be_built_is_an_error() {
        let error = |spec: &str| {
            build_statefulset(&keycloak(spec), &BTreeMap::new())
                .unwrap_err()
                .to_string()
        };

        assert_eq!(
            error("{unsupported: {podTemplate: {spec: {containers: {}}}}}"),
            "unsupported.podTemplate: not a pod template"
        );
        assert_eq!(
            error("{unsupported: {podTemplate: {sepc: {}, spec: {containers: [{imagee: a}]}}}}"),
            "unsupported.podTemplate: unknown fields sepc, spec.containers.0.imagee"
        );
        assert_eq!(
            error("{additionalOptions: [{name: http-relative-path, secret: {name: s, key: k}}]}"),
            "additionalOptions: http-relative-path sets the probes, so it cannot be read from a Secret"
        );
    }

    // Intent: plan step 3, "Secret hashes use SHA-256 over the Secret data".
    #[test]
    fn secret_hash_is_sha256_of_the_data() {
        let secret: Secret = typed("{metadata: {name: db}, data: {password: aHVudGVyMg==}}");

        // SHA-256 of `{"password":"aHVudGVyMg=="}`, computed outside this code.
        assert_eq!(
            secret_hash(&secret),
            "ba3b27ff42274af9b5c4178c3c8c41309639ca29a17a82be6d3e9f40057673de"
        );
    }

    #[hegel::composite]
    fn secret_data(tc: &TestCase) -> BTreeMap<String, ByteString> {
        tc.draw(gs::hashmaps(gs::text(), gs::binary()))
            .into_iter()
            .map(|(key, value)| (key, ByteString(value)))
            .collect()
    }

    // Intent: plan step 3, "a secret hash changes when and only when its Secret data changes".
    #[hegel::test(test_cases = 1000)]
    fn secret_hash_changes_with_the_data_alone(tc: TestCase) {
        let before = tc.draw(secret_data());
        // Half of the time one edit of the same data, where a weak hash would miss the change.
        let after = if tc.draw(gs::booleans()) {
            let mut after = before.clone();
            let key = match before.is_empty() || tc.draw(gs::booleans()) {
                true => tc.draw(gs::text()),
                false => tc.draw(gs::sampled_from(before.keys().cloned().collect::<Vec<_>>())),
            };
            match tc.draw(gs::optional(gs::binary())) {
                Some(value) => {
                    after.insert(key, ByteString(value));
                }
                // The same value under another key.
                None => {
                    if let Some(value) = after.remove(&key) {
                        after.insert(tc.draw(gs::text()), value);
                    }
                }
            }
            after
        } else {
            tc.draw(secret_data())
        };
        // Everything but the data is drawn anew for each.
        let secret = |data: &BTreeMap<String, ByteString>| Secret {
            metadata: ObjectMeta {
                name: tc.draw(gs::optional(gs::text())),
                resource_version: tc.draw(gs::optional(gs::text())),
                ..Default::default()
            },
            type_: tc.draw(gs::optional(gs::text())),
            data: Some(data.clone()),
            ..Default::default()
        };
        let old = secret(&before);
        let new = secret(&after);

        assert_eq!(secret_hash(&old) == secret_hash(&new), before == after);
    }
}
