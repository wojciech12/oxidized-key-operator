//! The StatefulSet, ported from `KeycloakDeploymentDependentResource`: `unsupported.podTemplate` is
//! its base, over which some values are forced and others only fill a gap.

use std::collections::BTreeMap;

use k8s_openapi::api::apps::v1::{StatefulSet, StatefulSetSpec};
use k8s_openapi::api::core::v1::{
    ConfigMap, ConfigMapVolumeSource, Container, ContainerPort, EnvVar, EnvVarSource,
    HTTPGetAction, ObjectFieldSelector, Pod, PodSpec, PodTemplateSpec, Probe, ResourceRequirements,
    Secret, SecretKeySelector, SecretVolumeSource, TopologySpreadConstraint, Volume, VolumeMount,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, ObjectMeta};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kube::ResourceExt;
use sha2::{Digest, Sha256};

use super::{
    HTTP_PORT, HTTPS_PORT, MANAGEMENT_PORT, admin_secret_name, application_port,
    discovery_service_name, instance_labels, metadata, tls_configured,
};
use crate::crd::{Keycloak, KeycloakSpec, ValueSource};
use crate::options::{ConfigError, build_env};

const CACHE_VOLUME: &str = "cache-config-file-configmap";
/// Upstream's annotations on the StatefulSet, which keep the state of an update in the cluster.
pub(crate) const MIGRATING: &str = "operator.keycloak.org/migrating";
pub(crate) const RECREATE: &str = "operator.keycloak.org/recreate-update";
pub(crate) const UPDATE_REASON: &str = "operator.keycloak.org/update-reason";
const UPDATE_HASH: &str = "operator.keycloak.org/update-hash";
/// Ours, on the pod template: which cache file the pods run with, wherever it was named, and the
/// content of the cache ConfigMap.
const CACHE_HASH: &str = "operator.keycloak.org/cache-hash";

/// The hashes of what the pods read, by name. A change in one changes the pod template, which rolls
/// the pods, or stops them all first when it is the cache ConfigMap.
#[derive(Default)]
pub struct Hashes {
    pub secrets: BTreeMap<String, String>,
    pub config_maps: BTreeMap<String, String>,
}

/// SHA-256 of a Secret's data, as hex.
pub fn secret_hash(secret: &Secret) -> String {
    // JSON keeps each key and value apart, so different data cannot give the same bytes.
    let data: BTreeMap<_, _> = secret.data.iter().flatten().collect();
    json_hash(&data)
}

/// SHA-256 of a ConfigMap's data, as hex.
pub fn config_map_hash(config_map: &ConfigMap) -> String {
    json_hash(&(&config_map.data, &config_map.binary_data))
}

fn json_hash(value: &impl serde::Serialize) -> String {
    sha256(&serde_json::to_vec(value).expect("maps with string keys are valid JSON"))
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// `current` is the StatefulSet the cluster has. While its pods run another image or cache than the
/// resource asks for, it is only scaled to zero; the new template comes once no pod is left. `pods`
/// are all the pods of the resource, those of a StatefulSet that is gone included.
pub fn build_statefulset(
    kc: &Keycloak,
    hashes: &Hashes,
    current: Option<&StatefulSet>,
    pods: &[Pod],
) -> Result<StatefulSet, ConfigError> {
    let mut set = desired_statefulset(kc, hashes)?;
    if let Some(current) = current {
        update(&mut set, current);
    }
    // No StatefulSet counts a pod whose own one is gone, so a first start looks at the pods.
    let starts = current.is_none_or(|current| current.spec.replicas == Some(0));
    let new = &set.spec.template;
    let new = setup(new.metadata.as_ref(), new.spec.as_ref());
    if starts
        && pods
            .iter()
            .any(|pod| setup(Some(&pod.metadata), pod.spec.as_ref()) != new)
    {
        set.spec.replicas = Some(0);
        let annotations = set.metadata.annotations.get_or_insert_default();
        annotations.insert(MIGRATING.into(), "true".into());
    }
    Ok(set)
}

/// Turns the StatefulSet the resource asks for into the next step from `current` towards it.
fn update(set: &mut StatefulSet, current: &StatefulSet) {
    let annotation = |set: &StatefulSet, name: &str| {
        let annotations = set.metadata.annotations.as_ref();
        annotations.and_then(|a| a.get(name)).cloned()
    };
    let rolled = annotation(current, UPDATE_HASH)
        .is_some_and(|hash| Some(hash) != annotation(set, UPDATE_HASH));
    let decided = match recreate_reason(current, set) {
        Some(reason) => Some(("true".into(), reason)),
        None if rolled => Some(("false".into(), "Image unchanged.".into())),
        // Nothing to decide, so the last decision stays.
        None => annotation(current, RECREATE).zip(annotation(current, UPDATE_REASON)),
    };
    let mut marks = BTreeMap::new();
    if recreate_reason(current, set).is_some() && !stopped(current) {
        // The live template stays, so that no pod of the new one can start beside an old one.
        set.spec.template = current.spec.template.clone();
        set.spec.replicas = Some(0);
        marks.insert(MIGRATING.into(), "true".into());
        marks.extend(annotation(current, UPDATE_HASH).map(|hash| (UPDATE_HASH.into(), hash)));
    }
    if let Some((recreate, reason)) = decided {
        marks.insert(RECREATE.into(), recreate);
        marks.insert(UPDATE_REASON.into(), reason);
    }
    set.metadata
        .annotations
        .get_or_insert_default()
        .extend(marks);
}

/// Why every old pod must stop before a new one starts, if it must: two images or two cache setups
/// must not run on one database and cluster.
fn recreate_reason(current: &StatefulSet, desired: &StatefulSet) -> Option<String> {
    let of = |set: &StatefulSet| {
        let template = &set.spec.template;
        setup(template.metadata.as_ref(), template.spec.as_ref())
    };
    let ((old, old_cache), (new, new_cache)) = (of(current), of(desired));
    if old != new {
        let (old, new) = (old.unwrap_or_default(), new.unwrap_or_default());
        Some(format!("Image changed {old} -> {new}"))
    } else if old_cache != new_cache {
        Some("Cache changed".into())
    } else {
        None
    }
}

/// What pods that run together must share: the image and the cache setup.
fn setup(metadata: Option<&ObjectMeta>, pod: Option<&PodSpec>) -> (Option<String>, Option<String>) {
    (
        pod.and_then(|pod| pod.containers.first()?.image.clone()),
        metadata.and_then(|m| m.annotations.as_ref()?.get(CACHE_HASH).cloned()),
    )
}

/// Whether the StatefulSet is at zero and its controller has seen that and counts no pod, a
/// terminating one included.
fn stopped(set: &StatefulSet) -> bool {
    set.spec.replicas == Some(0)
        && set.status.as_ref().is_some_and(|status| {
            status.replicas == 0 && status.observed_generation >= set.metadata.generation
        })
}

fn desired_statefulset(kc: &Keycloak, hashes: &Hashes) -> Result<StatefulSet, ConfigError> {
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
    let annotations = template_metadata.annotations.get_or_insert_default();
    annotations.insert(
        "operator.keycloak.org/watched-secret-hash".into(),
        json_hash(&hashes.secrets),
    );
    let mut set_annotations = BTreeMap::from([
        (MIGRATING.into(), "false".into()),
        (
            "operator.keycloak.org/watching-secrets".into(),
            "true".into(),
        ),
    ]);
    if !hashes.config_maps.is_empty() {
        annotations.insert(
            "operator.keycloak.org/watched-configmap-hash".into(),
            json_hash(&hashes.config_maps),
        );
        set_annotations.insert(
            "operator.keycloak.org/watching-configmaps".into(),
            "true".into(),
        );
    }

    let mut pod = template.spec.unwrap_or_default();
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
    // `additionalOptions`, `env` and the template can name the cache file too.
    let mut env = pod.containers[0].env.iter().flatten();
    let variable = env.find(|v| v.name == "KC_CACHE_CONFIG_FILE");
    let mut volumes = pod.volumes.iter().flatten();
    let volume = volumes.find(|volume| volume.name == CACHE_VOLUME);
    let map = volume.and_then(|v| v.config_map.as_ref()).map(|c| &c.name);
    if variable.is_some() || map.is_some() {
        let content = map.and_then(|name| hashes.config_maps.get(name));
        annotations.insert(CACHE_HASH.into(), json_hash(&(variable, map, content)));
    }
    // What separates a rolling update from a change of hashes alone.
    let server = (&pod.containers[0].args, &pod.containers[0].env);
    set_annotations.insert(UPDATE_HASH.into(), json_hash(&server));
    template.spec = Some(pod);
    let mut set_metadata = metadata(kc, name.clone());
    set_metadata.annotations = Some(set_annotations);

    Ok(StatefulSet {
        metadata: set_metadata,
        spec: StatefulSetSpec {
            // Upstream writes the default into the resource before it builds anything.
            replicas: kc.spec.instances.or(Some(1)),
            selector: LabelSelector {
                match_labels: Some(instance_labels(kc)),
                ..Default::default()
            },
            service_name: Some(discovery_service_name(&name)),
            // In order, a pod that is not ready blocks every later change, the one that repairs it too.
            pod_management_policy: Some("Parallel".into()),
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
        let volume = config_map(CACHE_VOLUME.into(), &file.name, file.optional);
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
    // Unless `startOptimized` says otherwise, a custom image is taken to be built already.
    if kc.spec.start_optimized.unwrap_or(kc.spec.image.is_some()) {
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

    let memory = |value: &str| Some(BTreeMap::from([("memory".into(), Quantity(value.into()))]));
    container
        .resources
        .get_or_insert_with(|| ResourceRequirements {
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
            Some(ValueSource::Value(value)) => Ok(Some(value.as_str())),
            _ => Err(ConfigError::ProbeOptionWithoutValue(name.into())),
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
    use std::cmp::Ordering;

    use hegel::TestCase;
    use hegel::generators as gs;
    use k8s_openapi::ByteString;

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
              imagePullSecrets: [{name: registry}]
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

    fn built(kc: &Keycloak, current: Option<&StatefulSet>) -> StatefulSet {
        build_statefulset(kc, &Hashes::default(), current, &[]).unwrap()
    }

    // Intent: plan step 3, "Snapshot tests over typed expected output", with upstream's names,
    // ports and labels, and the variables it sets outside the option mapping.
    #[test]
    fn statefulsets_match_the_snapshots() {
        // Each `UPDATE` is SHA-256 of `[args, env]` of the snapshot, computed outside this code.
        let plain: StatefulSet = typed(&include_str!("snapshots/statefulset-plain.yaml").replace(
            "UPDATE",
            "5954f45bf7028e8de5a09db340eb1a9682c4f682bba6d98049f33c7d35b9844a",
        ));
        assert_eq!(built(&keycloak("{}"), None), plain);

        let one = |name: &str, hash: &str| BTreeMap::from([(name.into(), hash.into())]);
        let hashes = Hashes {
            secrets: one("keycloak-tls", "abc"),
            config_maps: one("cluster-ca", "def"),
        };
        // SHA-256 of `{"keycloak-tls":"abc"}` and `{"cluster-ca":"def"}`, computed outside this code.
        let full = include_str!("snapshots/statefulset-full.yaml")
            .replace(
                "HASH",
                "260d967ee58ee96fc3c0e134fb7a77feb1cfc46ff40ea8fdaf6e04a6bebb3690",
            )
            .replace(
                "CONFIGMAPS",
                "0d3235192a255000ebb731ac611a21f60d245fdc60915da820a2fb354294fc95",
            )
            .replace(
                "UPDATE",
                "ac610756c9bc72c1dce1948e779882d4c5cff27fc383847fbc3b57d54fc0b77e",
            );
        let built = build_statefulset(&keycloak(FULL), &hashes, None, &[]).unwrap();
        assert_eq!(built, typed::<StatefulSet>(&full));
    }

    /// The StatefulSet as the cluster has it, at `generation`, with what its controller reports.
    fn live(mut set: StatefulSet, generation: i64, seen: i64, pods: i32) -> StatefulSet {
        set.metadata.generation = Some(generation);
        set.status = Some(typed(&format!(
            "{{observedGeneration: {seen}, replicas: {pods}}}"
        )));
        set
    }

    fn marks(set: &StatefulSet) -> [Option<&str>; 3] {
        let annotations = set.metadata.annotations.as_ref().unwrap();
        [MIGRATING, RECREATE, UPDATE_REASON].map(|name| annotations.get(name).map(String::as_str))
    }

    // Intent: plan step 5, "scales the StatefulSet to zero and waits for the old pods to stop. Only
    // then is the new template applied. A `cache` change takes the same path."
    #[test]
    fn another_image_or_cache_waits_until_no_pod_is_left() {
        let old = "{instances: 2, image: 'registry.example.test/keycloak:1'}";
        let image = "{instances: 2, image: 'registry.example.test/keycloak:2'}";
        let cache = "{instances: 2, image: 'registry.example.test/keycloak:1', \
                      cache: {configMapFile: {name: keycloak-cache, key: cache-ispn.xml}}}";
        let cases = [
            (
                image,
                "Image changed registry.example.test/keycloak:1 -> registry.example.test/keycloak:2",
            ),
            (cache, "Cache changed"),
            (
                "{instances: 2, image: 'registry.example.test/keycloak:1', \
                 additionalOptions: [{name: cache-config-file, value: cache/other.xml}]}",
                "Cache changed",
            ),
        ];
        for (new, reason) in cases {
            let running = live(built(&keycloak(old), None), 1, 1, 2);
            let new = keycloak(new);

            let down = built(&new, Some(&running));
            assert_eq!(down.spec.replicas, Some(0));
            assert_eq!(down.spec.template, running.spec.template);
            assert_eq!(marks(&down), [Some("true"), Some("true"), Some(reason)]);
            // The hash of the last update stays with the StatefulSet until the update ends.
            let hash =
                |set: &StatefulSet| set.metadata.annotations.as_ref().unwrap()[UPDATE_HASH].clone();
            assert_eq!(hash(&down), hash(&running));

            // The scaling not yet seen, then seen with a pod still terminating.
            for (seen, pods) in [(1, 0), (2, 1)] {
                let waiting = built(&new, Some(&live(down.clone(), 2, seen, pods)));
                assert_eq!(waiting, down, "seen {seen}, pods {pods}");
            }

            let up = built(&new, Some(&live(down.clone(), 2, 2, 0)));
            assert_eq!(up.spec.replicas, Some(2));
            assert_eq!(up.spec.template, built(&new, None).spec.template);
            assert_eq!(marks(&up), [Some("false"), Some("true"), Some(reason)]);
        }
    }

    // Intent: plan step 5, "a cache change takes the same path, an edit of the cache file's content
    // included": the name, key and content of the cache file each give a reason.
    #[test]
    fn each_part_of_the_cache_file_is_a_reason() {
        let spec = |name: &str, key: &str| {
            keycloak(&format!(
                "{{instances: 1, image: 'i:1', cache: {{configMapFile: {{name: {name}, key: {key}}}}}}}"
            ))
        };
        let hashes = |content: &str| Hashes {
            config_maps: BTreeMap::from([("cache".into(), content.into())]),
            ..Default::default()
        };
        let running = built_with(&spec("cache", "a.xml"), &hashes("one"));
        let cases = [
            (spec("cache", "a.xml"), hashes("one"), None),
            (spec("cache", "a.xml"), hashes("two"), Some("Cache changed")),
            (spec("other", "a.xml"), hashes("one"), Some("Cache changed")),
            (spec("cache", "b.xml"), hashes("one"), Some("Cache changed")),
        ];
        for (new, new_hashes, reason) in cases {
            let desired = built_with(&new, &new_hashes);
            let reason = reason.map(String::from);
            assert_eq!(recreate_reason(&running, &desired), reason, "{new:?}");
        }
    }

    /// The StatefulSet the spec and the hashes give, built with no StatefulSet before it.
    fn built_with(kc: &Keycloak, hashes: &Hashes) -> StatefulSet {
        build_statefulset(kc, hashes, None, &[]).unwrap()
    }

    /// An image, and the name, key and content of a cache file. Two of each, so that they meet often.
    type Setup = (u8, Option<(u8, u8, u8)>);

    /// The instances, whether to log more, which only rolls the pods, and the setup.
    type Wanted = (usize, bool, Setup);

    #[hegel::composite]
    fn wanted_state(tc: &TestCase) -> Wanted {
        let bit = || tc.draw(gs::integers::<u8>().min_value(0).max_value(1));
        let setup = (bit(), (bit() == 1).then(|| (bit(), bit(), bit())));
        let instances = tc.draw(gs::integers::<usize>().min_value(0).max_value(3));
        (instances, bit() == 1, setup)
    }

    // Intent: upstream's telemetry variables, which name the namespace once and keep what the resource
    // sets, and a value read from a Secret is not rewritten.
    #[test]
    fn telemetry_names_the_namespace_once_and_keeps_what_is_set() {
        let cases = [
            (
                "{env: [{name: KC_TRACING_RESOURCE_ATTRIBUTES, value: team=identity}]}",
                "KC_TRACING_RESOURCE_ATTRIBUTES",
                Some("team=identity,k8s.namespace.name=sso"),
            ),
            (
                "{env: [{name: KC_TELEMETRY_RESOURCE_ATTRIBUTES, \
                  value: 'k8s.namespace.name=other,team=identity'}]}",
                "KC_TELEMETRY_RESOURCE_ATTRIBUTES",
                Some("k8s.namespace.name=other,team=identity"),
            ),
            (
                "{env: [{name: KC_TELEMETRY_RESOURCE_ATTRIBUTES, \
                  secret: {name: telemetry, key: attributes}}]}",
                "KC_TELEMETRY_RESOURCE_ATTRIBUTES",
                None,
            ),
            // Only a name.
            (
                "{env: [{name: KC_TRACING_RESOURCE_ATTRIBUTES}]}",
                "KC_TRACING_RESOURCE_ATTRIBUTES",
                Some("k8s.namespace.name=sso"),
            ),
        ];
        for (spec, name, value) in cases {
            let set = built(&keycloak(spec), None);
            let env = set.spec.template.spec.unwrap().containers[0]
                .env
                .clone()
                .unwrap();
            let found: Vec<&EnvVar> = env.iter().filter(|v| v.name == name).collect();
            assert_eq!(found.len(), 1, "{spec}");
            assert_eq!(found[0].value.as_deref(), value, "{spec}");
        }
    }

    /// A pod made from the template of `set`.
    fn pod_of(set: StatefulSet) -> Pod {
        let template = set.spec.template;
        Pod {
            metadata: template.metadata.unwrap(),
            spec: template.spec,
            ..Default::default()
        }
    }

    // Intent: plan step 5, "The old and new pods never run together", in whatever order the
    // operator, the StatefulSet controller, the pods and the person who edits the resource or deletes
    // the StatefulSet act, and the change arrives once the edits and deletions stop.
    #[hegel::test(test_cases = 1000)]
    fn pods_of_two_images_or_caches_never_run_together(tc: TestCase) {
        let build = |(instances, debug, (image, cache)): Wanted,
                     current: Option<&StatefulSet>,
                     pods: &[Pod]| {
            let mut hashes = Hashes::default();
            let cache = cache.map_or(String::new(), |(name, key, content)| {
                hashes.config_maps = BTreeMap::from([(format!("c{name}"), content.to_string())]);
                format!(", cache: {{configMapFile: {{name: c{name}, key: k{key}}}}}")
            });
            let options = match debug {
                true => ", additionalOptions: [{name: log-level, value: debug}]",
                false => "",
            };
            let spec = format!("{{instances: {instances}, image: 'i:{image}'{cache}{options}}}");
            build_statefulset(&keycloak(&spec), &hashes, current, pods).unwrap()
        };
        let mut wanted = tc.draw(wanted_state());
        let mut applied = wanted;
        let mut set = Some(live(build(wanted, None, &[]), 1, 0, 0));
        // What the controller last saw, with what its template gives.
        let mut seen = None;
        // The pods the StatefulSet has or can adopt, and those being deleted with a StatefulSet.
        let mut pods: Vec<(bool, Setup)> = Vec::new();
        let mut stopping: Vec<(bool, Setup)> = Vec::new();
        let edits = tc.draw(gs::integers::<usize>().min_value(0).max_value(60));
        // After the edits, the others take turns until all is done.
        for step in 0..edits + 4 * 16 {
            // Edits and deletions are rare, so that pods get to run between them.
            let action = match step.checked_sub(edits) {
                None => match tc.draw(gs::integers::<u8>().min_value(0).max_value(13)) {
                    random @ (0 | 1) => random,
                    random => (random - 2) % 4 + 2,
                },
                Some(turn) => (turn % 4) as u8 + 2,
            };
            match action {
                // One part at a time, so that a change of the cache alone is common.
                0 => {
                    let next = tc.draw(wanted_state());
                    match tc.draw(gs::integers::<u8>().min_value(0).max_value(3)) {
                        0 => wanted.0 = next.0,
                        1 => wanted.1 = next.1,
                        2 => wanted.2.0 = next.2.0,
                        _ => wanted.2.1 = next.2.1,
                    }
                }
                // The StatefulSet is deleted, as with its Keycloak. Its pods stop one by one, or live
                // on for the next one to adopt. The controller makes no pod for it any more.
                1 => {
                    if set.take().is_some() {
                        seen = None;
                        if tc.draw(gs::booleans()) {
                            stopping.append(&mut pods);
                        }
                    }
                }
                // The operator, which lists every pod, those being deleted included.
                2 => {
                    let listed: Vec<Pod> = pods
                        .iter()
                        .chain(&stopping)
                        .map(|&(debug, setup)| pod_of(build((1, debug, setup), None, &[])))
                        .collect();
                    let next = build(wanted, set.as_ref(), &listed);
                    let template = set.as_ref().map(|set| &set.spec.template);
                    if template != Some(&next.spec.template) {
                        applied = wanted;
                    }
                    let (generation, status) = match &set {
                        Some(set) => {
                            let changed = i64::from(next.spec != set.spec);
                            let generation = set.metadata.generation.unwrap() + changed;
                            (generation, set.status.clone())
                        }
                        None => (1, None),
                    };
                    let mut next = StatefulSet { status, ..next };
                    next.metadata.generation = Some(generation);
                    set = Some(next);
                }
                // The controller sees the StatefulSet and counts its pods.
                3 => {
                    if let Some(found) = &mut set {
                        seen = Some((found.clone(), applied));
                        let generation = found.metadata.generation.unwrap();
                        *found = live(found.clone(), generation, generation, pods.len() as i32);
                    }
                }
                // The controller makes or removes one pod.
                4 => {
                    if let Some((seen, template)) = &seen {
                        let replicas = seen.spec.replicas.unwrap() as usize;
                        let pod = (template.1, template.2);
                        let old = pods.iter().position(|found| *found != pod);
                        match (pods.len().cmp(&replicas), old) {
                            (Ordering::Less, _) => pods.push(pod),
                            (Ordering::Greater, _) => drop(pods.pop()),
                            // A rolling update, one pod at a time.
                            (Ordering::Equal, Some(old)) => drop(pods.remove(old)),
                            (Ordering::Equal, None) => {}
                        }
                    }
                }
                // One pod that is being deleted is gone.
                _ => {
                    if !stopping.is_empty() {
                        let last = stopping.len() - 1;
                        let gone = tc.draw(gs::integers::<usize>().min_value(0).max_value(last));
                        stopping.remove(gone);
                    }
                }
            }
            tc.note(&format!(
                "action {action}: wanted {wanted:?}, set {}, pods {pods:?}, stopping {stopping:?}",
                set.is_some()
            ));
            let mut setups = pods.iter().chain(&stopping).map(|pod| pod.1);
            let first = setups.next();
            assert!(
                setups.all(|setup| Some(setup) == first),
                "{pods:?} {stopping:?}"
            );
        }
        assert_eq!(pods, vec![(wanted.1, wanted.2); wanted.0]);
        assert_eq!(stopping, []);
    }

    // Intent: plan step 5, "The old and new pods never run together", also when the StatefulSet of the
    // old pods is gone; pods like the new ones are kept.
    #[test]
    fn no_pod_starts_beside_one_of_a_statefulset_that_is_gone() {
        let kc = keycloak("{instances: 2, image: 'i:2'}");
        let pod = |spec: &str| pod_of(built(&keycloak(spec), None));
        let old = pod("{image: 'i:1'}");
        let cached = pod("{image: 'i:2', cache: {configMapFile: {name: c, key: k}}}");
        let same = pod("{image: 'i:2'}");
        let mut held = built(&kc, None);
        held.spec.replicas = Some(0);
        let held = live(held, 1, 1, 0);
        let cases = [
            (None, vec![], 2),
            (None, vec![same.clone()], 2),
            (None, vec![same, old.clone()], 0),
            (None, vec![cached], 0),
            (Some(&held), vec![old], 0),
            (Some(&held), vec![], 2),
        ];
        for (at, (current, pods, replicas)) in cases.into_iter().enumerate() {
            let next = build_statefulset(&kc, &Hashes::default(), current, &pods).unwrap();
            assert_eq!(next.spec.replicas, Some(replicas), "case {at}");
        }
    }

    // Intent: plan section 3, upstream's `startOptimized`; unset, a custom image is taken to be
    // prebuilt.
    #[test]
    fn start_optimized_overrides_what_the_image_says() {
        let cases = [
            ("{}", false),
            ("{image: 'i:1'}", true),
            ("{image: 'i:1', startOptimized: false}", false),
            ("{startOptimized: true}", true),
        ];
        for (spec, expected) in cases {
            let pod = built(&keycloak(spec), None).spec.template.spec.unwrap();
            let args = pod.containers[0].args.as_ref().unwrap();

            assert_eq!(args.contains(&"--optimized".into()), expected, "{spec}");
        }
    }

    // Intent: plan step 5, "A changed hash rolls the pods", and upstream's `RecreateUpdateUsed`,
    // which says how the last update of the server went.
    #[test]
    fn other_changes_roll_the_pods() {
        let kc = keycloak("{instances: 2}");
        let running = live(built(&kc, None), 1, 1, 2);
        let rotated = Hashes {
            secrets: BTreeMap::from([("keycloak-tls".into(), "new".into())]),
            ..Default::default()
        };

        let next = build_statefulset(&kc, &rotated, Some(&running), &[]).unwrap();
        assert_eq!(next.spec.replicas, Some(2));
        assert_ne!(next.spec.template, running.spec.template);
        assert_eq!(marks(&next), [Some("false"), None, None]);

        let changed =
            keycloak("{instances: 2, additionalOptions: [{name: log-level, value: debug}]}");
        let next = built(&changed, Some(&running));
        assert_eq!(next.spec.replicas, Some(2));
        let rolling = [Some("false"), Some("false"), Some("Image unchanged.")];
        assert_eq!(marks(&next), rolling);
        // The next pass, with nothing more to change, remembers it.
        assert_eq!(marks(&built(&changed, Some(&next))), rolling);
    }

    // Intent: plan step 5, "A referenced Secret or ConfigMap whose content changes updates a hash".
    #[test]
    fn config_map_hash_follows_its_content_alone() {
        let hash = |yaml: &str| config_map_hash(&typed(yaml));
        let first = hash("{metadata: {name: ca}, data: {ca.pem: one}}");

        let relabelled = "{metadata: {name: ca, resourceVersion: '7'}, data: {ca.pem: one}}";
        assert_eq!(hash(relabelled), first);
        assert_ne!(hash("{metadata: {name: ca}, data: {ca.pem: two}}"), first);
        let binary = hash("{metadata: {name: ca}, binaryData: {ca.p12: b25l}}");
        assert_ne!(
            hash("{metadata: {name: ca}, binaryData: {ca.p12: dHdv}}"),
            binary
        );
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
            // A value is read whatever its case, as upstream reads it.
            (
                "[{name: legacy-observability-interface, value: 'TRUE'}]",
                "HTTP 8080 /health/ready",
            ),
            (
                "[{name: http-relative-path, value: /a}, \
                 {name: http-management-relative-path, value: /m/}]",
                "HTTP 9000 /m/health/ready",
            ),
        ];
        for (options, expected) in cases {
            let kc = keycloak(&format!("{{additionalOptions: {options}}}"));
            let set = build_statefulset(&kc, &Hashes::default(), None, &[]).unwrap();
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
            build_statefulset(&keycloak(spec), &Hashes::default(), None, &[])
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
        for source in ["", ", secret: {name: s, key: k}"] {
            assert_eq!(
                error(&format!(
                    "{{additionalOptions: [{{name: http-relative-path{source}}}]}}"
                )),
                "additionalOptions: http-relative-path sets the probes, so it needs a `value`, not a `secret`"
            );
        }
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
