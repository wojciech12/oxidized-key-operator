//! The live loop: writes the objects of each `Keycloak` in one namespace and reports how they are.

mod admin_api;
mod client;
mod oidc_client;
mod realm_import;
mod saml_client;

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use k8s_openapi::NamespaceResourceScope;
use k8s_openapi::api::apps::v1::StatefulSet;
use k8s_openapi::api::core::v1::{ConfigMap, Pod, PodSpec, Secret};
use k8s_openapi::api::networking::v1::Ingress;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::Timestamp;
use kube::api::{Api, DeleteParams, ListParams, Patch, PatchParams, PostParams};
use kube::core::Selector;
use kube::runtime::controller::{Action, Controller};
use kube::runtime::watcher;
use kube::{Client, Resource, ResourceExt};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::builders::{
    Hashes, MIGRATING, RECREATE, UPDATE_REASON, build_admin_secret, build_hash_key, build_ingress,
    build_network_policy, build_services, build_statefulset, config_map_hash, secret_hash,
};
use crate::crd::client::{KeycloakOIDCClient, KeycloakSAMLClient};
use crate::crd::{Condition, ConditionStatus, Keycloak, KeycloakStatus};
use crate::options::ConfigError;

const PAUSE: &str = "operator.keycloak.org/pause";
const FIELD_MANAGER: &str = "oxidized-key-operator";
/// Upstream's poll interval, of the client resources too. No Secret is watched, so this is also how
/// late a change is noticed.
const REQUEUE: Duration = Duration::from_secs(60);
/// Upstream's retry interval, while a `Keycloak` is not ready, has an error or rolls out an update.
const RETRY: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("Kubernetes API: {}", reason(.0))]
    Kube(#[from] kube::Error),
    #[error("missing {0} {1}")]
    Missing(&'static str, String),
    #[error(transparent)]
    Keycloak(#[from] admin_api::ApiError),
    /// Why a client resource cannot be written.
    #[error("{0}")]
    Client(String),
}

/// The API server's own sentence. The error's `Display` adds its whole `Status` object, too long for
/// a condition.
fn reason(error: &kube::Error) -> String {
    match error {
        kube::Error::Api(status) => status.message.clone(),
        other => other.to_string(),
    }
}

struct Context {
    client: Client,
}

/// Runs until the process is told to stop.
pub async fn run(client: Client) {
    tokio::join!(
        run_keycloaks(client.clone()),
        realm_import::run(client.clone()),
        client::run::<KeycloakOIDCClient>(client.clone()),
        client::run::<KeycloakSAMLClient>(client),
    );
}

async fn run_keycloaks(client: Client) {
    let keycloaks = Api::<Keycloak>::namespaced(client.clone(), client.default_namespace());
    Controller::new(keycloaks, watcher::Config::default())
        .shutdown_on_signal()
        .run(
            reconcile,
            |_, _, _| Action::requeue(RETRY),
            Arc::new(Context { client }),
        )
        .for_each(|result| async move {
            if let Err(error) = result {
                tracing::warn!(%error, "reconcile");
            }
        })
        .await;
}

#[tracing::instrument(skip_all, fields(
    namespace = kc.namespace(), name = kc.name_any(), generation = kc.metadata.generation
))]
async fn reconcile(kc: Arc<Keycloak>, context: Arc<Context>) -> Result<Action, kube::Error> {
    if paused(&kc) || kc.metadata.deletion_timestamp.is_some() {
        // Removing the annotation is a change to the resource, which starts the next pass. A
        // deleted resource has no next one.
        return Ok(Action::await_change());
    }
    let applied = apply_children(&kc, &context.client).await;
    if let Err(error) = &applied {
        tracing::error!(%error, "cannot reconcile");
    }
    let status = status(&kc, applied.as_ref(), Time(Timestamp::now()));
    // Each write is a change that starts another pass, so an equal status is not written.
    if kc.status.as_ref() != Some(&status) {
        let namespace = kc.namespace().unwrap_or_default();
        let api = Api::<Keycloak>::namespaced(context.client.clone(), &namespace);
        let patch = Patch::Merge(serde_json::json!({ "status": status }));
        api.patch_status(&kc.name_any(), &PatchParams::default(), &patch)
            .await?;
    }
    Ok(Action::requeue(next_pass(&status)))
}

/// Sooner until the `Keycloak` is ready, with no error and no rolling update.
fn next_pass(status: &KeycloakStatus) -> Duration {
    // The order `status` lists them in: Ready, HasErrors, RollingUpdate.
    let settled = [
        ConditionStatus::True,
        ConditionStatus::False,
        ConditionStatus::False,
    ];
    let mut found = status.conditions.iter().zip(settled);
    if found.all(|(condition, wanted)| condition.status == wanted) {
        REQUEUE
    } else {
        RETRY
    }
}

fn paused(kc: &Keycloak) -> bool {
    kc.annotations()
        .get(PAUSE)
        .is_some_and(|value| value.eq_ignore_ascii_case("true"))
}

/// Returns the StatefulSet as the API server now has it.
async fn apply_children(kc: &Keycloak, client: &Client) -> Result<StatefulSet, Error> {
    let namespace = kc.namespace().unwrap_or_default();
    let secrets = Api::<Secret>::namespaced(client.clone(), &namespace);
    // Never updated: Keycloak reads the password only when it creates the cluster.
    create_once(&secrets, owned(kc, build_admin_secret(kc))).await?;
    // Never updated either: another key is another hash, which rolls the pods.
    let hash_key = create_once(&secrets, owned(kc, build_hash_key(kc))).await?;

    // The NetworkPolicy goes first, so that no pod runs without it.
    apply(client, kc, build_network_policy(kc)).await?;
    let (http, discovery) = build_services(kc);
    apply(client, kc, http).await?;
    apply(client, kc, discovery).await?;
    match build_ingress(kc) {
        Some(ingress) => drop(apply(client, kc, ingress).await?),
        None => delete_ingress(kc, client).await?,
    }

    // The first build says what the pods read; the hashes of those objects go into the second.
    let draft = build_statefulset(kc, &Hashes::default(), None, &[])?;
    let (secret_names, config_maps) = references(&draft.spec.template.spec.unwrap_or_default());
    let mut hashes = Hashes::default();
    let key_hash = secret_hash(&hash_key);
    hashes.secrets.insert(hash_key.name_any(), key_hash);
    for (name, optional) in secret_names {
        match secrets.get_opt(&name).await? {
            Some(secret) => drop(hashes.secrets.insert(name, secret_hash(&secret))),
            None if optional => {}
            None => return Err(Error::Missing("Secret", name)),
        }
    }
    let api = Api::<ConfigMap>::namespaced(client.clone(), &namespace);
    for (name, optional) in config_maps {
        match api.get_opt(&name).await? {
            Some(found) => drop(hashes.config_maps.insert(name, config_map_hash(&found))),
            None if optional => {}
            None => return Err(Error::Missing("ConfigMap", name)),
        }
    }
    let sets = Api::<StatefulSet>::namespaced(client.clone(), &namespace);
    let current = sets.get_opt(&kc.name_any()).await?;
    // Read after the StatefulSet: once that is gone, no new pod of it appears.
    let labels: Selector = draft
        .spec
        .selector
        .match_labels
        .into_iter()
        .flatten()
        .collect();
    let pods = Api::<Pod>::namespaced(client.clone(), &namespace)
        .list(&ListParams::default().labels_from(&labels))
        .await?;
    let set = build_statefulset(kc, &hashes, current.as_ref(), &pods.items)?;
    Ok(apply(client, kc, set).await?)
}

/// Returns the Secret as the cluster has it, which can be an older one than `secret`.
async fn create_once(secrets: &Api<Secret>, secret: Secret) -> Result<Secret, kube::Error> {
    match secrets.get_opt(&secret.name_any()).await? {
        Some(found) => Ok(found),
        None => secrets.create(&PostParams::default(), &secret).await,
    }
}

/// With an owner reference, deleting the parent removes the object.
fn owned<P, K>(parent: &P, mut child: K) -> K
where
    P: Resource<DynamicType = ()>,
    K: Resource,
{
    child.meta_mut().owner_references = parent.controller_owner_ref(&()).map(|owner| vec![owner]);
    child
}

async fn apply<P, K>(client: &Client, parent: &P, child: K) -> Result<K, kube::Error>
where
    P: Resource<DynamicType = ()>,
    K: Resource<Scope = NamespaceResourceScope, DynamicType = ()>,
    K: Clone + Debug + Serialize + DeserializeOwned,
{
    let namespace = parent.meta().namespace.clone().unwrap_or_default();
    let api = Api::<K>::namespaced(client.clone(), &namespace);
    let child = owned(parent, child);
    let params = PatchParams::apply(FIELD_MANAGER).force();
    api.patch(&child.name_any(), &params, &Patch::Apply(&child))
        .await
}

/// Removes the Ingress of a `Keycloak` that no longer wants one, and no one else's.
async fn delete_ingress(kc: &Keycloak, client: &Client) -> Result<(), kube::Error> {
    let api = Api::<Ingress>::namespaced(client.clone(), &kc.namespace().unwrap_or_default());
    let name = format!("{}-ingress", kc.name_any());
    let found = api.get_opt(&name).await?;
    if found.is_some_and(|i| {
        i.owner_references()
            .iter()
            .any(|o| Some(&o.uid) == kc.meta().uid.as_ref())
    }) {
        api.delete(&name, &DeleteParams::default()).await?;
    }
    Ok(())
}

/// Names, each with whether the pods start without it.
type References = BTreeMap<String, bool>;

/// The Secrets and the ConfigMaps a pod reads.
fn references(pod: &PodSpec) -> (References, References) {
    let (mut secrets, mut config_maps) = (References::new(), References::new());
    // One use that needs the object makes it needed.
    let add = |found: &mut References, name: &str, optional: Option<bool>| {
        *found.entry(name.into()).or_insert(true) &= optional == Some(true);
    };
    for container in pod
        .containers
        .iter()
        .chain(pod.init_containers.iter().flatten())
    {
        for source in container
            .env
            .iter()
            .flatten()
            .filter_map(|e| e.value_from.as_ref())
        {
            if let Some(key) = &source.secret_key_ref {
                add(&mut secrets, &key.name, key.optional);
            }
            if let Some(key) = &source.config_map_key_ref {
                add(&mut config_maps, &key.name, key.optional);
            }
        }
        for source in container.env_from.iter().flatten() {
            if let Some(all) = &source.secret_ref {
                add(&mut secrets, &all.name, all.optional);
            }
            if let Some(all) = &source.config_map_ref {
                add(&mut config_maps, &all.name, all.optional);
            }
        }
    }
    for volume in pod.volumes.iter().flatten() {
        if let Some(source) = &volume.secret {
            let name = source.secret_name.as_deref().unwrap_or_default();
            add(&mut secrets, name, source.optional);
        }
        if let Some(source) = &volume.config_map {
            add(&mut config_maps, &source.name, source.optional);
        }
    }
    (secrets, config_maps)
}

fn found<'a>(conditions: &'a [Condition], kind: &str) -> Option<&'a Condition> {
    conditions.iter().find(|c| c.r#type == kind)
}

/// `lastTransitionTime` stays until the condition changes from the one in `before`.
fn condition(
    before: &[Condition],
    kind: &str,
    status: ConditionStatus,
    message: String,
    now: &Time,
) -> Condition {
    let since = found(before, kind)
        .filter(|c| c.status == status && c.message == message)
        .and_then(|c| c.last_transition_time.clone());
    Condition {
        r#type: kind.into(),
        status,
        message,
        last_transition_time: since
            .or_else(|| (status != ConditionStatus::Unknown).then(|| now.clone())),
    }
}

/// The status after a pass, as upstream's `KeycloakStatusAggregator` decides it.
fn status(kc: &Keycloak, applied: Result<&StatefulSet, &Error>, now: Time) -> KeycloakStatus {
    use ConditionStatus::{False, True, Unknown};

    let before = kc
        .status
        .as_ref()
        .map(|status| status.conditions.as_slice());
    let old = |kind: &str| found(before.unwrap_or_default(), kind);
    let condition = |kind: &str, status, message| {
        condition(before.unwrap_or_default(), kind, status, message, &now)
    };
    // A failed pass learns nothing about an update, so what was last seen stays.
    let kept = |kind: &str| {
        old(kind)
            .cloned()
            .unwrap_or_else(|| condition(kind, Unknown, String::new()))
    };

    let (ready, errors, rolling, recreate) = match applied {
        Ok(set) => {
            let seen = set.status.clone().unwrap_or_default();
            let annotation = |name| set.metadata.annotations.as_ref().and_then(|a| a.get(name));
            let migrating = annotation(MIGRATING).is_some_and(|value| value == "true");
            let waiting = if migrating {
                "Performing Keycloak update, scaling down the deployment"
            } else if seen.observed_generation < set.metadata.generation {
                "Waiting for deployment status"
            } else if seen.ready_replicas.unwrap_or(0) < kc.spec.instances.unwrap_or(1) {
                "Waiting for more replicas"
            } else {
                ""
            };
            let rolling = !migrating && seen.current_revision != seen.update_revision;
            let message = if rolling {
                "Rolling out deployment update"
            } else {
                ""
            };
            (
                condition(
                    "Ready",
                    if waiting.is_empty() { True } else { False },
                    waiting.into(),
                ),
                condition("HasErrors", False, String::new()),
                condition(
                    "RollingUpdate",
                    if rolling { True } else { False },
                    message.into(),
                ),
                {
                    let status = annotation(RECREATE)
                        .map_or(Unknown, |value| if value == "true" { True } else { False });
                    let reason = annotation(UPDATE_REASON).cloned().unwrap_or_default();
                    condition("RecreateUpdateUsed", status, reason)
                },
            )
        }
        Err(error) => (
            // What was asked for is not applied, whatever still runs.
            condition("Ready", False, "The last pass failed".into()),
            condition("HasErrors", True, error.to_string()),
            kept("RollingUpdate"),
            kept("RecreateUpdateUsed"),
        ),
    };
    KeycloakStatus {
        observed_generation: kc.metadata.generation,
        conditions: vec![ready, errors, rolling, recreate],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read<T: DeserializeOwned>(yaml: &str) -> T {
        serde_saphyr::from_str(yaml).unwrap()
    }

    fn keycloak(spec: &str) -> Keycloak {
        let mut kc = Keycloak::new("example", read(spec));
        kc.metadata.namespace = Some("default".into());
        kc.metadata.generation = Some(1);
        kc
    }

    // Intent: plan step 4, four conditions and `observedGeneration`, a status "written only when it
    // differs", and `lastTransitionTime` that "stays until the condition changes"; the builders'
    // errors are reported in it.
    #[test]
    fn status_changes_only_with_what_it_reports() {
        let mut kc = keycloak("{instances: 1}");
        let set: StatefulSet = read(
            "{metadata: {generation: 2}, spec: {selector: {}, template: {}}, \
              status: {observedGeneration: 2, replicas: 1, readyReplicas: 1, \
                       currentRevision: a, updateRevision: a}}",
        );
        let at = |second| Time(Timestamp::from_second(second).unwrap());
        let summary = |status: &KeycloakStatus| -> Vec<String> {
            let since = |c: &Condition| c.last_transition_time.as_ref().map(|t| t.0.as_second());
            let one = |c: &Condition| format!("{} {:?} {:?}", c.r#type, c.status, since(c));
            status.conditions.iter().map(one).collect()
        };

        let first = status(&kc, Ok(&set), at(100));
        // Intent: plan step 4, a retry after 10 s until Ready with no error and no rolling
        // update, else 60 s.
        assert_eq!(next_pass(&first), REQUEUE);
        let mut rolling = set.clone();
        rolling.status.as_mut().unwrap().update_revision = Some("b".into());
        assert_eq!(next_pass(&status(&kc, Ok(&rolling), at(100))), RETRY);
        assert_eq!(first.observed_generation, Some(1));
        assert_eq!(
            summary(&first),
            [
                "Ready True Some(100)",
                "HasErrors False Some(100)",
                "RollingUpdate False Some(100)",
                "RecreateUpdateUsed Unknown None",
            ]
        );
        kc.status = Some(first.clone());
        assert_eq!(status(&kc, Ok(&set), at(200)), first);

        let failed = Error::from(ConfigError::IncompleteCacheFile);
        let after = status(&kc, Err(&failed), at(300));
        assert_eq!(
            summary(&after)[..2],
            ["Ready False Some(300)", "HasErrors True Some(300)"]
        );
        assert_eq!(next_pass(&after), RETRY);
        assert_eq!(
            after.conditions[1].message,
            "cache.configMapFile: needs both a name and a key"
        );

        // Intent: plan step 5, the status of upstream while an update stops the old pods.
        let mut migrating = set.clone();
        migrating.metadata.annotations = Some(read(
            "{operator.keycloak.org/migrating: 'true', \
              operator.keycloak.org/recreate-update: 'true', \
              operator.keycloak.org/update-reason: Cache changed}",
        ));
        let stopping = status(&kc, Ok(&migrating), at(350));
        assert_eq!(
            summary(&stopping),
            [
                "Ready False Some(350)",
                "HasErrors False Some(100)",
                "RollingUpdate False Some(100)",
                "RecreateUpdateUsed True Some(350)",
            ]
        );
        assert_eq!(
            stopping.conditions[0].message,
            "Performing Keycloak update, scaling down the deployment"
        );
        assert_eq!(stopping.conditions[3].message, "Cache changed");

        let mut behind = set.clone();
        behind.metadata.generation = Some(3);
        let waiting = status(&kc, Ok(&behind), at(400));
        assert_eq!(summary(&waiting)[0], "Ready False Some(400)");
    }

    // Intent: the plan step's facts, "pass the hashes of every referenced Secret to
    // build_statefulset, the admin Secret included".
    #[test]
    fn every_referenced_secret_and_config_map_is_found() {
        let kc = keycloak(
            "
            db: {usernameSecret: {name: db, key: u}, passwordSecret: {name: db, key: p}}
            http: {tlsSecret: tls}
            truststores:
              a: {secret: {name: ca, optional: true}}
              b: {configMap: {name: bundle}}
            env: [{name: SMTP_PASSWORD, secret: {name: smtp, key: password, optional: true}}]
            unsupported:
              podTemplate:
                spec:
                  containers: [{envFrom: [{configMapRef: {name: extra, optional: true}}]}]
            ",
        );
        let set = build_statefulset(&kc, &Hashes::default(), None, &[]).unwrap();
        let (secrets, config_maps) = references(&set.spec.template.spec.unwrap());

        let expected = |names: &str| -> References { read(names) };
        assert_eq!(
            secrets,
            expected("{example-initial-admin: false, db: false, tls: false, ca: true, smtp: true}")
        );
        assert_eq!(config_maps, expected("{bundle: false, extra: true}"));
    }

    // Intent: plan step 4, "`Ready` ... reports ready with no error and no rolling update", which
    // waits for every pod; `RollingUpdate` as upstream's aggregator sets it; and the pass after
    // which the status is checked again.
    #[test]
    fn ready_and_rolling_follow_the_pods() {
        let at = Time(Timestamp::from_second(100).unwrap());
        // The instances asked for, the StatefulSet's status; then Ready and its message, RollingUpdate
        // and its message, and the next pass in seconds.
        let cases = [
            (
                2,
                "{observedGeneration: 1, replicas: 2, readyReplicas: 2, currentRevision: a, updateRevision: a}",
                ("True", "", "False", "", 60),
            ),
            (
                2,
                "{observedGeneration: 1, replicas: 2, readyReplicas: 1, currentRevision: a, updateRevision: a}",
                ("False", "Waiting for more replicas", "False", "", 10),
            ),
            (
                2,
                "{observedGeneration: 1, replicas: 2, currentRevision: a, updateRevision: a}",
                ("False", "Waiting for more replicas", "False", "", 10),
            ),
            (
                1,
                "{observedGeneration: 1, replicas: 1, currentRevision: a, updateRevision: a}",
                ("False", "Waiting for more replicas", "False", "", 10),
            ),
            (
                2,
                "{observedGeneration: 1, replicas: 2, readyReplicas: 2, currentRevision: a, updateRevision: b}",
                ("True", "", "True", "Rolling out deployment update", 10),
            ),
            (
                2,
                "{observedGeneration: 0, replicas: 2, readyReplicas: 2, currentRevision: a, updateRevision: a}",
                ("False", "Waiting for deployment status", "False", "", 10),
            ),
        ];
        for (instances, seen, (ready, ready_says, rolling, rolling_says, next)) in cases {
            let kc = keycloak(&format!("{{instances: {instances}}}"));
            let set: StatefulSet = read(&format!(
                "{{metadata: {{generation: 1}}, spec: {{selector: {{}}, template: {{}}}}, status: {seen}}}"
            ));
            let status = status(&kc, Ok(&set), at.clone());
            let [ready_condition, _, rolling_condition, _] = status.conditions.as_slice() else {
                panic!("four conditions");
            };
            assert_eq!(
                (
                    format!("{:?}", ready_condition.status),
                    ready_condition.message.as_str(),
                    format!("{:?}", rolling_condition.status),
                    rolling_condition.message.as_str(),
                ),
                (ready.into(), ready_says, rolling.into(), rolling_says),
                "{seen}"
            );
            assert_eq!(next_pass(&status), Duration::from_secs(next), "{seen}");
        }
    }

    // Intent: plan step 4, the Secrets and ConfigMaps a pod reads: each use, wherever it sits, makes
    // the object needed unless every use is optional.
    #[test]
    fn every_use_of_a_secret_or_config_map_counts() {
        let cases = [
            (
                "initContainers: [{env: [{name: A, valueFrom: {secretKeyRef: {name: init, key: k}}}]}]",
                "{init: false}",
                "{}",
            ),
            (
                "initContainers: [{envFrom: [{configMapRef: {name: init-map, optional: true}}]}]",
                "{}",
                "{init-map: true}",
            ),
            (
                "containers: [{envFrom: [{secretRef: {name: app-env}}]}]",
                "{app-env: false}",
                "{}",
            ),
            (
                "containers: [{env: [{name: A, valueFrom: {configMapKeyRef: {name: settings, key: a}}}]}]",
                "{}",
                "{settings: false}",
            ),
            (
                "containers: [{env: [{name: A, valueFrom: {configMapKeyRef: {name: settings, key: a, optional: true}}}]}]",
                "{}",
                "{settings: true}",
            ),
            (
                "containers: [{env: [\
                  {name: A, valueFrom: {secretKeyRef: {name: db, key: a, optional: true}}}, \
                  {name: B, valueFrom: {secretKeyRef: {name: db, key: b}}}]}]",
                "{db: false}",
                "{}",
            ),
            (
                "containers: [{env: [\
                  {name: B, valueFrom: {secretKeyRef: {name: db, key: b}}}, \
                  {name: A, valueFrom: {secretKeyRef: {name: db, key: a, optional: true}}}]}]",
                "{db: false}",
                "{}",
            ),
        ];
        for (pod, secrets, config_maps) in cases {
            let (found_secrets, found_maps) = references(&read(&format!("{{{pod}}}")));
            assert_eq!(found_secrets, read::<References>(secrets), "{pod}");
            assert_eq!(found_maps, read::<References>(config_maps), "{pod}");
        }
    }
}
