//! The live loop: writes the objects of each `Keycloak` in one namespace and reports how they are.

use std::collections::BTreeMap;
use std::fmt::Debug;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use k8s_openapi::NamespaceResourceScope;
use k8s_openapi::api::apps::v1::StatefulSet;
use k8s_openapi::api::core::v1::{ConfigMap, PodSpec, Secret};
use k8s_openapi::api::networking::v1::Ingress;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::Timestamp;
use kube::api::{Api, DeleteParams, Patch, PatchParams, PostParams};
use kube::runtime::controller::{Action, Controller};
use kube::runtime::watcher;
use kube::{Client, Resource, ResourceExt};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::builders::{
    build_admin_secret, build_ingress, build_network_policy, build_services, build_statefulset,
    secret_hash,
};
use crate::crd::{Condition, ConditionStatus, Keycloak, KeycloakStatus};
use crate::options::ConfigError;

const PAUSE: &str = "operator.keycloak.org/pause";
const FIELD_MANAGER: &str = "oxidized-key-operator";
/// Upstream's poll interval. No Secret is watched, so this is also how late a change is noticed.
const REQUEUE: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("Kubernetes API: {}", reason(.0))]
    Kube(#[from] kube::Error),
    #[error("missing {0} {1}")]
    Missing(&'static str, String),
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
    let keycloaks = Api::<Keycloak>::namespaced(client.clone(), client.default_namespace());
    Controller::new(keycloaks, watcher::Config::default())
        .shutdown_on_signal()
        .run(
            reconcile,
            |_, _, _| Action::requeue(REQUEUE),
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
    if paused(&kc) {
        // Removing the annotation is a change to the resource, which starts the next pass.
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
    Ok(Action::requeue(REQUEUE))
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
    let admin = owned(kc, build_admin_secret(kc));
    if secrets.get_opt(&admin.name_any()).await?.is_none() {
        secrets.create(&PostParams::default(), &admin).await?;
    }

    // The NetworkPolicy goes first, so that no pod runs without it.
    apply(client, kc, build_network_policy(kc)).await?;
    let (http, discovery) = build_services(kc);
    apply(client, kc, http).await?;
    apply(client, kc, discovery).await?;
    match build_ingress(kc) {
        Some(ingress) => drop(apply(client, kc, ingress).await?),
        None => delete_ingress(kc, client).await?,
    }

    // The first build says what the pods read; the hashes of those Secrets go into the second.
    let draft = build_statefulset(kc, &BTreeMap::new())?;
    let (secret_names, config_maps) = references(&draft.spec.template.spec.unwrap_or_default());
    let mut hashes = BTreeMap::new();
    for (name, optional) in secret_names {
        match secrets.get_opt(&name).await? {
            Some(secret) => drop(hashes.insert(name, secret_hash(&secret))),
            None if optional => {}
            None => return Err(Error::Missing("Secret", name)),
        }
    }
    let api = Api::<ConfigMap>::namespaced(client.clone(), &namespace);
    for (name, optional) in config_maps {
        if api.get_opt(&name).await?.is_none() && !optional {
            return Err(Error::Missing("ConfigMap", name));
        }
    }
    Ok(apply(client, kc, build_statefulset(kc, &hashes)?).await?)
}

/// With an owner reference, deleting the `Keycloak` removes the object.
fn owned<K: Resource>(kc: &Keycloak, mut child: K) -> K {
    child.meta_mut().owner_references = kc.controller_owner_ref(&()).map(|owner| vec![owner]);
    child
}

async fn apply<K>(client: &Client, kc: &Keycloak, child: K) -> Result<K, kube::Error>
where
    K: Resource<Scope = NamespaceResourceScope, DynamicType = ()>,
    K: Clone + Debug + Serialize + DeserializeOwned,
{
    let api = Api::<K>::namespaced(client.clone(), &kc.namespace().unwrap_or_default());
    let child = owned(kc, child);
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

/// The status after a pass, as upstream's `KeycloakStatusAggregator` decides it.
fn status(kc: &Keycloak, applied: Result<&StatefulSet, &Error>, now: Time) -> KeycloakStatus {
    use ConditionStatus::{False, True, Unknown};

    let old = |kind: &str| {
        let conditions = kc.status.iter().flat_map(|status| &status.conditions);
        conditions.into_iter().find(|c| c.r#type == kind)
    };
    // `lastTransitionTime` stays until the condition changes.
    let condition = |kind: &str, status, message: String| {
        let since = old(kind)
            .filter(|c| c.status == status && c.message == message)
            .and_then(|c| c.last_transition_time.clone());
        Condition {
            r#type: kind.into(),
            status,
            message,
            last_transition_time: since.or_else(|| (status != Unknown).then(|| now.clone())),
        }
    };
    // A failed pass learns nothing about the pods, so what was last seen stays.
    let kept = |kind: &str| {
        old(kind)
            .cloned()
            .unwrap_or_else(|| condition(kind, Unknown, String::new()))
    };

    let (ready, errors, rolling) = match applied {
        Ok(set) => {
            let seen = set.status.clone().unwrap_or_default();
            let waiting = if seen.observed_generation < set.metadata.generation {
                "Waiting for deployment status"
            } else if seen.ready_replicas.unwrap_or(0) < kc.spec.instances.unwrap_or(1) {
                "Waiting for more replicas"
            } else {
                ""
            };
            let rolling = seen.current_revision != seen.update_revision;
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
            )
        }
        Err(error) => (
            kept("Ready"),
            condition("HasErrors", True, error.to_string()),
            kept("RollingUpdate"),
        ),
    };
    KeycloakStatus {
        observed_generation: kc.metadata.generation,
        // Safe updates decide the last one.
        conditions: vec![ready, errors, rolling, kept("RecreateUpdateUsed")],
    }
}
