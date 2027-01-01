//! The live loop of a client resource: one client in one realm, written through Keycloak's Client
//! Admin API. The resource's finalizer marks that its client is this resource's own.

use std::fmt::Debug;
use std::future::Future;
use std::sync::Arc;

use futures::StreamExt;
use k8s_openapi::NamespaceResourceScope;
use k8s_openapi::api::core::v1::{EnvVar, Secret, SecretKeySelector};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::Timestamp;
use kube::api::{Api, Patch, PatchParams};
use kube::runtime::controller::{Action, Controller};
use kube::runtime::{Predicate, WatchStreamExt, predicates, reflector, watcher};
use kube::{Client, Resource, ResourceExt};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::admin_api::AdminApi;
use super::{Context, Error, REQUEUE, RETRY, condition, found, paused, realm_import};
use crate::builders::server_address;
use crate::crd::client::{ClientStatus, ClientTarget};
use crate::crd::{ConditionStatus, Keycloak};
use crate::options::build_env;

const TAKE_OVER: &str = "operator.keycloak.org/take-over";
/// The `resourceVersion` of the client secret's Secret at the last write. It changes with the Secret
/// and, unlike a hash, says nothing about its value.
const SECRET_VERSION: &str = "operator.keycloak.org/client-secret-version";
const KIND_LABEL: &str = "operator.keycloak.org/kind";
const FEATURE: &str = "client-admin-api:v2";

/// What differs between the kinds of client resources.
pub(super) trait ClientResource:
    Resource<DynamicType = (), Scope = NamespaceResourceScope>
    + Clone
    + Debug
    + DeserializeOwned
    + Send
    + Sync
    + 'static
{
    /// Upstream's, so that a resource of the official operator keeps its mark.
    const FINALIZER: &'static str;
    /// The protocol of the kind's clients.
    const PROTOCOL: &'static str;
    fn target(&self) -> &ClientTarget;
    fn client_status(&self) -> Option<&ClientStatus>;
    /// What to write to Keycloak.
    fn desired(&self, secrets: &Api<Secret>)
    -> impl Future<Output = Result<Desired, Error>> + Send;
    /// What to write over `found`, the client that Keycloak has.
    fn over(body: Value, _found: &Value) -> Value {
        body
    }
}

pub(super) struct Desired {
    pub(super) body: Value,
    /// The client secret within `body`.
    pub(super) secret: Option<ClientSecret>,
}

pub(super) struct ClientSecret {
    pub(super) value: String,
    /// The `resourceVersion` of its Secret.
    pub(super) version: String,
}

/// What a pass does with the client, by what Keycloak and the resource have.
#[derive(Debug, PartialEq)]
pub(super) enum Step {
    /// Someone else's client: left alone.
    Refuse,
    /// Written before, and neither the resource nor its secret changed since: a change made by hand
    /// in Keycloak stays.
    Keep,
    Write {
        /// The finalizer goes on first, so that a crash never leaves a client that the resource made
        /// and does not own. One that is there is claimed only once written: a claim left by a
        /// failed write would let the resource overwrite and delete someone else's.
        claim_first: bool,
        /// Nothing of this resource is in Keycloak, so a refused write gives the claim back.
        release_if_refused: bool,
    },
}

/// `exists`: Keycloak has the client. `owned`: the resource has its finalizer. `written`: some
/// generation was written. `current`: the generation and secret written are those asked for now.
pub(super) fn next_step(
    exists: bool,
    owned: bool,
    take_over: bool,
    written: bool,
    current: bool,
) -> Step {
    if exists && !owned && !take_over {
        Step::Refuse
    } else if exists && owned && current {
        Step::Keep
    } else {
        Step::Write {
            claim_first: !exists && !owned,
            release_if_refused: !exists && (!owned || !written),
        }
    }
}

/// The step for a resource as it is. `version` is that of the client secret's Secret now.
fn step_for<K: ClientResource>(resource: &K, exists: bool, version: Option<&str>) -> Step {
    let observed = resource.client_status().and_then(|s| s.observed_generation);
    let recorded = resource.annotations().get(SECRET_VERSION);
    let take_over = resource.annotations().get(TAKE_OVER);
    next_step(
        exists,
        owned(resource),
        take_over.is_some_and(|value| value.eq_ignore_ascii_case("true")),
        observed.is_some(),
        observed == resource.meta().generation && recorded.map(String::as_str) == version,
    )
}

pub(super) async fn run<K: ClientResource>(client: Client) {
    let resources = Api::<K>::namespaced(client.clone(), client.default_namespace());
    let (reader, writer) = reflector::store();
    // Only a new generation or annotation starts a pass. The loop's own writes of the status and the
    // finalizer would otherwise start the next one at once, and a refused write would never rest.
    let changes = reflector::reflector(writer, watcher(resources, watcher::Config::default()))
        .default_backoff()
        .applied_objects()
        .predicate_filter(
            predicates::generation.combine(predicates::annotations),
            Default::default(),
        );
    Controller::for_stream(changes, reader)
        .shutdown_on_signal()
        .run(
            reconcile::<K>,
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

enum Outcome {
    Paused,
    /// The finalizer is gone, and the resource with it.
    Released,
    /// The client is in Keycloak, under this identifier.
    Synced(String),
}

#[tracing::instrument(skip_all, fields(
    namespace = cached.namespace(), name = cached.name_any(),
    generation = cached.meta().generation
))]
async fn reconcile<K: ClientResource>(
    cached: Arc<K>,
    context: Arc<Context>,
) -> Result<Action, kube::Error> {
    let namespace = cached.namespace().unwrap_or_default();
    let api = Api::<K>::namespaced(context.client.clone(), &namespace);
    // Read again: the watched copy can lack the finalizer just added, and the resource's own client
    // would be refused as someone else's.
    let Some(mut resource) = api.get_opt(&cached.name_any()).await? else {
        return Ok(Action::await_change());
    };
    if deleted(&resource) && !owned(&resource) {
        return Ok(Action::await_change());
    }
    let outcome = sync(&api, &mut resource, &context.client, &namespace).await;
    let uuid = match &outcome {
        Ok(Outcome::Paused) => return Ok(Action::requeue(REQUEUE)),
        Ok(Outcome::Released) => return Ok(Action::await_change()),
        Ok(Outcome::Synced(uuid)) => Some(uuid.clone()),
        Err(error) => {
            tracing::error!(%error, "cannot reconcile");
            None
        }
    };
    let status = status(
        resource.client_status(),
        resource.meta().generation,
        uuid,
        outcome.as_ref().err(),
        Time(Timestamp::now()),
    );
    if resource.client_status() != Some(&status) {
        let patch = Patch::Merge(json!({ "status": status }));
        api.patch_status(&resource.name_any(), &PatchParams::default(), &patch)
            .await?;
    }
    Ok(Action::requeue(if outcome.is_ok() {
        REQUEUE
    } else {
        RETRY
    }))
}

/// `uuid` is the identifier of a successful pass. A failed one keeps what an earlier one saw.
fn status(
    before: Option<&ClientStatus>,
    generation: Option<i64>,
    uuid: Option<String>,
    error: Option<&Error>,
    now: Time,
) -> ClientStatus {
    let mut status = before.cloned().unwrap_or_default();
    if let Some(uuid) = uuid {
        status.uuid = Some(uuid);
        status.observed_generation = generation;
    }
    let (errors, message) = match error {
        Some(error) => (ConditionStatus::True, error.to_string()),
        None => (ConditionStatus::False, String::new()),
    };
    status.conditions = vec![condition(
        &status.conditions,
        "HasErrors",
        errors,
        message,
        &now,
    )];
    status
}

fn deleted<K: ClientResource>(resource: &K) -> bool {
    resource.meta().deletion_timestamp.is_some()
}

fn owned<K: ClientResource>(resource: &K) -> bool {
    resource.finalizers().iter().any(|f| f == K::FINALIZER)
}

async fn sync<K: ClientResource>(
    api: &Api<K>,
    resource: &mut K,
    client: &Client,
    namespace: &str,
) -> Result<Outcome, Error> {
    let ClientTarget {
        keycloak_cr_name: keycloak,
        realm,
    } = resource.target().clone();
    let id = resource.name_any();
    let kc = Api::<Keycloak>::namespaced(client.clone(), namespace)
        .get_opt(&keycloak)
        .await?;
    if kc.as_ref().is_some_and(paused) {
        return Ok(Outcome::Paused);
    }
    let secrets = Api::<Secret>::namespaced(client.clone(), namespace);
    if deleted(resource) {
        // With no server or no feature there is no one to ask, and the client stays.
        if let Some(kc) = kc.filter(feature_enabled) {
            let server = connect(&kc, &secrets).await?;
            // A claim can outlast its client: the first write got no answer, or the client was
            // deleted by hand. A client of the other protocol is not this resource's.
            let found = server.find(&realm, &id).await?;
            if found.is_some_and(|found| found["protocol"] == K::PROTOCOL) {
                server.delete(&realm, &id).await?;
            }
        }
        release(api, resource).await?;
        return Ok(Outcome::Released);
    }

    let kc = kc.ok_or_else(|| Error::Missing("Keycloak", keycloak.clone()))?;
    if !feature_enabled(&kc) {
        let message = format!("the Keycloak {keycloak} does not enable the feature {FEATURE}");
        return Err(Error::Client(message));
    }
    let desired = resource.desired(&secrets).await?;
    let server = connect(&kc, &secrets).await?;
    let found = server.find(&realm, &id).await?;
    let uuid = found.as_ref().and_then(|found| found["uuid"].as_str());

    let version = desired.secret.as_ref().map(|s| s.version.as_str());
    let step = step_for(resource, uuid.is_some(), version);
    let (claim_first, release_if_refused) = match step {
        Step::Refuse => {
            let message = format!(
                "the realm already has a client {id} that this resource did not make; set the \
                 annotation {TAKE_OVER} to \"true\" to take it over"
            );
            return Err(Error::Client(message));
        }
        // `uuid` is there: only a client that exists is kept.
        Step::Keep => return Ok(Outcome::Synced(uuid.unwrap_or_default().into())),
        Step::Write {
            claim_first,
            release_if_refused,
        } => (claim_first, release_if_refused),
    };
    if claim_first {
        claim(api, resource, None).await?;
    }
    let secret = desired.secret.as_ref().map(|s| s.value.as_str());
    let body = match &found {
        Some(found) => K::over(desired.body, found),
        None => desired.body,
    };
    match server.put(&realm, &id, &body, secret).await {
        Ok(uuid) => {
            claim(api, resource, Some(version)).await?;
            Ok(Outcome::Synced(uuid))
        }
        Err(error) => {
            // After any other failure the write may have made the client.
            if release_if_refused && error.refused() {
                release(api, resource).await?;
            }
            Err(error.into())
        }
    }
}

/// Adds the finalizer and, once the client is written, records the version of its secret.
async fn claim<K: ClientResource>(
    api: &Api<K>,
    resource: &mut K,
    version: Option<Option<&str>>,
) -> Result<(), kube::Error> {
    let recorded = resource.annotations().get(SECRET_VERSION);
    let recorded = recorded.map(String::as_str);
    if owned(resource) && version.is_none_or(|version| version == recorded) {
        return Ok(());
    }
    let mut finalizers = resource.finalizers().to_vec();
    if !owned(resource) {
        finalizers.push(K::FINALIZER.into());
    }
    let mut metadata = json!({ "finalizers": finalizers });
    if let Some(version) = version {
        // `null` removes the annotation.
        metadata["annotations"] = json!({ SECRET_VERSION: version });
    }
    patch_metadata(api, resource, metadata).await
}

/// Lets the API server delete the resource.
async fn release<K: ClientResource>(api: &Api<K>, resource: &mut K) -> Result<(), kube::Error> {
    let mut finalizers = resource.finalizers().to_vec();
    finalizers.retain(|f| f != K::FINALIZER);
    patch_metadata(api, resource, json!({ "finalizers": finalizers })).await
}

/// Fails if the resource changed since it was read, as a merge patch replaces the whole list of
/// finalizers.
async fn patch_metadata<K: ClientResource>(
    api: &Api<K>,
    resource: &mut K,
    mut metadata: Value,
) -> Result<(), kube::Error> {
    metadata["resourceVersion"] = json!(resource.resource_version());
    let patch = Patch::Merge(json!({ "metadata": metadata }));
    *resource = api
        .patch(&resource.name_any(), &PatchParams::default(), &patch)
        .await?;
    Ok(())
}

fn feature_enabled(kc: &Keycloak) -> bool {
    kc.spec.features.as_ref().is_some_and(|features| {
        // Keycloak refuses to start with a versioned name here.
        !features.disabled.iter().any(|f| f == "client-admin-api")
            && features
                .enabled
                .iter()
                .any(|f| f == FEATURE || f == "client-admin-api" || f == "preview")
    })
}

/// Signs in through the `Keycloak`'s own Service, once the server is ready and no update rolls out:
/// an old pod can lack the feature, and its 404 would read as a deleted client.
async fn connect(kc: &Keycloak, secrets: &Api<Secret>) -> Result<AdminApi, Error> {
    let name = kc.name_any();
    let rolling = kc.status.as_ref().is_some_and(|status| {
        found(&status.conditions, "RollingUpdate")
            .is_some_and(|c| c.status == ConditionStatus::True)
    });
    if !realm_import::ready(kc) || rolling {
        return Err(Error::Client(format!(
            "waiting for Keycloak {name} to be Ready"
        )));
    }
    let (mut path, mut private) = (String::new(), Vec::new());
    let option = build_env(&kc.spec, [], [])?
        .into_iter()
        .find(|env| env.name == "KC_HTTP_RELATIVE_PATH");
    if let Some(EnvVar {
        value, value_from, ..
    }) = option
    {
        match value_from.and_then(|from| from.secret_key_ref) {
            Some(key) => {
                path = secret_text(secrets, &key.name, &key.key).await?;
                private.push(path.trim_matches('/').to_owned());
            }
            // A ConfigMap or a field of the pod, which is not read here.
            None if value.is_none() => {
                let message = "http-relative-path needs a value or a Secret".into();
                return Err(Error::Client(message));
            }
            None => path = value.unwrap_or_default(),
        }
    }
    let (url, tls_secret) = server_address(kc, &path);
    let certificate = match tls_secret {
        Some(secret) => {
            let pem = secret_text(secrets, secret, "tls.crt").await?;
            let certificate = CertificateDer::from_pem_slice(pem.as_bytes()).map_err(|_| {
                Error::Client(format!(
                    "the Secret {secret} holds no certificate in tls.crt"
                ))
            })?;
            Some(certificate)
        }
        None => None,
    };

    let account = format!("{name}-admin");
    let client_id = secret_text(secrets, &account, "client-id").await?;
    let client_secret = secret_text(secrets, &account, "client-secret").await?;
    let server = AdminApi::sign_in(url, certificate, &client_id, &client_secret, private).await?;
    Ok(server)
}

/// A key that the Secret must have.
async fn secret_text(secrets: &Api<Secret>, name: &str, key: &str) -> Result<String, Error> {
    let secret = secrets.get_opt(name).await?;
    let secret = secret.ok_or_else(|| Error::Missing("Secret", name.into()))?;
    text(secret, key)?.ok_or_else(|| Error::Client(format!("the Secret {name} has no key {key}")))
}

fn text(mut secret: Secret, key: &str) -> Result<Option<String>, Error> {
    let name = secret.name_any();
    let Some(data) = secret.data.as_mut().and_then(|data| data.remove(key)) else {
        return Ok(None);
    };
    // Other bytes would be replaced, and another value used.
    let text = String::from_utf8(data.0)
        .map_err(|_| Error::Client(format!("the Secret {name} key {key} is not UTF-8 text")))?;
    Ok(Some(text))
}

/// The value of a Secret that a client resource names. The Secret must carry the kind's label, so
/// that a resource cannot send another Secret of the namespace to Keycloak.
pub(super) async fn client_secret(
    secrets: &Api<Secret>,
    kind: &str,
    selector: &SecretKeySelector,
) -> Result<Option<ClientSecret>, Error> {
    let name = &selector.name;
    let secret = secrets.get_opt(name).await?;
    let labeled = secret.filter(|s| s.labels().get(KIND_LABEL).is_some_and(|v| v == kind));
    let missing = match labeled {
        Some(secret) => {
            let version = secret.resource_version().unwrap_or_default();
            match text(secret, &selector.key)? {
                Some(value) => return Ok(Some(ClientSecret { value, version })),
                None => format!("the Secret {name} has no key {}", selector.key),
            }
        }
        None => format!("there is no Secret {name} with the label {KIND_LABEL}: {kind}"),
    };
    if selector.optional == Some(true) {
        Ok(None)
    } else {
        Err(Error::Client(missing))
    }
}

#[cfg(test)]
mod tests {
    use hegel::TestCase;
    use hegel::generators as gs;

    use super::*;
    use crate::crd::client::KeycloakOIDCClient;

    // Intent: the plan's answers: a client the resource does not own is refused unless the
    // take-over annotation asks for it; a change made by hand stays until the resource or its secret
    // changes; a missing client is made again; the claim goes back only when nothing of the resource
    // is in Keycloak.
    #[hegel::test(test_cases = 200)]
    fn ownership_and_drift_follow_the_answers(tc: TestCase) {
        let [exists, owned, take_over, written, current] =
            [(); 5].map(|()| tc.draw(gs::booleans()));

        let step = next_step(exists, owned, take_over, written, current);

        match step {
            Step::Refuse => assert!(exists && !owned && !take_over),
            Step::Keep => assert!(exists && owned && current),
            Step::Write {
                claim_first,
                release_if_refused,
            } => {
                assert!(!exists || owned || take_over, "someone else's is written");
                assert!(!(exists && owned && current), "a hand edit is overwritten");
                assert!(!(claim_first && exists), "claimed before written");
                assert!(!(release_if_refused && exists), "a client loses its claim");
            }
        }
    }

    // Intent: the plan, the finalizer goes on before the first PUT of a new client, and back when
    // nothing of the resource is in Keycloak.
    #[test]
    fn the_claim_is_taken_and_given_back_by_case() {
        // exists, owned, take_over, written, current; then claim_first, release_if_refused.
        let cases = [
            (
                "new client",
                [false, false, false, false, false],
                [true, true],
            ),
            (
                "new client, take-over asked",
                [false, false, true, false, false],
                [true, true],
            ),
            (
                "finalizer removed, client gone",
                [false, false, false, true, false],
                [true, true],
            ),
            (
                "crash after the claim",
                [false, true, false, false, false],
                [false, true],
            ),
            (
                "client deleted by hand",
                [false, true, false, true, false],
                [false, false],
            ),
            (
                "client deleted by hand, unchanged",
                [false, true, false, true, true],
                [false, false],
            ),
            (
                "take-over",
                [true, false, true, false, false],
                [false, false],
            ),
            (
                "own client, changed resource",
                [true, true, false, true, false],
                [false, false],
            ),
        ];
        for (name, [exists, owned, take_over, written, current], flags) in cases {
            let [claim_first, release_if_refused] = flags;
            let expected = Step::Write {
                claim_first,
                release_if_refused,
            };
            let step = next_step(exists, owned, take_over, written, current);
            assert_eq!(step, expected, "{name}");
        }
    }

    // Intent: the plan, PUT on a new generation or a changed secret, and only then; take-over by
    // the annotation `true`.
    #[hegel::test(test_cases = 500)]
    fn a_resource_is_written_again_when_it_or_its_secret_changed(tc: TestCase) {
        let generation = || tc.draw(gs::integers::<i64>().min_value(1).max_value(3));
        let version = || tc.draw(gs::optional(gs::sampled_from(vec!["812", "977"])));
        let (now, observed) = (generation(), tc.draw(gs::booleans()).then(generation));
        let (recorded, actual) = (version(), version());
        let take_over = tc.draw(gs::optional(gs::sampled_from(vec![
            "true", "True", "false", "",
        ])));
        let (exists, owned) = (tc.draw(gs::booleans()), tc.draw(gs::booleans()));

        let spec = "{keycloakCRName: example, realm: demo, client: {}}";
        let mut resource =
            KeycloakOIDCClient::new("demo-app", serde_saphyr::from_str(spec).unwrap());
        resource.metadata.generation = Some(now);
        resource.metadata.finalizers =
            owned.then(|| vec!["keycloakoidcclients.k8s.keycloak.org/finalizer".into()]);
        resource.metadata.annotations = Some(
            [(SECRET_VERSION, recorded), (TAKE_OVER, take_over)]
                .into_iter()
                .filter_map(|(key, value)| Some((key.to_owned(), value?.to_owned())))
                .collect(),
        );
        resource.status = observed.map(|observed_generation| ClientStatus {
            observed_generation: Some(observed_generation),
            ..Default::default()
        });

        let step = step_for(&resource, exists, actual);

        let takes_over = matches!(take_over, Some("true" | "True"));
        let unchanged = observed == Some(now) && recorded == actual;
        assert_eq!(step == Step::Refuse, exists && !owned && !takes_over);
        assert_eq!(step == Step::Keep, exists && owned && unchanged);
    }

    // Intent: the plan, status `uuid`, `observedGeneration` only of a success, and `HasErrors`.
    #[test]
    fn a_failed_pass_keeps_what_the_last_success_saw() {
        let at = |second| Time(Timestamp::from_second(second).unwrap());
        let first = status(None, Some(1), Some("6f1c".into()), None, at(100));
        assert_eq!(first.uuid.as_deref(), Some("6f1c"));
        assert_eq!(first.observed_generation, Some(1));
        assert_eq!(first.conditions[0].status, ConditionStatus::False);

        let error = Error::Client("the Secret demo-app-client has no key client-secret".into());
        let failed = status(Some(&first), Some(2), None, Some(&error), at(200));
        assert_eq!(failed.uuid.as_deref(), Some("6f1c"));
        assert_eq!(failed.observed_generation, Some(1));
        assert_eq!(failed.conditions[0].r#type, "HasErrors");
        assert_eq!(failed.conditions[0].status, ConditionStatus::True);
        assert_eq!(
            failed.conditions[0].message,
            "the Secret demo-app-client has no key client-secret"
        );
        // An equal status is not written again.
        assert_eq!(
            status(Some(&failed), Some(2), None, Some(&error), at(300)),
            failed
        );
    }

    // Intent: the plan, feature `client-admin-api:v2` or `preview` is required; the task's ask, the
    // name without a version, which turns the API on in Keycloak too.
    #[test]
    fn the_feature_is_asked_for_by_name_or_by_preview() {
        let cases = [
            ("{}", false),
            ("{features: {enabled: [token-exchange]}}", false),
            ("{features: {enabled: ['client-admin-api:v2']}}", true),
            ("{features: {enabled: [preview]}}", true),
            ("{features: {enabled: [client-admin-api]}}", true),
            (
                "{features: {enabled: [client-admin-api], disabled: [client-admin-api]}}",
                false,
            ),
            (
                "{features: {enabled: [preview], disabled: [client-admin-api]}}",
                false,
            ),
        ];
        for (spec, expected) in cases {
            let kc = Keycloak::new("example", serde_saphyr::from_str(spec).unwrap());
            assert_eq!(feature_enabled(&kc), expected, "{spec}");
        }
    }
}
