//! The live loop of `KeycloakRealmImport`: one Job per resource, which runs once.

use std::sync::Arc;

use futures::StreamExt;
use k8s_openapi::api::apps::v1::StatefulSet;
use k8s_openapi::api::batch::v1::Job;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use k8s_openapi::jiff::Timestamp;
use kube::api::{Api, Patch, PatchParams, PostParams};
use kube::runtime::controller::{Action, Controller};
use kube::runtime::watcher;
use kube::{Client, ResourceExt};

use super::{Context, Error, RETRY, apply, condition, found, owned};
use crate::builders::{build_import_job, build_realm_secret};
use crate::crd::{ConditionStatus, Keycloak, KeycloakRealmImport, KeycloakRealmImportStatus};

/// Where an import stands.
#[derive(Clone, Copy)]
enum Progress {
    /// The `Keycloak` is not `Ready`, so there is no Job yet.
    Waiting,
    Started,
    Done,
    JobFailed,
}

pub(super) async fn run(client: Client) {
    let imports =
        Api::<KeycloakRealmImport>::namespaced(client.clone(), client.default_namespace());
    Controller::new(imports, watcher::Config::default())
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
    namespace = import.namespace(), name = import.name_any(),
    generation = import.metadata.generation
))]
async fn reconcile(
    import: Arc<KeycloakRealmImport>,
    context: Arc<Context>,
) -> Result<Action, kube::Error> {
    // A finished import is never run again, whatever changes.
    if done(&import) || import.metadata.deletion_timestamp.is_some() {
        return Ok(Action::await_change());
    }
    let progress = advance(&import, &context.client).await;
    if let Err(error) = &progress {
        tracing::error!(%error, "cannot import");
    }
    let status = status(&import, progress.as_ref().copied(), Time(Timestamp::now()));
    if import.status.as_ref() != Some(&status) {
        let namespace = import.namespace().unwrap_or_default();
        let api = Api::<KeycloakRealmImport>::namespaced(context.client.clone(), &namespace);
        let patch = Patch::Merge(serde_json::json!({ "status": status }));
        api.patch_status(&import.name_any(), &PatchParams::default(), &patch)
            .await?;
    }
    // No Job is watched, so it is read again until the status says Done.
    Ok(Action::requeue(RETRY))
}

/// Creates the Job once the `Keycloak` is ready, and then only reads it: a Job's template cannot
/// change.
async fn advance(import: &KeycloakRealmImport, client: &Client) -> Result<Progress, Error> {
    let namespace = import.namespace().unwrap_or_default();
    let jobs = Api::<Job>::namespaced(client.clone(), &namespace);
    let uid = import.metadata.uid.as_ref();
    if let Some(job) = jobs.get_opt(&import.name_any()).await?
        && job.owner_references().iter().any(|o| Some(&o.uid) == uid)
    {
        return Ok(progress(&job));
    }

    // Built first, so that a realm that cannot be imported says so at once.
    let secret = build_realm_secret(import)?;
    let name = &import.spec.keycloak_cr_name;
    let keycloaks = Api::<Keycloak>::namespaced(client.clone(), &namespace);
    let missing = |kind| Error::Missing(kind, name.clone());
    let kc = keycloaks.get_opt(name).await?;
    if !ready(&kc.ok_or_else(|| missing("Keycloak"))?) {
        return Ok(Progress::Waiting);
    }
    let sets = Api::<StatefulSet>::namespaced(client.clone(), &namespace);
    let set = sets.get_opt(name).await?;
    let set = set.ok_or_else(|| missing("StatefulSet"))?;

    apply(client, import, secret).await?;
    let job = owned(import, build_import_job(import, &set)?);
    jobs.create(&PostParams::default(), &job).await?;
    Ok(Progress::Started)
}

/// Whether the `Keycloak` is `Ready` as it is now asked for, not as an older generation was.
pub(super) fn ready(kc: &Keycloak) -> bool {
    kc.status.as_ref().is_some_and(|status| {
        status.observed_generation == kc.metadata.generation
            && found(&status.conditions, "Ready")
                .is_some_and(|ready| ready.status == ConditionStatus::True)
    })
}

/// A Job retries its pod, so one that has failed a pod can still succeed.
fn progress(job: &Job) -> Progress {
    let status = job.status.clone().unwrap_or_default();
    if status.succeeded.unwrap_or(0) > 0 {
        Progress::Done
    } else if status.failed.unwrap_or(0) > 0 {
        Progress::JobFailed
    } else {
        Progress::Started
    }
}

fn done(import: &KeycloakRealmImport) -> bool {
    let conditions = import.status.iter().flat_map(|status| &status.conditions);
    conditions
        .into_iter()
        .any(|c| c.r#type == "Done" && c.status == ConditionStatus::True)
}

/// The three conditions of upstream's `KeycloakRealmImportStatusBuilder`.
fn status(
    import: &KeycloakRealmImport,
    progress: Result<Progress, &Error>,
    now: Time,
) -> KeycloakRealmImportStatus {
    let is = |yes| {
        if yes {
            ConditionStatus::True
        } else {
            ConditionStatus::False
        }
    };
    let (started, error) = match progress {
        Ok(Progress::Waiting) => ("Waiting for the Keycloak to be Ready", String::new()),
        Ok(Progress::JobFailed) => ("", "Import Job failed".into()),
        Ok(Progress::Started | Progress::Done) => ("", String::new()),
        Err(error) => ("", error.to_string()),
    };
    let conditions = [
        (
            "Done",
            is(matches!(progress, Ok(Progress::Done))),
            String::new(),
        ),
        (
            "Started",
            is(matches!(progress, Ok(Progress::Started))),
            started.into(),
        ),
        ("HasErrors", is(!error.is_empty()), error),
    ];
    let before = import.status.as_ref().map(|s| s.conditions.as_slice());
    KeycloakRealmImportStatus {
        conditions: conditions
            .into_iter()
            .map(|(kind, status, message)| {
                condition(before.unwrap_or_default(), kind, status, message, &now)
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read<T: serde::de::DeserializeOwned>(yaml: &str) -> T {
        serde_saphyr::from_str(yaml).unwrap()
    }

    fn import() -> KeycloakRealmImport {
        let spec = read("{keycloakCRName: example, realm: {realm: demo}}");
        KeycloakRealmImport::new("demo", spec)
    }

    // Intent: plan step 6, "The reconcile waits until the target `Keycloak` is `Ready`"; a
    // `Ready` of an older generation is not of the one asked for.
    #[test]
    fn only_a_keycloak_ready_as_asked_takes_an_import() {
        let cases = [
            (2, "True", true),
            (1, "True", false),
            (2, "False", false),
            (2, "Unknown", false),
        ];
        for (observed, status, expected) in cases {
            let kc: Keycloak = read(&format!(
                "{{apiVersion: k8s.keycloak.org/v2beta1, kind: Keycloak, \
                  metadata: {{name: example, generation: 2}}, spec: {{}}, \
                  status: {{observedGeneration: {observed}, \
                            conditions: [{{type: Ready, status: '{status}'}}]}}}}"
            ));
            assert_eq!(ready(&kc), expected, "{observed} {status}");
        }
    }

    // Intent: plan step 6, the conditions Started, Done and HasErrors; a status is written only
    // when it differs, and a Done import stays done.
    #[test]
    fn status_follows_the_job() {
        let at = |second| Time(Timestamp::from_second(second).unwrap());
        let summary = |status: &KeycloakRealmImportStatus| -> Vec<String> {
            let one =
                |c: &crate::crd::Condition| format!("{} {:?} {}", c.r#type, c.status, c.message);
            status.conditions.iter().map(one).collect()
        };
        let job = |status: &str| progress(&read(&format!("{{status: {status}}}")));
        let missing = Error::Missing("Keycloak", "example".into());
        let cases = [
            (
                Ok(Progress::Waiting),
                [
                    "False",
                    "False Waiting for the Keycloak to be Ready",
                    "False",
                ],
            ),
            (Ok(job("{}")), ["False", "True", "False"]),
            (Ok(job("{active: 1}")), ["False", "True", "False"]),
            (
                Ok(job("{failed: 1}")),
                ["False", "False", "True Import Job failed"],
            ),
            (
                Ok(job("{failed: 1, succeeded: 1}")),
                ["True", "False", "False"],
            ),
            (
                Err(&missing),
                ["False", "False", "True missing Keycloak example"],
            ),
        ];
        for (progress, expected) in cases {
            let mut import = import();
            let first = status(&import, progress, at(100));
            let types = ["Done", "Started", "HasErrors"];
            let expected: Vec<String> = types
                .iter()
                .zip(expected)
                .map(|(kind, rest)| match rest.split_once(' ') {
                    Some(_) => format!("{kind} {rest}"),
                    None => format!("{kind} {rest} "),
                })
                .collect();
            assert_eq!(summary(&first), expected);

            assert!(!done(&import));
            import.status = Some(first.clone());
            assert_eq!(done(&import), expected[0].starts_with("Done True"));
            assert_eq!(status(&import, progress, at(200)), first);
        }
    }
}
