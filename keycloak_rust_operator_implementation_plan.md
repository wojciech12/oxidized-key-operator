# Keycloak operator in Rust: corrected plan

## 1. Goal and scope

**Purpose:** learn Rust by building a small Keycloak operator for personal test clusters. This is not a drop-in replacement for the official `keycloak-operator`. Learning is the primary goal, and simple code comes first.

**In scope**
- A `Keycloak` resource (`k8s.keycloak.org/v2beta1`) with the thirteen fields in section 3.
- A `KeycloakRealmImport` resource, with placeholders that keep realm secrets in Kubernetes Secrets.
- Reconciling the admin Secret, Services, StatefulSet, Ingress, NetworkPolicy and the import Job. The operator runs in the cluster under its own ServiceAccount.
- Safe updates: an image change stops the old pods before the new ones start; a changed referenced Secret or ConfigMap rolls the pods, and a changed cache file stops them all first.
- A comparison with recorded output of the official operator.

**Out of scope (not planned as steps)**
- The other eighteen of the 31 spec fields of the upstream 26.8.4 `Keycloak` resource, including `proxy` and `version` `v2alpha1`.
- ServiceMonitor, the update Job, and taking over servers that the official operator runs.
- The `v2alpha1` OIDC and SAML client resources.
- OpenTelemetry, Prometheus metrics and Grafana dashboards.
- Leader election, Helm and OLM packaging, and more than one replica.
- A daily upstream check.
- A live Java process for comparison.

**Parity claim:** the builders match recorded output of the official operator for the recorded inputs, except six named fields and the order of the telemetry attributes (section 5, step 7). This plan does not claim 1:1 parity, and does not claim zero YAML diff. The admin password is random, and three annotations hash text made by Java's serializer, so a zero-diff comparison is not reachable. The Java builders would also need a Quarkus runtime and JDK 21 or newer, which the recorded-output comparison avoids.

## 2. Accepted cuts

All six cuts from the review are accepted. Each one's loss is stated here.

1. **One crate instead of four.** Loss: the compiler no longer keeps I/O out of the builders. Rule 7 replaces that guarantee with a review rule.
2. **Plain structured logs instead of OpenTelemetry, eight metrics, Grafana and `kc-telemetry`.** Loss: trace waterfalls, alerts, a probe for a hung process, and the `axum` and `tower` lessons.
3. **Upstream check at each Keycloak release, not daily.** Loss: early notice of upstream changes. The operator's code changed 8 times in the last 90 days.
4. **One replica and plain manifests, without leader election, Helm or OLM.** Loss: a standby operator. Keycloak keeps running while the operator restarts. The official operator also runs one replica.
5. **No `v2alpha1` client resources.** Loss: OIDC and SAML clients declared in Kubernetes. That API is alpha and needs a server feature switched on.
6. **Comparison with recorded output of the official operator, not a live Java process.** Loss: random combinations compared with Java. Property tests on our own code stay.

## 3. Supported Keycloak fields

The `Keycloak` resource supports these thirteen of the 31 upstream spec fields:

- `instances`
- `image`
- `startOptimized`
- `db` (`vendor`, `host`, `port`, `database`, `usernameSecret`, `passwordSecret`)
- `http` (`tlsSecret`)
- `hostname`
- `ingress`
- `features`
- `cache`
- `truststores`
- `additionalOptions`
- `env`
- `unsupported` (`podTemplate`)

The operator installs its own CRD, so a field the CRD does not declare is not stored. Under strict field validation, which kubectl uses by default, the API server refuses such a field. Without it, the server drops the field and returns a warning. An official example that uses another field, such as `proxy`, or the `v2alpha1` version does not apply unchanged. Examples in this repository are written with these fields only. The plan does not promise unmodified upstream manifests.

The CRD has no scale subresource, so `kubectl scale` does not apply to a `Keycloak`. People change the number of instances by editing `instances`.

## 4. Rules

1. **One new Rust concept per step.** Start with plain structs and pure functions. Add `async` only in step 4.
2. **Small diffs, split by the cap.** Up to 400 changed lines per step. A larger step is split at a green build, by size and not by topic.
3. **Simplicity.** Add nothing this plan does not name. Never drop a protection listed here.
4. **Pin the release.** Keycloak is pinned to release 26.8.4, not `main`, whose default image is a nightly build. The pin moves to the next release on purpose.
5. **Secrets stay out of logs.** Logs are plain structured `tracing` output. Every span uses `#[tracing::instrument(skip_all, fields(...))]`, naming only the namespace, the name and the generation. Never log Secret data, passwords or realm values. Arguments are never recorded by default.
6. **Property tests.** Write them with the Hegel skill (`hegeldev/hegel-skill`, installed at `.agents/skills/hegel`). Before a pull request opens, review them with `hegel-review` from a fresh context. Pin `hegeltest` to 0.54.10; Hegel is in beta.
7. **Pure builders.** The builders module imports no async runtime and no Kubernetes client. The compiler no longer enforces this (cut 1); the code review does.

## 5. Steps

### Step 0 — One crate, CI, Keycloak pinned to 26.8.4

**What changes**
- Create one Cargo crate. Configure `rustfmt` and `clippy`.
- `ci.yaml` runs `cargo fmt --check`, `cargo clippy` and `cargo nextest`.
- `hack/upstream-watch/` pins the upstream release `26.8.4` and the file map from `operator/` to our modules.
- Pin `hegeltest` to 0.54.10. It is in beta, so the pin stays exact.

**Rust concepts you will learn:** Cargo crates (`lib.rs` and `main.rs`), `cargo check`, `cargo clippy`.

**Verify and understand:** CI passes on an empty crate.

### Step 1 — The `Keycloak` resource with the named fields

**What changes**
- `Keycloak` custom resource with the thirteen fields of section 3, derived with `#[derive(CustomResource, Serialize, Deserialize, Clone, Debug, JsonSchema)]`.
- A `crdgen` binary prints the CRD YAML. The operator installs this CRD, and nothing else declares the fields.
- Unit tests deserialize an example that uses only these fields and serialize it back.

**Rust concepts you will learn:** structs, `Option<T>` in place of `null`, derive macros, `serde` attributes (`rename_all = "camelCase"`), enums with payloads, `Vec<T>`, `BTreeMap<String, String>` (map order must be deterministic), and `schemars` attributes for the `unsupported.podTemplate` passthrough.

**Verify and understand:** compare the `crdgen` output for these fields line by line with the upstream CRD.

### Step 2 — Option mapping, with property tests

**What changes**
- A pure function `fn build_env(spec: &KeycloakSpec, ..) -> Result<Vec<EnvVar>, ConfigError>`, which also takes the variables a pod adds. It ports upstream's `KeycloakDistConfigurator` for the fields of section 3.
- Precedence, highest first, first value wins: `unsupported.podTemplate` > first-class fields > `additionalOptions` > `env`. Upstream applies the same order in its deployment code, and `env` is the lowest level.
- Each additional option also gets a `KCKEY_` companion variable, as upstream does.
- Table tests: `db.vendor: postgres` produces `KC_DB=postgres`.
- Hegel property tests (`#[hegel::test]`, `#[hegel::composite]`): the precedence holds for any collision. Written and reviewed under rule 6, in this step, not later.

**Rust concepts you will learn:** borrowing (`&KeycloakSpec`), `match` and `if let`, iterators, `Result<T, E>` with `thiserror`.

**Verify and understand:** run the table tests and the property tests. Break the precedence on purpose and watch the property test fail.

### Step 3 — Pure builders, with NetworkPolicy

**What changes**
- Pure functions that return `k8s-openapi` types:
  1. `build_admin_secret(&Keycloak) -> Secret`
  2. `build_services(&Keycloak) -> (Service, Service)`: the HTTP Service and the headless JGroups discovery Service
  3. `build_statefulset(&Keycloak, secret_hashes: &BTreeMap<String, String>) -> Result<StatefulSet, ConfigError>`: an error for a `podTemplate` that does not fit
  4. `build_ingress(&Keycloak) -> Option<Ingress>`
  5. `build_network_policy(&Keycloak) -> NetworkPolicy`
  6. `build_hash_key(&Keycloak) -> Secret`: a random value, ours alone
- The NetworkPolicy is on by default, as in upstream. It restricts the JGroups ports (7800 and 57800) to Keycloak pods, so other pods cannot join the cluster. No switch turns it off in this plan, because `networkPolicy` is not among the thirteen fields. Step 7 compares it with the recorded output.
- Secret hashes use SHA-256 over the Secret data. The pod template publishes one hash of them all, the random value of `build_hash_key` included. Without that value, anyone who may read pods but no Secrets could test guesses of a weak password on it (upstream's CVE-2026-136451).
- Snapshot tests over typed expected output, including the NetworkPolicy.
- Property tests written in this step under rule 6: serialization is deterministic, and a secret hash changes when and only when its Secret data changes.

**Rust concepts you will learn:** struct update syntax (`..Default::default()`), moving `String`s into Kubernetes structs, computing SHA-256 hashes.

**Verify and understand:** the snapshot tests fail when a port or a label changes.

### Step 4 — First live loop

**What changes**
- Add `tokio` and a `kube::runtime::Controller` in `src/controller.rs`. The reconcile creates the children from step 3 on a `kind` cluster.
- The operator runs in the cluster from this step, under its own ServiceAccount with a Role in one namespace. The Role allows `get` on named Secrets and ConfigMaps (not `list` or `watch`), create, patch and delete only on the children the operator owns, and status on `Keycloak`. It also allows `list` on pods, for step 5.
- Every child resource carries an owner reference to its `Keycloak`, so deleting the `Keycloak` removes its children.
- The admin Secret is created when it is absent and never updated. Keycloak reads the bootstrap admin password only when the cluster is first created, so a changed Secret would stop matching the real password. Upstream's is create-only too. The hash key Secret is created once in the same way, because another key would roll the pods.
- Referenced Secrets and ConfigMaps (the database, TLS and truststore inputs) are read by name with `get`. The reconcile requeues after 10 seconds until the `Keycloak` is ready with no error and no rolling update, and then every 60 seconds, as upstream's retry and poll intervals do. A `Keycloak` being deleted is skipped. The operator watches no Secrets. Cost: a rotated Secret is noticed up to 60 seconds late.
- Status has four conditions, `Ready`, `HasErrors`, `RollingUpdate` and `RecreateUpdateUsed`, plus `observedGeneration`. A failed pass gives `Ready=False`. The status is written only when it differs from the stored one. `lastTransitionTime` stays until the condition changes, because a new time on each pass would trigger the next pass.
- The annotation `operator.keycloak.org/pause` pauses reconciliation of that `Keycloak`.
- The test cluster gets a Postgres pod and a self-signed TLS Secret, so the loop covers `db` and `http.tlsSecret`.

**Rust concepts you will learn:** `async` and `.await`, `Arc<Context>` for the shared client, closures, the `?` operator in async functions, status subresource patches.

**Verify and understand (milestone):** Keycloak pods start and pass `/health/ready`. The `Keycloak` reports `Ready=True`. Setting the pause annotation stops changes to its children. Editing the admin Secret does not change the stored password.

### Step 5 — Safe updates

**What changes**
- Before this step, an image change is not handled at all. This step adds it as its own change, because a plain rolling update would run two Keycloak versions on one database and cache. Upstream's guide says incompatible versions need all old nodes stopped first.
- The builder takes the live StatefulSet: `build_statefulset(kc, hashes, current: Option<&StatefulSet>, pods: &[Pod])`. When the live image differs from the spec's image, the operator scales the StatefulSet to zero and waits for the old pods to stop. Only then is the new template applied. A `cache` change takes the same path, an edit of the cache file's content included: a pod annotation hashes the `KC_CACHE_CONFIG_FILE` variable the server gets, wherever it was set, with the cache ConfigMap's name and content.
- A deleted StatefulSet can leave pods behind: they are still stopping, or were kept with `--cascade=orphan`. So while no StatefulSet exists, or it is at zero replicas, the operator lists the `Keycloak`'s pods and keeps zero replicas until none with another image or cache setup is left. Pods like the new ones are kept, so a deleted StatefulSet with no such change stops nothing.
- The StatefulSet uses `podManagementPolicy: Parallel`. In order, a pod that is not ready blocks every later change, the one that repairs it too. The field cannot change, so an older StatefulSet is deleted once, with `--cascade=foreground` so that its pods are gone first.
- The `Keycloak` has no update strategy field. The operator always recreates the pods on an image change, and a manifest cannot choose another way.
- A referenced Secret or ConfigMap whose content changes updates a hash in the pod template's annotation. A changed hash rolls the pods, except the cache file's, which stops them all first.

**Rust concepts you will learn:** `match` over state, passing live state into pure functions.

**Verify and understand:** change the image in `kind`. The old and new pods never run together, which you can see from the pod counts over time. Rotate a Secret and watch the StatefulSet roll.

### Step 6 — Realm import

**What changes**
- `KeycloakRealmImport` (`v2beta1`) with `keycloakCRName`, `realm` and `placeholders`. The `realm` object is marked `x-kubernetes-preserve-unknown-fields: true`.
- Placeholders map a name to a key in a Secret. The import Job gets each as a variable of that name and Keycloak fills `${NAME}` in the realm, as upstream does, so realm secrets stay in the Secrets that hold them. The operator never reads them. It writes the realm, unfilled, into a generated Secret.
- A write-and-read-back test: the realm stored by the API server keeps all its content and is not `{}`.
- The reconcile waits until the target `Keycloak` is `Ready`.
- The import Job (`batch/v1`, running `kc.sh import`) is created once. The operator never patches it, because its template is immutable. Editing a realm resource does not import it again, as upstream documents. Cost: the realm schema is not checked against upstream's 153 named realm properties, so a typo in a realm key is accepted.
- Status conditions `Started`, `Done` and `HasErrors`.

**Rust concepts you will learn:** `serde_json::Value` for arbitrary JSON, `enum`s as state machines, `tokio::join!` for two controllers.

**Verify and understand:** import a realm in `kind` and sign in to it in the browser. A second reconcile patches nothing in the Job.

### Step 7 — Comparison with recorded output

**What changes**
- Record the official operator's output once: what it creates for this repository's example resources, without the `resources` in their `podTemplate`, and for a few variants that use only the thirteen fields. That is up to six objects for a `Keycloak`, and a Job for each realm import. Store the YAML in `tests/recorded/`, with the upstream tag in the file header.
- Render the same inputs with our builders and compare the Services, StatefulSet, Ingress, NetworkPolicy, admin Secret and import Job, with a structural diff (`similar` crate). The NetworkPolicy must be in this list, or the test would pass without it.
- Six fields are ignored, and only these six: the random admin password, the `update-hash` and `watched-secret-hash` annotations, the value of the `watched-configmap-hash` annotation, the StatefulSet's `podManagementPolicy` and our `cache-hash` annotation. The three `operator.keycloak.org` hashes are of text made by Java. The telemetry and tracing resource attributes are compared in any order, because upstream writes them in the order of a Java `HashMap`. No recorded input sets `resources` or `imagePullSecrets` in `podTemplate`, which we keep and upstream replaces, or `affinity`, `tolerations` or `priorityClassName`, which our import Job keeps and upstream's clears.

**Rust concepts you will learn:** file reading, structural diffs.

**Verify and understand:** the comparison passes. Change one field on purpose and the test fails with a diff.

### Step 8 — Container image and plain manifests

**What changes**
- A multi-stage Dockerfile with `cargo-chef` and a static `musl` build.
- Plain manifests in `deploy/`: the CRDs from `crdgen`, a ServiceAccount, RBAC, and a Deployment with one replica. The Deployment uses the Recreate strategy. No Helm, no OLM, no leader election.
- `publish.yaml` publishes the image to `ghcr.io`, for amd64 and arm64, when a version tag such as `0.1.0` is pushed. Nothing else publishes it.
- The image size and memory use are measured and recorded in the step notes. They are goals, not targets, until measured.
- `upstream-check.yaml` is added here, after the first working version. It runs by hand (`workflow_dispatch`) at each Keycloak release. It makes a blobless clone (`git clone --filter=blob:none`), because a shallow clone cannot diff an older commit. It diffs `operator/` between the pinned tag and the new release tag, and opens or updates one `upstream-drift` issue. It has no schedule, so GitHub's 60-day cutoff for scheduled workflows does not apply.

**Rust concepts you will learn:** multi-stage builds, `musl` targets.

**Measured** on arm64, goals only: the image is 16.3 MB (5.4 MB gzipped), and the operator's resident memory is about 8 MB with one `Keycloak` and one finished realm import on `kind`.

**Verify and understand:** the image runs in `kind` with the manifests. The example from step 6 reconciles. Run `upstream-check` once by hand and read the diff it reports.

## 6. Hegel property-test workflow (steps 2 and 3)

1. **Constructive generators (`#[hegel::composite]`).** Draw the architecture switches first (`tls_enabled`, `db_vendor`), then the matching fields. Generated specs are realistic and shrink cleanly.
2. **Failure notes (`tc.note`).** Attach the diff, so a failure shows the shrunk spec and the exact field difference.
3. **Review (`hegel-review`).** Review the properties from a fresh context before the pull request opens. The review checks that they test behavior, not our own implementation.

## 7. Quick-glance map

| Step | Focus | New Rust concept | Checkpoint |
|---|---|---|---|
| 0 | Crate, CI, pin 26.8.4 | Cargo crates, `clippy` | CI green |
| 1 | `Keycloak` resource | `struct`, `Option`, `derive`, `serde` | `crdgen` output matches upstream for the thirteen fields |
| 2 | Option mapping | borrowing, `match`, `Result` | Table and property tests pass |
| 3 | Pure builders with NetworkPolicy | ownership, `Default`, SHA-256 | Snapshot tests pass |
| 4 | First live loop | `async`, `tokio`, `Arc`, `?` | Keycloak pods `Ready` in `kind` |
| 5 | Safe updates | `match` over state | Image change never overlaps old and new pods |
| 6 | Realm import | `serde_json::Value`, enums | Realm imported and signed in to |
| 7 | Comparison with recorded output | file IO, `similar` | Matches, except six named fields and the attribute order |
| 8 | Image and manifests | `musl`, multi-stage builds | Example reconciles from the manifests |
