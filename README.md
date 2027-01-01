# oxidized-key-operator

A small Keycloak operator in Rust, built to learn the language, for personal test clusters. The steps are in [the implementation plan](keycloak_rust_operator_implementation_plan.md).

## Install

Each version is a [tag](https://github.com/wojciech12/oxidized-key-operator/tags) of this repository, with an image for amd64 and arm64 machines that the manifests of the tag name.

```sh
git clone --branch <version> --depth 1 https://github.com/wojciech12/oxidized-key-operator.git
cd oxidized-key-operator
kubectl apply -n <namespace> -f deploy/
```

The operator watches the one namespace it runs in. Its Role in [`deploy/rbac.yaml`](deploy/rbac.yaml) names the objects it may read and change: edit those names to match your `Keycloak`, and [your clients](#declare-a-client), before you apply it.

To update, apply `deploy/` of the new tag in the same way. An update from 0.1.0 restarts the Keycloak pods once. That version put a plain SHA-256 of the Secrets on the pods. If all of those Secrets could be guessed, as with a weak `example-initial-admin` made by hand and no TLS Secret, anyone who may read pods could test the guesses on it. Old copies stay in the StatefulSet's ControllerRevisions and in realm import Jobs, so change such passwords.

At each Keycloak release, run the `Upstream check` workflow with the new tag. It reports what upstream changed in its operator as an `upstream-drift` issue.

## Declare a client

A `KeycloakOIDCClient` keeps one OpenID Connect client, and a `KeycloakSAMLClient` one SAML client, in a realm of a `Keycloak` in the same namespace. Its name is the client's ID, and its fields are those of the official operator. See the [OIDC example](examples/keycloakoidcclient.yaml) and the [SAML example](examples/keycloaksamlclient.yaml). A SAML service whose ID is no Kubernetes name, such as a URL, cannot be declared; keep it in a realm import or make it in Keycloak.

The operator writes through Keycloak's Client Admin API v2, which is **a preview** in Keycloak 26.8.4 and may change in a later release. It needs:

- `client-admin-api:v2`, `client-admin-api` or `preview` in the `features.enabled` of the `Keycloak`, and the `Keycloak` `Ready`.
- A Secret `<keycloak name>-admin` with the `client-id` and `client-secret` of a service account in the realm `master`, which you make. Give the account the client scope `kc-admin-api` and only the role `manage-clients` of the realm the clients are in (on the client `<realm>-realm` of the realm `master`). Whoever may create a client resource of either kind acts with this account. Such a narrow account cannot change service account roles, so it can write a client with the login flow `SERVICE_ACCOUNT` only with `serviceAccountRoles: [default-roles-<realm>]`, the role a new service account starts with (`<realm>` in lower case). Any other set of roles needs a wider account.
- The Role in [`deploy/rbac.yaml`](deploy/rbac.yaml) to name that Secret and the client Secret of each `KeycloakOIDCClient` that has one, for `get`. A client Secret also needs the label `operator.keycloak.org/kind: KeycloakOIDCClient`.

Over HTTPS the operator accepts only the certificate in the Secret `http.tlsSecret`, and it presents none of its own, so a server with `https-client-auth: required` cannot be managed.

- `realm` is printable ASCII and not `master`. The names of Keycloak's built-in clients are refused.
- A `KeycloakOIDCClient` and a `KeycloakSAMLClient` of one name in one realm name the same client. Keycloak does not change a client's protocol, so the second of them is refused. Deleting a resource never deletes a client of the other protocol.
- A `KeycloakSAMLClient` field with a single value that is not set takes Keycloak's default when the client is made, and **keeps Keycloak's value when it is written again**: removing the field from the resource does not reset it. A list that is not set is emptied. A new SAML client requires signed requests unless `clientSignatureRequired` is `false`.
- A client that already exists is refused, unless the resource has the annotation `operator.keycloak.org/take-over: "true"`.
- Keycloak is written when the resource or its client Secret changes, or when the client is missing. **A change made by hand in Keycloak stays** until then. A Secret change is noticed within a minute, and the annotation `operator.keycloak.org/client-secret-version` records which version was written.
- Deleting a resource deletes its client, one it took over included. A deletion that Keycloak refuses keeps the resource, with the reason under `HasErrors`. If the `Keycloak` is gone or no longer has the feature, the resource goes and the client stays.
- **Delete the client resources before their namespace.** Otherwise the server, or the operator, can go first, and the deletion can hang or the clients stay in the database.

## Publish a version

1. Set the version in `Cargo.toml` and in [`deploy/operator.yaml`](deploy/operator.yaml), and run `cargo check`, which writes it to `Cargo.lock`. Merge that to `main`.
2. Push a tag with the same version: `git fetch && git tag 0.2.0 origin/main && git push origin 0.2.0`. The `Publish` workflow runs CI, then builds the image and pushes it to `ghcr.io/wojciech12/oxidized-key-operator`.

## Test cluster

To run it on a kind cluster, see [the test cluster](hack/kind/README.md).

## Licence

[Apache 2.0](LICENSE).
