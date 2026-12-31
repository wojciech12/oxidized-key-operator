# oxidized-key-operator

A small Keycloak operator in Rust, built to learn the language, for personal test clusters. The steps are in [the implementation plan](keycloak_rust_operator_implementation_plan.md).

## Install

Each version is a [tag](https://github.com/wojciech12/oxidized-key-operator/tags) of this repository, with an image for amd64 and arm64 machines that the manifests of the tag name.

```sh
git clone --branch <version> --depth 1 https://github.com/wojciech12/oxidized-key-operator.git
cd oxidized-key-operator
kubectl apply -n <namespace> -f deploy/
```

The operator watches the one namespace it runs in. Its Role in [`deploy/rbac.yaml`](deploy/rbac.yaml) names the objects it may read and change: edit those names to match your `Keycloak` before you apply it.

To update, apply `deploy/` of the new tag in the same way. An update from 0.1.0 restarts the Keycloak pods once. That version put a plain SHA-256 of the Secrets on the pods. If all of those Secrets could be guessed, as with a weak `example-initial-admin` made by hand and no TLS Secret, anyone who may read pods could test the guesses on it. Old copies stay in the StatefulSet's ControllerRevisions and in realm import Jobs, so change such passwords.

At each Keycloak release, run the `Upstream check` workflow with the new tag. It reports what upstream changed in its operator as an `upstream-drift` issue.

## Publish a version

1. Set the version in `Cargo.toml` and in [`deploy/operator.yaml`](deploy/operator.yaml), and run `cargo check`, which writes it to `Cargo.lock`. Merge that to `main`.
2. Push a tag with the same version: `git fetch && git tag 0.2.0 origin/main && git push origin 0.2.0`. The `Publish` workflow runs CI, then builds the image and pushes it to `ghcr.io/wojciech12/oxidized-key-operator`.

## Test cluster

To run it on a kind cluster, see [the test cluster](hack/kind/README.md).

## Licence

[Apache 2.0](LICENSE).
