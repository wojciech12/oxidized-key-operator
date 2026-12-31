# oxidized-key-operator

A small Keycloak operator in Rust, built to learn the language, for personal test clusters. The steps are in [the implementation plan](keycloak_rust_operator_implementation_plan.md).

## Install

No image is published, so build it, then put it where your cluster finds it under the name in [`deploy/operator.yaml`](deploy/operator.yaml), or change that name to your registry's copy.

```sh
docker build -t localhost/oxidized-key-operator:dev .
kind load docker-image localhost/oxidized-key-operator:dev   # for a kind cluster
kubectl apply -n <namespace> -f deploy/
```

The operator watches the one namespace it runs in. Its Role in [`deploy/rbac.yaml`](deploy/rbac.yaml) names the objects it may read and change: edit those names to match your `Keycloak` before you apply it.

At each Keycloak release, run the `Upstream check` workflow with the new tag. It reports what upstream changed in its operator as an `upstream-drift` issue.

## Test cluster

To run it on a kind cluster, see [the test cluster](hack/kind/README.md).
