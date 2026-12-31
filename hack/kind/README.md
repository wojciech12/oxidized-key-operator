# The test cluster

Run these from the repository root. They use a kind cluster and kubeconfig of their own, on Podman.

```sh
export KIND_EXPERIMENTAL_PROVIDER=podman KUBECONFIG="$PWD/target/kubeconfig"
kind create cluster --name oxidized-key

podman build -f hack/kind/Containerfile -t localhost/oxidized-key-operator:dev .
podman save -o target/operator.tar localhost/oxidized-key-operator:dev
kind load image-archive --name oxidized-key target/operator.tar

cargo run --bin crdgen | kubectl apply -f -
kubectl create secret generic keycloak-db \
  --from-literal=username=keycloak --from-literal=password="$(openssl rand -hex 16)"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=keycloak.example.test \
  -keyout target/tls.key -out target/tls.crt
kubectl create secret tls keycloak-tls --key target/tls.key --cert target/tls.crt
kubectl apply -f hack/kind/postgres.yaml -f hack/kind/operator.yaml -f hack/kind/keycloak.yaml

kubectl wait keycloak/example --for=condition=Ready --timeout=15m
```

The operator creates its StatefulSet with `podManagementPolicy: Parallel`, which Kubernetes does not let anyone change. A StatefulSet made by an earlier build of the operator must be deleted once, with `kubectl delete statefulset example`; until then the `Keycloak` reports the refused update. Its pods stop with it, and the operator creates both again. Apply the CRD again too, for `startOptimized`.

Delete it with `kind delete cluster --name oxidized-key`.
