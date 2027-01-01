# The test cluster

Run these from the repository root. They use a kind cluster and kubeconfig of their own, on Podman. Your build takes the image name in `deploy/operator.yaml`, so the cluster runs it instead of the published image.

```sh
export KIND_EXPERIMENTAL_PROVIDER=podman KUBECONFIG="$PWD/target/kubeconfig"
kind create cluster --name oxidized-key

image=$(sed -n 's/^ *image: //p' deploy/operator.yaml)
podman build -t "$image" .
podman save -o target/operator.tar "$image"
kind load image-archive --name oxidized-key target/operator.tar

kubectl apply -f deploy/
kubectl wait --for=condition=Established crd/keycloaks.k8s.keycloak.org --timeout=60s
kubectl create secret generic keycloak-db \
  --from-literal=username=keycloak --from-literal=password="$(openssl rand -hex 16)"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=keycloak.example.test \
  -keyout target/tls.key -out target/tls.crt
kubectl create secret tls keycloak-tls --key target/tls.key --cert target/tls.crt
kubectl apply -f hack/kind/postgres.yaml -f hack/kind/keycloak.yaml

kubectl wait keycloak/example --for=condition=Ready --timeout=15m

kubectl create secret generic demo-user --from-literal=password="$(openssl rand -hex 16)"
kubectl apply -f hack/kind/realm.yaml
kubectl wait keycloakrealmimport/demo-realm --for=condition=Done --timeout=10m
```

To sign in to the imported realm, point `keycloak.example.test` at `127.0.0.1` in `/etc/hosts`, forward the port and open <https://keycloak.example.test:8443/realms/demo/account>. The user is `ada`, and the password is in the `demo-user` Secret. The test certificate is self-signed, so the browser warns.

```sh
kubectl port-forward service/example-service 8443
```

The operator creates its StatefulSet with `podManagementPolicy: Parallel`, which Kubernetes does not let anyone change. A StatefulSet made by an earlier build of the operator must be deleted once, with `kubectl delete statefulset example --cascade=foreground`, which keeps the StatefulSet until its pods are gone, so that no new pod starts beside an old one; until then the `Keycloak` reports the refused update. Then the operator creates it and its pods again. Apply the CRDs in `deploy/` again too, for `startOptimized` and for `env` and `additionalOptions` entries with only a name.

Delete it with `kind delete cluster --name oxidized-key`.

CI runs the checks of `ci.sh` on a fresh kind cluster, with a stand-in image instead of Keycloak, and on another one those of `clients.sh`, which need a real Keycloak for client resources. Locally, `ENGINE=podman` runs either on a fresh cluster of your own; the scripts do not delete the cluster they run on.
