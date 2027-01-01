#!/usr/bin/env bash
# Runs the operator on a fresh kind cluster, installed from the manifests in `deploy/`, with a stand-in
# Keycloak image, and checks what a live loop shows that the unit tests cannot. Run it from the
# repository root. ENGINE is the container engine: docker in CI, podman on a Mac. CLUSTER is the
# kind cluster, which must be the current kubectl context.
set -euo pipefail

ENGINE=${ENGINE:-docker}
CLUSTER=${CLUSTER:-oxidized-key}
SEL=app.kubernetes.io/instance=example
# The image that the manifest names, built here and loaded, so that no published one is pulled.
OPERATOR=$(sed -n 's/^ *image: //p' deploy/operator.yaml)
# A pass takes about a second, so this long after a trigger is enough to see its effect.
PASS=5
DB_PASSWORD=$(openssl rand -hex 16)
WORK=$(mktemp -d)
# On a failure, the cluster as it is, for the log.
dump() {
  kubectl get keycloak,statefulset,pods -o wide || true
  kubectl describe pods -l "$SEL" || true
  kubectl logs deployment/oxidized-key-operator --tail=200 || true
}
cleanup() {
  local status=$?
  [ "$status" -eq 0 ] || dump
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() { echo "FAILED: $*" >&2; exit 1; }
# wait_for SECONDS COMMAND...: runs COMMAND once a second until it succeeds.
wait_for() {
  local end=$((SECONDS + $1))
  shift
  until "$@"; do
    ((SECONDS < end)) || fail "timed out waiting for: $*"
    sleep 1
  done
}
condition() { kubectl get keycloak example -o jsonpath="{.status.conditions[?(@.type==\"$1\")].status}"; }
message() { kubectl get keycloak example -o jsonpath="{.status.conditions[?(@.type==\"$1\")].message}"; }
cond_is() { [ "$(condition "$1")" = "$2" ]; }
replicas_is() { [ "$(kubectl get statefulset example -o jsonpath='{.spec.replicas}')" = "$1" ]; }
ready_replicas_is() { [ "$(kubectl get statefulset example -o jsonpath='{.status.readyReplicas}')" = "$1" ]; }
is_ready() { cond_is Ready True && ready_replicas_is 2; }
pod_uids() { kubectl get pods -l "$SEL" -o jsonpath='{.items[*].metadata.uid}' | tr ' ' '\n' | sort; }
# Set by the caller: the UIDs of the pods that must all be replaced.
replaced() {
  local now
  now=$(pod_uids) && [ -z "$(comm -12 <(echo "$old") <(echo "$now"))" ]
}
restarted() { [ "$(kubectl get pods -l "$SEL" -o jsonpath='{range .items[*]}{.status.containerStatuses[0].restartCount}{"\n"}{end}' | sort -n | tail -1)" -ge 1 ]; }
ingress_gone() {
  local found
  found=$(kubectl get ingress example-ingress --ignore-not-found -o name) && [ -z "$found" ]
}
# changes_without_mixing IMAGE: samples the pods until they all run IMAGE and are ready, and fails if
# two images are ever there at once.
changes_without_mixing() {
  local images samples=0 end=$((SECONDS + 300))
  while :; do
    images=$(kubectl get pods -l "$SEL" -o jsonpath='{range .items[*]}{.spec.containers[0].image}{"\n"}{end}' | sort -u)
    [ "$(wc -l <<<"$images" | tr -d ' ')" -le 1 ] || fail "two images ran together: $images"
    samples=$((samples + 1))
    # The status can still be the one from before the change, so the pods' image is checked first.
    [ "$images" = "$1" ] && is_ready && break
    ((SECONDS < end)) || fail "the image change did not finish"
    sleep 0.5
  done
  echo "$samples samples, never two images"
}
pass() { kubectl annotate keycloak example "ci-pass=$1" --overwrite >/dev/null; sleep "$PASS"; }

# Images: the operator, and two stand-ins with different names, so that changing the image is a
# real change.
$ENGINE build -q -t "$OPERATOR" .
$ENGINE build -q -f hack/kind/stand-in.Containerfile -t localhost/keycloak-stand-in:one .
$ENGINE tag localhost/keycloak-stand-in:one localhost/keycloak-stand-in:two
for image in "$OPERATOR" localhost/keycloak-stand-in:one localhost/keycloak-stand-in:two; do
  $ENGINE save -o "$WORK/image.tar" "$image"
  kind load image-archive --name "$CLUSTER" "$WORK/image.tar"
done

kubectl apply -f deploy/
kubectl wait --for=condition=Established crd/keycloaks.k8s.keycloak.org --timeout=60s
kubectl create secret generic keycloak-db --from-literal=username=keycloak --from-literal=password="$DB_PASSWORD"
kubectl apply -f - <<'YAML'
apiVersion: k8s.keycloak.org/v2beta1
kind: Keycloak
metadata: {name: example}
spec:
  instances: 2
  image: localhost/keycloak-stand-in:one
  db:
    vendor: postgres
    host: postgres
    database: keycloak
    usernameSecret: {name: keycloak-db, key: username}
    passwordSecret: {name: keycloak-db, key: password}
  env: [{name: NAME_ONLY}]
  unsupported:
    podTemplate:
      spec:
        containers: [{name: keycloak, imagePullPolicy: Never}]
YAML
kubectl rollout status deployment/oxidized-key-operator --timeout=120s
wait_for 300 cond_is Ready True

echo "owner: every child names the Keycloak"
for object in statefulset/example service/example-service service/example-discovery \
  networkpolicy/example-network-policy secret/example-initial-admin secret/example-secret-hash-key; do
  owner=$(kubectl get "$object" -o jsonpath='{.metadata.ownerReferences[0].kind}/{.metadata.ownerReferences[0].name}')
  [ "$owner" = Keycloak/example ] || fail "$object is owned by '$owner'"
done

echo "watched Secrets: the right guess of every password cannot be told from the annotation"
sha() { sha256sum | cut -d' ' -f1; }
data_sha() { kubectl get secret "$1" -o json | jq -cjS .data | sha; }
# What version 0.1.0 published, which anyone who reads pods could compute for each guess.
admin_sha=$(data_sha example-initial-admin)
db_sha=$(data_sha keycloak-db)
guess=$(printf '{"example-initial-admin":"%s","keycloak-db":"%s"}' "$admin_sha" "$db_sha" | sha)
published=$(kubectl get statefulset example \
  -o jsonpath='{.spec.template.metadata.annotations.operator\.keycloak\.org/watched-secret-hash}')
[ -n "$published" ] || fail "no hash is published, so a changed Secret would restart nothing"
[ "$published" != "$guess" ] || fail "the annotation is the plain hash of the Secrets"

echo "env entry: only a name is an empty variable, a value with a Secret is refused"
names=$(kubectl get statefulset example -o jsonpath='{.spec.template.spec.containers[0].env[*].name}')
[[ " $names " == *" NAME_ONLY "* ]] || fail "the variables are: $names"
both='{"spec":{"env":[{"name":"BOTH","value":"a","secret":{"name":"keycloak-db","key":"password"}}]}}'
answer=$(kubectl patch keycloak example --type merge --dry-run=server -p "$both" 2>&1) || true
[[ "$answer" == *"spec.env[0]"* ]] || fail "the API server answered: $answer"

echo "admin password: kept over passes"
password=$(kubectl get secret example-initial-admin -o jsonpath='{.data.password}')
for n in 1 2 3; do pass "$n"; done
[ "$(kubectl get secret example-initial-admin -o jsonpath='{.data.password}')" = "$password" ] \
  || fail "the admin password changed"

echo "pause: a change waits while the annotation is true"
kubectl annotate keycloak example operator.keycloak.org/pause=true
kubectl patch keycloak example --type merge -p '{"spec":{"instances":3}}'
sleep 15
replicas_is 2 || fail "a paused change was applied"
kubectl annotate keycloak example operator.keycloak.org/pause-
wait_for 300 replicas_is 3
kubectl patch keycloak example --type merge -p '{"spec":{"instances":2}}'
wait_for 300 is_ready

echo "missing Secret: HasErrors and not Ready"
kubectl delete secret keycloak-db
wait_for 120 cond_is HasErrors True
cond_is Ready False || fail "Ready is still True"
[[ "$(message HasErrors)" == *"missing Secret keycloak-db"* ]] || fail "the message is: $(message HasErrors)"
kubectl create secret generic keycloak-db --from-literal=username=keycloak --from-literal=password="$DB_PASSWORD"
wait_for 300 is_ready

echo "rotated Secret: the pods roll"
old=$(pod_uids)
DB_PASSWORD=$(openssl rand -hex 16)
kubectl patch secret keycloak-db --type merge -p "{\"stringData\":{\"password\":\"$DB_PASSWORD\"}}"
wait_for 180 replaced
wait_for 300 is_ready

echo "broken pod: a corrected setting replaces it"
kubectl patch keycloak example --type merge -p '{"spec":{"env":[{"name":"STAND_IN_FAIL","value":"yes"}]}}'
wait_for 240 restarted
old=$(pod_uids)
kubectl patch keycloak example --type merge -p '{"spec":{"env":[{"name":"STAND_IN_FAIL","value":"no"}]}}'
wait_for 300 replaced
wait_for 300 is_ready

echo "image change: old and new pods never run together"
kubectl patch keycloak example --type merge -p '{"spec":{"image":"localhost/keycloak-stand-in:two"}}'
changes_without_mixing localhost/keycloak-stand-in:two

# Paused, so that no pass makes the StatefulSet again before the image has changed.
echo "StatefulSet deleted, its pods kept: the next image change never mixes them"
kubectl annotate keycloak example operator.keycloak.org/pause=true
kubectl delete statefulset example --cascade=orphan
kubectl patch keycloak example --type merge -p '{"spec":{"image":"localhost/keycloak-stand-in:one"}}'
kubectl annotate keycloak example operator.keycloak.org/pause-
changes_without_mixing localhost/keycloak-stand-in:one

echo "other Ingress: kept, and a pass with no change rewrites nothing"
# The operator's own Ingress is on by default. Turning it off removes that one, then someone else's
# Ingress takes its name.
kubectl patch keycloak example --type merge -p '{"spec":{"ingress":{"enabled":false}}}'
wait_for 120 ingress_gone
kubectl create ingress example-ingress --rule=other.example.test/=example-service:8080
sleep "$PASS"
versions() {
  kubectl get keycloak/example statefulset/example service/example-service \
    service/example-discovery networkpolicy/example-network-policy secret/example-initial-admin \
    -o jsonpath='{range .items[*]}{.metadata.name}={.metadata.resourceVersion}{"\n"}{end}'
}
before=$(versions)
sleep 70
[ "$(versions)" = "$before" ] || fail "a pass with no change wrote an object"
[ "$(kubectl get ingress example-ingress -o jsonpath='{.spec.rules[0].host}')" = other.example.test ] \
  || fail "someone else's Ingress was changed or deleted"
echo "passed"
