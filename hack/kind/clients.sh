#!/usr/bin/env bash
# Runs the operator and a real Keycloak on a kind cluster, installed from `deploy/`, and checks what
# becomes of `KeycloakOIDCClient` and `KeycloakSAMLClient` resources. It reads Keycloak through its Admin REST API, which the
# operator does not use. Run it from the repository root on a fresh cluster, which must be the
# current kubectl context. ENGINE and CLUSTER are as in `ci.sh`.
set -euo pipefail

ENGINE=${ENGINE:-docker}
CLUSTER=${CLUSTER:-oxidized-key}
OPERATOR=$(sed -n 's/^ *image: //p' deploy/operator.yaml)
# One pass of a client resource comes this long after the last.
REREAD=75
ACCOUNT_SECRET=$(openssl rand -hex 16)
FIRST_SECRET=$(openssl rand -hex 16)
SECOND_SECRET=$(openssl rand -hex 16)
REDIRECT=https://app.example.test/callback
WORK=$(mktemp -d)
FORWARD=
cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    kubectl get keycloak,keycloakoidcclient,keycloaksamlclient,pods -o yaml || true
    kubectl logs deployment/oxidized-key-operator --tail=200 || true
  fi
  [ -z "$FORWARD" ] || kill "$FORWARD" 2>/dev/null || true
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

# A resource is named as kubectl does, KIND/NAME; a name alone is a KeycloakOIDCClient.
ref() { [[ "$1" == */* ]] && echo "$1" || echo "keycloakoidcclient/$1"; }
field() { kubectl get "$(ref "$1")" -o jsonpath="$2"; }
has_errors() { field "$1" '{.status.conditions[?(@.type=="HasErrors")].status}'; }
problem() { field "$1" '{.status.conditions[?(@.type=="HasErrors")].message}'; }
says() { [[ "$(problem "$1")" == *"$2"* ]]; }
# Whether the resource as it is now is written to Keycloak.
written() {
  [ "$(has_errors "$1")" = False ] \
    && [ "$(field "$1" '{.status.observedGeneration}')" = "$(field "$1" '{.metadata.generation}')" ]
}
gone() {
  local found
  found=$(kubectl get "$(ref "$1")" --ignore-not-found -o name) && [ -z "$found" ]
}
# What the resources showed while they existed, for the search for secrets at the end.
keep() { kubectl get keycloakoidcclient,keycloaksamlclient -o yaml >>"$WORK/shown"; }
done_writing() { wait_for 180 written "$1"; keep; }
refused() { wait_for 90 says "$1" "$2"; keep; }

# The Admin REST API, as the bootstrap admin, through a port forward.
forward() {
  : >"$WORK/forward"
  kubectl port-forward service/example-service :8443 >"$WORK/forward" &
  FORWARD=$!
  wait_for 60 grep -q Forwarding "$WORK/forward"
  API=https://127.0.0.1:$(sed -n 's/^Forwarding from 127.0.0.1:\([0-9]*\).*/\1/p' "$WORK/forward")
}
initial_admin() { kubectl get secret example-initial-admin -o jsonpath="{.data.$1}" | base64 -d; }
token() {
  printf 'grant_type=password&client_id=admin-cli&username=%s&password=%s' \
    "$(initial_admin username)" "$(initial_admin password)" \
    | curl -ksf --data @- "$API/realms/master/protocol/openid-connect/token" | jq -r .access_token
}
# admin METHOD PATH [JSON]: one request under /admin/realms.
admin() {
  curl -ksS --fail-with-body -X "$1" -H @<(echo "Authorization: Bearer $(token)") \
    -H 'Content-Type: application/json' ${3:+--data "$3"} "$API/admin/realms$2"
}
# The client as Keycloak has it, or nothing.
client() { admin GET "/$1/clients?clientId=$2" | jq -c '.[0] // empty'; }
of() { client demo "$1" | jq -r "$2"; }
secret_of() { admin GET "/demo/clients/$(of "$1" .id)/client-secret" | jq -r .value; }
secret_is() { [ "$(secret_of "$1")" = "$2" ]; }
exists() { [ -n "$(client demo "$1")" ]; }
rolled_since() { [ "$(kubectl get statefulset example -o jsonpath='{.metadata.generation}')" != "$1" ]; }

resource() { # NAME REALM [REDIRECT] [LOGIN_FLOW]
  cat <<YAML
apiVersion: k8s.keycloak.org/v2alpha1
kind: KeycloakOIDCClient
metadata: {name: $1}
spec:
  keycloakCRName: example
  realm: "$2"
  client:
    enabled: true
    redirectUris: ["${3:-$REDIRECT}"]
    loginFlows: [${4:-STANDARD}]
    roles: [reader]
    auth:
      method: client-secret
      secretRef: {name: demo-app-client, key: client-secret}
YAML
}
saml() { # NAME REALM [CLIENT_FIELDS]
  cat <<YAML
apiVersion: k8s.keycloak.org/v2alpha1
kind: KeycloakSAMLClient
metadata: {name: $1}
spec:
  keycloakCRName: example
  realm: "$2"
  client: {enabled: true${3:+, $3}}
YAML
}
client_secret() {
  kubectl create secret generic demo-app-client --from-literal=client-secret="$1" \
    --dry-run=client -o yaml | kubectl apply -f - >/dev/null
}

echo "install: the operator under its Role, and a real Keycloak with the feature"
$ENGINE build -q -t "$OPERATOR" .
$ENGINE save -o "$WORK/image.tar" "$OPERATOR"
kind load image-archive --name "$CLUSTER" "$WORK/image.tar"
kubectl apply -f deploy/
kubectl wait --for=condition=Established crd/keycloaks.k8s.keycloak.org \
  crd/keycloakoidcclients.k8s.keycloak.org crd/keycloaksamlclients.k8s.keycloak.org --timeout=60s
kubectl create secret generic keycloak-db \
  --from-literal=username=keycloak --from-literal=password="$(openssl rand -hex 16)"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=keycloak.example.test \
  -keyout "$WORK/tls.key" -out "$WORK/tls.crt" 2>/dev/null
kubectl create secret tls keycloak-tls --key "$WORK/tls.key" --cert "$WORK/tls.crt"
kubectl apply -f hack/kind/postgres.yaml -f hack/kind/keycloak.yaml
kubectl wait keycloak/example --for=condition=Ready --timeout=15m
forward

# The narrow account of the README: `manage-clients` of the realm `demo` alone.
admin POST "" '{"realm":"demo","enabled":true}'
admin POST "" '{"realm":"other","enabled":true}'
admin POST /master/clients "{\"clientId\":\"operator-account\",\"secret\":\"$ACCOUNT_SECRET\",
  \"serviceAccountsEnabled\":true,\"standardFlowEnabled\":false}"
account=$(client master operator-account | jq -r .id)
scope=$(admin GET /master/client-scopes | jq -r '.[] | select(.name == "kc-admin-api") | .id')
admin PUT "/master/clients/$account/default-client-scopes/$scope"
user=$(admin GET "/master/clients/$account/service-account-user" | jq -r .id)
realm_client=$(client master demo-realm | jq -r .id)
role=$(admin GET "/master/clients/$realm_client/roles/manage-clients")
mappings="/master/users/$user/role-mappings/clients/$realm_client"
admin POST "$mappings" "[$role]"
kubectl create secret generic example-admin \
  --from-literal=client-id=operator-account --from-literal=client-secret="$ACCOUNT_SECRET"

echo "create: a client Secret without its label is refused, then the client is made"
client_secret "$FIRST_SECRET"
resource demo-app demo | kubectl apply -f -
refused demo-app "with the label operator.keycloak.org/kind"
# What must be absent is read into a variable first: inside `[ -z "$(...)" ]` a failed read passes.
found=$(client demo demo-app)
[ -z "$found" ] || fail "a client was made from an unlabeled Secret"
kubectl label secret demo-app-client operator.keycloak.org/kind=KeycloakOIDCClient
done_writing demo-app
[ "$(of demo-app .id)" = "$(field demo-app '{.status.uuid}')" ] || fail "the uuid differs"
[ "$(of demo-app '.redirectUris[]')" = "$REDIRECT" ] || fail "the redirect differs"
[ "$(of demo-app .enabled)" = true ] || fail "the client is disabled"
secret_is demo-app "$FIRST_SECRET" || fail "the client secret differs"
admin GET "/demo/clients/$(of demo-app .id)/roles" | jq -e 'any(.name == "reader")' >/dev/null \
  || fail "the role is missing"
[ "$(field demo-app '{.metadata.finalizers[0]}')" = keycloakoidcclients.k8s.keycloak.org/finalizer ] \
  || fail "no finalizer"

echo "change: a changed resource and a changed client secret are written"
resource demo-app demo https://app.example.test/changed | kubectl apply -f -
done_writing demo-app
[ "$(of demo-app '.redirectUris[]')" = https://app.example.test/changed ] || fail "the change is not there"
client_secret "$SECOND_SECRET"
wait_for 90 secret_is demo-app "$SECOND_SECRET"

echo "drift: a hand edit stays, a deleted client is made again"
edited=$(client demo demo-app | jq -c '.description = "edited by hand"')
admin PUT "/demo/clients/$(jq -r .id <<<"$edited")" "$edited"
sleep "$REREAD"
[ "$(of demo-app .description)" = "edited by hand" ] || fail "the hand edit is gone"
admin DELETE "/demo/clients/$(of demo-app .id)"
wait_for 90 exists demo-app
done_writing demo-app

echo "existing: someone else's client is refused until the resource asks to take it over"
admin POST /demo/clients '{"clientId":"theirs","description":"made by hand"}'
resource theirs demo | kubectl apply -f -
refused theirs take-over
[ "$(of theirs .description)" = "made by hand" ] || fail "the refused client changed"
found=$(field theirs '{.metadata.finalizers}')
[ -z "$found" ] || fail "a refused resource claims the client"
kubectl annotate keycloakoidcclient theirs operator.keycloak.org/take-over=true
done_writing theirs
[ "$(of theirs '.redirectUris[]')" = "$REDIRECT" ] || fail "the client was not taken over"

echo "refused names: realm master, built-in clients, and a changed realm"
# no MANIFEST MESSAGE: the API server refuses the manifest with that message.
no() {
  local answer
  answer=$(kubectl apply -f - <<<"$1" 2>&1) && fail "accepted: $2"
  [[ "$answer" == *"$2"* ]] || fail "the API server answered: $answer"
}
no "$(resource in-master master)" "realm master is not allowed"
no "$(resource in-master 'Master ')" "realm master is not allowed"
no "$(resource admin-cli demo)" "ID of a client built into Keycloak"
no "$(resource demo-app other)" "realm is immutable"

echo "narrow account: another realm is out of reach"
resource elsewhere other | kubectl apply -f -
refused elsewhere 403
found=$(client other elsewhere)
[ -z "$found" ] || fail "a client was made in a realm the account cannot manage"
found=$(field elsewhere '{.metadata.finalizers}')
[ -z "$found" ] || fail "a resource claims a client out of reach"

# The account may not give a service account its roles, so Keycloak refuses this first write.
echo "refused write: no claim and no client are left, and it is retried slowly"
resource with-account demo "$REDIRECT" SERVICE_ACCOUNT | kubectl apply -f -
refused with-account 403
sleep 30
found=$(client demo with-account)
[ -z "$found" ] || fail "the refused client was made"
found=$(field with-account '{.metadata.finalizers}')
[ -z "$found" ] || fail "a refused write kept the claim"
passes=$(kubectl logs deployment/oxidized-key-operator | grep 'cannot reconcile' | grep -c 'name="\?with-account' || true)
((passes >= 2 && passes <= 8)) || fail "$passes passes in about 40 s"
kubectl delete keycloakoidcclient elsewhere with-account --timeout=60s

echo "saml: every field is written, and a hand edit stays until the resource changes"
wiki() { # REDIRECT
  saml wiki demo "displayName: Wiki, description: The wiki, appUrl: 'https://wiki.example.test',
    redirectUris: ['$1'], roles: [reader], nameIdFormat: persistent, forceNameIdFormat: true,
    includeAuthnStatement: false, signDocuments: false, signAssertions: true,
    clientSignatureRequired: false, forcePostBinding: false, frontChannelLogout: false,
    signatureAlgorithm: RSA_SHA512, allowEcpFlow: true,
    signatureCanonicalizationMethod: 'http://www.w3.org/2001/10/xml-exc-c14n#WithComments'"
}
wiki "$REDIRECT" | kubectl apply -f -
done_writing keycloaksamlclient/wiki
[ "$(of wiki .id)" = "$(field keycloaksamlclient/wiki '{.status.uuid}')" ] || fail "the uuid differs"
[ "$(field keycloaksamlclient/wiki '{.metadata.finalizers[0]}')" = keycloaksamlclients.k8s.keycloak.org/finalizer ] \
  || fail "no finalizer"
client demo wiki | jq -e --arg redirect "$REDIRECT" '
  .protocol == "saml" and .enabled and .name == "Wiki" and .description == "The wiki"
  and .baseUrl == "https://wiki.example.test" and .redirectUris == [$redirect]
  and .frontchannelLogout == false
  and (.attributes | .saml_name_id_format == "persistent" and .saml_force_name_id_format == "true"
    and ."saml.authnstatement" == "false" and ."saml.server.signature" == "false"
    and ."saml.assertion.signature" == "true" and ."saml.client.signature" == "false"
    and ."saml.force.post.binding" == "false" and ."saml.signature.algorithm" == "RSA_SHA512"
    and .saml_signature_canonicalization_method == "http://www.w3.org/2001/10/xml-exc-c14n#WithComments"
    and ."saml.allow.ecp.flow" == "true")' >/dev/null || fail "the fields differ: $(client demo wiki)"
admin GET "/demo/clients/$(of wiki .id)/roles" | jq -e 'any(.name == "reader")' >/dev/null \
  || fail "the role is missing"
edited=$(client demo wiki | jq -c '.description = "edited by hand"')
admin PUT "/demo/clients/$(jq -r .id <<<"$edited")" "$edited"
sleep "$REREAD"
[ "$(of wiki .description)" = "edited by hand" ] || fail "the hand edit is gone"
wiki https://app.example.test/changed | kubectl apply -f -
done_writing keycloaksamlclient/wiki
[ "$(of wiki .description)" = "The wiki" ] || fail "the change did not write the description"
[ "$(of wiki '.redirectUris[]')" = https://app.example.test/changed ] || fail "the change is not there"

echo "saml: a change keeps the server's unset single values and empties an unset list"
saml bare demo "redirectUris: ['$REDIRECT'], roles: [reader]" | kubectl apply -f -
done_writing keycloaksamlclient/bare
# What Keycloak gave: its defaults and a certificate that it made.
given=$(of bare '.attributes' | jq -cS .)
jq -e '."saml.client.signature" == "true" and ."saml.server.signature" == "true"
  and (."saml.signing.certificate" | length > 0)' <<<"$given" >/dev/null || fail "the defaults are: $given"
saml bare demo "description: Bare" | kubectl apply -f -
done_writing keycloaksamlclient/bare
[ "$(of bare .description)" = Bare ] || fail "the change is not there"
[ "$(of bare '.attributes' | jq -cS .)" = "$given" ] || fail "the change lost values: $(of bare .attributes)"
[ "$(of bare '.redirectUris | length')" = 0 ] || fail "the unset list is not empty"

echo "saml: a signing certificate of the resource replaces the one Keycloak made"
certificate=$(grep -v -- ----- "$WORK/tls.crt" | tr -d '\n')
saml bare demo "signingCertificate: '$certificate'" | kubectl apply -f -
done_writing keycloaksamlclient/bare
[ "$(of bare '.attributes."saml.signing.certificate"')" = "$certificate" ] \
  || fail "the certificate is not there: $(of bare .attributes)"

echo "saml: someone else's client is refused until asked; the other protocol's stays"
admin POST /demo/clients '{"clientId":"their-saml","protocol":"saml","description":"made by hand"}'
saml their-saml demo "description: Ours" | kubectl apply -f -
refused keycloaksamlclient/their-saml take-over
[ "$(of their-saml .description)" = "made by hand" ] || fail "the refused client changed"
kubectl annotate keycloaksamlclient their-saml operator.keycloak.org/take-over=true
done_writing keycloaksamlclient/their-saml
[ "$(of their-saml .description)" = Ours ] || fail "the client was not taken over"
saml demo-app demo | kubectl apply -f -
refused keycloaksamlclient/demo-app take-over
kubectl annotate keycloaksamlclient demo-app operator.keycloak.org/take-over=true
refused keycloaksamlclient/demo-app protocol
kubectl delete keycloaksamlclient demo-app --timeout=120s
[ "$(of demo-app .protocol)" = openid-connect ] || fail "the OIDC client is gone or changed"
no "$(saml in-master master)" "realm master is not allowed"
no "$(saml admin-cli demo)" "ID of a client built into Keycloak"
no "$(saml wiki other)" "realm is immutable"

# Each resource owns its client, which is then replaced by hand with one of the other protocol.
echo "saml: deleting a resource of either kind spares a client of the other protocol"
resource swapped demo | kubectl apply -f -
done_writing swapped
kubectl annotate keycloak example operator.keycloak.org/pause=true
sleep 5
admin DELETE "/demo/clients/$(of swapped .id)"
admin POST /demo/clients '{"clientId":"swapped","protocol":"saml"}'
admin DELETE "/demo/clients/$(of wiki .id)"
admin POST /demo/clients '{"clientId":"wiki","protocol":"openid-connect"}'
kubectl delete keycloakoidcclient/swapped keycloaksamlclient/wiki --wait=false
kubectl annotate keycloak example operator.keycloak.org/pause-
wait_for 120 gone swapped
wait_for 120 gone keycloaksamlclient/wiki
[ "$(of swapped .protocol)" = saml ] || fail "an OIDC resource deleted a SAML client"
[ "$(of wiki .protocol)" = openid-connect ] || fail "a SAML resource deleted an OIDC client"

echo "saml: the client goes with its resource"
kubectl delete keycloaksamlclient bare their-saml --timeout=120s
found=$(client demo bare)$(client demo their-saml)
[ -z "$found" ] || fail "a client outlived its resource"

echo "pause: a change waits while the Keycloak is paused"
kubectl annotate keycloak example operator.keycloak.org/pause=true
resource demo-app demo https://app.example.test/paused | kubectl apply -f -
sleep 20
[ "$(of demo-app '.redirectUris[]')" = https://app.example.test/changed ] || fail "a paused change was written"
kubectl annotate keycloak example operator.keycloak.org/pause-
done_writing demo-app
[ "$(of demo-app '.redirectUris[]')" = https://app.example.test/paused ] || fail "the change is not there"

echo "delete: a refused deletion keeps the resource, then the client goes with it"
admin DELETE "$mappings" "[$role]"
kubectl delete keycloakoidcclient demo-app --wait=false
refused demo-app 403
exists demo-app || fail "the client is gone"
admin POST "$mappings" "[$role]"
wait_for 90 gone demo-app
found=$(client demo demo-app)
[ -z "$found" ] || fail "the client outlived its resource"

echo "feature off: the resource goes and its client stays"
generation=$(kubectl get statefulset example -o jsonpath='{.metadata.generation}')
kubectl patch keycloak example --type merge -p '{"spec":{"features":{"enabled":null}}}'
kubectl delete keycloakoidcclient theirs --timeout=60s
# The pod restarts without the feature, and the Keycloak can still read as Ready while it does. So
# the StatefulSet is asked, once the operator has changed it.
wait_for 120 rolled_since "$generation"
kubectl rollout status statefulset/example --timeout=10m
kill "$FORWARD" 2>/dev/null || true
forward
found=$(client demo theirs)
[ -n "$found" ] || fail "the client was deleted with the feature off"

echo "no secret in a resource, the Keycloak or the operator's log"
kubectl get keycloak -o yaml >>"$WORK/shown"
kubectl logs deployment/oxidized-key-operator >"$WORK/log"
grep -q 'cannot reconcile' "$WORK/log" || fail "the log is not the operator's"
cat "$WORK/log" >>"$WORK/shown"
grep -q 'type: HasErrors' "$WORK/shown" || fail "no status was searched"
for secret in "$ACCOUNT_SECRET" "$FIRST_SECRET" "$SECOND_SECRET"; do
  for form in "$secret" "$(printf %s "$secret" | base64)"; do
    ! grep -qF "$form" "$WORK/shown" || fail "a secret is shown"
  done
done
echo "passed"
