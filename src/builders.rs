//! The objects a `Keycloak` needs, built from the resource alone. Ports the dependent resources of
//! the release in `hack/upstream-watch/release`. No async runtime and no Kubernetes client here
//! (plan rule 7).

mod oidc_client;
mod realm_import;
mod saml_client;
mod statefulset;

pub use oidc_client::build_oidc_client;
pub use realm_import::{build_import_job, build_realm_secret};
pub use saml_client::{build_saml_client, keep_unset};
pub use statefulset::{Hashes, build_statefulset, config_map_hash, secret_hash};
pub(crate) use statefulset::{MIGRATING, RECREATE, UPDATE_REASON};

use std::collections::BTreeMap;

use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::{Secret, Service, ServicePort, ServiceSpec};
use k8s_openapi::api::networking::v1::{
    HTTPIngressPath, HTTPIngressRuleValue, Ingress, IngressBackend, IngressRule,
    IngressServiceBackend, IngressSpec, IngressTLS, NetworkPolicy, NetworkPolicyIngressRule,
    NetworkPolicyPeer, NetworkPolicyPort, NetworkPolicySpec, ServiceBackendPort,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, ObjectMeta};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kube::ResourceExt;

use crate::crd::{Keycloak, KeycloakSpec, ValueSource};

const HTTP_PORT: i32 = 8080;
const HTTPS_PORT: i32 = 8443;
const MANAGEMENT_PORT: i32 = 9000;
const JGROUPS_PORTS: [i32; 2] = [7800, 57800];

/// The bootstrap admin of a new cluster. The password is random, so each call gives another one.
pub fn build_admin_secret(kc: &Keycloak) -> Secret {
    let text = |value: String| ByteString(value.into_bytes());
    Secret {
        metadata: metadata(kc, admin_secret_name(&kc.name_any())),
        type_: Some("kubernetes.io/basic-auth".into()),
        data: Some(BTreeMap::from([
            ("username".into(), text("temp-admin".into())),
            (
                "password".into(),
                text(uuid::Uuid::new_v4().simple().to_string()),
            ),
        ])),
        ..Default::default()
    }
}

/// A random value to hash together with the Secrets the pods read. The pod template publishes that
/// hash, and without the value anyone who reads pods could test guesses of a weak password on it.
pub fn build_hash_key(kc: &Keycloak) -> Secret {
    let key = uuid::Uuid::new_v4().simple().to_string();
    Secret {
        metadata: metadata(kc, format!("{}-secret-hash-key", kc.name_any())),
        data: Some(BTreeMap::from([(
            "key".into(),
            ByteString(key.into_bytes()),
        )])),
        ..Default::default()
    }
}

/// The HTTP Service and the headless Service through which the pods find each other.
pub fn build_services(kc: &Keycloak) -> (Service, Service) {
    let name = kc.name_any();
    let (port_name, port) = application_port(&kc.spec);
    let service_port = |name: &str, port: i32| ServicePort {
        name: Some(name.into()),
        port,
        protocol: Some("TCP".into()),
        ..Default::default()
    };
    let http = Service {
        metadata: metadata(kc, service_name(&name)),
        spec: Some(ServiceSpec {
            selector: Some(instance_labels(kc)),
            ports: Some(vec![
                ServicePort {
                    target_port: Some(IntOrString::Int(port)),
                    ..service_port(port_name, port)
                },
                service_port("management", MANAGEMENT_PORT),
            ]),
            ..Default::default()
        }),
        ..Default::default()
    };
    let discovery = Service {
        metadata: metadata(kc, discovery_service_name(&name)),
        spec: Some(ServiceSpec {
            selector: Some(instance_labels(kc)),
            ports: Some(vec![service_port("tcp", JGROUPS_PORTS[0])]),
            cluster_ip: Some("None".into()),
            publish_not_ready_addresses: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    };
    (http, discovery)
}

/// `None` when `ingress.enabled` is `false`.
pub fn build_ingress(kc: &Keycloak) -> Option<Ingress> {
    let ingress = kc.spec.ingress.as_ref();
    if ingress.and_then(|i| i.enabled) == Some(false) {
        return None;
    }
    let name = kc.name_any();
    let (port_name, _) = application_port(&kc.spec);
    let (protocol, termination) = if tls_configured(&kc.spec) {
        ("HTTPS", "passthrough")
    } else {
        ("HTTP", "edge")
    };
    let mut annotations = BTreeMap::from([
        (
            "nginx.ingress.kubernetes.io/backend-protocol".to_string(),
            protocol.to_string(),
        ),
        (
            "route.openshift.io/termination".to_string(),
            termination.to_string(),
        ),
    ]);
    let mut metadata = metadata(kc, format!("{name}-ingress"));
    if let Some(ingress) = ingress {
        annotations.extend(ingress.annotations.clone());
        // The operator's own labels win: it finds its objects by them.
        let mut labels = ingress.labels.clone();
        labels.extend(instance_labels(kc));
        metadata.labels = Some(labels);
    }
    metadata.annotations = Some(annotations);

    let host = kc
        .spec
        .hostname
        .as_ref()
        .and_then(|h| h.hostname.as_deref())
        .map(host_of);
    let tls_secret = ingress.and_then(|i| i.tls_secret.clone());
    let path = HTTPIngressPath {
        path_type: "ImplementationSpecific".into(),
        backend: IngressBackend {
            service: Some(IngressServiceBackend {
                name: service_name(&name),
                port: Some(ServiceBackendPort {
                    name: Some(port_name.into()),
                    ..Default::default()
                }),
            }),
            ..Default::default()
        },
        ..Default::default()
    };
    Some(Ingress {
        metadata,
        spec: Some(IngressSpec {
            ingress_class_name: ingress.and_then(|i| i.class_name.clone()),
            tls: host.zip(tls_secret).map(|(host, secret)| {
                vec![IngressTLS {
                    hosts: Some(vec![host.into()]),
                    secret_name: Some(secret),
                }]
            }),
            rules: Some(vec![IngressRule {
                host: host.map(Into::into),
                http: Some(HTTPIngressRuleValue { paths: vec![path] }),
            }]),
            ..Default::default()
        }),
        ..Default::default()
    })
}

/// Lets anyone reach the application and management ports, and only this `Keycloak`'s pods the JGroups ones.
pub fn build_network_policy(kc: &Keycloak) -> NetworkPolicy {
    let pods = LabelSelector {
        match_labels: Some(instance_labels(kc)),
        ..Default::default()
    };
    let rule = |ports: &[i32]| NetworkPolicyIngressRule {
        ports: Some(
            ports
                .iter()
                .map(|port| NetworkPolicyPort {
                    port: Some(IntOrString::Int(*port)),
                    protocol: Some("TCP".into()),
                    ..Default::default()
                })
                .collect(),
        ),
        ..Default::default()
    };

    let mut ingress = vec![rule(&[application_port(&kc.spec).1])];
    // These two features replace JGroups with something else.
    let jgroups = !kc.spec.features.as_ref().is_some_and(|features| {
        features
            .enabled
            .iter()
            .any(|f| f == "multi-site" || f == "clusterless")
    });
    if jgroups {
        ingress.push(NetworkPolicyIngressRule {
            from: Some(vec![NetworkPolicyPeer {
                pod_selector: Some(pods.clone()),
                ..Default::default()
            }]),
            ..rule(&JGROUPS_PORTS)
        });
    }
    // As upstream decides it, from `additionalOptions` alone.
    let management = !option_is(&kc.spec, "legacy-observability-interface", false)
        && (option_is(&kc.spec, "metrics-enabled", false)
            || option_is(&kc.spec, "health-enabled", true)
                && option_is(&kc.spec, "http-management-health-enabled", true));
    if management {
        ingress.push(rule(&[MANAGEMENT_PORT]));
    }

    NetworkPolicy {
        metadata: metadata(kc, format!("{}-network-policy", kc.name_any())),
        spec: Some(NetworkPolicySpec {
            policy_types: Some(vec!["Ingress".into()]),
            pod_selector: Some(pods),
            ingress: Some(ingress),
            ..Default::default()
        }),
    }
}

/// Whether an `additionalOptions` entry is `true`, `default` standing in for a missing one. The last
/// entry of a name counts, and one read from a Secret is not `true`.
fn option_is(spec: &KeycloakSpec, name: &str, default: bool) -> bool {
    match spec.additional_options.iter().rfind(|o| o.name == name) {
        Some(option) => {
            matches!(&option.source, Some(ValueSource::Value(v)) if v.eq_ignore_ascii_case("true"))
        }
        None => default,
    }
}

fn tls_configured(spec: &KeycloakSpec) -> bool {
    spec.http
        .as_ref()
        .and_then(|http| http.tls_secret.as_deref())
        .is_some_and(|secret| !secret.trim_matches(|c| c <= ' ').is_empty())
}

/// The one port Keycloak serves applications on: HTTPS with a TLS Secret, else HTTP.
fn application_port(spec: &KeycloakSpec) -> (&'static str, i32) {
    if tls_configured(spec) {
        ("https", HTTPS_PORT)
    } else {
        ("http", HTTP_PORT)
    }
}

/// Where the server answers inside the cluster, under `relative_path`, and with TLS the name of the
/// Secret whose certificate it shows.
pub(crate) fn server_address<'a>(
    kc: &'a Keycloak,
    relative_path: &str,
) -> (String, Option<&'a str>) {
    let (scheme, port) = application_port(&kc.spec);
    let service = service_name(&kc.name_any());
    let namespace = kc.namespace().unwrap_or_default();
    let path = relative_path.trim_matches('/');
    let slash = if path.is_empty() { "" } else { "/" };
    let url = format!("{scheme}://{service}.{namespace}.svc:{port}{slash}{path}");
    let secret = kc.spec.http.as_ref().and_then(|h| h.tls_secret.as_deref());
    (url, secret.filter(|_| tls_configured(&kc.spec)))
}

/// The host of a `hostname` written as a URL; any other text is used as it is.
fn host_of(hostname: &str) -> &str {
    let Some((scheme, rest)) = hostname.split_once("://") else {
        return hostname;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return hostname;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host = authority.rsplit('@').next().unwrap_or(authority);
    // An IPv6 address keeps its brackets, and the colons inside them are not a port.
    let end = match host.find(']') {
        Some(bracket) => bracket + 1,
        None => host.find(':').unwrap_or(host.len()),
    };
    &host[..end]
}

/// The labels of every object, and the selector of the pods.
fn instance_labels(kc: &Keycloak) -> BTreeMap<String, String> {
    BTreeMap::from([
        ("app".into(), "keycloak".into()),
        (
            "app.kubernetes.io/managed-by".into(),
            "keycloak-operator".into(),
        ),
        ("app.kubernetes.io/instance".into(), kc.name_any()),
    ])
}

fn metadata(kc: &Keycloak, name: String) -> ObjectMeta {
    ObjectMeta {
        name: Some(name),
        namespace: kc.namespace(),
        labels: Some(instance_labels(kc)),
        ..Default::default()
    }
}

fn service_name(name: &str) -> String {
    format!("{name}-service")
}

fn discovery_service_name(name: &str) -> String {
    format!("{name}-discovery")
}

/// fabric8's `sanitizeName`, for the names a `Keycloak` can have: lowercase letters, digits, `-`, `.`.
fn admin_secret_name(keycloak: &str) -> String {
    let mut name = format!("{keycloak}-initial-admin").replace('.', "-");
    if name.len() > 63 {
        name.truncate(63);
        if name.ends_with('-') {
            name.truncate(61);
            name.push('a');
        }
    }
    name
}

#[cfg(test)]
mod tests {
    use hegel::TestCase;
    use hegel::generators as gs;
    use serde::de::DeserializeOwned;

    use super::*;
    use crate::crd::{IngressSpec as KcIngressSpec, Truststore, TruststoreSource, ValueOrSecret};
    use crate::options::tests::keycloak_spec;

    // The expected objects were written from the upstream 26.8.4 dependent resources, and are
    // compared as the Kubernetes types.
    pub(crate) fn typed<T: DeserializeOwned>(yaml: &str) -> T {
        serde_saphyr::from_str(yaml).unwrap()
    }

    pub(crate) fn keycloak(spec: &str) -> Keycloak {
        let mut kc = Keycloak::new("example", typed(spec));
        kc.metadata.namespace = Some("sso".into());
        kc
    }

    // Intent: the plan, sign in through the Keycloak's own Service, port and http-relative-path.
    #[test]
    fn the_server_is_reached_through_its_service() {
        let http = "http://example-service.sso.svc:8080";
        let https = "https://example-service.sso.svc:8443";
        let tls = "{http: {tlsSecret: tls}}";
        let cases = [
            ("{}", "", http.to_owned(), None),
            ("{http: {tlsSecret: ' '}}", "/", http.to_owned(), None),
            ("{}", "/auth/", format!("{http}/auth"), None),
            (tls, "", https.to_owned(), Some("tls")),
            (tls, "a/b", format!("{https}/a/b"), Some("tls")),
        ];
        for (spec, path, url, secret) in cases {
            let kc = keycloak(spec);
            assert_eq!(server_address(&kc, path), (url, secret), "{spec} {path}");
        }
    }

    const TLS: &str = "
        http: {tlsSecret: keycloak-tls}
        hostname: {hostname: 'https://user@keycloak.example.test:8443/auth'}
        ingress:
          className: nginx
          tlsSecret: keycloak-ingress-tls
          annotations: {route.openshift.io/termination: reencrypt, team: identity}
          labels: {team: identity, app: other}
    ";

    // Intent: plan step 3, "Snapshot tests over typed expected output", names, ports and labels
    // from upstream.
    #[test]
    fn services_match_the_snapshot() {
        for (spec, port) in [("{}", "http: 8080"), (TLS, "https: 8443")] {
            let (name, port) = port.split_once(": ").unwrap();
            let expected: [Service; 2] = typed(&format!(
                "
                - metadata:
                    name: example-service
                    namespace: sso
                    labels: &labels
                      app: keycloak
                      app.kubernetes.io/managed-by: keycloak-operator
                      app.kubernetes.io/instance: example
                  spec:
                    selector: *labels
                    ports:
                      - {{name: {name}, port: {port}, targetPort: {port}, protocol: TCP}}
                      - {{name: management, port: 9000, protocol: TCP}}
                - metadata: {{name: example-discovery, namespace: sso, labels: *labels}}
                  spec:
                    selector: *labels
                    clusterIP: None
                    publishNotReadyAddresses: true
                    ports: [{{name: tcp, port: 7800, protocol: TCP}}]
                "
            ));

            assert_eq!(
                <[Service; 2]>::from(build_services(&keycloak(spec))),
                expected
            );
        }
    }

    // Intent: plan step 3, `build_ingress` returns an `Option`; upstream's host, TLS, annotations
    // and labels.
    #[test]
    fn ingress_matches_the_snapshot() {
        let expected: Ingress = typed(
            "
            metadata:
              name: example-ingress
              namespace: sso
              labels:
                app: keycloak
                app.kubernetes.io/managed-by: keycloak-operator
                app.kubernetes.io/instance: example
                team: identity
              annotations:
                nginx.ingress.kubernetes.io/backend-protocol: HTTPS
                route.openshift.io/termination: reencrypt
                team: identity
            spec:
              ingressClassName: nginx
              tls: [{hosts: [keycloak.example.test], secretName: keycloak-ingress-tls}]
              rules:
                - host: keycloak.example.test
                  http:
                    paths:
                      - pathType: ImplementationSpecific
                        backend: {service: {name: example-service, port: {name: https}}}
            ",
        );
        let plain: Ingress = typed(
            "
            metadata:
              name: example-ingress
              namespace: sso
              labels:
                app: keycloak
                app.kubernetes.io/managed-by: keycloak-operator
                app.kubernetes.io/instance: example
              annotations:
                nginx.ingress.kubernetes.io/backend-protocol: HTTP
                route.openshift.io/termination: edge
            spec:
              rules:
                - http:
                    paths:
                      - pathType: ImplementationSpecific
                        backend: {service: {name: example-service, port: {name: http}}}
            ",
        );

        assert_eq!(build_ingress(&keycloak(TLS)), Some(expected));
        assert_eq!(build_ingress(&keycloak("{}")), Some(plain));
        assert_eq!(
            build_ingress(&keycloak("{ingress: {enabled: false}}")),
            None
        );
    }

    // Intent: plan step 4, the Ingress host is the host of a `hostname` written as a URL, with its
    // port and path taken off.
    #[test]
    fn host_of_keeps_the_host_alone() {
        let cases = [
            (
                "https://user@keycloak.example.test:8443/auth",
                "keycloak.example.test",
            ),
            ("https://[2001:db8::1]:8443/auth", "[2001:db8::1]"),
            ("http://[::1]", "[::1]"),
            ("keycloak.example.test:8443", "keycloak.example.test:8443"),
        ];
        for (hostname, host) in cases {
            assert_eq!(host_of(hostname), host, "{hostname}");
        }
    }

    // Intent: plan step 3, "The NetworkPolicy is on by default ... restricts the JGroups ports",
    // and the snapshot "including the NetworkPolicy".
    #[test]
    fn network_policy_matches_the_snapshot() {
        let labels = "{app: keycloak, app.kubernetes.io/managed-by: keycloak-operator, \
                      app.kubernetes.io/instance: example}";
        let jgroups = format!(
            "{{ports: [{{port: 7800, protocol: TCP}}, {{port: 57800, protocol: TCP}}], \
             from: [{{podSelector: {{matchLabels: {labels}}}}}]}}"
        );
        let http = "{ports: [{port: 8080, protocol: TCP}]}";
        let https = "{ports: [{port: 8443, protocol: TCP}]}";
        let management = "{ports: [{port: 9000, protocol: TCP}]}";
        let off = |name: &str, value: &str| {
            format!("{{additionalOptions: [{{name: {name}, value: '{value}'}}]}}")
        };
        let cases: [(String, Vec<&str>); 9] = [
            ("{}".into(), vec![http, &jgroups, management]),
            (TLS.into(), vec![https, &jgroups, management]),
            (
                "{features: {enabled: [multi-site]}}".into(),
                vec![http, management],
            ),
            (
                "{features: {enabled: [clusterless]}}".into(),
                vec![http, management],
            ),
            // A blank TLS Secret name is no TLS Secret.
            (
                "{http: {tlsSecret: ' '}}".into(),
                vec![http, &jgroups, management],
            ),
            (off("health-enabled", "false"), vec![http, &jgroups]),
            // Only a name: upstream reads the missing value as not `true`.
            (
                "{additionalOptions: [{name: health-enabled}]}".into(),
                vec![http, &jgroups],
            ),
            (
                off("legacy-observability-interface", "TRUE"),
                vec![http, &jgroups],
            ),
            (
                "{additionalOptions: [{name: health-enabled, value: 'false'}, \
                 {name: metrics-enabled, value: 'true'}]}"
                    .into(),
                vec![http, &jgroups, management],
            ),
        ];

        for (spec, ingress) in cases {
            let expected: NetworkPolicy = typed(&format!(
                "
                metadata: {{name: example-network-policy, namespace: sso, labels: {labels}}}
                spec:
                  policyTypes: [Ingress]
                  podSelector: {{matchLabels: {labels}}}
                  ingress: [{}]
                ",
                ingress.join(", ")
            ));

            assert_eq!(build_network_policy(&keycloak(&spec)), expected, "{spec}");
        }
    }

    // Intent: plan step 3, `build_admin_secret`; plan section 1, "The admin password is random".
    #[test]
    fn admin_secret_matches_the_snapshot() {
        let kc = keycloak("{}");
        let mut secret = build_admin_secret(&kc);
        let data = secret.data.as_mut().unwrap();
        let password = data.remove("password").unwrap().0;
        let expected: Secret = typed(
            "
            metadata:
              name: example-initial-admin
              namespace: sso
              labels:
                app: keycloak
                app.kubernetes.io/managed-by: keycloak-operator
                app.kubernetes.io/instance: example
            type: kubernetes.io/basic-auth
            data: {username: dGVtcC1hZG1pbg==}
            ",
        );

        assert_eq!(secret, expected);
        assert_eq!(password.len(), 32);
        assert!(password.iter().all(u8::is_ascii_hexdigit));
        assert_ne!(
            build_admin_secret(&kc).data.unwrap()["password"].0,
            password
        );
    }

    // Intent: CVE-2026-136451, the published hash of the Secrets confirms no guess, so what is hashed
    // with them cannot be guessed either.
    #[test]
    fn hash_key_is_random() {
        let key = || {
            let data = build_hash_key(&keycloak("{}")).data.unwrap();
            data["key"].0.clone()
        };
        let first = key();

        assert_eq!(first.len(), 32);
        assert!(first.iter().all(u8::is_ascii_hexdigit));
        assert_ne!(key(), first);
    }

    // Intent: names from upstream, whose admin Secret name is cut to what a label may hold.
    #[test]
    fn long_and_dotted_names_give_upstreams_admin_secret_name() {
        let cases = [
            ("sso.example", "sso-example-initial-admin".to_string()),
            (&"a".repeat(60), format!("{}-in", "a".repeat(60))),
            (&"a".repeat(62), "a".repeat(61) + "a"),
            (&"a".repeat(50), format!("{}-initial-admi", "a".repeat(50))),
        ];
        for (keycloak, expected) in cases {
            assert_eq!(admin_secret_name(keycloak), expected);
        }
    }

    /// The options generator's spec, plus the fields only the builders read.
    #[hegel::composite]
    pub(super) fn any_keycloak(tc: &TestCase) -> Keycloak {
        let mut spec = tc.draw(keycloak_spec());
        spec.instances = tc.draw(gs::optional(gs::integers()));
        spec.image = tc.draw(gs::optional(gs::text()));
        spec.ingress = tc.draw(gs::booleans()).then(|| KcIngressSpec {
            enabled: tc.draw(gs::optional(gs::booleans())),
            class_name: tc.draw(gs::optional(gs::text())),
            tls_secret: tc.draw(gs::optional(gs::text())),
            annotations: tc
                .draw(gs::hashmaps(gs::text(), gs::text()))
                .into_iter()
                .collect(),
            labels: tc
                .draw(gs::hashmaps(gs::text(), gs::text()))
                .into_iter()
                .collect(),
        });
        for name in tc.draw(gs::vecs(gs::text())) {
            let source = Some(TruststoreSource {
                name: tc.draw(gs::text()),
                optional: tc.draw(gs::optional(gs::booleans())),
            });
            let (secret, config_map) = if tc.draw(gs::booleans()) {
                (source, None)
            } else {
                (None, source)
            };
            let truststore = Truststore {
                name: None,
                secret,
                config_map,
            };
            spec.truststores.insert(name, truststore);
        }
        // What the builders branch on, which random names and text seldom hit.
        let given = [
            ("legacy-observability-interface", "true"),
            ("http-management-health-enabled", "false"),
            ("http-management-scheme", "http"),
            ("http-relative-path", "/auth"),
            ("metrics-enabled", "true"),
        ];
        if tc.draw(gs::booleans()) {
            let (name, value) = tc.draw(gs::sampled_from(given.to_vec()));
            let source = tc.draw(gs::sampled_from(vec![
                Some(ValueSource::Value(value.into())),
                Some(ValueSource::Secret(Default::default())),
                None,
            ]));
            spec.additional_options.push(ValueOrSecret {
                name: name.into(),
                source,
            });
        }
        if tc.draw(gs::booleans()) {
            spec.env.push(ValueOrSecret {
                name: "KC_TRACING_RESOURCE_ATTRIBUTES".into(),
                source: Some(ValueSource::Value("b=2,a=1,c=3".into())),
            });
        }
        if let Some(features) = &mut spec.features
            && tc.draw(gs::booleans())
        {
            features.enabled.push("multi-site".into());
        }
        if let Some(hostname) = &mut spec.hostname
            && tc.draw(gs::booleans())
        {
            hostname.hostname = Some("https://keycloak.example.test:8443/auth".into());
        }
        let mut kc = Keycloak::new("example", spec);
        kc.metadata.namespace = Some("sso".into());
        kc
    }

    /// Everything built from `kc`, as written to the API server, without the random password.
    fn serialized(kc: &Keycloak, hashes: &Hashes) -> String {
        let mut secret = build_admin_secret(kc);
        secret.data.as_mut().unwrap().remove("password");
        let set = build_statefulset(kc, hashes, None, &[]).map_err(|error| error.to_string());
        serde_json::to_string(&(
            secret,
            <[Service; 2]>::from(build_services(kc)),
            set,
            build_ingress(kc),
            build_network_policy(kc),
        ))
        .unwrap()
    }

    // Intent: plan step 3, "serialization is deterministic". The second resource is the first as it
    // comes back from the API server.
    #[hegel::test(test_cases = 500)]
    fn built_objects_serialize_the_same_every_time(tc: TestCase) {
        let kc = tc.draw(any_keycloak());
        let map = || -> BTreeMap<String, String> {
            tc.draw(gs::hashmaps(gs::text(), gs::text()))
                .into_iter()
                .collect()
        };
        let hashes = Hashes {
            secrets: map(),
            config_maps: map(),
        };
        let read_back: Keycloak =
            serde_json::from_str(&serde_json::to_string(&kc).unwrap()).unwrap();

        assert_eq!(serialized(&kc, &hashes), serialized(&read_back, &hashes));
    }
}
