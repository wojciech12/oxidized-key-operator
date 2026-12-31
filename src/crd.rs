//! The `Keycloak` resource, limited to the fields this operator supports.
//! Field names follow the upstream CRD of the release in `hack/upstream-watch/release`.

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{ConfigMapKeySelector, SecretKeySelector};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Time;
use kube::CustomResource;
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(CustomResource, Serialize, Deserialize, Clone, Debug, JsonSchema)]
#[kube(
    group = "k8s.keycloak.org",
    version = "v2beta1",
    kind = "Keycloak",
    shortname = "kc",
    namespaced,
    status = "KeycloakStatus"
)]
#[serde(rename_all = "camelCase")]
pub struct KeycloakSpec {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instances: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_optimized: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub db: Option<DatabaseSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<HostnameSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ingress: Option<IngressSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub features: Option<FeatureSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache: Option<CacheSpec>,
    // A missing collection reads as empty, and an empty one is left out when written.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub truststores: BTreeMap<String, Truststore>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_options: Vec<ValueOrSecret>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<ValueOrSecret>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unsupported: Option<UnsupportedSpec>,
}

#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseSpec {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vendor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username_secret: Option<SecretKeySelector>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password_secret: Option<SecretKeySelector>,
}

#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct HttpSpec {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_secret: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct HostnameSpec {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strict: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strict_backchannel: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backchannel_dynamic: Option<bool>,
}

#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct IngressSpec {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_secret: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub annotations: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema)]
pub struct FeatureSpec {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enabled: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disabled: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct CacheSpec {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_map_file: Option<ConfigMapKeySelector>,
}

#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Truststore {
    // Upstream keeps this field although it does not use it, so manifests that set it still apply.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<TruststoreSource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_map: Option<TruststoreSource>,
}

#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema)]
pub struct TruststoreSource {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub optional: Option<bool>,
}

/// One entry of `additionalOptions` or `env`.
#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema)]
pub struct ValueOrSecret {
    pub name: String,
    // `flatten` puts the variant's key, `value` or `secret`, next to `name`.
    #[serde(flatten)]
    pub source: ValueSource,
}

#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub enum ValueSource {
    Value(String),
    Secret(SecretKeySelector),
}

#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct UnsupportedSpec {
    // Kept as raw JSON: the API server does not check it, and a typed field would make a mistake
    // in it fail the decoding of the whole resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "any_object")]
    pub pod_template: Option<Value>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct KeycloakStatus {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    #[serde(default)]
    pub conditions: Vec<Condition>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct Condition {
    pub r#type: String,
    pub status: ConditionStatus,
    #[serde(default)]
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_transition_time: Option<Time>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, JsonSchema)]
pub enum ConditionStatus {
    True,
    False,
    Unknown,
}

/// Stops the API server from pruning the fields inside an object the schema does not describe.
fn any_object(_: &mut SchemaGenerator) -> Schema {
    json_schema!({ "type": "object", "x-kubernetes-preserve-unknown-fields": true })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kube::CustomResourceExt;

    const EXAMPLE: &str = include_str!("../examples/keycloak.yaml");

    // Intent: plan step 1, "deserialize an example that uses only these fields and serialize it back".
    #[test]
    fn example_is_written_back_unchanged() {
        let written: Value = serde_saphyr::from_str(EXAMPLE).unwrap();
        let read: Keycloak = serde_saphyr::from_str(EXAMPLE).unwrap();

        assert_eq!(serde_json::to_value(read).unwrap(), written);
    }

    // Intent: plan section 3, "The CRD has no scale subresource", and the `status` one that the
    // operator writes.
    #[test]
    fn crd_has_the_status_subresource_and_no_scale() {
        let crd = serde_json::to_value(Keycloak::crd()).unwrap();
        let subresources = crd.pointer("/spec/versions/0/subresources").unwrap();

        assert_eq!(subresources, &serde_json::json!({"status": {}}));
    }

    // Intent: plan section 3, `unsupported.podTemplate` is a passthrough: the API server keeps what
    // the schema does not name, instead of pruning it.
    #[test]
    fn pod_template_keeps_the_fields_the_schema_does_not_name() {
        let crd = serde_json::to_value(Keycloak::crd()).unwrap();
        let template = crd
            .pointer("/spec/versions/0/schema/openAPIV3Schema/properties/spec/properties/unsupported/properties/podTemplate")
            .unwrap();

        assert_eq!(template["x-kubernetes-preserve-unknown-fields"], true);
    }

    // Intent: plan section 3, the resource supports these thirteen fields.
    #[test]
    fn crd_declares_the_thirteen_supported_fields() {
        let crd = serde_json::to_value(Keycloak::crd()).unwrap();
        let fields: Vec<&String> = crd
            .pointer("/spec/versions/0/schema/openAPIV3Schema/properties/spec/properties")
            .and_then(Value::as_object)
            .unwrap()
            .keys()
            .collect();

        assert_eq!(
            fields,
            [
                "additionalOptions",
                "cache",
                "db",
                "env",
                "features",
                "hostname",
                "http",
                "image",
                "ingress",
                "instances",
                "startOptimized",
                "truststores",
                "unsupported",
            ]
        );
    }
}
