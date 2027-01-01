//! The client resources, with the fields of the upstream CRDs without their two timestamps. A field
//! that is not set is left out of what Keycloak gets, which then takes its own default.

use k8s_openapi::api::core::v1::SecretKeySelector;
use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::Condition;

#[derive(CustomResource, Serialize, Deserialize, Clone, Debug, JsonSchema)]
#[kube(
    group = "k8s.keycloak.org",
    version = "v2alpha1",
    kind = "KeycloakOIDCClient",
    namespaced,
    status = "ClientStatus",
    validation = Rule::new("!(self.metadata.name in ['account', 'account-console', 'admin-cli', 'broker', 'realm-management', 'security-admin-console', 'admin-permissions', '_system'])")
        .message("metadata.name is the ID of a client built into Keycloak")
)]
pub struct KeycloakOIDCClientSpec {
    /// The `Keycloak`, in the same namespace, that gets the client.
    #[serde(rename = "keycloakCRName")]
    #[schemars(length(min = 1), extend("x-kubernetes-validations" = [
        {"rule": "self == oldSelf", "message": "keycloakCRName is immutable"}
    ]))]
    pub keycloak_cr_name: String,
    // Never master, whose clients can hold full rights over the server. Some databases compare
    // names without case, trailing spaces or accents. A dot segment would change the request path.
    #[schemars(length(min = 1, max = 255), extend("x-kubernetes-validations" = [
        {"rule": "self == oldSelf", "message": "realm is immutable"},
        {"rule": "self.matches('^[ -~]*$')", "message": "realm must be printable ASCII"},
        {"rule": "!self.matches('(?i)^master *$')", "message": "realm master is not allowed"},
        {"rule": "self != '.' && self != '..'", "message": "realm cannot be . or .."}
    ]))]
    pub realm: String,
    /// The client, whose ID is the resource's name.
    pub client: OidcClient,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OidcClient {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// A client is disabled unless this is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub login_flows: Vec<LoginFlow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<OidcAuth>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub web_origins: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub service_account_roles: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LoginFlow {
    Ciba,
    Device,
    DirectGrant,
    Implicit,
    ServiceAccount,
    Standard,
    TokenExchange,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct OidcAuth {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// The client secret, from a Secret labeled `operator.keycloak.org/kind: KeycloakOIDCClient`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_ref: Option<SecretKeySelector>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
}

/// The status of a client resource of either kind.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ClientStatus {
    /// Keycloak's own identifier of the client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    /// The generation last written to Keycloak.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    #[serde(default)]
    pub conditions: Vec<Condition>,
}
