//! The client resources, with the fields of the upstream CRDs without their two timestamps. A field
//! that is not set is left out of what Keycloak gets, which then takes its own default.

use k8s_openapi::api::core::v1::SecretKeySelector;
use kube::CustomResource;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::Condition;

// The names that Keycloak gives its own clients, as a rule for both kinds.
const NOT_BUILT_IN: &str = "!(self.metadata.name in ['account', 'account-console', 'admin-cli', 'broker', 'realm-management', 'security-admin-console', 'admin-permissions', '_system'])";
const BUILT_IN: &str = "metadata.name is the ID of a client built into Keycloak";

// Where the client of a resource is, of either kind. Not a doc comment, which the CRDs would show.
#[derive(Serialize, Deserialize, Clone, Debug, JsonSchema)]
pub struct ClientTarget {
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
}

#[derive(CustomResource, Serialize, Deserialize, Clone, Debug, JsonSchema)]
#[kube(
    group = "k8s.keycloak.org",
    version = "v2alpha1",
    kind = "KeycloakOIDCClient",
    namespaced,
    status = "ClientStatus",
    validation = Rule::new(NOT_BUILT_IN).message(BUILT_IN)
)]
pub struct KeycloakOIDCClientSpec {
    #[serde(flatten)]
    pub target: ClientTarget,
    /// The client, whose ID is the resource's name.
    pub client: OidcClient,
}

#[derive(CustomResource, Serialize, Deserialize, Clone, Debug, JsonSchema)]
#[kube(
    group = "k8s.keycloak.org",
    version = "v2alpha1",
    kind = "KeycloakSAMLClient",
    namespaced,
    status = "ClientStatus",
    validation = Rule::new(NOT_BUILT_IN).message(BUILT_IN)
)]
pub struct KeycloakSAMLClientSpec {
    #[serde(flatten)]
    pub target: ClientTarget,
    /// The client, whose ID is the resource's name.
    pub client: SamlClient,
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

/// A field that is not set takes Keycloak's default on a new client. Later writes keep what Keycloak
/// has for a single value, and empty a list.
#[derive(Serialize, Deserialize, Clone, Debug, Default, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SamlClient {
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_id_format: Option<NameIdFormat>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub force_name_id_format: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub include_authn_statement: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign_documents: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign_assertions: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_signature_required: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub force_post_binding: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub front_channel_logout: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<SignatureAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_canonicalization_method: Option<String>,
    /// The certificate of the client's signatures, as PEM without the header and footer lines.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_certificate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allow_ecp_flow: Option<bool>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum NameIdFormat {
    Email,
    Persistent,
    Transient,
    Username,
}

// Upstream's names.
#[allow(non_camel_case_types)]
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, JsonSchema)]
pub enum SignatureAlgorithm {
    DSA_SHA1,
    RSA_SHA1,
    RSA_SHA256,
    RSA_SHA256_MGF1,
    RSA_SHA512,
    RSA_SHA512_MGF1,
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
