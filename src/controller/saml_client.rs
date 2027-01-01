//! What `KeycloakSAMLClient` gives the loop of the client resources.

use k8s_openapi::api::core::v1::Secret;
use kube::ResourceExt;
use kube::api::Api;
use serde_json::Value;

use super::Error;
use super::client::{ClientResource, Desired};
use crate::builders::{build_saml_client, keep_unset};
use crate::crd::client::{ClientStatus, ClientTarget, KeycloakSAMLClient};

impl ClientResource for KeycloakSAMLClient {
    const FINALIZER: &'static str = "keycloaksamlclients.k8s.keycloak.org/finalizer";
    const PROTOCOL: &'static str = "saml";

    fn target(&self) -> &ClientTarget {
        &self.spec.target
    }

    fn client_status(&self) -> Option<&ClientStatus> {
        self.status.as_ref()
    }

    // No Secret: a SAML client has no client secret.
    async fn desired(&self, _: &Api<Secret>) -> Result<Desired, Error> {
        let body = build_saml_client(&self.name_any(), &self.spec.client);
        Ok(Desired { body, secret: None })
    }

    fn over(body: Value, found: &Value) -> Value {
        keep_unset(body, found)
    }
}
