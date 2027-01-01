//! What `KeycloakOIDCClient` gives the loop of the client resources.

use k8s_openapi::api::core::v1::Secret;
use kube::api::Api;
use kube::{Resource, ResourceExt};

use super::Error;
use super::client::{ClientResource, Desired, client_secret};
use crate::builders::build_oidc_client;
use crate::crd::client::{ClientStatus, KeycloakOIDCClient};

impl ClientResource for KeycloakOIDCClient {
    const FINALIZER: &'static str = "keycloakoidcclients.k8s.keycloak.org/finalizer";

    fn target(&self) -> (&str, &str) {
        (&self.spec.keycloak_cr_name, &self.spec.realm)
    }

    fn client_status(&self) -> Option<&ClientStatus> {
        self.status.as_ref()
    }

    async fn desired(&self, secrets: &Api<Secret>) -> Result<Desired, Error> {
        let auth = self.spec.client.auth.as_ref();
        let secret = match auth.and_then(|auth| auth.secret_ref.as_ref()) {
            Some(selector) => client_secret(secrets, &Self::kind(&()), selector).await?,
            None => None,
        };
        let value = secret.as_ref().map(|s| s.value.as_str());
        let body = build_oidc_client(&self.name_any(), &self.spec.client, value);
        Ok(Desired { body, secret })
    }
}
