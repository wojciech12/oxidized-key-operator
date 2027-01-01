//! Prints the CRDs the operator installs.

use kube::CustomResourceExt;
use oxidized_key_operator::crd::client::{KeycloakOIDCClient, KeycloakSAMLClient};
use oxidized_key_operator::crd::{Keycloak, KeycloakRealmImport};

fn main() -> Result<(), serde_saphyr::SerializeError> {
    for crd in [
        Keycloak::crd(),
        KeycloakRealmImport::crd(),
        KeycloakOIDCClient::crd(),
        KeycloakSAMLClient::crd(),
    ] {
        print!("---\n{}", serde_saphyr::to_string(&crd)?);
    }
    Ok(())
}
