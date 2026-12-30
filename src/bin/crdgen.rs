//! Prints the CRD the operator installs.

use kube::CustomResourceExt;
use oxidized_key_operator::crd::Keycloak;

fn main() -> Result<(), serde_saphyr::SerializeError> {
    print!("{}", serde_saphyr::to_string(&Keycloak::crd())?);
    Ok(())
}
