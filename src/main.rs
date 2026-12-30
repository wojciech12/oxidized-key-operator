//! The `oxidized-key-operator` binary.

use kube::Client;
use oxidized_key_operator::controller;

#[tokio::main]
async fn main() -> Result<(), kube::Error> {
    // No colour codes: the log is read from a file.
    tracing_subscriber::fmt().with_ansi(false).init();
    // Inside a cluster, the ServiceAccount of the pod; outside, the current kubeconfig.
    controller::run(Client::try_default().await?).await;
    Ok(())
}
