//! The representation of an OIDC client, as Keycloak's Client Admin API v2 takes it.

use serde_json::{Value, json};

use crate::crd::client::OidcClient;

/// `secret` is the client secret that `auth.secretRef` names. No field is `null`, which Keycloak
/// answers with an error of its own.
pub fn build_oidc_client(id: &str, client: &OidcClient, secret: Option<&str>) -> Value {
    let mut body = json!(client);
    body["clientId"] = json!(id);
    body["protocol"] = json!("openid-connect");
    // As upstream: a client is disabled unless the resource enables it.
    body["enabled"] = json!(client.enabled.unwrap_or(false));
    if let Some(auth) = body.get_mut("auth").and_then(Value::as_object_mut) {
        auth.remove("secretRef");
        if let Some(secret) = secret {
            auth.insert("secret".into(), secret.into());
        }
    }
    body
}

#[cfg(test)]
mod tests {
    use hegel::TestCase;
    use hegel::generators as gs;
    use k8s_openapi::api::core::v1::SecretKeySelector;

    use super::*;
    use crate::crd::client::{LoginFlow, OidcAuth};

    const FLOWS: [(LoginFlow, &str); 7] = [
        (LoginFlow::Ciba, "CIBA"),
        (LoginFlow::Device, "DEVICE"),
        (LoginFlow::DirectGrant, "DIRECT_GRANT"),
        (LoginFlow::Implicit, "IMPLICIT"),
        (LoginFlow::ServiceAccount, "SERVICE_ACCOUNT"),
        (LoginFlow::Standard, "STANDARD"),
        (LoginFlow::TokenExchange, "TOKEN_EXCHANGE"),
    ];

    // Intent: the plan, what Keycloak gets is the resource's client under the resource's name, with
    // the official field names, disabled unless enabled, no `null`, and the client secret in the
    // place of the reference to it.
    #[hegel::test(test_cases = 500)]
    fn keycloak_gets_what_the_resource_sets(tc: TestCase) {
        let text = || tc.draw(gs::optional(gs::text()));
        let list = || tc.draw(gs::vecs(gs::text()).max_size(3));
        let flows = tc.draw(gs::vecs(gs::sampled_from(FLOWS.to_vec())).max_size(3));
        let auth = tc.draw(gs::booleans()).then(|| OidcAuth {
            method: text(),
            secret_ref: tc.draw(gs::booleans()).then(|| SecretKeySelector {
                name: tc.draw(gs::text()),
                key: tc.draw(gs::text()),
                optional: tc.draw(gs::optional(gs::booleans())),
            }),
            certificate: text(),
        });
        let client = OidcClient {
            display_name: text(),
            description: text(),
            enabled: tc.draw(gs::optional(gs::booleans())),
            app_url: text(),
            redirect_uris: list(),
            roles: list(),
            login_flows: flows.iter().map(|(flow, _)| *flow).collect(),
            auth: auth.clone(),
            web_origins: list(),
            service_account_roles: list(),
        };
        let id = tc.draw(gs::text());
        let secret = tc.draw(gs::optional(gs::text()));

        let body = build_oidc_client(&id, &client, secret.as_deref());
        tc.note(&format!("{body:#}"));

        let mut expected = serde_json::Map::new();
        expected.insert("clientId".into(), json!(id));
        expected.insert("protocol".into(), json!("openid-connect"));
        expected.insert("enabled".into(), json!(client.enabled == Some(true)));
        for (name, value) in [
            ("displayName", &client.display_name),
            ("description", &client.description),
            ("appUrl", &client.app_url),
        ] {
            if let Some(value) = value {
                expected.insert(name.into(), json!(value));
            }
        }
        for (name, values) in [
            ("redirectUris", &client.redirect_uris),
            ("roles", &client.roles),
            ("webOrigins", &client.web_origins),
            ("serviceAccountRoles", &client.service_account_roles),
        ] {
            if !values.is_empty() {
                expected.insert(name.into(), json!(values));
            }
        }
        if !flows.is_empty() {
            let names: Vec<&str> = flows.iter().map(|(_, name)| *name).collect();
            expected.insert("loginFlows".into(), json!(names));
        }
        if let Some(auth) = &auth {
            let mut fields = serde_json::Map::new();
            for (name, value) in [
                ("method", &auth.method),
                ("certificate", &auth.certificate),
                ("secret", &secret),
            ] {
                if let Some(value) = value {
                    fields.insert(name.into(), json!(value));
                }
            }
            expected.insert("auth".into(), fields.into());
        }
        assert_eq!(body, Value::Object(expected));
    }
}
