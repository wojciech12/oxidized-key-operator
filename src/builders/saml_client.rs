//! The representation of a SAML client, as Keycloak's Client Admin API v2 takes it.

use serde_json::{Value, json};

use crate::crd::client::SamlClient;

/// No field is `null`, which Keycloak answers with an error of its own.
pub fn build_saml_client(id: &str, client: &SamlClient) -> Value {
    let mut body = json!(client);
    body["clientId"] = json!(id);
    body["protocol"] = json!("saml");
    // As upstream: a client is disabled unless the resource enables it.
    body["enabled"] = json!(client.enabled.unwrap_or(false));
    body
}

/// Adds to `body` the single values of `found`, the client that Keycloak has, which `body` does not
/// set. A write is the whole client, and Keycloak applies its SAML defaults only when it makes one:
/// without them it would drop the signing certificate and the signing settings, and stop requiring
/// signed requests. A list is not kept: one that the resource does not set is emptied.
pub fn keep_unset(mut body: Value, found: &Value) -> Value {
    // A client of another protocol can hold a secret, and Keycloak refuses the change anyway.
    if found["protocol"] != body["protocol"] {
        return body;
    }
    let (Some(fields), Some(found)) = (body.as_object_mut(), found.as_object()) else {
        return body;
    };
    for (name, value) in found {
        // Keycloak's own, which it sets itself.
        let own = ["uuid", "createdTimestamp", "updatedTimestamp"].contains(&name.as_str());
        if !own && !value.is_array() && !value.is_null() {
            fields.entry(name).or_insert_with(|| value.clone());
        }
    }
    body
}

#[cfg(test)]
mod tests {
    use hegel::generators as gs;
    use hegel::{Generator, TestCase};
    use serde_json::Map;

    use super::*;
    use crate::crd::client::{NameIdFormat, SignatureAlgorithm};

    const FORMATS: [(NameIdFormat, &str); 4] = [
        (NameIdFormat::Email, "email"),
        (NameIdFormat::Persistent, "persistent"),
        (NameIdFormat::Transient, "transient"),
        (NameIdFormat::Username, "username"),
    ];

    const ALGORITHMS: [(SignatureAlgorithm, &str); 6] = [
        (SignatureAlgorithm::DSA_SHA1, "DSA_SHA1"),
        (SignatureAlgorithm::RSA_SHA1, "RSA_SHA1"),
        (SignatureAlgorithm::RSA_SHA256, "RSA_SHA256"),
        (SignatureAlgorithm::RSA_SHA256_MGF1, "RSA_SHA256_MGF1"),
        (SignatureAlgorithm::RSA_SHA512, "RSA_SHA512"),
        (SignatureAlgorithm::RSA_SHA512_MGF1, "RSA_SHA512_MGF1"),
    ];

    // Intent: the plan, what Keycloak gets is the resource's client under the resource's name, with
    // the official field names and values, disabled unless enabled, and no `null`.
    #[hegel::test(test_cases = 500)]
    fn keycloak_gets_what_the_saml_resource_sets(tc: TestCase) {
        let text = || tc.draw(gs::optional(gs::text()));
        let list = || tc.draw(gs::vecs(gs::text()));
        let flag = || tc.draw(gs::optional(gs::booleans()));
        let format = tc.draw(gs::optional(gs::sampled_from(FORMATS.to_vec())));
        let algorithm = tc.draw(gs::optional(gs::sampled_from(ALGORITHMS.to_vec())));
        let client = SamlClient {
            display_name: text(),
            description: text(),
            enabled: flag(),
            app_url: text(),
            redirect_uris: list(),
            roles: list(),
            name_id_format: format.map(|(format, _)| format),
            force_name_id_format: flag(),
            include_authn_statement: flag(),
            sign_documents: flag(),
            sign_assertions: flag(),
            client_signature_required: flag(),
            force_post_binding: flag(),
            front_channel_logout: flag(),
            signature_algorithm: algorithm.map(|(algorithm, _)| algorithm),
            signature_canonicalization_method: text(),
            signing_certificate: text(),
            allow_ecp_flow: flag(),
        };
        let id = tc.draw(gs::text());

        let body = build_saml_client(&id, &client);
        tc.note(&format!("{body:#}"));

        let mut expected = Map::new();
        expected.insert("clientId".into(), json!(id));
        expected.insert("protocol".into(), json!("saml"));
        expected.insert("enabled".into(), json!(client.enabled == Some(true)));
        for (name, value) in [
            ("displayName", &client.display_name),
            ("description", &client.description),
            ("appUrl", &client.app_url),
            (
                "signatureCanonicalizationMethod",
                &client.signature_canonicalization_method,
            ),
            ("signingCertificate", &client.signing_certificate),
        ] {
            if let Some(value) = value {
                expected.insert(name.into(), json!(value));
            }
        }
        for (name, value) in [
            ("forceNameIdFormat", client.force_name_id_format),
            ("includeAuthnStatement", client.include_authn_statement),
            ("signDocuments", client.sign_documents),
            ("signAssertions", client.sign_assertions),
            ("clientSignatureRequired", client.client_signature_required),
            ("forcePostBinding", client.force_post_binding),
            ("frontChannelLogout", client.front_channel_logout),
            ("allowEcpFlow", client.allow_ecp_flow),
        ] {
            if let Some(value) = value {
                expected.insert(name.into(), json!(value));
            }
        }
        for (name, values) in [
            ("redirectUris", &client.redirect_uris),
            ("roles", &client.roles),
        ] {
            if !values.is_empty() {
                expected.insert(name.into(), json!(values));
            }
        }
        if let Some((_, name)) = format {
            expected.insert("nameIdFormat".into(), json!(name));
        }
        if let Some((_, name)) = algorithm {
            expected.insert("signatureAlgorithm".into(), json!(name));
        }
        assert_eq!(body, Value::Object(expected));
    }

    // Names of Keycloak's own representation of a client, so that found and set ones often meet.
    const NAMES: [&str; 10] = [
        "uuid",
        "createdTimestamp",
        "updatedTimestamp",
        "description",
        "signDocuments",
        "signingCertificate",
        "signatureAlgorithm",
        "redirectUris",
        "roles",
        "enabled",
    ];

    // Intent: the task's ask, a change keeps the single values of Keycloak that the resource leaves
    // unset, such as the signing certificate, while an unset list is emptied; what the resource sets
    // is written; nothing of a client of another protocol is sent.
    #[hegel::test(test_cases = 1000)]
    fn a_change_keeps_only_the_unset_single_values(tc: TestCase) {
        let name = || {
            hegel::one_of!(
                gs::sampled_from(NAMES.to_vec()).map(String::from),
                gs::text()
            )
        };
        let value = || {
            hegel::one_of!(
                gs::text().map(Value::from),
                gs::booleans().map(Value::from),
                gs::integers::<i64>().map(Value::from),
                gs::vecs(gs::text()).map(Value::from),
                gs::just(Value::Null)
            )
        };
        let map = || {
            let entries = tc.draw(gs::vecs(gs::tuples!(name(), value())));
            entries.into_iter().collect::<Map<String, Value>>()
        };
        let mut set = map();
        set.retain(|_, value| !value.is_null());
        set.insert("protocol".into(), json!("saml"));
        let mut found = map();
        let protocol = tc.draw(gs::sampled_from(vec!["saml", "openid-connect"]));
        found.insert("protocol".into(), json!(protocol));

        let written = keep_unset(set.clone().into(), &found.clone().into());
        tc.note(&format!("{written:#}"));

        if protocol != "saml" {
            assert_eq!(written, Value::Object(set));
            return;
        }
        let server = ["uuid", "createdTimestamp", "updatedTimestamp"];
        let mut expected = set;
        for (name, value) in found {
            let single = !value.is_array() && !value.is_null();
            if single && !server.contains(&name.as_str()) && !expected.contains_key(&name) {
                expected.insert(name, value);
            }
        }
        assert_eq!(written, Value::Object(expected));
    }
}
