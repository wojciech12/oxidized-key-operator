//! The calls to one Keycloak: a sign-in at the realm `master`, then its Client Admin API v2.
//! An error reaches the resource's status and the log, so it holds no URL and nothing secret.

use std::error::Error as _;
use std::sync::Arc;
use std::time::Duration;

use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Limited};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use serde_json::Value;

const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub(super) enum ApiError {
    /// Keycloak answered with an error.
    #[error("Keycloak answered {0}{1}")]
    Refused(StatusCode, String),
    /// No usable answer: Keycloak may have done what was asked.
    #[error("{0}")]
    Failed(String),
}

impl ApiError {
    /// Whether Keycloak surely did not do what was asked. After a 5xx it may have.
    pub(super) fn refused(&self) -> bool {
        matches!(self, Self::Refused(status, _) if status.is_client_error())
    }
}

pub(super) struct AdminApi {
    http: hyper_util::client::legacy::Client<HttpsConnector<HttpConnector>, String>,
    url: String,
    token: String,
    /// What no error may repeat.
    private: Vec<String>,
}

impl AdminApi {
    /// Signs in with a service account of the realm `master`. `url` ends before `/realms`. Over
    /// HTTPS only a server that shows `certificate` is trusted. No proxy is used.
    pub(super) async fn sign_in(
        url: String,
        certificate: Option<CertificateDer<'static>>,
        client_id: &str,
        client_secret: &str,
        mut private: Vec<String>,
    ) -> Result<Self, ApiError> {
        let provider = provider();
        let tls = ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|error| ApiError::Failed(error.to_string()))?;
        let tls = match certificate {
            Some(certificate) => {
                tls.dangerous()
                    .with_custom_certificate_verifier(Arc::new(Pinned {
                        certificate,
                        provider,
                    }))
            }
            // No certificate to trust, so no HTTPS.
            None => tls.with_root_certificates(RootCertStore::empty()),
        };
        let https = HttpsConnectorBuilder::new()
            .with_tls_config(tls.with_no_client_auth())
            .https_or_http()
            .enable_http1()
            .build();
        private.extend([client_id.to_owned(), client_secret.to_owned()]);
        let mut api = Self {
            http: hyper_util::client::legacy::Client::builder(TokioExecutor::new()).build(https),
            url,
            token: String::new(),
            private,
        };
        let form = form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("grant_type", "client_credentials"),
                ("client_id", client_id),
                ("client_secret", client_secret),
            ])
            .finish();
        let path = "/realms/master/protocol/openid-connect/token";
        let kind = "application/x-www-form-urlencoded";
        let answer = api.send(Method::POST, path, kind, form, None).await?;
        let token = answer["access_token"].as_str();
        let token = token.ok_or_else(|| ApiError::Failed("the sign-in gave no token".into()))?;
        api.token = token.into();
        api.private.push(token.into());
        Ok(api)
    }

    /// The client as Keycloak has it, with its `uuid`, or `None` if there is no client. It asks by
    /// the ID's own path, so that the server matches the ID as it does on a write.
    pub(super) async fn find(&self, realm: &str, id: &str) -> Result<Option<Value>, ApiError> {
        match self
            .client(Method::GET, realm, id, String::new(), None)
            .await
        {
            Ok(found) => uuid(&found).map(|_| Some(found)),
            Err(ApiError::Refused(StatusCode::NOT_FOUND, _)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Creates or replaces the client. `secret` is the client secret within `body`.
    pub(super) async fn put(
        &self,
        realm: &str,
        id: &str,
        body: &Value,
        secret: Option<&str>,
    ) -> Result<String, ApiError> {
        let saved = self
            .client(Method::PUT, realm, id, body.to_string(), secret)
            .await?;
        uuid(&saved)
    }

    /// A client that is not there counts as deleted.
    pub(super) async fn delete(&self, realm: &str, id: &str) -> Result<(), ApiError> {
        match self
            .client(Method::DELETE, realm, id, String::new(), None)
            .await
        {
            Ok(_) | Err(ApiError::Refused(StatusCode::NOT_FOUND, _)) => Ok(()),
            Err(error) => Err(error),
        }
    }

    async fn client(
        &self,
        method: Method,
        realm: &str,
        id: &str,
        body: String,
        secret: Option<&str>,
    ) -> Result<Value, ApiError> {
        let path = format!("/admin/api/{}/clients/v2/{}", segment(realm), segment(id));
        self.send(method, &path, "application/json", body, secret)
            .await
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        content_type: &str,
        body: String,
        secret: Option<&str>,
    ) -> Result<Value, ApiError> {
        let mut request = Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.url))
            .header(header::CONTENT_TYPE, content_type);
        if !self.token.is_empty() {
            request = request.header(header::AUTHORIZATION, format!("Bearer {}", self.token));
        }
        let request = request
            .body(body)
            .map_err(|_| ApiError::Failed("the server's address is not a valid URL".into()))?;
        let answer = async {
            let response = self.http.request(request).await.map_err(|error| {
                // The causes say what is wrong, and name no URL.
                let mut text = format!("cannot reach Keycloak: {error}");
                let mut cause = error.source();
                while let Some(next) = cause {
                    text = format!("{text}: {next}");
                    cause = next.source();
                }
                ApiError::Failed(text)
            })?;
            let status = response.status();
            let body = Limited::new(response.into_body(), 1 << 20).collect().await;
            let body =
                body.map_err(|_| ApiError::Failed("cannot read Keycloak's answer".into()))?;
            Ok((status, body.to_bytes()))
        };
        let (status, answer) = tokio::time::timeout(TIMEOUT, answer)
            .await
            .map_err(|_| ApiError::Failed("Keycloak did not answer in time".into()))??;
        if !status.is_success() {
            let private = self.private.iter().map(String::as_str).chain(secret);
            let text = shown(&String::from_utf8_lossy(&answer), private);
            return Err(ApiError::Refused(status, text));
        }
        // A deletion is answered with no body.
        Ok(serde_json::from_slice(&answer).unwrap_or_default())
    }
}

/// An answer without one must not read as no client, which would be written over without the
/// take-over annotation.
fn uuid(client: &Value) -> Result<String, ApiError> {
    let uuid = client["uuid"].as_str().map(str::to_owned);
    uuid.ok_or_else(|| ApiError::Failed("Keycloak's answer has no uuid".into()))
}

/// One segment of a path. Its space is `%20`: a `+` there is a plus sign.
fn segment(text: &str) -> String {
    let encoded: String = form_urlencoded::byte_serialize(text.as_bytes()).collect();
    encoded.replace('+', "%20")
}

/// The start of an error answer, or nothing of it if it repeats a private value.
fn shown<'a>(answer: &str, private: impl Iterator<Item = &'a str>) -> String {
    // Read as JSON too, so that no way of escaping hides a value.
    let decoded: Value = serde_json::from_str(answer).unwrap_or_default();
    for value in private.filter(|value| !value.is_empty()) {
        if answer.contains(value) || holds(&decoded, value) {
            return " (its text is left out, as it repeats a private value)".into();
        }
    }
    let start: String = answer.chars().take(300).collect();
    if start.is_empty() {
        start
    } else {
        format!(": {start}")
    }
}

/// Whether a string anywhere in `json` contains `value`.
fn holds(json: &Value, value: &str) -> bool {
    match json {
        Value::String(text) => text.contains(value),
        Value::Array(items) => items.iter().any(|item| holds(item, value)),
        Value::Object(fields) => fields
            .iter()
            .any(|(name, item)| name.contains(value) || holds(item, value)),
        _ => false,
    }
}

// rustls deprecates `ring` for lacking post-quantum key exchange. Its other provider, `aws-lc-rs`,
// is a crate this build does not have.
#[expect(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Trusts one certificate, whatever names, dates or issuer it has: the one Keycloak was given.
#[derive(Debug)]
struct Pinned {
    certificate: CertificateDer<'static>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if *certificate == self.certificate {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(CertificateError::UnknownIssuer.into())
        }
    }

    // The signatures are still checked: they show that the server holds the certificate's key.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, certificate, signature, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, certificate, signature, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use hegel::TestCase;
    use hegel::generators as gs;
    use rustls::pki_types::pem::PemObject;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    // Intent: the plan, nothing secret in the status or the log, which get an error's text.
    #[hegel::test(test_cases = 1000)]
    fn an_error_answer_never_repeats_a_private_value(tc: TestCase) {
        let secret = tc.draw(gs::text().min_size(1));
        let around = tc.draw(gs::text().max_size(20));
        // Past the part that is shown, too.
        let padding = "x".repeat(tc.draw(gs::integers::<usize>().max_value(400)));
        let held = format!("{padding}{around}{secret}{around}");
        let answer = match tc.draw(gs::integers::<u8>().max_value(3)) {
            0 => held,
            1 => json!({"error": "invalid", "error_description": held}).to_string(),
            2 => json!({"violations": [{"field": {held: 1}}]}).to_string(),
            // Every character escaped, as a JSON writer may.
            _ => {
                let escaped: String = held.encode_utf16().map(|c| format!("\\u{c:04x}")).collect();
                format!("{{\"error\":\"{escaped}\"}}")
            }
        };
        let mut private: Vec<String> = tc.draw(gs::vecs(gs::text()).max_size(3));
        let at = tc.draw(gs::integers::<usize>().max_value(private.len()));
        private.insert(at, secret);

        let text = shown(&answer, private.iter().map(String::as_str));

        assert_eq!(
            text,
            " (its text is left out, as it repeats a private value)"
        );
    }

    // Intent: the plan, an error says what Keycloak answered, cut short.
    #[hegel::test(test_cases = 500)]
    fn an_error_answer_without_a_private_value_is_shown(tc: TestCase) {
        let padding = "é".repeat(tc.draw(gs::integers::<usize>().max_value(400)));
        let said = format!("{padding}{}", tc.draw(gs::text()));
        let answer = if tc.draw(gs::booleans()) {
            json!({ "error": said }).to_string()
        } else {
            said
        };
        tc.assume(!answer.contains("S3CRET"));
        let decoded: Value = serde_json::from_str(&answer).unwrap_or_default();
        tc.assume(!decoded.to_string().contains("S3CRET"));

        // A value longer than the answer cannot be in it.
        let longer = format!("{answer}x");
        let text = shown(&answer, ["S3CRET", "", &longer].into_iter());

        assert_eq!(text.is_empty(), answer.is_empty(), "{text}");
        let start = text.strip_prefix(": ").unwrap_or_default();
        assert!(answer.starts_with(start), "{text}");
        assert_eq!(start.chars().count(), answer.chars().count().min(300));
    }

    // Intent: the plan, realm names are printable ASCII and reach Keycloak as one path segment.
    #[hegel::test(test_cases = 1000)]
    fn a_realm_name_stays_one_segment(tc: TestCase) {
        let realm = tc.draw(gs::from_regex("[ -~]{1,255}").fullmatch(true));
        // The CRD refuses the dot segments.
        tc.assume(realm != "." && realm != "..");

        let encoded = segment(&realm);

        let mut bytes = encoded.bytes();
        let mut decoded = Vec::new();
        while let Some(byte) = bytes.next() {
            if byte == b'%' {
                let hex = [bytes.next().unwrap(), bytes.next().unwrap()];
                let hex = std::str::from_utf8(&hex).unwrap();
                decoded.push(u8::from_str_radix(hex, 16).unwrap());
            } else {
                // Nothing that ends the segment, and no `+`, which is no space in a path.
                assert!(byte.is_ascii_alphanumeric() || b"*-._".contains(&byte));
                decoded.push(byte);
            }
        }
        assert_eq!(String::from_utf8(decoded).unwrap(), realm);
    }

    // Intent: the plan, only the exact first certificate of `tls.crt` is trusted, whatever another
    // one names.
    #[test]
    fn only_the_pinned_certificate_is_trusted() {
        let read = |pem: &str| CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        let pinned = Pinned {
            certificate: read(include_str!("testdata/keycloak.crt")),
            provider: provider(),
        };
        let trusts = |certificate: &CertificateDer<'_>| {
            let name = ServerName::try_from("keycloak.example.test").unwrap();
            pinned
                .verify_server_cert(certificate, &[], &name, &[], UnixTime::now())
                .is_ok()
        };

        assert!(trusts(&read(include_str!("testdata/keycloak.crt"))));
        assert!(!trusts(&read(include_str!("testdata/other.crt"))));
    }

    /// Whether the headers and the body they announce have arrived.
    fn whole(request: &str) -> bool {
        request.split_once("\r\n\r\n").is_some_and(|(head, body)| {
            let length = head.lines().find_map(|line| {
                line.to_ascii_lowercase()
                    .strip_prefix("content-length:")?
                    .trim()
                    .parse()
                    .ok()
            });
            body.len() >= length.unwrap_or(0)
        })
    }

    /// A stand-in Keycloak: gives `answers` in turn, one to a connection, and returns the request
    /// lines it got.
    async fn stand_in(
        answers: Vec<(u16, &'static str)>,
    ) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let mut lines = Vec::new();
            for (status, body) in answers {
                let (mut stream, _) = listener.accept().await.unwrap();
                // All of it: closing with bytes unread would reset the connection.
                let mut request = String::new();
                while !whole(&request) {
                    let mut part = [0; 1024];
                    let read = stream.read(&mut part).await.unwrap();
                    assert!(read > 0, "the request ended early: {request}");
                    request.push_str(&String::from_utf8_lossy(&part[..read]));
                }
                lines.push(request.lines().next().unwrap_or_default().to_owned());
                let answer = format!(
                    "HTTP/1.1 {status} x\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(answer.as_bytes()).await.unwrap();
            }
            lines
        });
        (url, server)
    }

    // Intent: the plan, a claim goes back only when the server refused the write: after a server
    // error the client may be there, and stays the resource's own.
    #[test]
    fn only_a_client_error_says_that_nothing_was_done() {
        let refused = |status| ApiError::Refused(status, String::new()).refused();
        assert!(refused(StatusCode::BAD_REQUEST));
        assert!(refused(StatusCode::FORBIDDEN));
        assert!(!refused(StatusCode::INTERNAL_SERVER_ERROR));
        assert!(!refused(StatusCode::GATEWAY_TIMEOUT));
        assert!(!ApiError::Failed("Keycloak did not answer in time".into()).refused());
    }

    // Intent: the plan, no secret in an error: neither the account's, nor the token, nor the client
    // secret that was sent.
    #[tokio::test]
    async fn an_echoed_secret_is_left_out() {
        let (url, server) = stand_in(vec![
            (200, r#"{"access_token":"token-1"}"#),
            (400, r#"{"error":"bad secret client-s3cret"}"#),
            (400, r#"{"error":"bad password account-password"}"#),
            (401, r#"{"error":"bad token token-1"}"#),
        ])
        .await;
        let api = AdminApi::sign_in(url, None, "operator", "account-password", Vec::new())
            .await
            .unwrap();
        let mut errors = Vec::new();
        let body = json!({});
        let put = api.put("demo", "demo-app", &body, Some("client-s3cret"));
        errors.push(put.await.unwrap_err().to_string());
        errors.push(api.find("demo", "demo-app").await.unwrap_err().to_string());
        errors.push(
            api.delete("demo", "demo-app")
                .await
                .unwrap_err()
                .to_string(),
        );

        let left_out = " (its text is left out, as it repeats a private value)";
        assert_eq!(
            errors,
            ["400 Bad Request", "400 Bad Request", "401 Unauthorized"]
                .map(|status| format!("Keycloak answered {status}{left_out}"))
        );
        server.await.unwrap();
    }

    // Intent: the plan, look the client up by its own path; 404 is no client and a done deletion;
    // any other refusal is an error. An answer without `uuid` is not "no client".
    #[tokio::test]
    async fn only_404_means_there_is_no_client() {
        let (url, server) = stand_in(vec![
            (200, r#"{"access_token":"token-1"}"#),
            (404, r#"{"error":"Could not find client"}"#),
            (200, r#"{"clientId":"demo-app"}"#),
            (200, r#"{"uuid":"6f1c"}"#),
            (404, r#"{"error":"Could not find client"}"#),
            (403, r#"{"error":"HTTP 403 Forbidden"}"#),
            (403, r#"{"error":"HTTP 403 Forbidden"}"#),
        ])
        .await;
        let api = AdminApi::sign_in(url, None, "operator", "account-password", Vec::new())
            .await
            .unwrap();

        assert_eq!(api.find("my realm", "demo-app").await.unwrap(), None);
        let no_uuid = api.find("demo", "demo-app").await.unwrap_err();
        assert_eq!(no_uuid.to_string(), "Keycloak's answer has no uuid");
        let saved = api.put("demo", "demo-app", &json!({}), None).await;
        assert_eq!(saved.unwrap(), "6f1c");
        api.delete("demo", "demo-app").await.unwrap();
        let refused = api.delete("demo", "demo-app").await.unwrap_err();
        assert!(refused.refused());
        assert_eq!(
            refused.to_string(),
            r#"Keycloak answered 403 Forbidden: {"error":"HTTP 403 Forbidden"}"#
        );

        // A client the account may not see is not "no client".
        assert!(api.find("demo", "demo-app").await.is_err());

        let lines = server.await.unwrap();
        assert_eq!(
            lines[1],
            "GET /admin/api/my%20realm/clients/v2/demo-app HTTP/1.1"
        );
        assert_eq!(lines[3], "PUT /admin/api/demo/clients/v2/demo-app HTTP/1.1");
        assert_eq!(
            lines[5],
            "DELETE /admin/api/demo/clients/v2/demo-app HTTP/1.1"
        );
    }
}
