// Used by the loop of the client resources, which the next commits add.
#![allow(dead_code)]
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

    /// Keycloak's identifier of the client, or `None` if there is no client. It asks by the ID's own
    /// path, so that the server matches the ID as it does on a write.
    pub(super) async fn find(&self, realm: &str, id: &str) -> Result<Option<String>, ApiError> {
        match self
            .client(Method::GET, realm, id, String::new(), None)
            .await
        {
            Ok(found) => uuid(&found).map(Some),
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
