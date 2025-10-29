//! TLS configuration for HTTPS connections with mTLS support.

use std::fs;
use std::path::PathBuf;

use reportify::{whatever, ResultExt};
use ureq::tls::{parse_pem, ClientCert, PemItem, RootCerts};

use crate::system::SystemResult;

/// TLS configuration for HTTP connections with optional mTLS.
#[derive(Debug, Clone)]
pub struct TlsConfig {
    /// Path to client certificate PEM file for mTLS authentication.
    pub client_cert: Option<PathBuf>,
    /// Path to client private key PEM file for mTLS authentication.
    pub client_key: Option<PathBuf>,
    /// Path to custom CA certificate bundle for server verification.
    pub ca_cert: Option<PathBuf>,
}

impl TlsConfig {
    /// Create a new TLS configuration.
    pub fn new(
        client_cert: Option<PathBuf>,
        client_key: Option<PathBuf>,
        ca_cert: Option<PathBuf>,
    ) -> Self {
        Self {
            client_cert,
            client_key,
            ca_cert,
        }
    }

    /// Check if any TLS configuration is present.
    pub fn is_some(&self) -> bool {
        self.client_cert.is_some() || self.client_key.is_some() || self.ca_cert.is_some()
    }

    /// Build a ureq TlsConfig from this TLS configuration.
    pub fn build_ureq_tls_config(&self) -> SystemResult<ureq::tls::TlsConfig> {
        // Check if both cert and key are provided for mTLS
        if self.client_cert.is_some() != self.client_key.is_some() {
            return Err(whatever!(
                "both --client-cert and --client-key must be provided together for mTLS"
            ));
        }

        let mut builder = ureq::tls::TlsConfig::builder();

        // Configure root certificates
        if let Some(ca_cert_path) = &self.ca_cert {
            let ca_pem_data = fs::read(ca_cert_path)
                .whatever("failed to read CA certificate file")
                .with_info(|_| format!("path: {}", ca_cert_path.display()))?;

            let ca_items: Vec<_> = parse_pem(&ca_pem_data)
                .collect::<Result<_, _>>()
                .whatever("failed to parse CA certificate PEM")?;

            let ca_certs: Vec<_> = ca_items
                .into_iter()
                .filter_map(|item| match item {
                    PemItem::Certificate(cert) => Some(cert),
                    _ => None,
                })
                .collect();

            if ca_certs.is_empty() {
                return Err(whatever!("no certificates found in CA certificate file")
                    .with_info(format!("path: {}", ca_cert_path.display())));
            }

            builder = builder.root_certs(RootCerts::Specific(ca_certs.into()));
        } else {
            // Use default WebPKI roots
            builder = builder.root_certs(RootCerts::WebPki);
        }

        // Configure client certificate for mTLS
        if let (Some(cert_path), Some(key_path)) = (&self.client_cert, &self.client_key) {
            let cert_pem_data = fs::read(cert_path)
                .whatever("failed to read client certificate file")
                .with_info(|_| format!("path: {}", cert_path.display()))?;

            let cert_items: Vec<_> = parse_pem(&cert_pem_data)
                .collect::<Result<_, _>>()
                .whatever("failed to parse client certificate PEM")?;

            let certs: Vec<_> = cert_items
                .into_iter()
                .filter_map(|item| match item {
                    PemItem::Certificate(cert) => Some(cert),
                    _ => None,
                })
                .collect();

            if certs.is_empty() {
                return Err(
                    whatever!("no certificates found in client certificate file")
                        .with_info(format!("path: {}", cert_path.display())),
                );
            }

            let key_pem_data = fs::read(key_path)
                .whatever("failed to read private key file")
                .with_info(|_| format!("path: {}", key_path.display()))?;

            let key_items: Vec<_> = parse_pem(&key_pem_data)
                .collect::<Result<_, _>>()
                .whatever("failed to parse private key PEM")?;

            let key = key_items
                .into_iter()
                .find_map(|item| match item {
                    PemItem::PrivateKey(key) => Some(key),
                    _ => None,
                })
                .ok_or_else(|| {
                    whatever!("no private key found in private key file")
                        .with_info(format!("path: {}", key_path.display()))
                })?;

            let client_cert = ClientCert::new_with_certs(&certs, key);
            builder = builder.client_cert(Some(client_cert));
        }

        Ok(builder.build())
    }
}
