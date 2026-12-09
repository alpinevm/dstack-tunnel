pub mod app_id;
pub mod dstack;
pub mod proxy;
pub mod verifier;

use std::sync::Arc;

use rustls::crypto::CryptoProvider;

/// Default TLS crypto provider (`aws-lc-rs`, including post-quantum TLS 1.3 key exchange).
pub fn default_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}
