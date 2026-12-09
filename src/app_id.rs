use std::fmt;
use std::str::FromStr;

use snafu::Snafu;

/// The 20-byte dstack application identifier (`DstackApp` contract address on
/// Ethereum KMS).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppId([u8; 20]);

#[derive(Debug, Clone, PartialEq, Eq, Snafu)]
pub enum AppIdError {
    #[snafu(display("app id `{raw}` must be 40 hex characters (optional 0x prefix)"))]
    InvalidFormat { raw: String },
}

impl AppId {
    pub const LEN: usize = 20;

    pub const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    pub fn try_from_slice(bytes: &[u8]) -> Option<Self> {
        let array: [u8; Self::LEN] = bytes.try_into().ok()?;
        Some(Self(array))
    }

    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl FromStr for AppId {
    type Err = AppIdError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let stripped = raw
            .trim()
            .strip_prefix("0x")
            .or_else(|| raw.trim().strip_prefix("0X"))
            .unwrap_or_else(|| raw.trim());
        let mut bytes = [0_u8; Self::LEN];
        hex::decode_to_slice(stripped, &mut bytes).map_err(|_| AppIdError::InvalidFormat {
            raw: raw.to_owned(),
        })?;
        Ok(Self(bytes))
    }
}

impl fmt::Display for AppId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for AppId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AppId({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lowercase_uppercase_and_0x_prefixed_app_ids() {
        let plain: AppId = "aabbccddeeff00112233445566778899aabbccdd".parse().unwrap();
        let prefixed: AppId = "0xAaBbCcDdEeFf00112233445566778899aAbBcCdD"
            .parse()
            .unwrap();
        assert_eq!(plain, prefixed);
        assert_eq!(
            plain.to_string(),
            "aabbccddeeff00112233445566778899aabbccdd"
        );
    }

    #[test]
    fn rejects_wrong_length_or_non_hex() {
        assert!("abcd".parse::<AppId>().is_err());
        assert!(
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
                .parse::<AppId>()
                .is_err()
        );
        assert!("".parse::<AppId>().is_err());
    }
}
