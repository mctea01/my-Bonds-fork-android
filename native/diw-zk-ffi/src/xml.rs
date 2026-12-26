//! XML parsing with libxml2 (MIT, built by ../diw-libxml2 from ../vendor/libxml2). The common Kotlin code builds its
//! tree from the event stream and keeps its own parser for when this library is not loaded.

use crate::ZkError;
use diw_libxml2::XmlError;

/// The event stream (see diw-libxml2/csrc/diw_xml.c) of the UTF-8 XML document `text`; its encoding declaration is
/// ignored, external DTDs and entities are never loaded. Errors: `invalid: <message>` for a document that is not
/// well-formed namespace-aware XML or exceeds libxml2's limits, `too_large` over 2 GiB.
#[uniffi::export]
pub fn xml_parse(text: Vec<u8>) -> Result<Vec<u8>, ZkError> {
    diw_libxml2::parse(&text).map_err(|e| match e {
        XmlError::NotWellFormed(m) => ZkError::InvalidInput { reason: format!("invalid: {m}") },
        XmlError::TooLarge => ZkError::InvalidInput { reason: "too_large".into() },
        XmlError::NoMemory => ZkError::ResourceExhausted { reason: "memory".into() },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_refuses() {
        assert!(!xml_parse(b"<r a=\"1\">t</r>".to_vec()).unwrap().is_empty());
        assert!(matches!(xml_parse(b"<r>".to_vec()), Err(ZkError::InvalidInput { reason }) if reason.starts_with("invalid: ")));
    }
}
