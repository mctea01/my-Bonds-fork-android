//! Brotli (RFC 7932) decoding with Dropbox's brotli-decompressor, for C2PA's brob boxes and `br` content encoding.
//! The common Kotlin code keeps google/brotli's Kotlin decoder for when this library is not loaded.

use crate::ZkError;
use brotli_decompressor::{BrotliDecompressStream, BrotliResult, BrotliState, StandardAlloc};

fn invalid(reason: String) -> ZkError {
    ZkError::InvalidInput { reason }
}

/// The bytes `data` decompresses to. Errors: `too_large` when the output would exceed `limit` bytes, otherwise
/// `invalid: <detail>` for a stream that is malformed, truncated or followed by more bytes (as google/brotli's decoder
/// refuses them). Large-window streams, which RFC 7932 does not define, are refused.
#[uniffi::export]
pub fn brotli_decode(data: Vec<u8>, limit: u64) -> Result<Vec<u8>, ZkError> {
    let mut state = BrotliState::new_strict(StandardAlloc::default(), StandardAlloc::default(), StandardAlloc::default());
    let mut available_in = data.len();
    let mut input_offset = 0;
    let mut chunk = vec![0u8; 64 * 1024];
    let mut total = 0;
    let mut out = Vec::new();
    loop {
        let mut available_out = chunk.len();
        let mut output_offset = 0;
        let result = BrotliDecompressStream(
            &mut available_in,
            &mut input_offset,
            &data,
            &mut available_out,
            &mut output_offset,
            &mut chunk,
            &mut total,
            &mut state,
        );
        if (out.len() + output_offset) as u64 > limit {
            return Err(invalid("too_large".into()));
        }
        out.extend_from_slice(&chunk[..output_offset]);
        match result {
            BrotliResult::ResultSuccess if available_in == 0 => return Ok(out),
            BrotliResult::ResultSuccess => return Err(invalid("invalid: trailing data".into())),
            BrotliResult::NeedsMoreOutput => {}
            BrotliResult::NeedsMoreInput => return Err(invalid("invalid: truncated".into())),
            BrotliResult::ResultFailure => return Err(invalid(format!("invalid: {:?}", state.error_code))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // "hello" compressed with brotli -q 11.
    const HELLO: [u8; 9] = [0x0b, 0x02, 0x80, 0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x03];

    #[test]
    fn decodes_and_bounds() {
        assert_eq!(brotli_decode(HELLO.to_vec(), 5).unwrap(), b"hello");
        assert!(matches!(brotli_decode(HELLO.to_vec(), 4), Err(ZkError::InvalidInput { reason }) if reason == "too_large"));
        assert!(brotli_decode(HELLO[..5].to_vec(), 100).is_err());
        assert!(brotli_decode([&HELLO[..], &[0u8][..]].concat(), 100).is_err());
        assert!(brotli_decode(vec![0xff; 16], 100).is_err());
    }
}
