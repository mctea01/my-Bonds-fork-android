//! Streaming file work for the zero-knowledge asset store: SHA-256 of large keys and circuits, and gzip installation
//! with a size limit, so iOS (and a Kotlin/Native desktop) need no platform zlib or digest bindings.

use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::sync::Arc;

use sha2::{Digest, Sha256};

use crate::{ZkCancelToken, ZkError};

const CHUNK: usize = 64 * 1024;

#[derive(uniffi::Record)]
pub struct ZkGunzipResult {
    pub bytes: u64,
    pub sha256: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn io(context: &str, e: std::io::Error) -> ZkError {
    ZkError::InvalidInput {
        reason: format!("{context}: {e}"),
    }
}

/// Hex SHA-256 of a file, read in chunks.
#[uniffi::export]
pub fn file_sha256(path: String) -> Result<String, ZkError> {
    let mut input = BufReader::new(File::open(&path).map_err(|e| io("open", e))?);
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; CHUNK];
    loop {
        let count = input.read(&mut buffer).map_err(|e| io("read", e))?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(hex(&digest.finalize()))
}

/// Decompresses the gzip file `source` (every member) into `target`, which is created or truncated. Fails with
/// ResourceExhausted once more than `limit` bytes come out; the target is then left for the caller to delete.
#[uniffi::export]
pub fn file_gunzip(
    source: String,
    target: String,
    limit: u64,
    cancel: Arc<ZkCancelToken>,
) -> Result<ZkGunzipResult, ZkError> {
    let input = BufReader::new(File::open(&source).map_err(|e| io("open", e))?);
    let mut decoder = flate2::bufread::MultiGzDecoder::new(input);
    let mut output = BufWriter::new(File::create(&target).map_err(|e| io("create", e))?);
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; CHUNK];
    let mut written = 0u64;
    loop {
        cancel.check()?;
        let count = decoder.read(&mut buffer).map_err(|e| io("gzip", e))?;
        if count == 0 {
            break;
        }
        if count as u64 > limit - written {
            return Err(ZkError::ResourceExhausted {
                reason: "too_large".into(),
            });
        }
        output
            .write_all(&buffer[..count])
            .map_err(|e| io("write", e))?;
        digest.update(&buffer[..count]);
        written += count as u64;
    }
    output.flush().map_err(|e| io("write", e))?;
    output
        .into_inner()
        .map_err(|e| io("write", e.into_error()))?
        .sync_all()
        .map_err(|e| io("sync", e))?;
    Ok(ZkGunzipResult {
        bytes: written,
        sha256: hex(&digest.finalize()),
    })
}

/// zlib (RFC 1950) compression of `data` at the default level, as java.util.zip.Deflater writes it.
#[uniffi::export]
pub fn zlib_compress(data: Vec<u8>) -> Result<Vec<u8>, ZkError> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&data).map_err(|e| io("deflate", e))?;
    encoder.finish().map_err(|e| io("deflate", e))
}

/// The zlib stream `data` decompressed, or a gzip one (it starts 1f 8b; members are joined); more than `limit` bytes
/// is ResourceExhausted "too_large", a stream that stops early or is damaged is InvalidInput "truncated".
#[uniffi::export]
pub fn zlib_decompress(data: Vec<u8>, limit: u64) -> Result<Vec<u8>, ZkError> {
    let reader: Box<dyn Read + '_> = if data.starts_with(&[0x1f, 0x8b]) {
        Box::new(flate2::read::MultiGzDecoder::new(&data[..]))
    } else {
        Box::new(flate2::read::ZlibDecoder::new(&data[..]))
    };
    let mut out = Vec::new();
    reader.take(limit.saturating_add(1)).read_to_end(&mut out).map_err(|_| ZkError::InvalidInput { reason: "truncated".into() })?;
    if out.len() as u64 > limit {
        return Err(ZkError::ResourceExhausted { reason: "too_large".into() });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn zlib_round_trip_and_limit() {
        let data = b"zkpassport bridge payload ".repeat(100);
        let packed = super::zlib_compress(data.clone()).unwrap();
        assert_eq!(packed[0], 0x78);
        assert_eq!(super::zlib_decompress(packed.clone(), data.len() as u64).unwrap(), data);
        assert!(matches!(super::zlib_decompress(packed.clone(), 10), Err(crate::ZkError::ResourceExhausted { .. })));
        assert!(matches!(super::zlib_decompress(packed[..packed.len() / 2].to_vec(), 1 << 20), Err(crate::ZkError::InvalidInput { .. })));
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&data).unwrap();
        assert_eq!(super::zlib_decompress(gz.finish().unwrap(), data.len() as u64).unwrap(), data);
    }

    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;

    #[test]
    fn gunzip_limits_and_hashes() {
        let dir = std::env::temp_dir().join(format!("diw-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&data).unwrap();
        let source = dir.join("a.gz");
        std::fs::write(&source, gz.finish().unwrap()).unwrap();
        let target = dir.join("a");
        let (s, t) = (
            source.to_string_lossy().to_string(),
            target.to_string_lossy().to_string(),
        );
        let token = ZkCancelToken::new();
        let result = file_gunzip(s.clone(), t.clone(), data.len() as u64, token.clone()).unwrap();
        assert_eq!(result.bytes, data.len() as u64);
        assert_eq!(result.sha256, hex(&Sha256::digest(&data)));
        assert_eq!(file_sha256(t.clone()).unwrap(), result.sha256);
        assert!(matches!(
            file_gunzip(s.clone(), t.clone(), data.len() as u64 - 1, token.clone()),
            Err(ZkError::ResourceExhausted { .. })
        ));
        token.cancel();
        assert!(matches!(
            file_gunzip(s, t, data.len() as u64, token),
            Err(ZkError::Cancelled)
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
