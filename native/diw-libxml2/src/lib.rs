//! libxml2 2.15.4 (MIT), statically linked, behind one call: [parse] reads a UTF-8 XML document and returns its
//! content as the event stream described in csrc/diw_xml.c. External DTDs and entities are never loaded.

use std::ffi::{c_char, c_int, c_void, CStr};

extern "C" {
    fn diw_xml_parse(text: *const u8, len: usize, out: *mut *mut u8, out_len: *mut usize, error: *mut *mut c_char) -> c_int;
    fn diw_xml_free(p: *mut c_void);
}

/// Why a document was not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlError {
    /// Not well-formed namespace-aware XML, or over one of libxml2's limits (the message then starts with "limit: ").
    NotWellFormed(String),
    /// Larger than libxml2 accepts in one buffer (2 GiB).
    TooLarge,
    NoMemory,
}

/// The event stream of the UTF-8 document `text` (its encoding declaration is ignored).
pub fn parse(text: &[u8]) -> Result<Vec<u8>, XmlError> {
    let mut out: *mut u8 = std::ptr::null_mut();
    let mut out_len: usize = 0;
    let mut error: *mut c_char = std::ptr::null_mut();
    // SAFETY: the pointers are valid for the call; the C side allocates `out` and `error` with malloc or leaves them
    // null, and they are released with diw_xml_free below.
    let code = unsafe { diw_xml_parse(text.as_ptr(), text.len(), &mut out, &mut out_len, &mut error) };
    let message = if error.is_null() {
        String::new()
    } else {
        // SAFETY: a NUL-terminated string from malloc.
        let m = unsafe { CStr::from_ptr(error) }.to_string_lossy().into_owned();
        unsafe { diw_xml_free(error as *mut c_void) };
        m
    };
    let events = if out.is_null() {
        Vec::new()
    } else {
        // SAFETY: `out` holds `out_len` initialized bytes from malloc.
        let v = unsafe { std::slice::from_raw_parts(out, out_len) }.to_vec();
        unsafe { diw_xml_free(out as *mut c_void) };
        v
    };
    match code {
        0 => Ok(events),
        1 => Err(XmlError::NotWellFormed(message)),
        2 => Err(XmlError::TooLarge),
        _ => Err(XmlError::NoMemory),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(events: &[u8]) -> Vec<String> {
        // Every string of the stream, in order, for simple checks.
        let mut out = Vec::new();
        let mut i = 0;
        let read = |i: &mut usize| -> Option<String> {
            let n = u32::from_le_bytes(events[*i..*i + 4].try_into().unwrap());
            *i += 4;
            if n == u32::MAX {
                return None;
            }
            let s = String::from_utf8(events[*i..*i + n as usize].to_vec()).unwrap();
            *i += n as usize;
            Some(s)
        };
        while i < events.len() {
            let tag = events[i];
            i += 1;
            match tag {
                b'D' | b'P' => {
                    out.extend(read(&mut i));
                    out.extend(read(&mut i));
                }
                b'E' => {
                    for _ in 0..3 {
                        out.extend(read(&mut i));
                    }
                    let n = u32::from_le_bytes(events[i..i + 4].try_into().unwrap());
                    i += 4;
                    for _ in 0..n {
                        i += 2;
                        for _ in 0..4 {
                            out.extend(read(&mut i));
                        }
                    }
                }
                b'e' => {}
                _ => out.extend(read(&mut i)),
            }
        }
        out
    }

    #[test]
    fn reads_defaults_entities_and_namespaces() {
        let xml = br#"<!DOCTYPE r [<!ENTITY e "x&amp;y"><!ATTLIST r d CDATA "dv">]><r xmlns="urn:a" xmlns:p="urn:p" p:a="1">&e;<![CDATA[<c>]]><!--m--><?t d?></r>"#;
        let s = strings(&parse(xml).unwrap());
        for want in ["urn:a", "urn:p", "dv", "<c>", "m", "t", "d"] {
            assert!(s.iter().any(|x| x == want), "{want} missing from {s:?}");
        }
        // Character data may come in several pieces.
        assert!(s.concat().contains("x&y<c>"));
    }

    #[test]
    fn refuses_bad_documents_and_external_entities() {
        for bad in [&b"<r>"[..], b"<p:r/>", b"<r a='1' a='2'/>", b"<r>&undeclared;</r>", b"<r/><r/>"] {
            assert!(matches!(parse(bad), Err(XmlError::NotWellFormed(_))), "{}", String::from_utf8_lossy(bad));
        }
        // An external entity is not loaded: its reference expands to nothing.
        let xxe = br#"<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><r>&x;</r>"#;
        let s = strings(&parse(xxe).unwrap_or_default());
        assert!(!s.iter().any(|x| x.contains("root:")));
        // A billion laughs stops at libxml2's amplification limit.
        let mut lol = String::from("<!DOCTYPE r [<!ENTITY a \"aaaaaaaaaa\">");
        for i in 1..10u8 {
            let prev = (b'a' + i - 1) as char;
            lol.push_str(&format!("<!ENTITY {} \"{}\">", (b'a' + i) as char, format!("&{prev};").repeat(10)));
        }
        lol.push_str("]><r>&j;</r>");
        assert!(matches!(parse(lol.as_bytes()), Err(XmlError::NotWellFormed(m)) if m.starts_with("limit: ")));
    }
}
