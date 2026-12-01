//! Splitting an IE blob into elements, including extension elements (ID 255)
//! and reassembly of fragmented elements (ID 242, IEEE 802.11-2020 10.28.11).

use std::borrow::Cow;

pub const ID_EXTENSION: u8 = 255;
pub const ID_FRAGMENT: u8 = 242;

/// One element. For extension elements `ext` holds the Element ID Extension
/// and `body` starts after it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Element<'a> {
    pub id: u8,
    pub ext: Option<u8>,
    pub body: Cow<'a, [u8]>,
    /// Byte offset of the element header in the original blob.
    pub offset: usize,
}

/// Split `ies` into elements. Truncated trailing data is ignored.
pub fn elements(ies: &[u8]) -> Vec<Element<'_>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 2 <= ies.len() {
        let id = ies[pos];
        let len = ies[pos + 1] as usize;
        let start = pos + 2;
        let Some(body) = ies.get(start..start + len) else { break };
        let offset = pos;
        pos = start + len;
        if id == ID_FRAGMENT {
            continue; // orphan fragment
        }
        let mut body: Cow<'_, [u8]> = Cow::Borrowed(body);
        // A 255-octet element followed by Fragment elements continues there.
        if len == 255 {
            while pos + 2 <= ies.len() && ies[pos] == ID_FRAGMENT {
                let flen = ies[pos + 1] as usize;
                let Some(frag) = ies.get(pos + 2..pos + 2 + flen) else { break };
                body.to_mut().extend_from_slice(frag);
                pos += 2 + flen;
                if flen < 255 {
                    break;
                }
            }
        }
        if id == ID_EXTENSION {
            let Some((&ext, rest)) = body.split_first() else { continue };
            let body = match body {
                Cow::Borrowed(b) => Cow::Borrowed(&b[1..]),
                Cow::Owned(_) => Cow::Owned(rest.to_vec()),
            };
            out.push(Element { id, ext: Some(ext), body, offset });
        } else {
            out.push(Element { id, ext: None, body, offset });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_and_handles_extension_and_truncation() {
        let ies = [0, 3, b'a', b'b', b'c', 255, 2, 35, 9, 7, 5, 1];
        let e = elements(&ies);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].body.as_ref(), b"abc");
        assert_eq!(e[1].ext, Some(35));
        assert_eq!(e[1].body.as_ref(), &[9]);
    }

    #[test]
    fn reassembles_fragments() {
        let mut ies = vec![221, 255];
        ies.extend(std::iter::repeat_n(1u8, 255));
        ies.extend([242, 3, 2, 2, 2, 0, 1, b'x']);
        let e = elements(&ies);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].body.len(), 258);
        assert_eq!(e[1].body.as_ref(), b"x");
    }
}
