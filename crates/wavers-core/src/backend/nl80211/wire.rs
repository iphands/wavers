//! Minimal, tolerant generic-netlink plumbing: a blocking socket, request
//! framing, multipart dump collection and an attribute walker that never
//! fails a whole message because one attribute is odd.

use std::io;

use netlink_sys::{Socket, SocketAddr, protocols::NETLINK_GENERIC};

const NLMSG_HDRLEN: usize = 16;
const GENL_HDRLEN: usize = 4;
const NLA_HDRLEN: usize = 4;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_MULTI: u16 = 0x02;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_DUMP: u16 = 0x300;

const NLA_TYPE_MASK: u16 = 0x3fff;

const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// One netlink attribute: type (flags stripped) and payload.
#[derive(Clone, Copy, Debug)]
pub struct Nla<'a> {
    pub kind: u16,
    pub payload: &'a [u8],
}

impl<'a> Nla<'a> {
    pub fn u8(&self) -> Option<u8> {
        self.payload.first().copied()
    }
    pub fn i8(&self) -> Option<i8> {
        self.u8().map(|v| v as i8)
    }
    pub fn u16(&self) -> Option<u16> {
        Some(u16::from_ne_bytes(self.payload.get(..2)?.try_into().ok()?))
    }
    pub fn u32(&self) -> Option<u32> {
        Some(u32::from_ne_bytes(self.payload.get(..4)?.try_into().ok()?))
    }
    pub fn i32(&self) -> Option<i32> {
        self.u32().map(|v| v as i32)
    }
    pub fn u64(&self) -> Option<u64> {
        Some(u64::from_ne_bytes(self.payload.get(..8)?.try_into().ok()?))
    }
    /// u32 or u64 counters: some kernels send either width.
    pub fn uint(&self) -> Option<u64> {
        match self.payload.len() {
            8.. => self.u64(),
            4..=7 => self.u32().map(u64::from),
            2..=3 => self.u16().map(u64::from),
            1 => self.u8().map(u64::from),
            0 => None,
        }
    }
    /// NUL-terminated string payload.
    pub fn string(&self) -> String {
        let end = self.payload.iter().position(|&b| b == 0).unwrap_or(self.payload.len());
        String::from_utf8_lossy(&self.payload[..end]).into_owned()
    }
    pub fn nested(&self) -> NlaIter<'a> {
        NlaIter { buf: self.payload }
    }
}

/// Iterator over a run of attributes. Stops silently at the first truncated
/// or malformed header instead of erroring.
pub struct NlaIter<'a> {
    buf: &'a [u8],
}

pub fn nlas(buf: &[u8]) -> NlaIter<'_> {
    NlaIter { buf }
}

impl<'a> Iterator for NlaIter<'a> {
    type Item = Nla<'a>;

    fn next(&mut self) -> Option<Nla<'a>> {
        if self.buf.len() < NLA_HDRLEN {
            return None;
        }
        let len = u16::from_ne_bytes([self.buf[0], self.buf[1]]) as usize;
        let kind = u16::from_ne_bytes([self.buf[2], self.buf[3]]) & NLA_TYPE_MASK;
        if len < NLA_HDRLEN || len > self.buf.len() {
            self.buf = &[];
            return None;
        }
        let payload = &self.buf[NLA_HDRLEN..len];
        self.buf = self.buf.get(align4(len)..).unwrap_or(&[]);
        Some(Nla { kind, payload })
    }
}

/// Append one attribute to a request buffer.
pub fn push_nla(buf: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = NLA_HDRLEN + payload.len();
    buf.extend_from_slice(&(len as u16).to_ne_bytes());
    buf.extend_from_slice(&kind.to_ne_bytes());
    buf.extend_from_slice(payload);
    buf.resize(align4(buf.len()), 0);
}

/// A blocking generic-netlink socket bound to one family.
pub struct GenlSocket {
    sock: Socket,
    family: u16,
    seq: u32,
    port: u32,
}

impl GenlSocket {
    pub fn open(family_name: &str) -> io::Result<Self> {
        let mut sock = Socket::new(NETLINK_GENERIC)?;
        let addr = sock.bind_auto()?;
        sock.connect(&SocketAddr::new(0, 0))?;
        let mut s = GenlSocket { sock, family: GENL_ID_CTRL, seq: 0, port: addr.port_number() };
        let mut name = family_name.as_bytes().to_vec();
        name.push(0);
        let mut attrs = Vec::new();
        push_nla(&mut attrs, CTRL_ATTR_FAMILY_NAME, &name);
        let replies = s.request(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1, NLM_F_ACK, &attrs)?;
        let family = replies
            .iter()
            .flat_map(|m| nlas(&m.attrs))
            .find(|a| a.kind == CTRL_ATTR_FAMILY_ID)
            .and_then(|a| a.u16())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("genl family {family_name} not found")))?;
        s.family = family;
        Ok(s)
    }

    /// Run a dump request; returns each reply message. Retries once if the
    /// kernel flags the dump as interrupted (table changed mid-dump).
    pub fn dump(&mut self, cmd: u8, attrs: &[u8]) -> io::Result<Vec<GenlReply>> {
        for attempt in 0..3 {
            let replies = self.request(self.family, cmd, 0, NLM_F_DUMP, attrs)?;
            if replies.iter().any(|r| r.flags & NLM_F_DUMP_INTR != 0) && attempt < 2 {
                continue;
            }
            return Ok(replies);
        }
        unreachable!()
    }

    /// Non-dump request expecting an ACK (or error).
    pub fn command(&mut self, cmd: u8, attrs: &[u8]) -> io::Result<Vec<GenlReply>> {
        self.request(self.family, cmd, 0, NLM_F_ACK, attrs)
    }

    fn request(&mut self, family: u16, cmd: u8, version: u8, flags: u16, attrs: &[u8]) -> io::Result<Vec<GenlReply>> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let total = NLMSG_HDRLEN + GENL_HDRLEN + attrs.len();
        let mut msg = Vec::with_capacity(total);
        msg.extend_from_slice(&(total as u32).to_ne_bytes());
        msg.extend_from_slice(&family.to_ne_bytes());
        msg.extend_from_slice(&(NLM_F_REQUEST | flags).to_ne_bytes());
        msg.extend_from_slice(&seq.to_ne_bytes());
        msg.extend_from_slice(&0u32.to_ne_bytes());
        msg.push(cmd);
        msg.push(version.max(1));
        msg.extend_from_slice(&[0, 0]);
        msg.extend_from_slice(attrs);
        self.sock.send(&msg, 0)?;

        let is_dump = flags & NLM_F_DUMP == NLM_F_DUMP;
        let mut out = Vec::new();
        loop {
            let (buf, _) = self.sock.recv_from_full()?;
            let mut rest = &buf[..];
            let mut finished = false;
            while rest.len() >= NLMSG_HDRLEN {
                let len = u32::from_ne_bytes(rest[0..4].try_into().unwrap()) as usize;
                let ty = u16::from_ne_bytes(rest[4..6].try_into().unwrap());
                let mflags = u16::from_ne_bytes(rest[6..8].try_into().unwrap());
                let mseq = u32::from_ne_bytes(rest[8..12].try_into().unwrap());
                let mport = u32::from_ne_bytes(rest[12..16].try_into().unwrap());
                if len < NLMSG_HDRLEN || len > rest.len() {
                    break;
                }
                let body = &rest[NLMSG_HDRLEN..len];
                rest = rest.get(align4(len)..).unwrap_or(&[]);
                if mseq != seq || (mport != 0 && mport != self.port) {
                    continue; // stale reply from an earlier, abandoned request
                }
                match ty {
                    NLMSG_DONE => finished = true,
                    NLMSG_ERROR => {
                        let errno = body.get(..4).map(|b| i32::from_ne_bytes(b.try_into().unwrap())).unwrap_or(0);
                        if errno != 0 {
                            return Err(io::Error::from_raw_os_error(-errno));
                        }
                        finished = true; // ACK
                    }
                    _ => {
                        if body.len() >= GENL_HDRLEN {
                            out.push(GenlReply { cmd: body[0], flags: mflags, attrs: body[GENL_HDRLEN..].to_vec() });
                        }
                        if !is_dump && mflags & NLM_F_MULTI == 0 && flags & NLM_F_ACK == 0 {
                            finished = true;
                        }
                    }
                }
            }
            if finished {
                return Ok(out);
            }
        }
    }
}

/// One reply message: genl command, netlink flags and the attribute bytes.
pub struct GenlReply {
    pub cmd: u8,
    pub flags: u16,
    pub attrs: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nla_walk_roundtrip_and_truncation() {
        let mut b = Vec::new();
        push_nla(&mut b, 1, &[1, 2, 3]);
        push_nla(&mut b, 0x8000 | 47, &[]);
        push_nla(&mut b, 7, &(-6100i32).to_ne_bytes());
        let v: Vec<_> = nlas(&b).collect();
        assert_eq!(v.len(), 3);
        assert_eq!(v[0].payload, &[1, 2, 3]);
        assert_eq!(v[1].kind, 47);
        assert_eq!(v[2].i32(), Some(-6100));
        // a truncated tail yields the good prefix only
        let cut = &b[..b.len() - 2];
        assert_eq!(nlas(cut).count(), 2);
    }
}
