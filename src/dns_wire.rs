use rand::RngCore;

use crate::error::MultiDnsError;

pub const DNS_HEADER_LEN: usize = 12;
pub const MIN_UDP_SIZE: usize = 512;

pub const RCODE_SUCCESS: u8 = 0;
pub const RCODE_FORMAT_ERROR: u8 = 1;
pub const RCODE_SERVER_FAILURE: u8 = 2;
pub const RCODE_NAME_ERROR: u8 = 3;
pub const RCODE_NOT_IMPLEMENTED: u8 = 4;
pub const RCODE_REFUSED: u8 = 5;

const RR_TYPE_OPT: u16 = 41;

pub fn query_id(wire: &[u8]) -> Option<u16> {
    if wire.len() < 2 {
        return None;
    }
    Some(u16::from_be_bytes([wire[0], wire[1]]))
}

pub fn set_query_id(wire: &mut [u8], id: u16) {
    if wire.len() >= 2 {
        let b = id.to_be_bytes();
        wire[0] = b[0];
        wire[1] = b[1];
    }
}

pub fn wire_rcode(wire: &[u8]) -> Option<u8> {
    if wire.len() < DNS_HEADER_LEN {
        return None;
    }
    Some(wire[3] & 0x0f)
}

fn skip_dns_name(buf: &[u8], mut pos: usize) -> Result<usize, MultiDnsError> {
    let mut jumps = 0usize;
    loop {
        if pos >= buf.len() {
            return Err(MultiDnsError::BadPacket("truncated name".to_string()));
        }
        let b = buf[pos];
        match b & 0xc0 {
            0x00 => {
                pos += 1;
                if b == 0 {
                    return Ok(pos);
                }
                pos += usize::from(b);
                if pos > buf.len() {
                    return Err(MultiDnsError::BadPacket("label exceeds packet".to_string()));
                }
            }
            0xc0 => {
                if pos + 2 > buf.len() {
                    return Err(MultiDnsError::BadPacket("truncated pointer".to_string()));
                }
                jumps += 1;
                if jumps > 16 {
                    return Err(MultiDnsError::BadPacket("pointer loop".to_string()));
                }
                return Ok(pos + 2);
            }
            _ => {
                return Err(MultiDnsError::BadPacket("invalid label flags".to_string()));
            }
        }
    }
}

/// Validates wire framing of a DNS message and returns `(questions_end_offset, opt_udp_size)`.
pub fn inspect_dns_wire(buf: &[u8]) -> Result<(usize, Option<u16>), MultiDnsError> {
    if buf.len() < DNS_HEADER_LEN {
        return Err(MultiDnsError::ShortPacket);
    }
    let qd = usize::from(u16::from_be_bytes([buf[4], buf[5]]));
    let an = usize::from(u16::from_be_bytes([buf[6], buf[7]]));
    let ns = usize::from(u16::from_be_bytes([buf[8], buf[9]]));
    let ar = usize::from(u16::from_be_bytes([buf[10], buf[11]]));

    let mut pos = DNS_HEADER_LEN;
    for _ in 0..qd {
        pos = skip_dns_name(buf, pos)?;
        if pos + 4 > buf.len() {
            return Err(MultiDnsError::BadPacket("truncated question".to_string()));
        }
        pos += 4;
    }
    let q_end = pos;

    let mut opt_udp_size = None;
    for idx in 0..(an + ns + ar) {
        pos = skip_dns_name(buf, pos)?;
        if pos + 10 > buf.len() {
            return Err(MultiDnsError::BadPacket("truncated RR header".to_string()));
        }
        let rr_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rr_class = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
        let rd_len = usize::from(u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]));
        pos += 10;
        if pos + rd_len > buf.len() {
            return Err(MultiDnsError::BadPacket("truncated RDATA".to_string()));
        }
        if idx >= an + ns && rr_type == RR_TYPE_OPT {
            opt_udp_size = Some(rr_class);
        }
        pos += rd_len;
    }

    Ok((q_end, opt_udp_size))
}

/// Builds a DNS error response preserving the request ID, RD bit, and Question section.
pub fn build_error_response(query: &[u8], rcode: u8) -> Result<Vec<u8>, MultiDnsError> {
    let (q_end, _) = inspect_dns_wire(query)?;
    let qd_bytes = &query[4..6];
    let rd = query[2] & 0x01;
    let opcode = query[2] & 0x78;

    let mut out = Vec::with_capacity(q_end);
    out.extend_from_slice(&query[0..2]); // ID
    out.push(0x80 | opcode | rd); // QR=1
    out.push(rcode & 0x0f);
    out.extend_from_slice(qd_bytes);
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN=0, NS=0, AR=0
    out.extend_from_slice(&query[DNS_HEADER_LEN..q_end]);
    Ok(out)
}

/// Builds a synthetic `dns.google. IN A` recursive query with a fresh random transaction ID.
pub fn default_probe_query() -> Vec<u8> {
    let id = (rand::thread_rng().next_u32() & 0xffff) as u16;
    let mut out = Vec::with_capacity(28);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00]); // RD=1
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // QD=1
    out.push(3);
    out.extend_from_slice(b"dns");
    out.push(6);
    out.extend_from_slice(b"google");
    out.push(0);
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    out
}
