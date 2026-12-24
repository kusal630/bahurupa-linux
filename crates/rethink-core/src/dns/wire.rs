//! Minimal DNS wire-format support: parse questions, build blocked replies,
//! extract answer IPs for GeoIP statistics. Upstream replies are relayed
//! byte-for-byte so EDNS, DNSSEC flags and query IDs survive.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const TYPES: &[(u16, &str)] = &[
    (1, "A"),
    (2, "NS"),
    (5, "CNAME"),
    (6, "SOA"),
    (12, "PTR"),
    (15, "MX"),
    (16, "TXT"),
    (28, "AAAA"),
    (33, "SRV"),
    (35, "NAPTR"),
    (41, "OPT"),
    (43, "DS"),
    (46, "RRSIG"),
    (47, "NSEC"),
    (48, "DNSKEY"),
    (50, "NSEC3"),
    (52, "TLSA"),
    (64, "SVCB"),
    (65, "HTTPS"),
    (99, "SPF"),
    (252, "AXFR"),
    (255, "ANY"),
    (257, "CAA"),
];

pub fn qtype_name(qtype: u16) -> String {
    TYPES
        .iter()
        .find(|(n, _)| *n == qtype)
        .map(|(_, name)| (*name).to_string())
        .unwrap_or_else(|| format!("TYPE{qtype}"))
}

pub fn qtype_id(name: &str) -> Option<u16> {
    TYPES.iter().find(|(_, n)| n.eq_ignore_ascii_case(name)).map(|(id, _)| *id)
}

pub fn read_name(data: &[u8], offset: usize, depth: usize) -> Result<(String, usize), String> {
    if depth > 20 {
        return Err("compression pointer loop".into());
    }
    let mut labels: Vec<String> = Vec::new();
    let mut jumped = false;
    let mut end = offset;
    let mut pos = offset;
    let mut d = depth;
    loop {
        if pos >= data.len() {
            return Err("truncated name".into());
        }
        let length = data[pos];
        if length == 0 {
            pos += 1;
            break;
        }
        if length & 0xC0 == 0xC0 {
            if pos + 1 >= data.len() {
                return Err("truncated pointer".into());
            }
            let pointer = (((length & 0x3F) as usize) << 8) | data[pos + 1] as usize;
            if !jumped {
                end = pos + 2;
            }
            jumped = true;
            pos = pointer;
            d += 1;
            if d > 20 {
                return Err("compression pointer loop".into());
            }
            continue;
        }
        if length & 0xC0 != 0 {
            return Err("bad label length".into());
        }
        pos += 1;
        let len = length as usize;
        if pos + len > data.len() {
            return Err("truncated label".into());
        }
        labels.push(String::from_utf8_lossy(&data[pos..pos + len]).to_string());
        pos += len;
        if !jumped {
            end = pos;
        }
    }
    Ok((labels.join(".").to_lowercase(), if jumped { end } else { pos }))
}

pub struct ParsedQuery {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<(String, u16, u16)>,
    pub qend: usize,
}

pub fn parse_query(data: &[u8]) -> Result<ParsedQuery, String> {
    if data.len() < 12 {
        return Err("short header".into());
    }
    let id = u16::from_be_bytes([data[0], data[1]]);
    let flags = u16::from_be_bytes([data[2], data[3]]);
    let qd = u16::from_be_bytes([data[4], data[5]]) as usize;
    if qd == 0 {
        return Err("no question".into());
    }
    let mut offset = 12usize;
    let mut questions = Vec::with_capacity(qd);
    for _ in 0..qd {
        let (name, next) = read_name(data, offset, 0)?;
        offset = next;
        if offset + 4 > data.len() {
            return Err("truncated question".into());
        }
        let qtype = u16::from_be_bytes([data[offset], data[offset + 1]]);
        let qclass = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
        offset += 4;
        questions.push((name, qtype, qclass));
    }
    Ok(ParsedQuery {
        id,
        flags,
        questions,
        qend: offset,
    })
}

pub fn build_reply(query: &[u8], mode: &str) -> Result<Vec<u8>, String> {
    let parsed = parse_query(query)?;
    let (_, qtype, qclass) = parsed
        .questions
        .first()
        .ok_or_else(|| "no question".to_string())?
        .clone();
    let rcode: u16 = match mode {
        "nxdomain" => 3,
        "servfail" => 2,
        "refused" => 5,
        _ => 0,
    };
    let mut answers: Vec<u8> = Vec::new();
    if mode == "sinkhole" && (qtype == 1 || qtype == 28) {
        // name pointer to question at offset 12
        answers.extend_from_slice(&0xC00Cu16.to_be_bytes());
        answers.extend_from_slice(&qtype.to_be_bytes());
        answers.extend_from_slice(&qclass.to_be_bytes());
        answers.extend_from_slice(&30u32.to_be_bytes());
        let addr: Vec<u8> = if qtype == 1 {
            Ipv4Addr::UNSPECIFIED.octets().to_vec()
        } else {
            Ipv6Addr::UNSPECIFIED.octets().to_vec()
        };
        answers.extend_from_slice(&(addr.len() as u16).to_be_bytes());
        answers.extend_from_slice(&addr);
    }
    let reply_flags = (parsed.flags | 0x8000 | 0x0080) & !0x000F | rcode;
    let mut out = Vec::with_capacity(parsed.qend + answers.len());
    out.extend_from_slice(&parsed.id.to_be_bytes());
    out.extend_from_slice(&reply_flags.to_be_bytes());
    out.extend_from_slice(&(parsed.questions.len() as u16).to_be_bytes());
    out.extend_from_slice(&(if answers.is_empty() { 0u16 } else { 1u16 }).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query[12..parsed.qend]);
    out.extend_from_slice(&answers);
    Ok(out)
}

/// Build an authoritative local answer for a DNS rewrite target (IPv4/IPv6).
/// Matching A/AAAA queries get the rewritten address; other record types get a
/// clean NODATA (NOERROR, zero answers) reply.
pub fn rewrite_reply(query: &[u8], target: &str) -> Result<Vec<u8>, String> {
    let parsed = parse_query(query)?;
    let (_, qtype, qclass) = parsed
        .questions
        .first()
        .ok_or_else(|| "no question".to_string())?
        .clone();
    let ip: std::net::IpAddr = target
        .parse()
        .map_err(|_| format!("invalid rewrite target: {target}"))?;
    let mut answers: Vec<u8> = Vec::new();
    let matches = (qtype == 1 && ip.is_ipv4()) || (qtype == 28 && ip.is_ipv6());
    if matches {
        answers.extend_from_slice(&0xC00Cu16.to_be_bytes());
        answers.extend_from_slice(&qtype.to_be_bytes());
        answers.extend_from_slice(&qclass.to_be_bytes());
        answers.extend_from_slice(&60u32.to_be_bytes());
        let addr: Vec<u8> = match ip {
            std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
            std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
        };
        answers.extend_from_slice(&(addr.len() as u16).to_be_bytes());
        answers.extend_from_slice(&addr);
    }
    let reply_flags = (parsed.flags | 0x8000 | 0x0080) & !0x000F;
    let mut out = Vec::with_capacity(parsed.qend + answers.len());
    out.extend_from_slice(&parsed.id.to_be_bytes());
    out.extend_from_slice(&reply_flags.to_be_bytes());
    out.extend_from_slice(&(parsed.questions.len() as u16).to_be_bytes());
    out.extend_from_slice(&(if answers.is_empty() { 0u16 } else { 1u16 }).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&query[12..parsed.qend]);
    out.extend_from_slice(&answers);
    Ok(out)
}

pub fn answer_ips(reply: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    if reply.len() < 12 {
        return out;
    }
    let qd = u16::from_be_bytes([reply[4], reply[5]]) as usize;
    let an = u16::from_be_bytes([reply[6], reply[7]]) as usize;
    let mut offset = 12usize;
    for _ in 0..qd {
        match read_name(reply, offset, 0) {
            Ok((_, next)) => offset = next,
            Err(_) => return out,
        }
        offset += 4;
        if offset > reply.len() {
            return out;
        }
    }
    for _ in 0..an {
        match read_name(reply, offset, 0) {
            Ok((_, next)) => offset = next,
            Err(_) => break,
        }
        if offset + 10 > reply.len() {
            break;
        }
        let rtype = u16::from_be_bytes([reply[offset], reply[offset + 1]]);
        let rdlen = u16::from_be_bytes([reply[offset + 8], reply[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlen > reply.len() {
            break;
        }
        let rdata = &reply[offset..offset + rdlen];
        offset += rdlen;
        if rtype == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string());
        } else if rtype == 28 && rdlen == 16 {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(rdata);
            out.push(Ipv6Addr::from(bytes).to_string());
        }
    }
    out
}

pub fn rcode_of(reply: &[u8]) -> i32 {
    if reply.len() < 4 {
        return -1;
    }
    (reply[3] & 0x0F) as i32
}

/// Build a minimal A query for the given domain, used by probes.
pub fn build_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in name.trim_end_matches('.').split('.') {
        let b = label.as_bytes();
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

pub fn decode_name_at(reply: &[u8], want: &str) -> bool {
    if reply.len() < 12 {
        return false;
    }
    let qd = u16::from_be_bytes([reply[4], reply[5]]) as usize;
    if qd == 0 {
        return false;
    }
    read_name(reply, 12, 0).map(|(n, _)| n == want.to_lowercase()).unwrap_or(false)
}
