//! The DNS messages of a virtual network's gateway: reading a query and writing the answer
//! for a name of the network. Names that are no member's are not answered here; the gateway
//! relays those queries as they are (`udp.rs`).

#![forbid(unsafe_code)]

use std::net::Ipv4Addr;

pub(super) const TYPE_A: u16 = 1;
pub(super) const TYPE_PTR: u16 = 12;
pub(super) const TYPE_ANY: u16 = 255;
pub(super) const CLASS_IN: u16 = 1;

pub(super) const RCODE_OK: u8 = 0;
pub(super) const RCODE_NXDOMAIN: u8 = 3;

const HEADER_BYTES: usize = 12;
/// Most addresses in one answer, so that it fits a datagram any resolver accepts (512 bytes).
const MAX_ANSWERS: usize = 16;

/// A query with one question, which is all resolvers send.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Query<'a> {
    pub(super) id: u16,
    /// The name asked for, in lower case and without the final dot.
    pub(super) name: String,
    pub(super) qtype: u16,
    pub(super) qclass: u16,
    recursion_desired: bool,
    /// The question as it was sent, which an answer repeats.
    question: &'a [u8],
}

fn be16(msg: &[u8], at: usize) -> Option<u16> {
    let bytes = msg.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes(<[u8; 2]>::try_from(bytes).ok()?))
}

/// Reads a standard query. `None` for anything else: a response, another opcode, no question
/// or several, a name that is compressed or malformed.
pub(super) fn parse_query(msg: &[u8]) -> Option<Query<'_>> {
    let (id, flags, questions) = (be16(msg, 0)?, be16(msg, 2)?, be16(msg, 4)?);
    // QR (a response) and the opcode, which is 0 for a query.
    if flags & 0xf800 != 0 || questions != 1 {
        return None;
    }
    let mut name = String::new();
    let mut at = HEADER_BYTES;
    loop {
        let len = usize::from(*msg.get(at)?);
        at = at.checked_add(1)?;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        let label = msg.get(at..at.checked_add(len)?)?;
        at = at.checked_add(len)?;
        if !name.is_empty() {
            name.push('.');
        }
        for byte in label {
            if !byte.is_ascii_graphic() || *byte == b'.' {
                return None;
            }
            name.push(char::from(byte.to_ascii_lowercase()));
        }
        if name.len() > 253 {
            return None;
        }
    }
    let (qtype, qclass) = (be16(msg, at)?, be16(msg, at.checked_add(2)?)?);
    let question = msg.get(HEADER_BYTES..at.checked_add(4)?)?;
    Some(Query { id, name, qtype, qclass, recursion_desired: flags & 0x0100 != 0, question })
}

/// What a name of the network resolves to.
pub(super) enum Answer<'a> {
    /// Its members' addresses. None is a name that exists and has no record of the type asked.
    Addresses(&'a [Ipv4Addr]),
    /// The name an address has.
    Name(&'a str),
    /// No such name.
    Missing,
}

fn push_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.').filter(|l| !l.is_empty()) {
        let label = label.as_bytes().get(..63).unwrap_or(label.as_bytes());
        out.push(u8::try_from(label.len()).unwrap_or(0));
        out.extend_from_slice(label);
    }
    out.push(0);
}

/// The gateway's answer to `query`. It is authoritative: the names are the network's own.
pub(super) fn answer(query: &Query<'_>, answer: &Answer<'_>) -> Vec<u8> {
    let mut records = Vec::new();
    let mut count = 0_u16;
    let mut record = |rtype: u16, data: &[u8]| {
        // The name, as a pointer to the question's; type, class, a TTL of zero (members
        // come and go) and the data.
        records.extend_from_slice(&[0xc0, 0x0c]);
        records.extend_from_slice(&rtype.to_be_bytes());
        records.extend_from_slice(&CLASS_IN.to_be_bytes());
        records.extend_from_slice(&0_u32.to_be_bytes());
        records.extend_from_slice(&u16::try_from(data.len()).unwrap_or(0).to_be_bytes());
        records.extend_from_slice(data);
        count = count.saturating_add(1);
    };
    let rcode = match answer {
        Answer::Addresses(addrs) => {
            for addr in addrs.iter().take(MAX_ANSWERS) {
                record(TYPE_A, &addr.octets());
            }
            RCODE_OK
        }
        Answer::Name(name) => {
            let mut data = Vec::new();
            push_name(&mut data, name);
            record(TYPE_PTR, &data);
            RCODE_OK
        }
        Answer::Missing => RCODE_NXDOMAIN,
    };
    // A response, authoritative, with recursion available, which resolvers ask for.
    let mut flags = 0x8480_u16 | u16::from(rcode);
    if query.recursion_desired {
        flags |= 0x0100;
    }
    let mut out = Vec::with_capacity(HEADER_BYTES.saturating_add(query.question.len()).saturating_add(records.len()));
    out.extend_from_slice(&query.id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1_u16.to_be_bytes());
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(query.question);
    out.extend_from_slice(&records);
    out
}

/// The address a reverse-lookup name (`4.0.42.10.in-addr.arpa`) asks about.
pub(super) fn reverse_address(name: &str) -> Option<Ipv4Addr> {
    let mut octets = [0_u8; 4];
    let mut labels = name.strip_suffix(".in-addr.arpa")?.split('.');
    for slot in octets.iter_mut().rev() {
        *slot = labels.next()?.parse().ok()?;
    }
    labels.next().is_none().then(|| Ipv4Addr::from(octets))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// A query for `name` as a resolver sends it, with recursion desired.
    pub(crate) fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(&id.to_be_bytes());
        msg.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        push_name(&mut msg, name);
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&CLASS_IN.to_be_bytes());
        msg
    }

    #[test]
    fn a_query_is_read_and_anything_else_is_not() {
        let msg = query(0x1234, "Postgres.Example", TYPE_A);
        let parsed = parse_query(&msg);
        let Some(q) = parsed else { return assert!(parsed.is_some()) };
        assert_eq!((q.id, q.name.as_str(), q.qtype, q.qclass), (0x1234, "postgres.example", TYPE_A, CLASS_IN));

        let mut response = msg.clone();
        if let Some(flags) = response.get_mut(2) {
            *flags |= 0x80;
        }
        assert_eq!(parse_query(&response), None);
        assert_eq!(parse_query(msg.get(..msg.len().saturating_sub(3)).unwrap_or(&[])), None, "cut short");
        assert_eq!(parse_query(&[0; 12]), None, "no question");
        // A compressed name has no place in a query.
        let mut compressed = query(1, "a", TYPE_A);
        if let Some(len) = compressed.get_mut(12) {
            *len = 0xc0;
        }
        assert_eq!(parse_query(&compressed), None);
    }

    #[test]
    fn an_answer_repeats_the_question_and_lists_the_addresses() {
        let msg = query(7, "db", TYPE_A);
        let parsed = parse_query(&msg);
        let Some(q) = parsed else { return assert!(parsed.is_some()) };
        let addrs = [Ipv4Addr::new(10, 42, 0, 2), Ipv4Addr::new(10, 42, 0, 5)];
        let reply = answer(&q, &Answer::Addresses(&addrs));
        assert_eq!(reply.get(..8), Some(&[0, 7, 0x85, 0x80, 0, 1, 0, 2][..]));
        assert_eq!(reply.get(12..msg.len()), msg.get(12..), "the question, as asked");
        let first = reply.get(msg.len()..).unwrap_or(&[]);
        assert_eq!(first.get(..16), Some(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 10, 42, 0, 2][..]));
        assert_eq!(first.get(28..32), Some(&[10, 42, 0, 5][..]));

        let nodata = answer(&q, &Answer::Addresses(&[]));
        assert_eq!(nodata.get(2..8), Some(&[0x85, 0x80, 0, 1, 0, 0][..]));
        assert_eq!(nodata.len(), msg.len());
        assert_eq!(answer(&q, &Answer::Missing).get(3), Some(&0x83));

        let named = answer(&q, &Answer::Name("db"));
        assert_eq!(named.get(msg.len().saturating_add(10)..), Some(&[0, 4, 2, b'd', b'b', 0][..]));
    }

    #[test]
    fn a_reverse_name_is_an_address_backwards() {
        assert_eq!(reverse_address("4.0.42.10.in-addr.arpa"), Some(Ipv4Addr::new(10, 42, 0, 4)));
        for bad in ["0.42.10.in-addr.arpa", "1.4.0.42.10.in-addr.arpa", "x.0.42.10.in-addr.arpa", "4.0.42.10.ip6.arpa"] {
            assert_eq!(reverse_address(bad), None, "{bad}");
        }
    }
}
