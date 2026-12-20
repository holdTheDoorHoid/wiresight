//! Reader for MaxMind DB (MMDB) files, the format DB-IP's free databases
//! come in.
//!
//! Written here rather than taken from a crate because the file is
//! downloaded and must be treated as hostile: every offset, length, pointer
//! and record is checked against the file before use, nesting and the
//! number of decoded values are capped, and nothing allocates more than the
//! file could actually hold. Errors are returned, never panics. The format
//! is small and stable (spec version 2.0), so a few hundred lines cover it
//! without adding a dependency.
//!
//! Files are not read into memory. Lookups read 4 KiB pages through a small
//! cache, so a 120 MB database costs about 2 MB of memory.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::Path;

use super::lru::Lru;

/// Marks the start of the metadata section, near the end of the file.
const METADATA_MARKER: &[u8] = b"\xAB\xCD\xEFMaxMind.com";
/// The metadata section must start within this many bytes of the end.
const METADATA_MAX: u64 = 128 * 1024;
/// Most nesting of maps and arrays accepted in a record.
const MAX_DEPTH: usize = 32;
/// Most values decoded for one record, against crafted fan-out.
const MAX_VALUES: usize = 20_000;
/// Longest string or byte field accepted.
const MAX_FIELD: usize = 64 * 1024;

const PAGE: u64 = 4096;
const PAGES_CACHED: usize = 512;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("could not read the database: {0}")]
    Io(#[from] std::io::Error),
    #[error("the database file is damaged or not a MaxMind DB file ({0})")]
    Format(&'static str),
}

pub type Result<T> = std::result::Result<T, Error>;

/// A decoded data value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Map(Vec<(String, Value)>),
    Array(Vec<Value>),
    Str(String),
    Bytes(Vec<u8>),
    Uint(u128),
    Int(i32),
    Double(f64),
    Float(f32),
    Bool(bool),
}

impl Value {
    /// Field `key` of a map.
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Map(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Follow a path of map keys; a numeric step indexes an array.
    pub fn path(&self, steps: &[&str]) -> Option<&Value> {
        let mut at = self;
        for step in steps {
            at = match (at, step.parse::<usize>()) {
                (Value::Array(items), Ok(i)) => items.get(i)?,
                _ => at.get(step)?,
            };
        }
        Some(at)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Uint(n) => u64::try_from(*n).ok(),
            Value::Int(n) => u64::try_from(*n).ok(),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Value::Double(n) => Some(*n),
            Value::Float(n) => Some(f64::from(*n)),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
}

/// Facts from the file's metadata section.
#[derive(Debug, Clone, PartialEq)]
pub struct Metadata {
    pub node_count: u32,
    pub record_size: u16,
    pub ip_version: u16,
    pub database_type: String,
    /// Seconds since the Unix epoch when the file was built.
    pub build_epoch: u64,
    pub description: String,
}

/// Where the bytes come from: memory (tests, small files) or a file read
/// page by page.
#[derive(Debug)]
enum Storage {
    Memory(Vec<u8>),
    File {
        file: File,
        len: u64,
        pages: Lru<u64, Box<[u8]>>,
    },
}

impl Storage {
    fn len(&self) -> u64 {
        match self {
            Storage::Memory(bytes) => bytes.len() as u64,
            Storage::File { len, .. } => *len,
        }
    }

    /// Fill `buf` from `offset`. Fails if that runs past the end.
    fn read(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(Error::Format("offset overflow"))?;
        if end > self.len() {
            return Err(Error::Format("read past the end of the file"));
        }
        match self {
            Storage::Memory(bytes) => {
                let start = usize::try_from(offset).map_err(|_| Error::Format("offset"))?;
                let src = bytes
                    .get(start..start + buf.len())
                    .ok_or(Error::Format("read past the end of the file"))?;
                buf.copy_from_slice(src);
                Ok(())
            }
            Storage::File { file, len, pages } => {
                let mut done = 0usize;
                while done < buf.len() {
                    let at = offset + done as u64;
                    let page_no = at / PAGE;
                    if pages.get(&page_no).is_none() {
                        let start = page_no * PAGE;
                        let size = PAGE.min(*len - start) as usize;
                        let mut page = vec![0u8; size].into_boxed_slice();
                        file.seek(SeekFrom::Start(start))?;
                        file.read_exact(&mut page)?;
                        pages.insert(page_no, page);
                    }
                    let page = pages.peek(&page_no).ok_or(Error::Format("page cache"))?;
                    let within = (at - page_no * PAGE) as usize;
                    let available = page.len().saturating_sub(within);
                    if available == 0 {
                        return Err(Error::Format("read past the end of the file"));
                    }
                    let take = available.min(buf.len() - done);
                    buf[done..done + take].copy_from_slice(&page[within..within + take]);
                    done += take;
                }
                Ok(())
            }
        }
    }

    fn byte(&mut self, offset: u64) -> Result<u8> {
        let mut b = [0u8; 1];
        self.read(offset, &mut b)?;
        Ok(b[0])
    }
}

/// An open MMDB file.
#[derive(Debug)]
pub struct Reader {
    storage: Storage,
    meta: Metadata,
    /// Bytes in each node: two records.
    node_bytes: u64,
    /// Where the data section starts and ends (absolute offsets).
    data_start: u64,
    data_end: u64,
    /// Node where IPv4 addresses start in an IPv6 tree, and its depth.
    ipv4_start: (u32, u8),
}

/// One decoding pass over a region of the file.
struct Decoder<'a> {
    storage: &'a mut Storage,
    /// Pointers are relative to this offset.
    base: u64,
    end: u64,
    values: usize,
}

impl Decoder<'_> {
    fn byte(&mut self, at: u64) -> Result<u8> {
        if at >= self.end {
            return Err(Error::Format("value runs past its section"));
        }
        self.storage.byte(at)
    }

    fn bytes(&mut self, at: u64, len: usize) -> Result<Vec<u8>> {
        if len > MAX_FIELD {
            return Err(Error::Format("field too long"));
        }
        let end = at
            .checked_add(len as u64)
            .ok_or(Error::Format("offset overflow"))?;
        if end > self.end {
            return Err(Error::Format("value runs past its section"));
        }
        let mut buf = vec![0u8; len];
        self.storage.read(at, &mut buf)?;
        Ok(buf)
    }

    /// Big-endian unsigned number of `len` bytes (at most 16).
    fn uint(&mut self, at: u64, len: usize) -> Result<u128> {
        if len > 16 {
            return Err(Error::Format("number too wide"));
        }
        let mut n = 0u128;
        for b in self.bytes(at, len)? {
            n = (n << 8) | u128::from(b);
        }
        Ok(n)
    }

    /// Decode the value at absolute offset `at`. Returns it and the offset
    /// just after it.
    fn decode(&mut self, at: u64, depth: usize) -> Result<(Value, u64)> {
        if depth > MAX_DEPTH {
            return Err(Error::Format("nesting too deep"));
        }
        self.values += 1;
        if self.values > MAX_VALUES {
            return Err(Error::Format("record too large"));
        }
        let ctrl = self.byte(at)?;
        let mut pos = at + 1;
        let mut kind = ctrl >> 5;
        if kind == 1 {
            // Pointer: decode what it points at, continue after the pointer.
            let size = (ctrl >> 3) & 0x3;
            let low = u64::from(ctrl & 0x7);
            let n = size as usize + 1;
            let raw = self.uint(pos, n)? as u64;
            let target = match size {
                0 => (low << 8) | raw,
                1 => ((low << 16) | raw) + 2048,
                2 => ((low << 24) | raw) + 526_336,
                _ => raw,
            };
            pos += n as u64;
            let target = self
                .base
                .checked_add(target)
                .ok_or(Error::Format("pointer overflow"))?;
            if target >= self.end {
                return Err(Error::Format("pointer outside the data"));
            }
            // A pointer to a pointer is invalid in the format.
            if self.byte(target)? >> 5 == 1 {
                return Err(Error::Format("pointer to a pointer"));
            }
            let (value, _) = self.decode(target, depth + 1)?;
            return Ok((value, pos));
        }
        if kind == 0 {
            kind = 7u8
                .checked_add(self.byte(pos)?)
                .ok_or(Error::Format("unknown type"))?;
            pos += 1;
        }
        let mut size = usize::from(ctrl & 0x1F);
        if size >= 29 {
            let extra = size - 28;
            let n = self.uint(pos, extra)? as usize;
            pos += extra as u64;
            size = match extra {
                1 => 29 + n,
                2 => 285 + n,
                _ => 65_821 + n,
            };
        }
        let value = match kind {
            2 => {
                let bytes = self.bytes(pos, size)?;
                pos += size as u64;
                Value::Str(String::from_utf8(bytes).map_err(|_| Error::Format("bad text"))?)
            }
            3 => {
                if size != 8 {
                    return Err(Error::Format("bad double"));
                }
                let n = self.uint(pos, 8)? as u64;
                pos += 8;
                Value::Double(f64::from_bits(n))
            }
            4 => {
                let bytes = self.bytes(pos, size)?;
                pos += size as u64;
                Value::Bytes(bytes)
            }
            5 | 6 | 9 | 10 => {
                let max = match kind {
                    5 => 2,
                    6 => 4,
                    9 => 8,
                    _ => 16,
                };
                if size > max {
                    return Err(Error::Format("number too wide"));
                }
                let n = self.uint(pos, size)?;
                pos += size as u64;
                Value::Uint(n)
            }
            8 => {
                if size > 4 {
                    return Err(Error::Format("number too wide"));
                }
                // Shorter encodings are padded with zero bytes, as in
                // libmaxminddb, so negative numbers always take four.
                let n = self.uint(pos, size)? as u32;
                pos += size as u64;
                Value::Int(n as i32)
            }
            7 => {
                let mut entries = Vec::with_capacity(size.min(64));
                for _ in 0..size {
                    let (key, next) = self.decode(pos, depth + 1)?;
                    let Value::Str(key) = key else {
                        return Err(Error::Format("map key is not text"));
                    };
                    let (value, next) = self.decode(next, depth + 1)?;
                    entries.push((key, value));
                    pos = next;
                }
                Value::Map(entries)
            }
            11 => {
                let mut items = Vec::with_capacity(size.min(64));
                for _ in 0..size {
                    let (value, next) = self.decode(pos, depth + 1)?;
                    items.push(value);
                    pos = next;
                }
                Value::Array(items)
            }
            14 => {
                if size > 1 {
                    return Err(Error::Format("bad boolean"));
                }
                Value::Bool(size == 1)
            }
            15 => {
                if size != 4 {
                    return Err(Error::Format("bad float"));
                }
                let n = self.uint(pos, 4)? as u32;
                pos += 4;
                Value::Float(f32::from_bits(n))
            }
            _ => return Err(Error::Format("unknown type")),
        };
        Ok((value, pos))
    }
}

impl Reader {
    /// Open a file. Reads only the metadata; lookups read pages as needed.
    pub fn open(path: &Path) -> Result<Reader> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        Reader::new(Storage::File {
            file,
            len,
            pages: Lru::new(PAGES_CACHED),
        })
    }

    /// A database held in memory.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Reader> {
        Reader::new(Storage::Memory(bytes))
    }

    fn new(mut storage: Storage) -> Result<Reader> {
        let len = storage.len();
        let tail_start = len.saturating_sub(METADATA_MAX);
        let mut tail = vec![0u8; (len - tail_start) as usize];
        storage.read(tail_start, &mut tail)?;
        let marker = tail
            .windows(METADATA_MARKER.len())
            .rposition(|w| w == METADATA_MARKER)
            .ok_or(Error::Format("no metadata"))?;
        let meta_start = tail_start + marker as u64;
        let meta_data = meta_start + METADATA_MARKER.len() as u64;
        let (value, _) = Decoder {
            storage: &mut storage,
            base: meta_data,
            end: len,
            values: 0,
        }
        .decode(meta_data, 0)?;
        let num = |key: &str| value.get(key).and_then(Value::as_u64);
        let text = |key: &str| {
            value
                .get(key)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned()
        };
        let node_count = num("node_count")
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(Error::Format("no node count"))?;
        let record_size = num("record_size").ok_or(Error::Format("no record size"))?;
        let ip_version = num("ip_version").ok_or(Error::Format("no IP version"))?;
        if num("binary_format_major_version") != Some(2) {
            return Err(Error::Format("unsupported format version"));
        }
        if !matches!(record_size, 24 | 28 | 32) {
            return Err(Error::Format("unsupported record size"));
        }
        if !matches!(ip_version, 4 | 6) {
            return Err(Error::Format("unsupported IP version"));
        }
        let description = value
            .path(&["description", "en"])
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let meta = Metadata {
            node_count,
            record_size: record_size as u16,
            ip_version: ip_version as u16,
            database_type: text("database_type"),
            build_epoch: num("build_epoch").unwrap_or(0),
            description,
        };
        let node_bytes = record_size * 2 / 8;
        let tree_size = u64::from(node_count) * node_bytes;
        let data_start = tree_size + 16;
        if data_start > meta_start {
            return Err(Error::Format("search tree larger than the file"));
        }
        let mut reader = Reader {
            storage,
            meta,
            node_bytes,
            data_start,
            data_end: meta_start,
            ipv4_start: (0, 0),
        };
        if reader.meta.ip_version == 6 {
            let mut node = 0u32;
            let mut depth = 0u8;
            while depth < 96 && node < node_count {
                node = reader.record(node, 0)?;
                depth += 1;
            }
            reader.ipv4_start = (node, depth);
        }
        Ok(reader)
    }

    pub fn metadata(&self) -> &Metadata {
        &self.meta
    }

    /// Record `side` (0 left, 1 right) of node `node`.
    fn record(&mut self, node: u32, side: u8) -> Result<u32> {
        let at = u64::from(node) * self.node_bytes;
        let mut b = [0u8; 8];
        let n = self.node_bytes as usize;
        self.storage.read(at, &mut b[..n])?;
        let be3 = |x: &[u8]| (u32::from(x[0]) << 16) | (u32::from(x[1]) << 8) | u32::from(x[2]);
        Ok(match (self.meta.record_size, side) {
            (24, 0) => be3(&b[0..3]),
            (24, _) => be3(&b[3..6]),
            (28, 0) => (u32::from(b[3] & 0xF0) << 20) | be3(&b[0..3]),
            (28, _) => (u32::from(b[3] & 0x0F) << 24) | be3(&b[4..7]),
            (_, 0) => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            (_, _) => u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        })
    }

    /// Walk the whole search tree. Each record is passed to `classify` once
    /// (records shared by many networks are not decoded again); every
    /// network whose class is not 0 is passed to `found` with the class.
    /// IPv4 networks come out as IPv4, also in IPv6 databases (the IPv4
    /// aliases there are skipped). Stops with an error after `max_nodes`
    /// nodes, so a hostile file cannot keep it busy for ever.
    pub fn walk(
        &mut self,
        mut classify: impl FnMut(&Value) -> u64,
        mut found: impl FnMut(u64, IpAddr, u8),
        max_nodes: u64,
    ) -> Result<()> {
        let node_count = self.meta.node_count;
        let v6 = self.meta.ip_version == 6;
        let bits_total: u8 = if v6 { 128 } else { 32 };
        let mut classes: HashMap<u32, u64> = HashMap::new();
        // (node, depth, address bits so far, left-aligned in a u128)
        let mut stack: Vec<(u32, u8, u128)> = vec![(0, 0, 0)];
        let mut visited = 0u64;
        while let Some((node, depth, bits)) = stack.pop() {
            visited += 1;
            if visited > max_nodes {
                return Err(Error::Format("search tree too large"));
            }
            if v6 && node == self.ipv4_start.0 && depth != self.ipv4_start.1 && depth > 0 {
                // ::ffff:0:0/96 and 2002::/16 lead back to the IPv4 part.
                continue;
            }
            for side in 0..2u8 {
                let child = self.record(node, side)?;
                let depth = depth + 1;
                if depth > bits_total {
                    return Err(Error::Format("search tree deeper than an address"));
                }
                let bits = bits | (u128::from(side) << (128 - u32::from(depth)));
                if child < node_count {
                    stack.push((child, depth, bits));
                    continue;
                }
                if child == node_count {
                    continue;
                }
                let class = match classes.get(&child) {
                    Some(c) => *c,
                    None => {
                        let offset = u64::from(child - node_count)
                            .checked_sub(16)
                            .ok_or(Error::Format("record points into the separator"))?;
                        let at = self.data_start + offset;
                        if at >= self.data_end {
                            return Err(Error::Format("record points outside the data"));
                        }
                        let (value, _) = Decoder {
                            storage: &mut self.storage,
                            base: self.data_start,
                            end: self.data_end,
                            values: 0,
                        }
                        .decode(at, 0)?;
                        let c = classify(&value);
                        classes.insert(child, c);
                        c
                    }
                };
                if class == 0 {
                    continue;
                }
                if !v6 {
                    let addr = u32::try_from(bits >> 96).unwrap_or(0);
                    found(class, IpAddr::V4(addr.into()), depth);
                } else if bits >> 32 == 0 && depth >= 96 {
                    let addr = u32::try_from(bits & u128::from(u32::MAX)).unwrap_or(0);
                    found(class, IpAddr::V4(addr.into()), depth - 96);
                } else if depth >= 96 || bits >> (128 - u32::from(depth.min(96))) != 0 {
                    found(class, IpAddr::V6(bits.into()), depth);
                }
            }
        }
        Ok(())
    }

    /// The record for `ip` and the length of the network prefix it was
    /// found under, or `None` if the database has nothing for it.
    pub fn lookup(&mut self, ip: IpAddr) -> Result<Option<(Value, u8)>> {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        let node_count = self.meta.node_count;
        let (bits, bit_count, mut node, start_depth): (u128, u8, u32, u8) = match ip {
            IpAddr::V4(v4) => {
                let bits = u128::from(u32::from(v4));
                if self.meta.ip_version == 6 {
                    // IPv4 lives at ::a.b.c.d; resume below the 96 zero bits.
                    let (node, depth) = self.ipv4_start;
                    (bits, 32, node, depth)
                } else {
                    (bits, 32, 0, 0)
                }
            }
            IpAddr::V6(v6) => {
                if self.meta.ip_version == 4 {
                    return Ok(None);
                }
                (u128::from(v6), 128, 0, 0)
            }
        };
        // Bits already consumed when starting at the IPv4 subtree.
        let skipped = if bit_count == 32 && self.meta.ip_version == 6 {
            96u8
        } else {
            0
        };
        let mut depth = start_depth;
        let mut i = 0u8;
        while i < bit_count && node < node_count {
            let bit = ((bits >> (bit_count - 1 - i)) & 1) as u8;
            node = self.record(node, bit)?;
            i += 1;
            depth += 1;
        }
        if node == node_count {
            return Ok(None);
        }
        if node < node_count {
            return Err(Error::Format("search tree deeper than an address"));
        }
        let offset = u64::from(node - node_count)
            .checked_sub(16)
            .ok_or(Error::Format("record points into the separator"))?;
        let at = self.data_start + offset;
        if at >= self.data_end {
            return Err(Error::Format("record points outside the data"));
        }
        let (value, _) = Decoder {
            storage: &mut self.storage,
            base: self.data_start,
            end: self.data_end,
            values: 0,
        }
        .decode(at, 0)?;
        let prefix = depth.saturating_sub(skipped);
        Ok(Some((value, prefix)))
    }
}

/// Builds MMDB files for tests.
#[cfg(test)]
pub(crate) mod writer {
    use super::*;

    #[derive(Clone, Copy)]
    enum Child {
        Empty,
        Node(usize),
        Data(usize),
    }

    fn header(out: &mut Vec<u8>, kind: u8, size: usize) {
        let (first, extra): (u8, Vec<u8>) = if size < 29 {
            (size as u8, vec![])
        } else if size < 285 {
            (29, vec![(size - 29) as u8])
        } else if size < 65_821 {
            let n = size - 285;
            (30, vec![(n >> 8) as u8, n as u8])
        } else {
            let n = size - 65_821;
            (31, vec![(n >> 16) as u8, (n >> 8) as u8, n as u8])
        };
        if kind <= 7 {
            out.push((kind << 5) | first);
        } else {
            out.push(first);
            out.push(kind - 7);
        }
        out.extend(extra);
    }

    fn trimmed(n: u128) -> Vec<u8> {
        let bytes = n.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        bytes[skip..].to_vec()
    }

    pub(crate) fn encode(value: &Value, out: &mut Vec<u8>) {
        match value {
            Value::Str(s) => {
                header(out, 2, s.len());
                out.extend(s.as_bytes());
            }
            Value::Double(d) => {
                header(out, 3, 8);
                out.extend(d.to_bits().to_be_bytes());
            }
            Value::Bytes(b) => {
                header(out, 4, b.len());
                out.extend(b);
            }
            Value::Uint(n) => {
                let bytes = trimmed(*n);
                let kind = match bytes.len() {
                    0..=2 => 5,
                    3..=4 => 6,
                    5..=8 => 9,
                    _ => 10,
                };
                header(out, kind, bytes.len());
                out.extend(bytes);
            }
            Value::Int(n) => {
                header(out, 8, 4);
                out.extend(n.to_be_bytes());
            }
            Value::Map(entries) => {
                header(out, 7, entries.len());
                for (k, v) in entries {
                    encode(&Value::Str(k.clone()), out);
                    encode(v, out);
                }
            }
            Value::Array(items) => {
                header(out, 11, items.len());
                for v in items {
                    encode(v, out);
                }
            }
            Value::Bool(b) => header(out, 14, usize::from(*b)),
            Value::Float(f) => {
                header(out, 15, 4);
                out.extend(f.to_bits().to_be_bytes());
            }
        }
    }

    pub(crate) fn map(entries: &[(&str, Value)]) -> Value {
        Value::Map(
            entries
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.clone()))
                .collect(),
        )
    }

    pub(crate) fn text(s: &str) -> Value {
        Value::Str(s.to_owned())
    }

    /// An IPv6 database (IPv4 under ::/96) with these networks.
    pub(crate) fn build(
        networks: &[(&str, Value)],
        record_size: u16,
        database_type: &str,
    ) -> Vec<u8> {
        let mut nodes: Vec<[Child; 2]> = vec![[Child::Empty; 2]];
        let mut data = Vec::new();
        for (cidr, value) in networks {
            let (addr, len) = cidr.split_once('/').expect("cidr");
            let len: u8 = len.parse().expect("prefix");
            let (bits, len) = match addr.parse::<IpAddr>().expect("address") {
                IpAddr::V4(v4) => (u128::from(u32::from(v4)), len + 96),
                IpAddr::V6(v6) => (u128::from(v6), len),
            };
            let offset = data.len();
            encode(value, &mut data);
            let mut node = 0;
            for i in 0..len {
                let bit = ((bits >> (127 - i)) & 1) as usize;
                if i + 1 == len {
                    nodes[node][bit] = Child::Data(offset);
                } else {
                    node = match nodes[node][bit] {
                        Child::Node(n) => n,
                        _ => {
                            nodes.push([Child::Empty; 2]);
                            let n = nodes.len() - 1;
                            nodes[node][bit] = Child::Node(n);
                            n
                        }
                    };
                }
            }
        }
        let count = nodes.len() as u32;
        let resolve = |c: Child| match c {
            Child::Empty => count,
            Child::Node(n) => n as u32,
            Child::Data(off) => count + 16 + off as u32,
        };
        let mut out = Vec::new();
        for node in &nodes {
            let (l, r) = (resolve(node[0]), resolve(node[1]));
            match record_size {
                24 => {
                    out.extend(&l.to_be_bytes()[1..]);
                    out.extend(&r.to_be_bytes()[1..]);
                }
                28 => {
                    out.extend(&l.to_be_bytes()[1..]);
                    out.push((((l >> 24) & 0x0F) << 4) as u8 | ((r >> 24) & 0x0F) as u8);
                    out.extend(&r.to_be_bytes()[1..]);
                }
                _ => {
                    out.extend(l.to_be_bytes());
                    out.extend(r.to_be_bytes());
                }
            }
        }
        out.extend([0u8; 16]);
        out.extend(&data);
        out.extend(METADATA_MARKER);
        let meta = map(&[
            ("node_count", Value::Uint(u128::from(count))),
            ("record_size", Value::Uint(u128::from(record_size))),
            ("ip_version", Value::Uint(6)),
            ("database_type", text(database_type)),
            ("languages", Value::Array(vec![text("en")])),
            ("binary_format_major_version", Value::Uint(2)),
            ("binary_format_minor_version", Value::Uint(0)),
            ("build_epoch", Value::Uint(1_764_547_200)),
            ("description", map(&[("en", text("Test database"))])),
        ]);
        encode(&meta, &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::writer::{build, map, text};
    use super::*;

    fn city(code: &str, name: &str) -> Value {
        map(&[
            (
                "country",
                map(&[
                    ("iso_code", text(code)),
                    ("names", map(&[("en", text(name))])),
                ]),
            ),
            (
                "location",
                map(&[
                    ("latitude", Value::Double(50.1)),
                    ("longitude", Value::Double(8.6)),
                ]),
            ),
            ("count", Value::Uint(70_000)),
            ("neg", Value::Int(-5)),
            ("flag", Value::Bool(true)),
            ("ratio", Value::Float(0.5)),
            ("long", text(&"x".repeat(300))),
            (
                "list",
                Value::Array(vec![Value::Uint(1), Value::Uint(1 << 40)]),
            ),
        ])
    }

    fn fixture(record_size: u16) -> Vec<u8> {
        build(
            &[
                ("1.2.3.0/24", city("AU", "Australia")),
                ("8.8.0.0/16", city("US", "United States")),
                ("2a01:4f8::/32", city("DE", "Germany")),
            ],
            record_size,
            "Test-City",
        )
    }

    #[test]
    fn walks_every_network() {
        for size in [24, 28, 32] {
            let mut db = Reader::from_bytes(build(
                &[
                    ("1.2.3.0/24", city("AU", "Australia")),
                    ("1.2.4.0/24", city("AU", "Australia")),
                    ("8.8.0.0/16", city("US", "United States")),
                    ("2a01:4f8::/32", city("DE", "Germany")),
                    ("2a01:4f9::/32", city("AU", "Australia")),
                ],
                size,
                "Test-City",
            ))
            .expect("open");
            let mut found = Vec::new();
            let mut decoded = 0;
            db.walk(
                |v| {
                    decoded += 1;
                    match v.path(&["country", "iso_code"]).and_then(Value::as_str) {
                        Some("AU") => 1,
                        Some("DE") => 2,
                        _ => 0,
                    }
                },
                |class, ip, prefix| found.push((class, format!("{ip}/{prefix}"))),
                1_000_000,
            )
            .expect("walk");
            found.sort();
            assert_eq!(
                found,
                vec![
                    (1, "1.2.3.0/24".to_owned()),
                    (1, "1.2.4.0/24".to_owned()),
                    (1, "2a01:4f9::/32".to_owned()),
                    (2, "2a01:4f8::/32".to_owned()),
                ]
            );
            assert_eq!(decoded, 5);
            // A node budget stops the walk.
            assert!(db.walk(|_| 1, |_, _, _| {}, 10).is_err());
        }
    }

    #[test]
    fn finds_records_with_every_record_size() {
        for size in [24, 28, 32] {
            let mut db = Reader::from_bytes(fixture(size)).expect("open");
            assert_eq!(db.metadata().record_size, size);
            assert_eq!(db.metadata().database_type, "Test-City");
            assert_eq!(db.metadata().description, "Test database");
            let (value, prefix) = db
                .lookup("1.2.3.200".parse().expect("ip"))
                .expect("lookup")
                .expect("found");
            assert_eq!(prefix, 24);
            assert_eq!(
                value.path(&["country", "iso_code"]).and_then(Value::as_str),
                Some("AU")
            );
            assert_eq!(
                value
                    .path(&["country", "names", "en"])
                    .and_then(Value::as_str),
                Some("Australia")
            );
            assert_eq!(
                value
                    .path(&["location", "latitude"])
                    .and_then(Value::as_f64),
                Some(50.1)
            );
            assert_eq!(value.get("count").and_then(Value::as_u64), Some(70_000));
            assert_eq!(value.get("neg"), Some(&Value::Int(-5)));
            assert_eq!(value.get("flag").and_then(Value::as_bool), Some(true));
            assert_eq!(value.get("ratio").and_then(Value::as_f64), Some(0.5));
            assert_eq!(
                value.get("long").and_then(Value::as_str).map(str::len),
                Some(300)
            );
            assert_eq!(
                value.path(&["list", "1"]).and_then(Value::as_u64),
                Some(1 << 40)
            );

            let (value, prefix) = db
                .lookup("8.8.8.8".parse().expect("ip"))
                .expect("lookup")
                .expect("found");
            assert_eq!(prefix, 16);
            assert_eq!(
                value.path(&["country", "iso_code"]).and_then(Value::as_str),
                Some("US")
            );
            let (value, prefix) = db
                .lookup("2a01:4f8:1:2::3".parse().expect("ip"))
                .expect("lookup")
                .expect("found");
            assert_eq!(prefix, 32);
            assert_eq!(
                value.path(&["country", "iso_code"]).and_then(Value::as_str),
                Some("DE")
            );
            // IPv4-mapped IPv6 finds the IPv4 record.
            assert!(
                db.lookup("::ffff:8.8.4.4".parse().expect("ip"))
                    .expect("lookup")
                    .is_some()
            );
            assert!(
                db.lookup("9.9.9.9".parse().expect("ip"))
                    .expect("lookup")
                    .is_none()
            );
            assert!(
                db.lookup("2001:db8::1".parse().expect("ip"))
                    .expect("lookup")
                    .is_none()
            );
        }
    }

    #[test]
    fn reads_files_through_the_page_cache() {
        let dir = std::env::temp_dir().join(format!("wiresight-mmdb-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("test.mmdb");
        std::fs::write(&path, fixture(28)).expect("write");
        let mut db = Reader::open(&path).expect("open");
        let found = db.lookup("1.2.3.4".parse().expect("ip")).expect("lookup");
        assert!(found.is_some());
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn follows_pointers() {
        // A map whose value is a pointer back to the string at offset 0.
        let mut data = Vec::new();
        writer::encode(&text("shared"), &mut data);
        let at = data.len();
        data.extend([0xE1]); // map, one entry
        writer::encode(&text("k"), &mut data);
        data.extend([0x20, 0x00]); // pointer, size 0, to offset 0
        let mut storage = Storage::Memory(data.clone());
        let mut decoder = Decoder {
            storage: &mut storage,
            base: 0,
            end: data.len() as u64,
            values: 0,
        };
        let (value, next) = decoder.decode(at as u64, 0).expect("decode");
        assert_eq!(value.get("k").and_then(Value::as_str), Some("shared"));
        assert_eq!(next, data.len() as u64);
    }

    #[test]
    fn rejects_garbage_without_panicking() {
        assert!(Reader::from_bytes(Vec::new()).is_err());
        assert!(Reader::from_bytes(b"not a database at all".to_vec()).is_err());
        let good = fixture(24);
        // Every truncation.
        for cut in 0..good.len() {
            if let Ok(mut db) = Reader::from_bytes(good[..cut].to_vec()) {
                let _ = db.lookup("1.2.3.4".parse().expect("ip"));
            }
        }
        // Pseudo-random corruption, reproducible.
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let ips: Vec<IpAddr> = ["1.2.3.4", "8.8.8.8", "2a01:4f8::1", "9.9.9.9"]
            .iter()
            .map(|s| s.parse().expect("ip"))
            .collect();
        for _ in 0..3000 {
            let mut bytes = good.clone();
            for _ in 0..(next() % 6 + 1) {
                let i = (next() as usize) % bytes.len();
                bytes[i] = next() as u8;
            }
            if let Ok(mut db) = Reader::from_bytes(bytes) {
                for ip in &ips {
                    let _ = db.lookup(*ip);
                }
            }
        }
    }

    #[test]
    fn caps_nesting_depth() {
        // 40 nested one-element arrays.
        let mut data = Vec::new();
        for _ in 0..40 {
            data.extend([0x01, 0x04]); // extended type 11 (array), size 1
        }
        writer::encode(&Value::Uint(1), &mut data);
        let mut storage = Storage::Memory(data.clone());
        let mut decoder = Decoder {
            storage: &mut storage,
            base: 0,
            end: data.len() as u64,
            values: 0,
        };
        assert!(decoder.decode(0, 0).is_err());
    }
}
