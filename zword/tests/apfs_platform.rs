//! APFS operating-system image access against a synthetic container built
//! here from the Apple File System Reference layouts (object headers,
//! Fletcher-64, checkpoints, object maps, B-tree nodes, inode/xattr/extent/
//! directory records, snapshot metadata, sealed-volume physical trees and
//! integrity metadata), independently of zword's reader.
//!
//! Expected file contents are the plaintext inputs; compressed forms are
//! produced by flate2 (zlib) and lzfse_rust (LZVN and LZFSE encoders).

use std::collections::BTreeMap;
use std::io::{Cursor, Write};

use sha2::{Digest, Sha256};
use zword::apfs::ApfsStatus;
use zword::apfs_file::{self, ApfsTarget};

const BS: usize = 4096;
/// Two decmpfs chunks: a full 64 KiB chunk and a 3,000-byte tail (LZVN-encodable).
const BIG: usize = 65_536 + 3_000;
const VOL_A: u64 = 1026;
const VOL_B: u64 = 1027;
const VOL_C: u64 = 1028;
const VOL_D: u64 = 1029;
const OBJ_PHYSICAL: u32 = 0x4000_0000;
const GROUP: [u8; 16] = *b"zword-volgroup!!";

fn put16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// Fletcher-64 as defined for `obj_phys_t.o_cksum`: computed over the block
/// after the checksum field, stored so that both running sums become zero.
fn seal(block: &mut [u8]) {
    let modulus = u32::MAX as u64;
    let (mut sum1, mut sum2) = (0u64, 0u64);
    for word in block[8..].chunks_exact(4) {
        sum1 = (sum1 + u32::from_le_bytes(word.try_into().unwrap()) as u64) % modulus;
        sum2 = (sum2 + sum1) % modulus;
    }
    let c1 = modulus - ((sum1 + sum2) % modulus);
    let c2 = modulus - ((sum1 + c1) % modulus);
    put64(block, 0, (c2 << 32) | c1);
}

struct Image {
    blocks: Vec<Vec<u8>>,
    next_data: usize,
}

impl Image {
    fn new(count: usize) -> Self {
        Self {
            blocks: vec![vec![0; BS]; count],
            next_data: 100,
        }
    }
    fn block(&mut self, n: usize) -> &mut Vec<u8> {
        &mut self.blocks[n]
    }
    fn header(&mut self, n: usize, oid: u64, xid: u64, otype: u32, subtype: u32) {
        let b = self.block(n);
        put64(b, 8, oid);
        put64(b, 16, xid);
        put32(b, 24, otype);
        put32(b, 28, subtype);
    }
    fn seal(&mut self, n: usize) {
        seal(self.block(n));
    }
    /// Store bytes in fresh data blocks, returning (first block, blocks used).
    fn data(&mut self, bytes: &[u8]) -> (u64, u64) {
        let count = bytes.len().div_ceil(BS).max(1);
        let start = self.next_data;
        self.next_data += count;
        for (i, chunk) in bytes.chunks(BS).enumerate() {
            self.blocks[start + i][..chunk.len()].copy_from_slice(chunk);
        }
        (start as u64, count as u64)
    }
    fn bytes(&self) -> Vec<u8> {
        self.blocks.concat()
    }

    /// A B-tree node with variable or fixed key/value layout.
    #[allow(clippy::too_many_arguments)]
    fn node(
        &mut self,
        n: usize,
        (oid, xid, otype, subtype): (u64, u64, u32, u32),
        flags: u16,
        level: u16,
        records: &[(Vec<u8>, Vec<u8>)],
        info: Option<(u32, u32, u32)>,
    ) {
        self.header(n, oid, xid, otype, subtype);
        let fixed = flags & 4 != 0;
        let toc = if fixed { 4 } else { 8 };
        let b = self.block(n);
        put16(b, 32, flags);
        put16(b, 34, level);
        put32(b, 36, records.len() as u32);
        put16(b, 40, 0);
        put16(b, 42, (toc * records.len()) as u16);
        let key_base = 56 + toc * records.len();
        let value_base = if info.is_some() { BS - 40 } else { BS };
        let (mut koff, mut voff) = (0usize, 0usize);
        for (i, (key, value)) in records.iter().enumerate() {
            let item = 56 + i * toc;
            voff += value.len();
            put16(b, item, koff as u16);
            if fixed {
                put16(b, item + 2, voff as u16);
            } else {
                put16(b, item + 2, key.len() as u16);
                put16(b, item + 4, voff as u16);
                put16(b, item + 6, value.len() as u16);
            }
            b[key_base + koff..key_base + koff + key.len()].copy_from_slice(key);
            b[value_base - voff..value_base - voff + value.len()].copy_from_slice(value);
            koff += key.len();
        }
        assert!(key_base + koff <= value_base - voff, "node {n} overflows");
        if let Some((tree_flags, key_size, value_size)) = info {
            put32(b, value_base, tree_flags);
            put32(b, value_base + 4, BS as u32);
            put32(b, value_base + 8, key_size);
            put32(b, value_base + 12, value_size);
        }
        self.seal(n);
    }

    /// An object map (`omap_phys_t`) whose single fixed-size leaf maps virtual OIDs.
    fn omap(&mut self, n: usize, tree: usize, xid: u64, entries: &[(u64, u64, u64)]) {
        let flagged: Vec<_> = entries.iter().map(|(o, x, p)| (*o, *x, *p, 0)).collect();
        self.omap_with_flags(n, tree, xid, &flagged);
    }

    fn omap_with_flags(
        &mut self,
        n: usize,
        tree: usize,
        xid: u64,
        entries: &[(u64, u64, u64, u32)],
    ) {
        self.header(n, n as u64, xid, 0x4000_000b, 0);
        put32(self.block(n), 40, 0x4000_0002);
        put64(self.block(n), 48, tree as u64);
        self.seal(n);
        let records: Vec<_> = entries
            .iter()
            .map(|(oid, oxid, paddr, flags)| {
                let mut key = oid.to_le_bytes().to_vec();
                key.extend(oxid.to_le_bytes());
                let mut value = flags.to_le_bytes().to_vec();
                value.extend((BS as u32).to_le_bytes());
                value.extend(paddr.to_le_bytes());
                (key, value)
            })
            .collect();
        self.node(
            n_tree(tree),
            (tree as u64, xid, 0x4000_0002, 0x0b),
            7,
            0,
            &records,
            Some((0, 16, 16)),
        );
    }
}

fn n_tree(tree: usize) -> usize {
    tree
}

fn key(oid: u64, kind: u64) -> Vec<u8> {
    (oid | (kind << 60)).to_le_bytes().to_vec()
}

/// Catalog records with an explicit sort order: (object id, record type, secondary).
#[derive(Default)]
struct Records(BTreeMap<(u64, u64, Vec<u8>), (Vec<u8>, Vec<u8>)>);

impl Records {
    fn inode(
        &mut self,
        id: u64,
        parent: u64,
        private_id: u64,
        mode: u16,
        children: u32,
        extra: InodeExtra,
    ) {
        let mut v = vec![0u8; 92];
        put64(&mut v, 0, parent);
        put64(&mut v, 8, private_id);
        put64(&mut v, 48, extra.internal_flags);
        put32(&mut v, 56, children);
        put32(&mut v, 68, extra.bsd_flags);
        put16(&mut v, 80, mode);
        if let Some((size, alloc)) = extra.dstream {
            v.extend(1u16.to_le_bytes());
            v.extend(40u16.to_le_bytes());
            v.extend([8, 0x20]);
            v.extend(40u16.to_le_bytes());
            v.extend(size.to_le_bytes());
            v.extend(alloc.to_le_bytes());
            v.extend([0; 24]);
        }
        self.0.insert((id, 3, Vec::new()), (key(id, 3), v));
    }
    fn drec(&mut self, parent: u64, name: &str, child: u64, dtype: u16) {
        let mut k = key(parent, 9);
        k.extend(((name.len() + 1) as u16).to_le_bytes());
        k.extend(name.as_bytes());
        k.push(0);
        let mut v = child.to_le_bytes().to_vec();
        v.extend(0u64.to_le_bytes());
        v.extend(dtype.to_le_bytes());
        self.0.insert((parent, 9, name.as_bytes().to_vec()), (k, v));
    }
    fn xattr_embedded(&mut self, id: u64, name: &str, data: &[u8]) {
        let mut v = 2u16.to_le_bytes().to_vec();
        v.extend((data.len() as u16).to_le_bytes());
        v.extend(data);
        self.xattr(id, name, v);
    }
    fn xattr_stream(&mut self, id: u64, name: &str, stream_id: u64, size: u64, alloc: u64) {
        let mut v = 1u16.to_le_bytes().to_vec();
        v.extend(48u16.to_le_bytes());
        v.extend(stream_id.to_le_bytes());
        v.extend(size.to_le_bytes());
        v.extend(alloc.to_le_bytes());
        v.extend([0; 24]);
        self.xattr(id, name, v);
    }
    fn xattr(&mut self, id: u64, name: &str, value: Vec<u8>) {
        let mut k = key(id, 4);
        k.extend(((name.len() + 1) as u16).to_le_bytes());
        k.extend(name.as_bytes());
        k.push(0);
        self.0.insert((id, 4, name.as_bytes().to_vec()), (k, value));
    }
    fn extent(&mut self, stream: u64, logical: u64, length: u64, physical: u64) {
        let mut k = key(stream, 8);
        k.extend(logical.to_le_bytes());
        let mut v = length.to_le_bytes().to_vec();
        v.extend(physical.to_le_bytes());
        v.extend(0u64.to_le_bytes());
        self.0
            .insert((stream, 8, logical.to_be_bytes().to_vec()), (k, v));
    }
    fn sorted(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.0.values().cloned().collect()
    }
}

#[derive(Default, Clone, Copy)]
struct InodeExtra {
    internal_flags: u64,
    bsd_flags: u32,
    dstream: Option<(u64, u64)>,
}

fn regular(size: u64, alloc: u64) -> InodeExtra {
    InodeExtra {
        dstream: Some((size, alloc)),
        ..Default::default()
    }
}

fn compressed() -> InodeExtra {
    InodeExtra {
        bsd_flags: 0x20,
        ..Default::default()
    }
}

/// Write records into virtual leaves under a virtual index root; returns omap entries.
fn virtual_tree(
    image: &mut Image,
    records: &[(Vec<u8>, Vec<u8>)],
    xid: u64,
    root_oid: u64,
    first_leaf_oid: u64,
    blocks: &mut impl Iterator<Item = usize>,
) -> Vec<(u64, u64, u64)> {
    let mut leaves: Vec<Vec<(Vec<u8>, Vec<u8>)>> = vec![Vec::new()];
    let mut used = 0;
    for record in records {
        let size = record.0.len() + record.1.len() + 8;
        if used + size > 3600 && !leaves.last().unwrap().is_empty() {
            leaves.push(Vec::new());
            used = 0;
        }
        used += size;
        leaves.last_mut().unwrap().push(record.clone());
    }
    let mut map = Vec::new();
    let mut index = Vec::new();
    for (i, leaf) in leaves.iter().enumerate() {
        let oid = first_leaf_oid + i as u64;
        let n = blocks.next().unwrap();
        image.node(n, (oid, xid, 3, 0x0e), 2, 0, leaf, None);
        map.push((oid, xid, n as u64));
        index.push((leaf[0].0.clone(), oid.to_le_bytes().to_vec()));
    }
    let n = blocks.next().unwrap();
    image.node(n, (root_oid, xid, 2, 0x0e), 1, 1, &index, Some((0, 0, 0)));
    map.push((root_oid, xid, n as u64));
    map
}

#[allow(clippy::too_many_arguments)]
fn volume_superblock(
    image: &mut Image,
    n: usize,
    (oid, xid, slot): (u64, u64, u32),
    name: &str,
    role: u16,
    (incompat, fs_flags): (u64, u64),
    (omap, root, root_type): (u64, u64, u32),
    extra: impl FnOnce(&mut [u8]),
) {
    image.header(n, oid, xid, 0x0d, 0);
    let b = image.block(n);
    b[32..36].copy_from_slice(b"APSB");
    put32(b, 36, slot);
    put64(b, 56, incompat);
    put32(b, 116, root_type);
    put64(b, 128, omap);
    put64(b, 136, root);
    put64(b, 264, fs_flags);
    b[240..256].copy_from_slice(&[oid as u8; 16]);
    b[704..704 + name.len()].copy_from_slice(name.as_bytes());
    put16(b, 964, role);
    extra(&mut b[..]);
    image.seal(n);
}

struct Expected {
    plain: Vec<u8>,
    zlib: Vec<u8>,
    big: Vec<u8>,
    lzvn: Vec<u8>,
    lzfse: Vec<u8>,
    sparse: Vec<u8>,
    dyld: Vec<u8>,
    sealed: Vec<u8>,
    dyld_cache: Vec<u8>,
}

fn text(len: usize, seed: u32) -> Vec<u8> {
    let words: [&[u8]; 6] = [
        b"kernel ",
        b"dyld ",
        b"RTKit ",
        b"APFS ",
        b"cryptex ",
        b"\x00\xff",
    ];
    let mut state = seed;
    let mut out = Vec::new();
    while out.len() < len {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        out.extend(words[(state >> 16) as usize % words.len()]);
    }
    out.truncate(len);
    out
}

fn zlib(bytes: &[u8]) -> Vec<u8> {
    let mut w = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    w.write_all(bytes).unwrap();
    w.finish().unwrap()
}

fn lzfse(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    lzfse_rust::encode_bytes(bytes, &mut out).unwrap();
    out
}

/// Raw LZVN: inputs of 20 bytes to 4 KiB are encoded by lzfse_rust as one `bvxn` block.
fn lzvn(bytes: &[u8]) -> Vec<u8> {
    let framed = lzfse(bytes);
    assert_eq!(&framed[..4], b"bvxn");
    let length = u32::from_le_bytes(framed[8..12].try_into().unwrap()) as usize;
    framed[12..12 + length].to_vec()
}

fn decmpfs(kind: u32, size: u64, payload: &[u8]) -> Vec<u8> {
    let mut v = b"fpmc".to_vec();
    v.extend(kind.to_le_bytes());
    v.extend(size.to_le_bytes());
    v.extend(payload);
    v
}

fn table_fork(chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut offset = (chunks.len() as u32 + 1) * 4;
    let mut fork = offset.to_le_bytes().to_vec();
    for chunk in chunks {
        offset += chunk.len() as u32;
        fork.extend(offset.to_le_bytes());
    }
    for chunk in chunks {
        fork.extend(chunk);
    }
    fork
}

/// Classic resource map holding a zlib block table, as used by decmpfs type 4.
fn zlib_fork(chunks: &[Vec<u8>]) -> Vec<u8> {
    let mut resource = (chunks.len() as u32).to_le_bytes().to_vec();
    let mut offset = 4 + 8 * chunks.len() as u32;
    for chunk in chunks {
        resource.extend(offset.to_le_bytes());
        resource.extend((chunk.len() as u32).to_le_bytes());
        offset += chunk.len() as u32;
    }
    for chunk in chunks {
        resource.extend(chunk);
    }
    let data_length = resource.len() as u32 + 4;
    let mut fork = 0x100u32.to_be_bytes().to_vec();
    fork.extend((0x100 + data_length).to_be_bytes());
    fork.extend(data_length.to_be_bytes());
    fork.extend(50u32.to_be_bytes());
    fork.resize(0x100, 0);
    fork.extend((resource.len() as u32).to_be_bytes());
    fork.extend(resource);
    fork.resize(fork.len() + 50, 0);
    fork
}

/// Size of the hole-only file (inode 130).
const HOLES: u64 = 4 << 30;

fn build() -> (Vec<u8>, Expected) {
    build_with(false)
}

/// `alias`: the sealed volume's root index names two children, two
/// virtual OIDs the object map resolves to the same leaf block (C1-F2).
fn build_with(alias: bool) -> (Vec<u8>, Expected) {
    let mut image = Image::new(400);
    let expected = Expected {
        plain: text(5_000, 1),
        zlib: text(3_000, 2),
        big: text(BIG, 3),
        lzvn: text(3_500, 4),
        lzfse: text(9_000, 5),
        sparse: {
            let mut s = vec![0u8; 3 * BS + 100];
            s[..BS].copy_from_slice(&text(BS, 6));
            s[2 * BS..3 * BS].copy_from_slice(&text(BS, 7));
            s
        },
        dyld: [&b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01"[..], &text(6_000, 8)].concat(),
        sealed: text(BS, 9),
        dyld_cache: [&b"dyld_v1  arm64e\0"[..], &text(5_000, 10)].concat(),
    };

    // --- Volume A (system role, group G): live catalog at xid 2, snapshot at xid 1.
    let mut r = Records::default();
    let dir = 0o040755;
    let reg = 0o100644;
    let root_children = [
        ("plain.txt", 100, 8),
        ("zlib-inline", 101, 8),
        ("zlib-fork", 102, 8),
        ("lzvn-inline", 103, 8),
        ("lzvn-fork", 104, 8),
        ("lzfse-inline", 105, 8),
        ("lzfse-fork", 106, 8),
        ("sparse.bin", 107, 8),
        ("clone.bin", 108, 8),
        ("lzbitmap", 109, 8),
        ("usr", 110, 4),
        ("link", 113, 10),
        ("Applications", 114, 4),
        ("System", 115, 4),
    ];
    r.inode(
        2,
        1,
        2,
        dir,
        root_children.len() as u32,
        InodeExtra::default(),
    );
    for (name, id, dtype) in root_children {
        r.drec(2, name, id, dtype);
    }
    // plain.txt: two blocks.
    let (start, count) = image.data(&expected.plain);
    r.inode(100, 2, 100, reg, 1, regular(5_000, count * BS as u64));
    r.extent(100, 0, count * BS as u64, start);
    // Clone: its own data stream ID whose extents share plain.txt's blocks.
    r.inode(
        108,
        2,
        150,
        reg,
        1,
        InodeExtra {
            internal_flags: 0x10,
            ..regular(5_000, count * BS as u64)
        },
    );
    r.extent(150, 0, count * BS as u64, start);
    // zlib inline (type 3).
    r.inode(101, 2, 101, reg, 1, compressed());
    r.xattr_embedded(
        101,
        "com.apple.decmpfs",
        &decmpfs(3, 3_000, &zlib(&expected.zlib)),
    );
    // zlib resource fork (type 4) in an attribute data stream.
    let chunks: Vec<Vec<u8>> = expected.big.chunks(65_536).map(zlib).collect();
    let fork = zlib_fork(&chunks);
    let (fstart, fcount) = image.data(&fork);
    r.inode(102, 2, 102, reg, 1, compressed());
    r.xattr_embedded(102, "com.apple.decmpfs", &decmpfs(4, BIG as u64, &[]));
    r.xattr_stream(
        102,
        "com.apple.ResourceFork",
        5102,
        fork.len() as u64,
        fcount * BS as u64,
    );
    r.extent(5102, 0, fcount * BS as u64, fstart);
    // LZVN inline (type 7) and resource fork (type 8): first chunk stored raw (0x06 marker).
    r.inode(103, 2, 103, reg, 1, compressed());
    r.xattr_embedded(
        103,
        "com.apple.decmpfs",
        &decmpfs(7, 3_500, &lzvn(&expected.lzvn)),
    );
    let big_chunks: Vec<&[u8]> = expected.big.chunks(65_536).collect();
    let lzvn_fork = table_fork(&[[&[0x06][..], big_chunks[0]].concat(), lzvn(big_chunks[1])]);
    let (lstart, lcount) = image.data(&lzvn_fork);
    r.inode(104, 2, 104, reg, 1, compressed());
    r.xattr_embedded(104, "com.apple.decmpfs", &decmpfs(8, BIG as u64, &[]));
    r.xattr_stream(
        104,
        "com.apple.ResourceFork",
        5104,
        lzvn_fork.len() as u64,
        lcount * BS as u64,
    );
    r.extent(5104, 0, lcount * BS as u64, lstart);
    // LZFSE inline (type 11) and resource fork (type 12).
    r.inode(105, 2, 105, reg, 1, compressed());
    r.xattr_embedded(
        105,
        "com.apple.decmpfs",
        &decmpfs(11, 9_000, &lzfse(&expected.lzfse)),
    );
    let lzfse_fork = table_fork(&big_chunks.iter().map(|c| lzfse(c)).collect::<Vec<_>>());
    let (zstart, zcount) = image.data(&lzfse_fork);
    r.inode(106, 2, 106, reg, 1, compressed());
    r.xattr_embedded(106, "com.apple.decmpfs", &decmpfs(12, BIG as u64, &[]));
    r.xattr_stream(
        106,
        "com.apple.ResourceFork",
        5106,
        lzfse_fork.len() as u64,
        zcount * BS as u64,
    );
    r.extent(5106, 0, zcount * BS as u64, zstart);
    // Sparse: block 0 and 2 stored, block 1 absent, an explicit hole extent, a tail past the extents.
    let (s0, _) = image.data(&expected.sparse[..BS]);
    let (s2, _) = image.data(&expected.sparse[2 * BS..3 * BS]);
    r.inode(
        107,
        2,
        107,
        reg,
        1,
        InodeExtra {
            internal_flags: 0x200,
            ..regular(3 * BS as u64 + 100, 2 * BS as u64)
        },
    );
    r.extent(107, 0, BS as u64, s0);
    r.extent(107, 2 * BS as u64, BS as u64, s2);
    r.extent(107, 3 * BS as u64, BS as u64, 0);
    // No directory entry: a 4 GiB regular file with no extents at all (C1-F1).
    r.inode(130, 2, 130, reg, 1, regular(HOLES, 0));
    // Inline LZBITMAP: one stored ZBM chunk and the end chunk.
    r.inode(109, 2, 109, reg, 1, compressed());
    r.xattr_embedded(
        109,
        "com.apple.decmpfs",
        &decmpfs(
            13,
            10,
            b"ZBM\x09\x10\x00\x00\x0a\x00\x000123456789\x06\x00\x00\x00\x00\x00",
        ),
    );
    // usr/lib/dyld and a symlink to it.
    r.inode(110, 2, 110, dir, 1, InodeExtra::default());
    r.drec(110, "lib", 111, 4);
    r.inode(111, 110, 111, dir, 1, InodeExtra::default());
    r.drec(111, "dyld", 112, 8);
    let (dstart, dcount) = image.data(&expected.dyld);
    r.inode(
        112,
        111,
        112,
        reg,
        1,
        regular(expected.dyld.len() as u64, dcount * BS as u64),
    );
    r.extent(112, 0, dcount * BS as u64, dstart);
    r.inode(113, 2, 113, 0o120755, 1, InodeExtra::default());
    r.xattr_embedded(113, "com.apple.fs.symlink", b"usr/lib/dyld\0");
    // Applications is a firmlink into the data volume.
    r.inode(114, 2, 114, dir, 0, InodeExtra::default());
    r.xattr_embedded(114, "com.apple.fs.firmlink", b"Applications\0");
    // System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e
    let chain = [
        (115u64, "Library", 116u64),
        (116, "Caches", 117),
        (117, "com.apple.dyld", 118),
    ];
    for (id, name, child) in chain {
        r.inode(id, 2, id, dir, 1, InodeExtra::default());
        r.drec(id, name, child, 4);
    }
    r.inode(118, 117, 118, dir, 1, InodeExtra::default());
    r.drec(118, "dyld_shared_cache_arm64e", 119, 8);
    let (cstart, ccount) = image.data(&expected.dyld_cache);
    r.inode(
        119,
        118,
        119,
        reg,
        1,
        regular(expected.dyld_cache.len() as u64, ccount * BS as u64),
    );
    r.extent(119, 0, ccount * BS as u64, cstart);

    let mut free = 20..99usize;
    let mut omap_a = virtual_tree(&mut image, &r.sorted(), 2, 1025, 1040, &mut free);
    // Snapshot catalog (xid 1): one file.
    let mut s = Records::default();
    s.inode(2, 1, 2, dir, 1, InodeExtra::default());
    s.drec(2, "old.txt", 120, 8);
    let (ostart, _) = image.data(b"snapshot!!");
    s.inode(120, 2, 120, reg, 1, regular(10, BS as u64));
    s.extent(120, 0, BS as u64, ostart);
    omap_a.extend(virtual_tree(
        &mut image,
        &s.sorted(),
        1,
        1025,
        1060,
        &mut free,
    ));
    omap_a.sort();
    image.omap(11, 12, 2, &omap_a);
    // Snapshot metadata tree (physical) at block 14 and the snapshot superblock copy at 16.
    let mut meta = vec![0u8; 50];
    put64(&mut meta, 8, 16);
    put64(&mut meta, 16, 1_700_000_000_000_000_000);
    let name = b"com.apple.os.update-TEST\0";
    put16(&mut meta, 48, name.len() as u16);
    meta.extend(name);
    image.node(
        14,
        (14, 2, OBJ_PHYSICAL | 2, 0x10),
        3,
        0,
        &[(key(1, 1), meta)],
        Some((0x10, 0, 0)),
    );
    volume_superblock(
        &mut image,
        16,
        (VOL_A, 1, 0),
        "System",
        1,
        (0, 1),
        (11, 1025, 2),
        |_| {},
    );
    volume_superblock(
        &mut image,
        10,
        (VOL_A, 2, 0),
        "System",
        1,
        (0, 1),
        (11, 1025, 2),
        |b| {
            put32(b, 124, OBJ_PHYSICAL | 2);
            put64(b, 152, 14);
            put64(b, 216, 1);
            b[1008..1024].copy_from_slice(&GROUP);
        },
    );

    // --- Volume B: sealed, laid out as observed in an iOS cryptex: a virtual
    // file-system tree root mapped with OMAP_VAL_NOHEADER, headerless hashed
    // nodes whose index entries hold (child OID - root OID, SHA-256 of the
    // child block), the root node's SHA-256 in the integrity metadata, and a
    // physical fixed-size file-extent tree (index root over a leaf).
    let mut leaf = Records::default();
    leaf.inode(2, 1, 2, dir, 1, InodeExtra::default());
    leaf.drec(2, "sealed.bin", 200, 8);
    leaf.inode(200, 2, 200, reg, 1, regular(BS as u64, BS as u64));
    let leaf = leaf.sorted();
    // (child OID - root OID, block, records) of each root index entry.
    type Leaf = Vec<(Vec<u8>, Vec<u8>)>;
    let mut children: Vec<(u64, usize, Leaf)> = vec![(1, 32, leaf.clone())];
    if alias {
        // A valid tree in which entries 1 and 2 name the same leaf: the
        // root's inode, its directory entries (twice), then inode 200.
        // Index bounds are inclusive and compare (id, kind) only, so the
        // directory-entry leaf fits under both of its entries.
        let raw = |key: &[u8]| u64::from_le_bytes(key[..8].try_into().unwrap());
        let part = |keep: &dyn Fn(u64) -> bool| -> Leaf {
            leaf.iter().filter(|(k, _)| keep(raw(k))).cloned().collect()
        };
        let names = part(&|key| key == 2 | 9 << 60);
        let first = part(&|key| key & ((1 << 60) - 1) == 2 && key >> 60 != 9);
        let last = part(&|key| key & ((1 << 60) - 1) != 2);
        let (a, _) = image.data(&[0u8; BS]);
        let (c, _) = image.data(&[0u8; BS]);
        children = vec![
            (3, a as usize, first),
            (1, 32, names.clone()),
            (2, 32, names),
            (4, c as usize, last),
        ];
    }
    let mut index = Vec::new();
    for (relative, block, records) in &children {
        image.node(*block, (0, 0, 0, 0), 2 | 8 | 0x10, 0, records, None);
        image.block(*block)[..32].fill(0);
        let mut value = relative.to_le_bytes().to_vec();
        value.extend(Sha256::digest(&image.blocks[*block]));
        index.push((records[0].0.clone(), value));
    }
    image.node(
        31,
        (0, 0, 0, 0),
        1 | 8 | 0x10,
        1,
        &index,
        Some((0x1c2, 0, 0)),
    );
    image.block(31)[..32].fill(0);
    let root_hash = Sha256::digest(&image.blocks[31]).to_vec();
    let (bstart, _) = image.data(&expected.sealed);
    let mut fkey = 200u64.to_le_bytes().to_vec();
    fkey.extend(0u64.to_le_bytes());
    let mut fval = (BS as u64).to_le_bytes().to_vec();
    fval.extend(bstart.to_le_bytes());
    image.node(
        37,
        (37, 2, OBJ_PHYSICAL | 3, 0x1f),
        2 | 4,
        0,
        &[(fkey.clone(), fval)],
        None,
    );
    image.node(
        33,
        (33, 2, OBJ_PHYSICAL | 2, 0x1f),
        1 | 4,
        1,
        &[(fkey, 37u64.to_le_bytes().to_vec())],
        Some((0x10, 16, 16)),
    );
    let mut sealed_map = vec![(1300, 2, 31, 8), (1500, 2, 36, 0)];
    for (relative, block, _) in &children {
        sealed_map.push((1300 + relative, 2, *block as u64, 8));
    }
    sealed_map.sort_unstable();
    image.omap_with_flags(34, 35, 2, &sealed_map);
    image.header(36, 1500, 2, 0x1e, 0);
    put32(image.block(36), 32, 2);
    put32(image.block(36), 40, 1);
    put32(image.block(36), 44, 64);
    image.block(36)[64..96].copy_from_slice(&root_hash);
    image.seal(36);
    volume_superblock(
        &mut image,
        30,
        (VOL_B, 2, 1),
        "Sealed",
        0x10,
        (0x20, 1),
        (34, 1300, 2),
        |b| {
            put64(b, 1024, 1500);
            put64(b, 1032, 33);
            put32(b, 1040, OBJ_PHYSICAL | 2);
        },
    );
    // --- Volume C: data role in group G, target of the Applications firmlink.
    let mut c = Records::default();
    c.inode(2, 1, 2, dir, 1, InodeExtra::default());
    c.drec(2, "Applications", 300, 4);
    c.inode(300, 2, 300, dir, 1, InodeExtra::default());
    c.drec(300, "Safari.app", 301, 4);
    c.inode(301, 300, 301, dir, 0, InodeExtra::default());
    let mut free_c = 300..320usize;
    let mut omap_c = virtual_tree(&mut image, &c.sorted(), 2, 1025, 1040, &mut free_c);
    omap_c.sort();
    image.omap(51, 52, 2, &omap_c);
    volume_superblock(
        &mut image,
        50,
        (VOL_C, 2, 2),
        "Data",
        0x40,
        (0, 1),
        (51, 1025, 2),
        |b| {
            b[1008..1024].copy_from_slice(&GROUP);
        },
    );

    // --- Volume D: not flagged unencrypted.
    image.omap(61, 62, 2, &[(1025, 2, 63)]);
    volume_superblock(
        &mut image,
        60,
        (VOL_D, 2, 3),
        "Locked",
        2,
        (0, 0),
        (61, 1025, 2),
        |_| {},
    );

    // --- Container: omap, checkpoint ring, superblocks.
    image.omap(
        3,
        4,
        2,
        &[
            (VOL_A, 2, 10),
            (VOL_B, 2, 30),
            (VOL_C, 2, 50),
            (VOL_D, 2, 60),
        ],
    );
    let block_count = image.blocks.len() as u64;
    for (n, desc_index) in [(0usize, 0u32), (2, 0)] {
        image.header(n, 1, 2, 0x8000_0001, 0);
        let b = image.block(n);
        b[32..36].copy_from_slice(b"NXSB");
        put32(b, 36, BS as u32);
        put64(b, 40, block_count);
        put64(b, 64, 2);
        b[72..88].copy_from_slice(b"zword-container!");
        put32(b, 104, 2);
        put64(b, 112, 1);
        put32(b, 136, desc_index);
        put32(b, 140, 2);
        put64(b, 160, 3);
        put32(b, 180, 4);
        for (slot, oid) in [VOL_A, VOL_B, VOL_C, VOL_D].iter().enumerate() {
            put64(b, 184 + slot * 8, *oid);
        }
        image.seal(n);
    }
    image.header(1, 1, 2, 0x4000_000c, 0);
    put32(image.block(1), 32, 1);
    image.seal(1);
    assert!(image.next_data <= image.blocks.len());
    (image.bytes(), expected)
}

fn live(volume: u64) -> ApfsTarget {
    ApfsTarget {
        volume_oid: volume,
        snapshot_xid: None,
    }
}

fn read(image: &[u8], target: ApfsTarget, path: &str) -> (apfs_file::ApfsReadReport, Vec<u8>) {
    let mut source = Cursor::new(image);
    let resolved = apfs_file::resolve_path(&mut source, target, path, true).unwrap();
    assert_eq!(
        resolved.status,
        ApfsStatus::Complete,
        "{path}: {resolved:?}"
    );
    let mut out = Vec::new();
    let report = apfs_file::read_file(
        &mut source,
        resolved.target,
        resolved.inode.unwrap(),
        1 << 24,
        &mut out,
    )
    .unwrap();
    (report, out)
}

#[test]
fn inventory_reports_roles_groups_seal_and_encryption() {
    let (image, _) = build();
    let report = apfs_file::volumes(&mut Cursor::new(&image)).unwrap();
    assert_eq!(
        report.status,
        ApfsStatus::Complete,
        "{:?}",
        report.diagnostics
    );
    let by_oid = |oid| report.volumes.iter().find(|v| v.oid == oid).unwrap();
    assert_eq!(by_oid(VOL_A).role_names, ["system"]);
    assert_eq!(by_oid(VOL_C).role_names, ["data"]);
    assert_eq!(by_oid(VOL_B).role_names, ["preboot"]);
    assert_eq!(by_oid(VOL_D).encryption, "encrypted");
    assert_eq!(by_oid(VOL_A).encryption, "none");
    let seal = by_oid(VOL_B).seal.as_ref().expect("sealed volume metadata");
    assert!(by_oid(VOL_B).sealed);
    assert_eq!(seal.verification, "root_node_matches_seal");
    assert_eq!(seal.hash_name, Some("sha256"));
    assert_eq!(seal.root_hash.as_ref().map(String::len), Some(64));
    assert_eq!(seal.fext_tree_block, Some(33));
    assert_eq!(report.groups.len(), 1);
    assert_eq!(report.groups[0].system_volume_oid, Some(VOL_A));
    assert_eq!(report.groups[0].data_volume_oid, Some(VOL_C));
}

#[test]
fn reads_every_compression_form_and_sparse_and_cloned_files() {
    let (image, expected) = build();
    for (path, want, storage) in [
        ("/plain.txt", &expected.plain, "extents"),
        ("/clone.bin", &expected.plain, "extents"),
        ("/zlib-inline", &expected.zlib, "decmpfs"),
        ("/zlib-fork", &expected.big, "decmpfs"),
        ("/lzvn-inline", &expected.lzvn, "decmpfs"),
        ("/lzvn-fork", &expected.big, "decmpfs"),
        ("/lzfse-inline", &expected.lzfse, "decmpfs"),
        ("/lzfse-fork", &expected.big, "decmpfs"),
        ("/sparse.bin", &expected.sparse, "extents"),
        ("/usr/lib/dyld", &expected.dyld, "extents"),
    ] {
        let (report, out) = read(&image, live(VOL_A), path);
        assert_eq!(report.status, ApfsStatus::Complete, "{path}: {report:?}");
        assert_eq!(report.storage, Some(storage), "{path}");
        assert_eq!(&out, want, "{path}");
        assert_eq!(report.bytes_written, want.len() as u64, "{path}");
    }
    let (clone, _) = read(&image, live(VOL_A), "/clone.bin");
    assert!(clone.cloned);
    assert_eq!(clone.private_id, Some(150));
    let (sparse, _) = read(&image, live(VOL_A), "/sparse.bin");
    assert!(sparse.sparse);
    assert_eq!(sparse.hole_bytes, BS as u64 + 100);
    let (lzbitmap, out) = read(&image, live(VOL_A), "/lzbitmap");
    assert_eq!(lzbitmap.status, ApfsStatus::Complete, "{lzbitmap:?}");
    assert_eq!(out, b"0123456789");
    let (limited, out) = {
        let mut source = Cursor::new(&image);
        let mut out = Vec::new();
        let r = apfs_file::read_file(&mut source, live(VOL_A), 102, 1000, &mut out).unwrap();
        (r, out)
    };
    assert_eq!(limited.status, ApfsStatus::Partial);
    assert!(out.is_empty());
}

#[test]
fn paths_follow_symlinks_and_firmlinks_and_list_directories() {
    let (image, expected) = build();
    let mut source = Cursor::new(&image);
    let link = apfs_file::resolve_path(&mut source, live(VOL_A), "/link", true).unwrap();
    assert_eq!(link.file_type, Some("symlink"));
    assert_eq!(link.symlink_target.as_deref(), Some("usr/lib/dyld"));
    let through =
        apfs_file::resolve_path(&mut source, live(VOL_A), "/usr/../usr/lib/./dyld", true).unwrap();
    assert_eq!(through.inode, Some(112));
    assert_eq!(through.size, Some(expected.dyld.len() as u64));
    let missing = apfs_file::resolve_path(&mut source, live(VOL_A), "/usr/nope", true).unwrap();
    assert_eq!(missing.status, ApfsStatus::Failed);
    assert_eq!(missing.resolved_path.as_deref(), Some("/usr"));

    let safari =
        apfs_file::resolve_path(&mut source, live(VOL_A), "/Applications/Safari.app", true)
            .unwrap();
    assert_eq!(safari.status, ApfsStatus::Complete, "{safari:?}");
    assert_eq!(safari.target.volume_oid, VOL_C);
    assert_eq!(safari.inode, Some(301));
    assert_eq!(safari.firmlinks.len(), 1);
    assert_eq!(safari.firmlinks[0].to_path, "/Applications");
    let unfollowed =
        apfs_file::resolve_path(&mut source, live(VOL_A), "/Applications/Safari.app", false)
            .unwrap();
    assert_eq!(unfollowed.status, ApfsStatus::Failed);

    let page = apfs_file::list_path(&mut source, live(VOL_A), "/", 0, 5).unwrap();
    assert_eq!(page.status, ApfsStatus::Complete);
    assert_eq!(page.total_entries, 14);
    assert_eq!(page.next_offset, Some(5));
    let all: Vec<String> = (0..3)
        .flat_map(|i| {
            apfs_file::list_path(&mut Cursor::new(&image), live(VOL_A), "/", i * 5, 5)
                .unwrap()
                .entries
                .into_iter()
                .map(|e| e.name)
        })
        .collect();
    assert_eq!(all.len(), 14);
    assert!(all.contains(&"lzbitmap".to_string()));

    let (cache, bytes) = read(
        &image,
        live(VOL_A),
        "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e",
    );
    assert_eq!(cache.status, ApfsStatus::Complete);
    assert_eq!(bytes, expected.dyld_cache);
}

#[test]
fn snapshots_open_their_own_catalog() {
    let (image, _) = build();
    let mut source = Cursor::new(&image);
    let page = apfs_file::snapshots(&mut source, VOL_A, 0, 8).unwrap();
    assert_eq!(page.status, ApfsStatus::Complete, "{page:?}");
    assert_eq!(page.total, 1);
    assert_eq!(page.snapshots[0].name, "com.apple.os.update-TEST");
    assert_eq!(page.snapshots[0].xid, 1);
    let target = ApfsTarget {
        volume_oid: VOL_A,
        snapshot_xid: Some(1),
    };
    let (report, bytes) = read(&image, target, "/old.txt");
    assert_eq!(report.status, ApfsStatus::Complete);
    assert_eq!(bytes, b"snapshot!!");
    let live_missing = apfs_file::resolve_path(&mut source, live(VOL_A), "/old.txt", true).unwrap();
    assert_eq!(live_missing.status, ApfsStatus::Failed);
    let bad = apfs_file::resolve_path(
        &mut source,
        ApfsTarget {
            volume_oid: VOL_A,
            snapshot_xid: Some(9),
        },
        "/",
        true,
    )
    .unwrap();
    assert_eq!(bad.status, ApfsStatus::Failed);
}

#[test]
fn sealed_volume_reads_through_physical_hashed_trees() {
    let (image, expected) = build();
    let (report, bytes) = read(&image, live(VOL_B), "/sealed.bin");
    assert_eq!(report.status, ApfsStatus::Complete, "{report:?}");
    assert_eq!(bytes, expected.sealed);
    let page = apfs_file::list_path(&mut Cursor::new(&image), live(VOL_B), "/", 0, 8).unwrap();
    assert_eq!(page.entries[0].name, "sealed.bin");
    // The pre-existing strict listing API also reads sealed volumes now.
    let listing = zword::apfs::list_directory(&mut Cursor::new(&image), VOL_B, 2, 0, 8).unwrap();
    assert_eq!(listing.status, ApfsStatus::Complete, "{listing:?}");
}

#[test]
fn encrypted_volume_reports_explicit_state() {
    let (image, _) = build();
    let mut out = Vec::new();
    let report =
        apfs_file::read_file(&mut Cursor::new(&image), live(VOL_D), 2, 1 << 20, &mut out).unwrap();
    assert_eq!(report.encryption, "encrypted");
    assert_eq!(report.status, ApfsStatus::Unsupported);
    assert!(out.is_empty());
}

#[test]
fn hostile_mutations_never_panic_and_never_return_wrong_bytes() {
    let (image, expected) = build();
    // Flip one byte in every metadata block and confirm reads either fail or return the exact bytes.
    for block in 0..100usize {
        for offset in [40usize, 200, 1000, 4000] {
            let mut damaged = image.clone();
            damaged[block * BS + offset] ^= 0x5a;
            let mut source = Cursor::new(&damaged);
            let Ok(resolved) =
                apfs_file::resolve_path(&mut source, live(VOL_A), "/lzfse-fork", true)
            else {
                continue;
            };
            let Some(inode) = resolved.inode else {
                continue;
            };
            let mut out = Vec::new();
            if let Ok(report) =
                apfs_file::read_file(&mut source, resolved.target, inode, 1 << 24, &mut out)
                && report.status == ApfsStatus::Complete
            {
                assert_eq!(out, expected.big, "block {block} offset {offset}");
            }
        }
    }
}

#[test]
fn sealed_hash_chain_detects_modified_nodes() {
    let (image, _) = build();
    // A headerless leaf has no checksum: only its parent's hash protects it.
    let mut leaf = image.clone();
    leaf[32 * BS + 3000] ^= 1;
    let mut source = Cursor::new(&leaf);
    let resolved = apfs_file::resolve_path(&mut source, live(VOL_B), "/sealed.bin", true).unwrap();
    assert_eq!(resolved.status, ApfsStatus::Failed);
    assert!(resolved.reason.unwrap().contains("recorded hash"));
    // A modified root no longer matches the integrity metadata.
    let mut root = image.clone();
    root[31 * BS + 3000] ^= 1;
    let report = apfs_file::volumes(&mut Cursor::new(&root)).unwrap();
    let sealed = report.volumes.iter().find(|v| v.oid == VOL_B).unwrap();
    assert_eq!(
        sealed.seal.as_ref().unwrap().verification,
        "root_node_mismatch"
    );
    // Intact reads count the verified nodes (root and leaf).
    let mut out = Vec::new();
    let read = apfs_file::read_file(
        &mut Cursor::new(&image),
        live(VOL_B),
        200,
        1 << 20,
        &mut out,
    )
    .unwrap();
    assert_eq!(read.status, ApfsStatus::Complete);
    assert!(read.seal_verified_nodes >= 2, "{read:?}");
}

/// C1-F1: output must stay proportional to the bytes the image stores. A
/// regular file of 4 GiB with no extents is refused before anything is
/// written (extents that reuse blocks: the unit tests in src/apfs_file.rs).
#[test]
fn files_made_of_holes_or_reused_blocks_are_refused() {
    let (image, _) = build();
    for (inode, size) in [(130, HOLES)] {
        let mut out = CountingSink(0);
        let report = apfs_file::read_file(
            &mut Cursor::new(&image),
            live(VOL_A),
            inode,
            8 << 30,
            &mut out,
        )
        .unwrap();
        assert_eq!(report.size, Some(size), "{inode}");
        assert_eq!(
            report.status,
            ApfsStatus::Unsupported,
            "{inode}: {report:?}"
        );
        assert!(
            report.reason.as_deref().unwrap().contains("stored"),
            "{inode}: {report:?}"
        );
        assert_eq!(out.0, 0, "{inode}");
        assert_eq!(report.bytes_written, 0, "{inode}");
    }
    // The small sparse file is still read whole.
    let (sparse, bytes) = read(&image, live(VOL_A), "/sparse.bin");
    assert_eq!(sparse.status, ApfsStatus::Complete);
    assert_eq!(bytes.len(), 3 * BS + 100);
}

/// Counts bytes written and keeps none.
struct CountingSink(u64);

impl std::io::Write for CountingSink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 += bytes.len() as u64;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// C1-F2: two child OIDs of one walk that the object map resolves to one
/// block are refused, so a block cannot stand in for many nodes.
#[test]
fn a_walk_that_reaches_one_block_twice_is_refused() {
    let (image, expected) = build_with(true);
    let mut source = Cursor::new(&image);
    let resolved = apfs_file::resolve_path(&mut source, live(VOL_B), "/sealed.bin", true).unwrap();
    assert_eq!(resolved.status, ApfsStatus::Failed, "{resolved:?}");
    assert!(
        resolved.reason.as_deref().unwrap().contains("same block"),
        "{resolved:?}"
    );
    // The same volume without the second reference reads.
    let (image, _) = build();
    let (report, bytes) = read(&image, live(VOL_B), "/sealed.bin");
    assert_eq!(report.status, ApfsStatus::Complete, "{report:?}");
    assert_eq!(bytes, expected.sealed);
}
