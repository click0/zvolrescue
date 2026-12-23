//! Decompression of block payloads, per `ZIO_COMPRESS_*`.
//!
//! Every function takes the on-disk bytes (`psize` long) and the expected
//! logical size and returns exactly `lsize` bytes or an error. Nothing
//! here allocates more than `lsize` plus a bounded header, whatever the
//! input claims.

use std::fmt;
use std::io::Read;

use crate::blkptr::Compression;

/// Why a block could not be decompressed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecompressError {
    /// Algorithm not implemented in this build.
    Unsupported(Compression),
    /// The stream is malformed.
    Corrupt(&'static str),
    /// Decoded to a different size than `lsize`.
    SizeMismatch {
        /// Bytes expected.
        expected: usize,
        /// Bytes produced.
        got: usize,
    },
}

impl fmt::Display for DecompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecompressError::Unsupported(c) => write!(f, "unsupported compression {}", c.name()),
            DecompressError::Corrupt(what) => write!(f, "corrupt compressed stream: {what}"),
            DecompressError::SizeMismatch { expected, got } => {
                write!(f, "decompressed to {got} bytes, expected {expected}")
            }
        }
    }
}

impl std::error::Error for DecompressError {}

/// `lzjb` (OpenZFS `lzjb.c`).
pub fn lzjb(src: &[u8], lsize: usize) -> Result<Vec<u8>, DecompressError> {
    let mut dst = vec![0u8; lsize];
    match lzjb_fill(src, &mut dst, |_, _| {}) {
        Ok(()) => Ok(dst),
        Err(why) => Err(DecompressError::Corrupt(why)),
    }
}

/// `lzjb` of a block nobody has said the size of: the stream is read
/// out into `dst`, and the answer is the largest of `sizes` it is a
/// block of — the first that many bytes of `dst` are that block.
///
/// An lzjb stream has no header and no end of its own: it stops where
/// the block pointer says the block does, and a search with no pointer
/// to go by (`zvolcarve`) finds it reading on into whatever is next on
/// the disk. So it is read out once, to the largest size looked for,
/// and each size it passes on the way is one it could be a block of —
/// if it got there on fewer bytes than it made, since OpenZFS stores no
/// block compressed that did not shrink. That is asked of the bytes the
/// block would be, and of nothing after them: a stream cut off by the
/// end of what was read is the same block it is with more read.
pub fn lzjb_some(src: &[u8], dst: &mut [u8], sizes: &[usize]) -> Option<usize> {
    let after = |made: usize| sizes.iter().copied().filter(|l| *l > made).min();
    let mut next = after(0);
    let mut best = None;
    // No size is reached on fewer bytes than it has by a stream that
    // has read as many as the largest there is room for.
    let src = &src[..src.len().min(dst.len().saturating_sub(1))];
    let _ = lzjb_fill(src, dst, |made, read| {
        while let Some(size) = next.filter(|size| made >= *size) {
            if read < size {
                best = Some(size);
            }
            next = after(size);
        }
    });
    best
}

/// Fill `dst` from an lzjb stream, or say why the stream broke off
/// before it was full. `at` is told, after every step, how much has
/// been made and how much of the stream read to make it.
fn lzjb_fill(
    src: &[u8],
    dst: &mut [u8],
    mut at: impl FnMut(usize, usize),
) -> Result<(), &'static str> {
    const MATCH_BITS: u32 = 6;
    const MATCH_MIN: usize = 3;
    const OFFSET_MASK: usize = (1 << (16 - MATCH_BITS)) - 1;
    let lsize = dst.len();
    let mut s = 0usize;
    let mut d = 0usize;
    while d < lsize {
        let Some(&copymap) = src.get(s) else {
            return Err("lzjb: truncated copymap");
        };
        s += 1;
        // Eight literals in a row are what a stretch that did not
        // compress is made of: taken as one, not a byte at a time.
        if copymap == 0 && lsize - d >= 8 {
            if let Some(lit) = src.get(s..s + 8) {
                dst[d..d + 8].copy_from_slice(lit);
                s += 8;
                d += 8;
                at(d, s);
                continue;
            }
        }
        for bit in 0..8 {
            if d == lsize {
                break;
            }
            if copymap & (1 << bit) == 0 {
                let Some(&b) = src.get(s) else {
                    return Err("lzjb: truncated literal");
                };
                dst[d] = b;
                s += 1;
                d += 1;
                at(d, s);
                continue;
            }
            let (Some(&b0), Some(&b1)) = (src.get(s), src.get(s + 1)) else {
                return Err("lzjb: truncated match");
            };
            let (b0, b1) = (b0 as usize, b1 as usize);
            s += 2;
            let offset = ((b0 << 8) | b1) & OFFSET_MASK;
            if offset == 0 || offset > d {
                return Err("lzjb: match before start");
            }
            let mlen = ((b0 >> (8 - MATCH_BITS)) + MATCH_MIN).min(lsize - d);
            let start = d - offset;
            if offset >= mlen {
                dst.copy_within(start..start + mlen, d);
            } else {
                // A byte at a time where the match runs into the bytes
                // it is making (offset < mlen is the classic run).
                for k in 0..mlen {
                    dst[d + k] = dst[start + k];
                }
            }
            d += mlen;
            at(d, s);
        }
    }
    Ok(())
}

/// What OpenZFS's `lzjb_compress` writes for `src`, byte for byte.
///
/// The programs write no pool. This is what the fixtures and the tests
/// are written with, so that an lzjb block they read is one the
/// compressor could have made — which a search that has to tell a block
/// from whatever else is on a disk depends on.
pub fn lzjb_compress(src: &[u8]) -> Vec<u8> {
    const MATCH_BITS: usize = 6;
    const MATCH_MIN: usize = 3;
    const MATCH_MAX: usize = (1 << MATCH_BITS) + (MATCH_MIN - 1);
    const OFFSET_MASK: usize = (1 << (16 - MATCH_BITS)) - 1;
    const LEMPEL_SIZE: usize = 1024;
    let mut lempel = [0u16; LEMPEL_SIZE];
    let mut dst = Vec::with_capacity(src.len() + src.len() / 8 + 1);
    let mut copymap = 0usize;
    let mut copymask = 1usize << 7;
    let mut s = 0usize;
    while s < src.len() {
        copymask <<= 1;
        if copymask == 1 << 8 {
            copymask = 1;
            copymap = dst.len();
            dst.push(0);
        }
        if s + MATCH_MAX > src.len() {
            dst.push(src[s]);
            s += 1;
            continue;
        }
        let mut hash =
            (usize::from(src[s]) << 16) + (usize::from(src[s + 1]) << 8) + usize::from(src[s + 2]);
        hash += hash >> 9;
        hash += hash >> 5;
        let hp = hash & (LEMPEL_SIZE - 1);
        // The table holds the low sixteen bits of where a hash was last
        // seen, and starts as zeros: the block is taken to begin where
        // those bits are zero, as a buffer of the kernel's does.
        let offset = s.wrapping_sub(usize::from(lempel[hp])) & OFFSET_MASK;
        lempel[hp] = s as u16;
        if offset != 0 && offset <= s && src[s - offset..s - offset + 3] == src[s..s + 3] {
            dst[copymap] |= copymask as u8;
            let mut mlen = MATCH_MIN;
            while mlen < MATCH_MAX && src[s + mlen] == src[s - offset + mlen] {
                mlen += 1;
            }
            dst.push((((mlen - MATCH_MIN) << (8 - MATCH_BITS)) | (offset >> 8)) as u8);
            dst.push(offset as u8);
            s += mlen;
        } else {
            dst.push(src[s]);
            s += 1;
        }
    }
    dst
}

/// `zle` with the default level of 64 (OpenZFS `zle.c`).
pub fn zle(src: &[u8], lsize: usize) -> Result<Vec<u8>, DecompressError> {
    const LEVEL: usize = 64;
    let mut dst = Vec::with_capacity(lsize);
    let mut s = 0usize;
    while s < src.len() && dst.len() < lsize {
        let len = 1 + src[s] as usize;
        s += 1;
        if len <= LEVEL {
            let end = s + len;
            if end > src.len() {
                return Err(DecompressError::Corrupt("zle: truncated literal run"));
            }
            let take = len.min(lsize - dst.len());
            dst.extend_from_slice(&src[s..s + take]);
            s = end;
        } else {
            let zeros = (len - LEVEL).min(lsize - dst.len());
            dst.resize(dst.len() + zeros, 0);
        }
    }
    check_size(dst, lsize)
}

/// `lz4`: a big-endian 4-byte compressed length followed by one LZ4 block.
pub fn lz4(src: &[u8], lsize: usize) -> Result<Vec<u8>, DecompressError> {
    if src.len() < 4 {
        return Err(DecompressError::Corrupt("lz4: missing length prefix"));
    }
    let clen = u32::from_be_bytes(src[..4].try_into().expect("4 bytes")) as usize;
    let body = src
        .get(4..4 + clen)
        .ok_or(DecompressError::Corrupt("lz4: length prefix beyond input"))?;
    let out = lz4_flex::block::decompress(body, lsize)
        .map_err(|_| DecompressError::Corrupt("lz4: invalid block"))?;
    check_size(out, lsize)
}

/// `lz4` of a block nobody has said the size of: what its frame holds
/// goes to `dst`, and the answer is how much that was. `None` when the
/// frame is not one, or holds more than `dst` takes.
pub fn lz4_some(src: &[u8], dst: &mut [u8]) -> Option<usize> {
    let clen = u32::from_be_bytes(src.get(..4)?.try_into().expect("4 bytes")) as usize;
    let body = src.get(4..4usize.checked_add(clen)?)?;
    lz4_flex::block::decompress_into(body, dst).ok()
}

/// `gzip-N`: a zlib stream (OpenZFS uses `compress2`, not gzip framing).
pub fn gzip(src: &[u8], lsize: usize) -> Result<Vec<u8>, DecompressError> {
    let mut out = Vec::with_capacity(lsize);
    gzip_some(src, lsize, &mut out)?;
    check_size(out, lsize)
}

/// `gzip-N` of a block nobody has said the size of: what the stream
/// holds goes to `out`, in place of what was there. A stream that holds
/// more than `max` is read one byte past it and no further, so that it
/// is told from one that holds just that.
pub fn gzip_some(src: &[u8], max: usize, out: &mut Vec<u8>) -> Result<(), DecompressError> {
    out.clear();
    flate2::read::ZlibDecoder::new(src)
        .take(max as u64 + 1)
        .read_to_end(out)
        .map_err(|_| DecompressError::Corrupt("gzip: invalid zlib stream"))?;
    Ok(())
}

/// `zstd`: OpenZFS prefixes the frame with an 8-byte header (`zfs_zstdhdr_t`):
/// big-endian compressed length, then one big-endian word carrying the
/// level in its top byte and the library version in the low 24 bits.
/// The frame itself is written in zstd's *magicless* format (no
/// `28 b5 2f fd` prefix), which is restored before decoding; a frame that
/// still carries the magic (early OpenZFS 2.0 builds) is accepted as is.
pub fn zstd(src: &[u8], lsize: usize) -> Result<Vec<u8>, DecompressError> {
    let mut out = Vec::with_capacity(lsize);
    zstd_some(src, lsize, &mut out)?;
    check_size(out, lsize)
}

/// `zstd` of a block nobody has said the size of, as [`gzip_some`] is
/// for gzip.
pub fn zstd_some(src: &[u8], max: usize, out: &mut Vec<u8>) -> Result<(), DecompressError> {
    out.clear();
    if src.len() < 8 {
        return Err(DecompressError::Corrupt("zstd: missing header"));
    }
    let clen = u32::from_be_bytes(src[..4].try_into().expect("4 bytes")) as usize;
    let frame = 8usize
        .checked_add(clen)
        .and_then(|end| src.get(8..end))
        .ok_or(DecompressError::Corrupt("zstd: length beyond input"))?;
    let mut framed = Vec::with_capacity(frame.len() + 4);
    if !frame.starts_with(&ZSTD_MAGIC) {
        framed.extend_from_slice(&ZSTD_MAGIC);
    }
    framed.extend_from_slice(frame);
    let mut dec = ruzstd::decoding::StreamingDecoder::new(framed.as_slice())
        .map_err(|_| DecompressError::Corrupt("zstd: invalid frame header"))?;
    dec.by_ref()
        .take(max as u64 + 1)
        .read_to_end(out)
        .map_err(|_| DecompressError::Corrupt("zstd: invalid frame"))?;
    Ok(())
}

/// zstd frame magic (`ZSTD_MAGICNUMBER`, little-endian on disk).
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];

/// Level and library version (`ZSTD_VERSION_NUMBER`, e.g. 10405 for
/// 1.4.5) recorded in a ZFS zstd header.
pub fn zstd_header(src: &[u8]) -> Option<(u8, u32)> {
    let raw = u32::from_be_bytes(src.get(4..8)?.try_into().ok()?);
    Some(((raw >> 24) as u8, raw & 0x00ff_ffff))
}

fn check_size(out: Vec<u8>, lsize: usize) -> Result<Vec<u8>, DecompressError> {
    if out.len() == lsize {
        Ok(out)
    } else {
        Err(DecompressError::SizeMismatch {
            expected: lsize,
            got: out.len(),
        })
    }
}

/// Decompress `src` according to `kind` into exactly `lsize` bytes.
///
/// `Off` copies (and pads or truncates to `lsize`, as ZFS reads a block
/// of `lsize` from a `psize == lsize` allocation); `Empty` yields zeros.
pub fn decompress(kind: Compression, src: &[u8], lsize: usize) -> Result<Vec<u8>, DecompressError> {
    match kind {
        Compression::Off => {
            let mut v = src[..src.len().min(lsize)].to_vec();
            v.resize(lsize, 0);
            Ok(v)
        }
        Compression::Empty => Ok(vec![0; lsize]),
        Compression::Lzjb => lzjb(src, lsize),
        Compression::Zle => zle(src, lsize),
        Compression::Lz4 => lz4(src, lsize),
        Compression::Gzip(_) => gzip(src, lsize),
        Compression::Zstd => zstd(src, lsize),
        Compression::Unknown(_) => Err(DecompressError::Unsupported(kind)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn sample() -> Vec<u8> {
        let mut v = Vec::new();
        for i in 0..4096u32 {
            v.extend((i % 37).to_le_bytes());
        }
        v.extend([0u8; 1000]);
        v.extend(b"the quick brown fox jumps over the lazy dog ".repeat(20));
        v
    }

    #[test]
    fn lzjb_handcrafted_streams() {
        // copymap 0b10: item 0 literal 'a', item 1 match len 11 offset 1.
        let s = [0x02u8, b'a', 0x20, 0x01];
        assert_eq!(lzjb(&s, 12).unwrap(), vec![b'a'; 12]);
        // Match reaching before the start of the output is corrupt.
        let s = [0x01u8, 0x20, 0x05];
        assert!(matches!(lzjb(&s, 8), Err(DecompressError::Corrupt(_))));
        // Truncated input.
        assert!(lzjb(&[0x00u8, b'x'], 4).is_err());
    }

    /// Blocks of a kind each, the same ones the streams below were made
    /// from by OpenZFS's own `lzjb.c`: zeros, a dnode block, text, four
    /// values at random, and runs of a few values.
    fn block(kind: u32, n: usize) -> Vec<u8> {
        let mut st = 0x5eed_0000u32 + kind;
        let mut next = move || {
            st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            st >> 8
        };
        let mut b = vec![0u8; n];
        match kind {
            0 => {}
            1 => {
                for i in (0..n).step_by(512) {
                    if (i / 512) % 3 == 1 {
                        continue;
                    }
                    b[i..i + 4].copy_from_slice(&[0x13, 17, 1, 1]);
                    for _ in 0..24 {
                        let at = next() as usize % 128;
                        b[i + 64 + at] = next() as u8;
                    }
                }
            }
            2 => {
                let text = b"the quick brown fox jumps over the lazy dog ";
                for (i, x) in b.iter_mut().enumerate() {
                    *x = text[(i + i / 97) % 44];
                }
            }
            3 => b.iter_mut().for_each(|x| *x = (next() & 3) as u8),
            _ => {
                let mut i = 0;
                while i < n {
                    let v = (next() % 5) as u8;
                    let run = 1 + next() as usize % 40;
                    for _ in 0..run {
                        if i < n {
                            b[i] = v;
                            i += 1;
                        }
                    }
                }
            }
        }
        b
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// What `lzjb_compress` of OpenZFS 2.2.2 wrote for 1 KiB of each
    /// kind of [`block`] but the random one, which hardly shrinks.
    const WRITTEN_BY_OPENZFS: [(u32, &str); 4] = [
        (
            0,
            "fe00fc01fc42fc42fc42fc42fc42fc42fffc42fc42fc42fc42fc42fc42fc42fc420000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            1,
            "a01311010100e4013a203d00b4004af30000d800b0009e001c20175c0b2a2c1b101700006e141255050014005f140da00009d500b7d8c100b800090c03100c07fc06fffc42fc42fc42fc42fc42fc42fc42fc4207fc42fc42fc42000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        (
            2,
            "007468652071756963006b2062726f776e2000666f78206a756d708073206f76657220041f006c617a7920646f67ff080db82cfc5700a26483fcae70da08f8ff6482f531d95c95b4fddf720bfe3672623ffe8d72b9eae48588ff6773936f77006e20666f78206a75006d7073206f7665720020746865206c617a007920646f67207468006520717569636b200062726f776e20666f0078206a75",
        ),
        (
            4,
            "ba04000100380100153003027401ea010c01040c07012c3f10155007f72c2cfc0e2842035c0138f724111445ff74f82020243fa00c51164c1714974808ff4c332c1644992d23442218141c2b4882ff2c152c7a340e213a300b08653014300fff08233005007d34640810303b100f081bff40050046fc032842193d680924cd10a3070c073ca438180000000002000202020202020202000202020202020202000202000000000404000404040404040404000404040404040404000404040404030303000303030303",
        ),
    ];

    /// lzjb as it was read before: a byte at a time, each one pushed.
    /// Kept to say that the reading that takes eight literals at once
    /// reads the same.
    fn lzjb_a_byte_at_a_time(src: &[u8], lsize: usize) -> Result<Vec<u8>, &'static str> {
        let mut dst = Vec::with_capacity(lsize);
        let mut s = 0usize;
        let mut copymap = 0u8;
        let mut copymask = 1u32 << 7;
        while dst.len() < lsize {
            copymask <<= 1;
            if copymask == 1 << 8 {
                copymask = 1;
                copymap = *src.get(s).ok_or("lzjb: truncated copymap")?;
                s += 1;
            }
            if copymap & copymask as u8 != 0 {
                let b0 = *src.get(s).ok_or("lzjb: truncated match")? as usize;
                let b1 = *src.get(s + 1).ok_or("lzjb: truncated match")? as usize;
                s += 2;
                let mut mlen = (b0 >> 2) + 3;
                let offset = ((b0 << 8) | b1) & 1023;
                if offset == 0 || offset > dst.len() {
                    return Err("lzjb: match before start");
                }
                let start = dst.len() - offset;
                mlen = mlen.min(lsize - dst.len());
                for k in 0..mlen {
                    let b = dst[start + k];
                    dst.push(b);
                }
            } else {
                dst.push(*src.get(s).ok_or("lzjb: truncated literal")?);
                s += 1;
            }
        }
        Ok(dst)
    }

    fn same_as_before(src: &[u8], lsize: usize) {
        let now = lzjb(src, lsize).map_err(|e| match e {
            DecompressError::Corrupt(why) => why,
            other => panic!("{other:?}"),
        });
        assert_eq!(
            now,
            lzjb_a_byte_at_a_time(src, lsize),
            "{lsize} of {src:02x?}"
        );
    }

    #[test]
    fn lzjb_reads_what_openzfs_wrote_and_writes_it() {
        for (kind, stream) in WRITTEN_BY_OPENZFS {
            let stream = unhex(stream);
            let plain = block(kind, 1024);
            assert_eq!(lzjb(&stream, 1024).expect("a stream"), plain, "kind {kind}");
            assert_eq!(lzjb_compress(&plain), stream, "kind {kind}");
        }
        // Under Miri, which takes a thousand times as long, the small
        // ones: the code they go through is the same.
        let sizes: &[usize] = if cfg!(miri) {
            &[512, 1024]
        } else {
            &[512, 1024, 4096, 16384, 131072]
        };
        for kind in 0..5 {
            for &n in sizes {
                let plain = block(kind, n);
                assert_eq!(lzjb(&lzjb_compress(&plain), n).expect("a stream"), plain);
            }
        }
    }

    #[test]
    fn lzjb_reads_as_it_did_a_byte_at_a_time() {
        // Streams that are streams: whole, cut short anywhere, and read
        // to less and to more than they hold.
        let (whole, step, others) = if cfg!(miri) {
            (512, 97, 200)
        } else {
            (4096, 7, 20_000)
        };
        for kind in 0..5 {
            let stream = lzjb_compress(&block(kind, whole));
            for lsize in [0, 1, 7, 8, 9, 100, whole - 1, whole, whole + 1, whole + 904] {
                same_as_before(&stream, lsize);
            }
            for cut in (0..stream.len()).step_by(step) {
                same_as_before(&stream[..cut], whole);
            }
        }
        // And whatever else: bytes of no stream at all, most of them low
        // so that a copymap of zero and a match that reaches are common.
        let mut st = 0x5eed_1234u32;
        let mut next = move || {
            st = st.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            st >> 8
        };
        for _ in 0..others {
            let len = next() as usize % 80;
            let src: Vec<u8> = (0..len)
                .map(|_| match next() % 4 {
                    0 => 0,
                    1 => (next() % 4) as u8,
                    _ => next() as u8,
                })
                .collect();
            same_as_before(&src, next() as usize % 300);
        }
    }

    /// What a search with no block pointer to go by reads a stream with:
    /// read out once, it is a block of the largest size it reaches on
    /// fewer bytes than that.
    #[test]
    #[cfg_attr(miri, ignore = "hundreds of kilobytes a byte at a time")]
    fn lzjb_of_no_known_size_is_the_largest_block_the_stream_makes() {
        let sizes = [1024usize, 2048, 4096, 16384, 32768, 131072];
        let plain = block(1, 4096);
        let mut on_disk = lzjb_compress(&plain);
        let mut out = vec![0xaau8; 131072];
        assert_eq!(lzjb_some(&on_disk, &mut out, &sizes), Some(4096));
        assert_eq!(&out[..4096], &plain[..]);
        // Nothing in the stream says it ends there. On a disk the zeros
        // its last sector is filled out with come next, and here empty
        // space after them: read on, they are zeros kept as they are,
        // nine bytes for every eight. The block saved more than that
        // costs for a while, so what comes out is a block of a larger
        // size as well — the same block, and zeros after it.
        on_disk.resize(on_disk.len().next_multiple_of(512) + 200_000, 0);
        assert_eq!(lzjb_some(&on_disk, &mut out, &sizes), Some(16384));
        assert_eq!(&out[..4096], &plain[..]);
        assert!(out[4096..16384].iter().all(|b| *b == 0));
        // Read into less room it is the start of the same block.
        let mut less = vec![0u8; 2048];
        assert_eq!(lzjb_some(&on_disk, &mut less, &sizes), Some(2048));
        assert_eq!(&less[..], &plain[..2048]);
        // And cut short of every size it is none.
        assert_eq!(lzjb_some(&on_disk[..40], &mut out, &sizes), None);
        assert_eq!(lzjb_some(&[], &mut out, &sizes), None);
        // Zeros kept as zeros alone are no block of any size.
        assert_eq!(lzjb_some(&[0u8; 200_000], &mut out, &sizes), None);
        // Of what follows, only as much is asked as the largest block
        // is long: with that much read, reading more changes nothing —
        // what a scan reads in parts it reads as it does in one.
        for read in [131_071usize, 131_072, 131_076, 150_000, 200_000] {
            assert_eq!(
                lzjb_some(&on_disk[..read], &mut out, &sizes),
                Some(16384),
                "{read}"
            );
        }
    }

    /// The compressor keeps no second zero where "the byte before,
    /// again" would do, so no block it wrote starts with nine zeros —
    /// which is how the search tells empty space from a block without
    /// reading it out.
    #[test]
    fn nothing_lzjb_wrote_starts_with_nine_zeros() {
        let sizes: &[usize] = if cfg!(miri) {
            &[512]
        } else {
            &[512, 1024, 4096, 16384]
        };
        for kind in 0..5 {
            for &n in sizes {
                let mut plain = block(kind, n);
                for lead in [0usize, 4, 9, 64, 300] {
                    plain[..lead].fill(0);
                    let stream = lzjb_compress(&plain);
                    assert_ne!(&stream[..9], &[0u8; 9], "kind {kind}, {n}, {lead}");
                }
            }
        }
    }

    #[test]
    fn zle_handcrafted_streams() {
        let s = [2u8, b'x', b'y', b'z', 68];
        let mut want = b"xyz".to_vec();
        want.extend([0u8; 5]);
        assert_eq!(zle(&s, 8).unwrap(), want);
        assert!(matches!(
            zle(&s, 9),
            Err(DecompressError::SizeMismatch { .. })
        ));
        assert!(zle(&[5u8, b'a'], 6).is_err());
    }

    #[test]
    fn lz4_roundtrip_with_zfs_prefix() {
        let data = sample();
        let block = lz4_flex::block::compress(&data);
        let mut src = (block.len() as u32).to_be_bytes().to_vec();
        src.extend(&block);
        assert_eq!(lz4(&src, data.len()).unwrap(), data);
        assert!(lz4(&src[..src.len() - 10], data.len()).is_err());
        assert!(lz4(&src, data.len() + 1).is_err());
        // With nothing said of its size, the frame says it: into room
        // enough, and not into less.
        let mut out = vec![0u8; data.len() + 100];
        assert_eq!(lz4_some(&src, &mut out), Some(data.len()));
        assert_eq!(&out[..data.len()], &data[..]);
        assert_eq!(lz4_some(&src, &mut out[..data.len() - 1]), None);
        assert_eq!(lz4_some(&src[..src.len() - 10], &mut out), None);
        assert_eq!(lz4_some(&[0xff, 0xff, 0xff, 0xff, 0], &mut out), None);
    }

    #[test]
    fn gzip_is_zlib_framed() {
        let data = sample();
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(6));
        enc.write_all(&data).unwrap();
        let src = enc.finish().unwrap();
        assert_eq!(gzip(&src, data.len()).unwrap(), data);
        assert!(gzip(&src, data.len() - 1).is_err());
        assert!(gzip(b"not zlib at all", 16).is_err());
        // With nothing said of its size: all of it where there is room,
        // and one byte past the room where there is not.
        let mut out = b"what was here".to_vec();
        gzip_some(&src, 1 << 20, &mut out).unwrap();
        assert_eq!(out, data);
        gzip_some(&src, 100, &mut out).unwrap();
        assert_eq!(out.len(), 101);
    }

    #[test]
    fn zstd_raw_and_rle_frames_with_zfs_header() {
        // Frame: magic, FHD 0x20 (single segment, 1-byte FCS), FCS=5,
        // block header raw/last/size 5, "hello".
        let frame = [
            0x28u8, 0xb5, 0x2f, 0xfd, 0x20, 0x05, 0x29, 0x00, 0x00, b'h', b'e', b'l', b'l', b'o',
        ];
        let mut src = (frame.len() as u32).to_be_bytes().to_vec();
        src.extend(((3u32 << 24) | 10_405).to_be_bytes()); // level 3, zstd 1.4.5
        src.extend(frame);
        assert_eq!(zstd(&src, 5).unwrap(), b"hello");
        assert_eq!(zstd_header(&src), Some((3, 10_405)));
        // RLE block: 'a' x 100.
        let frame = [0x28u8, 0xb5, 0x2f, 0xfd, 0x20, 100, 0x23, 0x03, 0x00, b'a'];
        let mut src = (frame.len() as u32).to_be_bytes().to_vec();
        src.extend(3u32.to_be_bytes());
        src.extend(frame);
        assert_eq!(zstd(&src, 100).unwrap(), vec![b'a'; 100]);
        assert!(zstd(&src, 99).is_err());
        assert!(zstd(&src[..6], 100).is_err());
        let mut out = Vec::new();
        zstd_some(&src, 1 << 20, &mut out).unwrap();
        assert_eq!(out, vec![b'a'; 100]);
        zstd_some(&src, 10, &mut out).unwrap();
        assert_eq!(out.len(), 11);
        assert!(zstd_some(&[0xff; 8], 100, &mut out).is_err());
    }

    #[test]
    fn zstd_magicless_frame_from_openzfs() {
        // An embedded block written by OpenZFS 2.2 (ztest, level 14,
        // zstd 1.4.5): 16 KiB whose first word is 0x185, the rest zero.
        let src = [
            0x00u8, 0x00, 0x00, 0x0f, 0x0e, 0x00, 0x28, 0xa5, 0x00, 0x20, 0x55, 0x00, 0x00, 0x18,
            0x85, 0x01, 0x00, 0x01, 0x00, 0xfa, 0x9f, 0x07, 0x43,
        ];
        assert_eq!(zstd_header(&src), Some((14, 10_405)));
        let out = zstd(&src, 16384).unwrap();
        assert_eq!(&out[..8], &[0x85, 0x01, 0, 0, 0, 0, 0, 0]);
        assert!(out[8..].iter().all(|&b| b == 0));
        assert!(zstd(&src, 8192).is_err());
    }

    #[test]
    fn dispatch_off_empty_unknown() {
        assert_eq!(decompress(Compression::Off, b"abc", 5).unwrap(), b"abc\0\0");
        assert_eq!(decompress(Compression::Empty, b"", 3).unwrap(), vec![0; 3]);
        assert!(matches!(
            decompress(Compression::Unknown(99), b"", 1),
            Err(DecompressError::Unsupported(_))
        ));
    }
}
