//! Media hygiene (content draft, "Media hygiene"): an attachment is
//! stripped of metadata before it is sealed, and a received one is
//! checked after it is opened.
//!
//! What is stripped, by type:
//!
//! - **JPEG**: every APPn segment except a thumbnail-free JFIF APP0 and
//!   the Adobe APP14 (a colour-transform flag), and every comment; EXIF,
//!   XMP, ICC profiles and maker notes are APPn segments.
//! - **PNG**: every ancillary chunk except the rendering ones (`tRNS`,
//!   `gAMA`, `cHRM`, `sRGB`, `sBIT`, `bKGD`) and the APNG animation
//!   chunks; text, `eXIf`, `tIME`, `iCCP` and `pHYs` go.
//! - **GIF**: comment extensions and application extensions other than
//!   the looping ones (`NETSCAPE2.0`, `ANIMEXTS1.0`).
//! - **WebP**: the `EXIF`, `XMP ` and `ICCP` chunks, with their `VP8X`
//!   flags cleared.
//! - **WAV**: every chunk but `fmt `, `fact` and `data`.
//! - **MP3**: ID3v2, ID3v1 and APE tags.
//! - **FLAC**: every metadata block but `STREAMINFO` and `SEEKTABLE`.
//! - **MP4 / QuickTime**: `udta`, `meta` and `uuid` boxes anywhere are
//!   overwritten as `free` boxes of the same size with zeroed contents
//!   (so chunk offsets stay valid), and the creation and modification
//!   times of `mvhd`, `tkhd` and `mdhd` are zeroed.
//! - **text/\*** and **application/octet-stream** carry no metadata
//!   structure of their own; the bytes alone are sealed, so no
//!   filesystem timestamp, attribute or source path travels.
//!
//! Anything else (Ogg, PDF, office documents, other subtypes) this
//! client cannot strip, so it refuses to seal it: a file it cannot clean
//! is not sent, which is the only way to honour the MUST for it.

use crate::client::{Error, Result};

fn refuse(what: &str) -> Error {
    Error::Pamp(format!("media hygiene: {what}"))
}

/// Strips `data` for its declared `mime`, or refuses.
pub fn strip(mime: &str, data: &[u8]) -> Result<Vec<u8>> {
    let mime = mime.to_ascii_lowercase();
    let mime = mime.split(';').next().unwrap_or("").trim().to_string();
    match mime.as_str() {
        "image/jpeg" | "image/jpg" => jpeg(data),
        "image/png" | "image/apng" => png(data),
        "image/gif" => gif(data),
        "image/webp" => webp(data),
        "audio/wav" | "audio/x-wav" | "audio/wave" => wav(data),
        "audio/mpeg" | "audio/mp3" => mp3(data),
        "audio/flac" | "audio/x-flac" => flac(data),
        "video/mp4" | "video/quicktime" | "audio/mp4" | "audio/m4a" | "audio/x-m4a"
        | "video/x-m4v" => mp4(data),
        "application/octet-stream" => Ok(data.to_vec()),
        m if m.starts_with("text/") => Ok(data.to_vec()),
        m => Err(refuse(&format!(
            "this client cannot strip metadata from {m}, so it does not send it"
        ))),
    }
}

/// What metadata a received attachment still carries (empty when clean
/// or when the type has no structure to check). A non-empty result is a
/// defect of the sender's client, to be shown, not a protocol failure.
pub fn residue(mime: &str, data: &[u8]) -> Vec<String> {
    match strip(mime, data) {
        Ok(clean) if clean == data => Vec::new(),
        Ok(_) => vec![format!(
            "the {mime} attachment carries metadata its sender should have stripped"
        )],
        Err(_) => Vec::new(),
    }
}

fn be16(b: &[u8], i: usize) -> Result<usize> {
    b.get(i..i + 2)
        .map(|x| u16::from_be_bytes([x[0], x[1]]) as usize)
        .ok_or_else(|| refuse("truncated"))
}

fn be32(b: &[u8], i: usize) -> Result<usize> {
    b.get(i..i + 4)
        .map(|x| u32::from_be_bytes([x[0], x[1], x[2], x[3]]) as usize)
        .ok_or_else(|| refuse("truncated"))
}

fn le32(b: &[u8], i: usize) -> Result<usize> {
    b.get(i..i + 4)
        .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as usize)
        .ok_or_else(|| refuse("truncated"))
}

fn slice(b: &[u8], from: usize, to: usize) -> Result<&[u8]> {
    if from > to {
        return Err(refuse("malformed"));
    }
    b.get(from..to).ok_or_else(|| refuse("truncated"))
}

fn jpeg(d: &[u8]) -> Result<Vec<u8>> {
    if !d.starts_with(&[0xFF, 0xD8]) {
        return Err(refuse("not a JPEG"));
    }
    let mut out = vec![0xFF, 0xD8];
    let mut i = 2;
    loop {
        if d.get(i) != Some(&0xFF) {
            return Err(refuse("malformed JPEG"));
        }
        // Fill bytes.
        while d.get(i + 1) == Some(&0xFF) {
            i += 1;
        }
        let marker = *d.get(i + 1).ok_or_else(|| refuse("truncated JPEG"))?;
        match marker {
            0xD9 => {
                out.extend_from_slice(&[0xFF, 0xD9]);
                return Ok(out);
            }
            0x01 | 0xD0..=0xD7 => {
                out.extend_from_slice(&[0xFF, marker]);
                i += 2;
                continue;
            }
            _ => {}
        }
        let len = be16(d, i + 2)?;
        if len < 2 {
            return Err(refuse("malformed JPEG"));
        }
        let seg = slice(d, i, i + 2 + len)?;
        let body = &seg[4..];
        match marker {
            // Start of scan: the entropy-coded data and the rest of the
            // file follow; later markers there are scan structure.
            0xDA => {
                out.extend_from_slice(&d[i..]);
                return Ok(out);
            }
            // JFIF APP0, kept without its thumbnail.
            0xE0 if body.starts_with(b"JFIF\0") && body.len() >= 14 => {
                out.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x10]);
                out.extend_from_slice(&body[..12]);
                out.extend_from_slice(&[0, 0]);
            }
            0xEE if body.starts_with(b"Adobe") => out.extend_from_slice(seg),
            0xE0..=0xEF | 0xFE => {}
            _ => out.extend_from_slice(seg),
        }
        i += 2 + len;
    }
}

const PNG_SIG: &[u8] = b"\x89PNG\r\n\x1a\n";

fn png(d: &[u8]) -> Result<Vec<u8>> {
    if !d.starts_with(PNG_SIG) {
        return Err(refuse("not a PNG"));
    }
    let mut out = PNG_SIG.to_vec();
    let mut i = 8;
    loop {
        let len = be32(d, i)?;
        let kind = slice(d, i + 4, i + 8)?;
        let end = i + 12 + len;
        let chunk = slice(d, i, end)?;
        let keep = kind[0].is_ascii_uppercase()
            || matches!(
                kind,
                b"tRNS"
                    | b"gAMA"
                    | b"cHRM"
                    | b"sRGB"
                    | b"sBIT"
                    | b"bKGD"
                    | b"acTL"
                    | b"fcTL"
                    | b"fdAT"
            );
        if keep {
            out.extend_from_slice(chunk);
        }
        if kind == b"IEND" {
            return Ok(out);
        }
        i = end;
    }
}

fn gif(d: &[u8]) -> Result<Vec<u8>> {
    if !(d.starts_with(b"GIF87a") || d.starts_with(b"GIF89a")) {
        return Err(refuse("not a GIF"));
    }
    let flags = *d.get(10).ok_or_else(|| refuse("truncated GIF"))?;
    let mut i = 13;
    if flags & 0x80 != 0 {
        i += 3 << ((flags & 7) + 1);
    }
    let mut out = slice(d, 0, i)?.to_vec();
    // Data sub-blocks from `i`; returns the index after the terminator.
    let blocks = |mut j: usize| -> Result<usize> {
        loop {
            let n = *d.get(j).ok_or_else(|| refuse("truncated GIF"))? as usize;
            j += 1 + n;
            if n == 0 {
                return Ok(j);
            }
        }
    };
    loop {
        match *d.get(i).ok_or_else(|| refuse("truncated GIF"))? {
            0x3B => {
                out.push(0x3B);
                return Ok(out);
            }
            0x2C => {
                let f = *d.get(i + 9).ok_or_else(|| refuse("truncated GIF"))?;
                let mut j = i + 10;
                if f & 0x80 != 0 {
                    j += 3 << ((f & 7) + 1);
                }
                let end = blocks(j + 1)?;
                out.extend_from_slice(slice(d, i, end)?);
                i = end;
            }
            0x21 => {
                let label = *d.get(i + 1).ok_or_else(|| refuse("truncated GIF"))?;
                let end = blocks(i + 2)?;
                let keep = match label {
                    0xFE => false,
                    0xFF => {
                        let id = slice(d, i + 3, i + 14).unwrap_or_default();
                        id == b"NETSCAPE2.0" || id == b"ANIMEXTS1.0"
                    }
                    _ => true,
                };
                if keep {
                    out.extend_from_slice(slice(d, i, end)?);
                }
                i = end;
            }
            _ => return Err(refuse("malformed GIF")),
        }
    }
}

/// The chunks of a RIFF file after the 12-byte header.
fn riff_chunks(d: &[u8], form: &[u8; 4]) -> Result<Vec<([u8; 4], Vec<u8>)>> {
    if !d.starts_with(b"RIFF") || d.get(8..12) != Some(form) {
        return Err(refuse("not the expected RIFF form"));
    }
    let total = (le32(d, 4)? + 8).min(d.len());
    let mut out = Vec::new();
    let mut i = 12;
    while i + 8 <= total {
        let mut id = [0u8; 4];
        id.copy_from_slice(&d[i..i + 4]);
        let len = le32(d, i + 4)?;
        let body = slice(d, i + 8, i + 8 + len)?.to_vec();
        out.push((id, body));
        i += 8 + len + (len & 1);
    }
    Ok(out)
}

fn riff_write(form: &[u8; 4], chunks: &[([u8; 4], Vec<u8>)]) -> Vec<u8> {
    let mut body = form.to_vec();
    for (id, c) in chunks {
        body.extend_from_slice(id);
        body.extend_from_slice(&(c.len() as u32).to_le_bytes());
        body.extend_from_slice(c);
        if c.len() & 1 == 1 {
            body.push(0);
        }
    }
    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn webp(d: &[u8]) -> Result<Vec<u8>> {
    let mut chunks = riff_chunks(d, b"WEBP")?;
    chunks.retain(|(id, _)| !matches!(id, b"EXIF" | b"XMP " | b"ICCP"));
    for (id, c) in chunks.iter_mut() {
        if id == b"VP8X" && !c.is_empty() {
            c[0] &= !(0x20 | 0x08 | 0x04);
        }
    }
    Ok(riff_write(b"WEBP", &chunks))
}

fn wav(d: &[u8]) -> Result<Vec<u8>> {
    let mut chunks = riff_chunks(d, b"WAVE")?;
    chunks.retain(|(id, _)| matches!(id, b"fmt " | b"fact" | b"data"));
    Ok(riff_write(b"WAVE", &chunks))
}

fn mp3(d: &[u8]) -> Result<Vec<u8>> {
    let mut s = d;
    // ID3v2 (possibly more than one), sizes syncsafe.
    while s.len() >= 10 && s.starts_with(b"ID3") {
        let size = s[6..10]
            .iter()
            .fold(0usize, |a, b| (a << 7) | (*b as usize & 0x7F));
        let footer = if s[5] & 0x10 != 0 { 10 } else { 0 };
        s = s
            .get(10 + size + footer..)
            .ok_or_else(|| refuse("truncated ID3"))?;
    }
    let mut e = s.len();
    // An APE tag before ID3v1 or at the end, then ID3v1.
    loop {
        if e >= 128 && &s[e - 128..e - 125] == b"TAG" {
            e -= 128;
            continue;
        }
        if e >= 32 && &s[e - 32..e - 24] == b"APETAGEX" {
            let size = le32(s, e - 20)?;
            let flags = le32(s, e - 12)?;
            let header = if flags & 0x8000_0000 != 0 { 32 } else { 0 };
            e = e
                .checked_sub(size + header)
                .ok_or_else(|| refuse("malformed APE tag"))?;
            continue;
        }
        break;
    }
    let out = s[..e].to_vec();
    if out.len() < 2 || out[0] != 0xFF || out[1] & 0xE0 != 0xE0 {
        return Err(refuse("not an MPEG audio stream"));
    }
    Ok(out)
}

fn flac(d: &[u8]) -> Result<Vec<u8>> {
    if !d.starts_with(b"fLaC") {
        return Err(refuse("not FLAC"));
    }
    let mut kept: Vec<&[u8]> = Vec::new();
    let mut i = 4;
    loop {
        let h = *d.get(i).ok_or_else(|| refuse("truncated FLAC"))?;
        let len = (be32(d, i)? & 0x00FF_FFFF) + 4;
        let block = slice(d, i, i + len)?;
        if matches!(h & 0x7F, 0 | 3) {
            kept.push(block);
        }
        i += len;
        if h & 0x80 != 0 {
            break;
        }
    }
    if kept.is_empty() {
        return Err(refuse("FLAC without STREAMINFO"));
    }
    let mut out = b"fLaC".to_vec();
    let last = kept.len() - 1;
    for (n, b) in kept.iter().enumerate() {
        let mut b = b.to_vec();
        b[0] = (b[0] & 0x7F) | if n == last { 0x80 } else { 0 };
        out.extend_from_slice(&b);
    }
    out.extend_from_slice(&d[i..]);
    Ok(out)
}

fn mp4(d: &[u8]) -> Result<Vec<u8>> {
    if d.get(4..8) != Some(b"ftyp") && d.get(4..8) != Some(b"moov") && d.get(4..8) != Some(b"wide")
    {
        return Err(refuse("not an MP4 or QuickTime file"));
    }
    let mut out = d.to_vec();
    walk_boxes(&mut out, 0, d.len(), 0)?;
    Ok(out)
}

/// Boxes with child boxes, which the walk descends into.
const CONTAINERS: &[&[u8; 4]] = &[
    b"moov", b"trak", b"mdia", b"minf", b"stbl", b"edts", b"dinf", b"mvex", b"moof", b"traf",
];

fn walk_boxes(b: &mut [u8], start: usize, end: usize, depth: u32) -> Result<()> {
    if depth > 16 {
        return Err(refuse("MP4 nested too deep"));
    }
    let mut i = start;
    while i + 8 <= end {
        let mut size = be32(b, i)?;
        let mut header = 8;
        if size == 1 {
            let hi = be32(b, i + 8)? as u64;
            let lo = be32(b, i + 12)? as u64;
            size = usize::try_from((hi << 32) | lo).map_err(|_| refuse("MP4 box too large"))?;
            header = 16;
        } else if size == 0 {
            size = end - i;
        }
        if size < header || i + size > end {
            return Err(refuse("malformed MP4 box"));
        }
        let mut kind = [0u8; 4];
        kind.copy_from_slice(&b[i + 4..i + 8]);
        match &kind {
            b"udta" | b"meta" | b"uuid" | b"XMP_" => {
                b[i + 4..i + 8].copy_from_slice(b"free");
                b[i + header..i + size].fill(0);
            }
            b"mvhd" | b"tkhd" | b"mdhd" => {
                // Version 0: two 32-bit times after version and flags;
                // version 1: two 64-bit times.
                let v = *b.get(i + header).ok_or_else(|| refuse("truncated MP4"))?;
                let n = if v == 1 { 16 } else { 8 };
                let from = i + header + 4;
                if from + n <= i + size {
                    b[from..from + n].fill(0);
                }
            }
            k if CONTAINERS.contains(&k) => walk_boxes(b, i + header, i + size, depth + 1)?,
            _ => {}
        }
        i += size;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jpeg_loses_exif_and_comments() {
        let mut d = vec![0xFF, 0xD8];
        d.extend_from_slice(&[0xFF, 0xE0, 0, 16]);
        d.extend_from_slice(b"JFIF\0\x01\x01\0\0\x01\0\x01\x02\x02");
        d.extend_from_slice(&[0xFF, 0xE1, 0, 10]);
        d.extend_from_slice(b"Exif\0\0GP");
        d.extend_from_slice(&[0xFF, 0xFE, 0, 6, b'a', b'l', b'i', b'c']);
        d.extend_from_slice(&[0xFF, 0xDB, 0, 3, 7]);
        d.extend_from_slice(&[0xFF, 0xDA, 0, 2, 1, 2, 3, 0xFF, 0xD9]);
        let out = strip("image/jpeg", &d).unwrap();
        assert!(!out.windows(4).any(|w| w == b"Exif"));
        assert!(!out.windows(4).any(|w| w == b"alic"));
        assert!(out.ends_with(&[0xFF, 0xDA, 0, 2, 1, 2, 3, 0xFF, 0xD9]));
        assert_eq!(strip("image/jpeg", &out).unwrap(), out, "idempotent");
        assert!(!residue("image/jpeg", &d).is_empty());
        assert!(residue("image/jpeg", &out).is_empty());
    }

    fn png_chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut c = (body.len() as u32).to_be_bytes().to_vec();
        c.extend_from_slice(kind);
        c.extend_from_slice(body);
        c.extend_from_slice(&[0, 0, 0, 0]);
        c
    }

    #[test]
    fn png_keeps_pixels_and_loses_text() {
        let mut d = PNG_SIG.to_vec();
        d.extend(png_chunk(b"IHDR", &[0; 13]));
        d.extend(png_chunk(b"tEXt", b"Author\0alice"));
        d.extend(png_chunk(b"tIME", &[0; 7]));
        d.extend(png_chunk(b"IDAT", &[1, 2, 3]));
        d.extend(png_chunk(b"IEND", &[]));
        let out = strip("image/png", &d).unwrap();
        assert!(!out.windows(5).any(|w| w == b"alice"));
        assert!(out.windows(4).any(|w| w == b"IDAT"));
    }

    #[test]
    fn mp4_metadata_becomes_free_space_of_the_same_size() {
        let mut mvhd = vec![0, 0, 0, 20];
        mvhd.extend_from_slice(b"mvhd");
        mvhd.extend_from_slice(&[0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
        let mut udta = vec![0, 0, 0, 13];
        udta.extend_from_slice(b"udta");
        udta.extend_from_slice(b"alice");
        let mut moov = ((8 + mvhd.len() + udta.len()) as u32)
            .to_be_bytes()
            .to_vec();
        moov.extend_from_slice(b"moov");
        moov.extend(mvhd);
        moov.extend(udta);
        let mut d = vec![0, 0, 0, 12];
        d.extend_from_slice(b"ftypisom");
        d.extend(moov);
        let out = strip("video/mp4", &d).unwrap();
        assert_eq!(out.len(), d.len());
        assert!(!out.windows(5).any(|w| w == b"alice"));
        assert!(out.windows(4).any(|w| w == b"free"));
        assert!(!out.windows(4).any(|w| w == [1, 2, 3, 4]));
    }

    #[test]
    fn unknown_types_are_refused_not_sent() {
        assert!(strip("application/pdf", b"%PDF-1.7").is_err());
        assert!(strip("audio/ogg", b"OggS").is_err());
        assert!(strip("image/jpeg", b"not a jpeg").is_err());
        assert_eq!(strip("text/plain", b"hi").unwrap(), b"hi");
    }
}
