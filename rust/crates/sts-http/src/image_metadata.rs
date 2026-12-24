// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: BUSL-1.1

//! `common/image_metadata.ts`: an image this service publishes, rewritten
//! without its metadata (#2140, ASVS 5.0.0 14.2.8), and what an image is by
//! its own bytes (`Branding.sniff()`).
//!
//! What a viewer needs to draw it stays and everything else goes, what
//! follows the image's end included. Nothing decodes a pixel. A file that
//! cannot be walked to its end answers `None`, and the caller refuses it.
//!
//! * **JPEG**: APP0, an APP2 holding a colour profile and APP14 stay; the
//!   image ends at the first end marker after the scan starts, which cannot
//!   occur inside entropy-coded data.
//! * **PNG**: the chunks in `PNG_KEPT`, nothing after `IEND`.
//! * **WebP**: the chunks in `WEBP_KEPT`, the EXIF and XMP flags cleared and
//!   the size rewritten; an animation's frames are the image and stay.

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";
const PNG_KEPT: &[&[u8]] = &[
    b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB",
    b"iCCP", b"sBIT", b"pHYs",
];
const WEBP_KEPT: &[&[u8]] = &[
    b"VP8X", b"ICCP", b"ANIM", b"ANMF", b"ALPH", b"VP8 ", b"VP8L",
];
const WEBP_FRAME_KEPT: &[&[u8]] = &[b"ALPH", b"VP8 ", b"VP8L"];
/// The extended header's flags for EXIF and XMP (RFC 9649 section 2.7).
const VP8X_METADATA: u8 = 0x08 | 0x04;
/// What an APP2 segment holding a colour profile starts with.
const ICC_APP2: &[u8] = b"ICC_PROFILE\0";

/// What an image is, by its bytes. A side that cannot be read is 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    pub content_type: &'static str,
    pub width: u32,
    pub height: u32,
}

fn at<const N: usize>(b: &[u8], i: usize) -> Option<[u8; N]> {
    b.get(i..i.checked_add(N)?)?.try_into().ok()
}

fn be16(b: &[u8], i: usize) -> Option<usize> {
    Some(usize::from(u16::from_be_bytes(at(b, i)?)))
}

fn be32(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes(at(b, i)?))
}

fn le32(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(at(b, i)?))
}

/// `sniff(bytes)`: `None` for anything but a PNG, a JPEG or a WebP.
#[tracing::instrument(level = "debug", skip_all)]
pub fn sniff(b: &[u8]) -> Option<Seen> {
    let seen = |content_type, (width, height)| Seen {
        content_type,
        width,
        height,
    };
    if b.len() >= 24
        && b.starts_with(PNG_SIGNATURE)
        && b.get(12..16) == Some(b"IHDR")
    {
        let sides = be32(b, 16).zip(be32(b, 20));
        return Some(seen("image/png", sides.unwrap_or_default()));
    }
    if b.starts_with(&[0xff, 0xd8, 0xff]) && b.len() >= 4 {
        return Some(seen("image/jpeg", jpeg_sides(b).unwrap_or_default()));
    }
    if b.len() >= 30 && b.starts_with(b"RIFF") && b.get(8..12) == Some(b"WEBP")
    {
        return Some(seen("image/webp", webp_sides(b).unwrap_or_default()));
    }
    None
}

fn webp_sides(b: &[u8]) -> Option<(u32, u32)> {
    let le24 = |i: usize| {
        let [x, y, z] = at(b, i)?;
        Some(u32::from_le_bytes([x, y, z, 0]))
    };
    let le14 = |i: usize| {
        let side = u16::from_le_bytes(at(b, i)?) & 0x3fff;
        Some(u32::from(side))
    };
    match b.get(12..16)? {
        b"VP8 " if b.get(23..26) == Some(&[0x9d, 0x01, 0x2a]) => {
            Some((le14(26)?, le14(28)?))
        }
        b"VP8L" if b.get(20) == Some(&0x2f) => {
            let bits = le32(b, 21)?;
            Some(((bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1))
        }
        b"VP8X" => Some((le24(24)? + 1, le24(27)? + 1)),
        _ => None,
    }
}

/// `jpegSides()`: the sides the frame header names.
fn jpeg_sides(b: &[u8]) -> Option<(u32, u32)> {
    let mut i = 2;
    while i + 9 < b.len() {
        if b[i] != 0xff {
            return None;
        }
        match b[i + 1] {
            0xff => i += 1,
            0x01 | 0xd0..=0xd8 => i += 2,
            0xc4 | 0xc8 | 0xcc => i += 2 + be16(b, i + 2)?,
            0xc0..=0xcf => {
                let (width, height) = (be16(b, i + 7)?, be16(b, i + 5)?);
                return Some((width as u32, height as u32));
            }
            0xda | 0xd9 => return None,
            _ => i += 2 + be16(b, i + 2)?,
        }
    }
    None
}

/// `stripped(bytes, type)`: the image without its metadata; `None` for one
/// that could not be read to its end.
#[tracing::instrument(level = "debug", skip(b))]
pub fn stripped(b: &[u8], content_type: &str) -> Option<Vec<u8>> {
    match content_type {
        "image/png" => stripped_png(b),
        "image/jpeg" => stripped_jpeg(b),
        "image/webp" => stripped_webp(b),
        _ => None,
    }
}

fn stripped_jpeg(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = b.get(..2)?.to_vec();
    let mut i = 2;
    while i + 4 <= b.len() {
        if b[i] != 0xff {
            return None;
        }
        let marker = b[i + 1];
        if marker == 0xff {
            i += 1;
            continue;
        }
        if marker == 0xda {
            // The scan. The image goes to the first end marker: what
            // follows is another image, or a polyglot's other half.
            let scan = b.get(i + 2..)?;
            let end = scan.windows(2).position(|two| two == [0xff, 0xd9])?;
            out.extend_from_slice(b.get(i..i + 2 + end + 2)?);
            return Some(out);
        }
        let length = be16(b, i + 2)?;
        if length < 2 {
            return None;
        }
        let segment = b.get(i..i + 2 + length)?;
        let kept = match marker {
            0xe0 | 0xee => true,
            0xe2 => segment[4..].starts_with(ICC_APP2),
            0xe1..=0xef | 0xfe => false,
            _ => true,
        };
        if kept {
            out.extend_from_slice(segment);
        }
        i += 2 + length;
    }
    None
}

fn stripped_png(b: &[u8]) -> Option<Vec<u8>> {
    if !b.starts_with(PNG_SIGNATURE) {
        return None;
    }
    let mut out = PNG_SIGNATURE.to_vec();
    let mut i = PNG_SIGNATURE.len();
    while i + 12 <= b.len() {
        let length = usize::try_from(be32(b, i)?).ok()?;
        let end = i.checked_add(12)?.checked_add(length)?;
        let chunk = b.get(i..end)?;
        let name = &chunk[4..8];
        if PNG_KEPT.contains(&name) {
            out.extend_from_slice(chunk);
        }
        if name == b"IEND" {
            return Some(out);
        }
        i = end;
    }
    None
}

/// `riffChunks()`: each chunk's name and what it holds. The end of a list
/// is where no whole header fits.
fn riff_chunks(b: &[u8]) -> Option<Vec<(&[u8], &[u8])>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 8 <= b.len() {
        let size = usize::try_from(le32(b, i + 4)?).ok()?;
        let held = b.get(i + 8..(i + 8).checked_add(size)?)?;
        out.push((&b[i..i + 4], held));
        // A chunk is padded to an even length.
        i += 8 + size + (size & 1);
    }
    Some(out)
}

fn put_chunk(out: &mut Vec<u8>, name: &[u8], held: &[u8]) {
    out.extend_from_slice(name);
    out.extend_from_slice(&(held.len() as u32).to_le_bytes());
    out.extend_from_slice(held);
    if held.len() & 1 == 1 {
        out.push(0);
    }
}

fn stripped_webp(b: &[u8]) -> Option<Vec<u8>> {
    if b.len() < 20 || !b.starts_with(b"RIFF") || &b[8..12] != b"WEBP" {
        return None;
    }
    let end = usize::try_from(le32(b, 4)?).ok()?.checked_add(8)?;
    let chunks = riff_chunks(b.get(12..end)?)?;
    let (first, held) = *chunks.first()?;
    let mut kept = Vec::new();
    let mut images = 0;
    if first == b"VP8 " || first == b"VP8L" {
        // The simple format is one chunk; anything after is not the image.
        put_chunk(&mut kept, first, held);
        images = 1;
    } else if first == b"VP8X" {
        for (n, (name, held)) in chunks.iter().enumerate() {
            if !WEBP_KEPT.contains(name) {
                continue;
            }
            let mut held = held.to_vec();
            if *name == b"VP8X" {
                if n != 0 || held.len() < 10 {
                    return None;
                }
                held[0] &= !VP8X_METADATA;
            } else if *name == b"ANMF" {
                let mut frame = held.get(..16)?.to_vec();
                for (part, bytes) in riff_chunks(&held[16..])? {
                    if WEBP_FRAME_KEPT.contains(&part) {
                        put_chunk(&mut frame, part, bytes);
                    }
                }
                held = frame;
            }
            let image: [&[u8]; 3] = [b"VP8 ", b"VP8L", b"ANMF"];
            images += usize::from(image.contains(name));
            put_chunk(&mut kept, name, &held);
        }
    }
    if images == 0 {
        return None;
    }
    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&(4 + kept.len() as u32).to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(&kept);
    Some(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // tests

    use super::*;

    fn png(extra: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut b = PNG_SIGNATURE.to_vec();
        let mut put = |name: &[u8], held: &[u8]| {
            b.extend_from_slice(&(held.len() as u32).to_be_bytes());
            b.extend_from_slice(name);
            b.extend_from_slice(held);
            b.extend_from_slice(&[0; 4]);
        };
        put(b"IHDR", &[0, 0, 0, 40, 0, 0, 0, 30, 8, 6, 0, 0, 0]);
        for (name, held) in extra {
            put(name, held);
        }
        put(b"IDAT", &[1, 2, 3]);
        put(b"IEND", &[]);
        b
    }

    #[test]
    fn a_png_loses_its_text_and_what_follows_its_end() {
        let plain = png(&[]);
        let mut told = png(&[(b"tEXt", b"Author\0dora"), (b"eXIf", b"GPS")]);
        told.extend_from_slice(b"<script>");
        assert_eq!(stripped(&told, "image/png").unwrap(), plain);
        let seen = sniff(&told).unwrap();
        assert_eq!((seen.width, seen.height), (40, 30));
        // Cut short, it is refused and not kept as it is.
        let cut = &told[..plain.len() - 6];
        assert_eq!(stripped(cut, "image/png"), None);
    }

    fn jpeg() -> Vec<u8> {
        let mut b = vec![0xff, 0xd8];
        let mut put = |marker: u8, held: &[u8]| {
            b.extend_from_slice(&[0xff, marker]);
            b.extend_from_slice(&(held.len() as u16 + 2).to_be_bytes());
            b.extend_from_slice(held);
        };
        put(0xe0, b"JFIF\0");
        put(0xe1, b"Exif\0\0GPS");
        put(0xe2, b"MPF\0index");
        put(0xe2, b"ICC_PROFILE\0colours");
        put(0xfe, b"made by dora");
        put(0xc0, &[8, 0, 30, 0, 40, 3, 0, 0, 0]);
        put(0xda, &[1, 2]);
        b.extend_from_slice(&[7, 7, 0xff, 0x00, 7, 0xff, 0xd9]);
        b
    }

    #[test]
    fn a_jpeg_keeps_its_colours_and_nothing_about_its_maker() {
        let mut b = jpeg();
        let whole = b.len();
        b.extend_from_slice(&jpeg());
        let seen = sniff(&b).unwrap();
        assert_eq!((seen.width, seen.height), (40, 30));
        let out = stripped(&b, "image/jpeg").unwrap();
        let holds =
            |what: &[u8]| out.windows(what.len()).any(|here| here == what);
        assert!(holds(b"ICC_PROFILE") && holds(b"JFIF"));
        assert!(!holds(b"GPS") && !holds(b"MPF") && !holds(b"dora"));
        assert!(out.len() < whole, "a second image was kept");
        assert_eq!(stripped(&b[..whole - 2], "image/jpeg"), None);
    }

    fn webp(chunks: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut kept = Vec::new();
        for (name, held) in chunks {
            put_chunk(&mut kept, name, held);
        }
        let mut b = b"RIFF".to_vec();
        b.extend_from_slice(&(4 + kept.len() as u32).to_le_bytes());
        b.extend_from_slice(b"WEBP");
        b.extend_from_slice(&kept);
        b
    }

    #[test]
    fn a_webp_loses_its_metadata_and_the_flags_that_name_it() {
        let head = |flags: u8| [flags, 0, 0, 0, 39, 0, 0, 29, 0, 0];
        let told = webp(&[
            (b"VP8X", &head(0x0c)),
            (b"VP8L", &[0x2f, 1, 2]),
            (b"EXIF", b"GPS"),
            (b"XMP ", b"dora"),
        ]);
        let plain = webp(&[(b"VP8X", &head(0)), (b"VP8L", &[0x2f, 1, 2])]);
        assert_eq!(stripped(&told, "image/webp").unwrap(), plain);
        let seen = sniff(&told).unwrap();
        assert_eq!((seen.width, seen.height), (40, 30));
        // No image in it is no image.
        let none = webp(&[(b"VP8X", &head(0)), (b"EXIF", b"GPS")]);
        assert_eq!(stripped(&none, "image/webp"), None);
        // An animation's frame keeps its picture alone.
        let mut frame = vec![9; 16];
        let bare = frame.len();
        put_chunk(&mut frame, b"VP8L", &[0x2f, 1]);
        let short = frame.len();
        put_chunk(&mut frame, b"EXIF", b"GPS");
        let moving = webp(&[(b"VP8X", &head(2)), (b"ANMF", &frame)]);
        let still = webp(&[(b"VP8X", &head(2)), (b"ANMF", &frame[..short])]);
        assert_eq!(stripped(&moving, "image/webp").unwrap(), still);
        assert!(bare < short);
    }

    #[test]
    fn no_file_makes_the_reader_stop_the_process() {
        for whole in [png(&[]), jpeg(), webp(&[(b"VP8L", &[0x2f, 1, 2])])] {
            for cut in 0..whole.len() {
                let mut b = whole[..cut].to_vec();
                for kind in ["image/png", "image/jpeg", "image/webp"] {
                    assert!(sniff(&b).is_none_or(|s| s.width < 1 << 30));
                    assert!(stripped(&b, kind).is_none_or(|o| o.len() > 1));
                }
                // The same with every length as large as it can be.
                b.iter_mut().skip(cut / 2).for_each(|one| *one = 0xff);
                for kind in ["image/png", "image/jpeg", "image/webp"] {
                    assert!(stripped(&b, kind).is_none_or(|o| o.len() > 1));
                }
            }
        }
    }
}
