//! Pixel size of a PNG, JPEG or lossless WebP from its header, so a page can
//! hold an image's room before the image loads. Other formats are not read.

/// Width and height in pixels, or `None` for a format this does not read or
/// a header cut short.
pub fn size(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        // IHDR is always the first chunk: width and height follow its type.
        let be32 = |at: usize| Some(u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
        return Some((be32(16)?, be32(20)?));
    }
    if bytes.starts_with(&[0xFF, 0xD8]) {
        return jpeg_size(bytes);
    }
    if bytes.starts_with(b"RIFF") && bytes.get(8..16) == Some(b"WEBPVP8L") {
        // After the chunk's length and a signature byte: width and height, each
        // less one, in 14 bits.
        let bits = u32::from_le_bytes(bytes.get(21..25)?.try_into().ok()?);
        return Some(((bits & 0x3FFF) + 1, (bits >> 14 & 0x3FFF) + 1));
    }
    None
}

/// Walks the segments before the scan to the frame header (SOF0 to SOF15,
/// less DHT, JPG and DAC, which share the range), which holds the size.
fn jpeg_size(bytes: &[u8]) -> Option<(u32, u32)> {
    let be16 = |at: usize| Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?));
    let mut at = 2;
    loop {
        if *bytes.get(at)? != 0xFF {
            return None;
        }
        let marker = *bytes.get(at + 1)?;
        if marker == 0xFF {
            at += 1; // fill byte before a marker
            continue;
        }
        if (0xC0..=0xCF).contains(&marker) && ![0xC4, 0xC8, 0xCC].contains(&marker) {
            // Length, sample precision, then height and width.
            return Some((u32::from(be16(at + 7)?), u32::from(be16(at + 5)?)));
        }
        if marker == 0xDA {
            return None; // the scan began without a frame header
        }
        at += 2 + usize::from(be16(at + 2)?);
    }
}

#[cfg(test)]
mod tests {
    use super::size;

    #[test]
    fn reads_a_png_header() {
        let mut png = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        png.extend_from_slice(&1734u32.to_be_bytes());
        png.extend_from_slice(&907u32.to_be_bytes());
        assert_eq!(size(&png), Some((1734, 907)));
    }

    #[test]
    fn reads_a_jpeg_frame_past_other_segments() {
        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend_from_slice(&[0xFF, 0xE0, 0x00, 0x04, 0xAA, 0xBB]); // APP0
        jpeg.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x03, 0xCC]); // DHT, not a frame
        jpeg.extend_from_slice(&[0xFF, 0xC2, 0x00, 0x11, 0x08]); // progressive frame
        jpeg.extend_from_slice(&907u16.to_be_bytes());
        jpeg.extend_from_slice(&1734u16.to_be_bytes());
        assert_eq!(size(&jpeg), Some((1734, 907)));
    }

    #[test]
    fn reads_a_lossless_webp_header() {
        let mut webp = b"RIFF\0\0\0\0WEBPVP8L\0\0\0\0\x2f".to_vec();
        assert_eq!(size(&webp), None);
        webp.extend_from_slice(&(799u32 | 493 << 14).to_le_bytes());
        assert_eq!(size(&webp), Some((800, 494)));
    }

    #[test]
    fn a_cut_or_unknown_file_has_no_size() {
        assert_eq!(size(&[0xFF, 0xD8, 0xFF, 0xE0, 0x00]), None);
        assert_eq!(size(b"RIFF\0\0\0\0WEBPVP8 "), None);
        assert_eq!(size(&[]), None);
    }
}
