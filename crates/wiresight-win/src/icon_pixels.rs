//! Pixel conversions for program icons. Plain safe code, so it builds and is
//! tested on every platform.

/// The largest icon side asked for or accepted, in pixels.
pub const MAX_ICON_SIZE: u32 = 256;

/// Windows' own icons used when a program has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StockIcon {
    /// The generic program icon.
    Program,
    /// The settings gear, for service hosts such as svchost.exe.
    Service,
}

/// An icon as straight (not premultiplied) RGBA pixels, rows top down.
#[derive(Clone, PartialEq, Eq)]
pub struct Icon {
    pub width: u32,
    pub height: u32,
    /// `width * height * 4` bytes: red, green, blue, alpha.
    pub rgba: Vec<u8>,
}

impl std::fmt::Debug for Icon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Icon")
            .field("width", &self.width)
            .field("height", &self.height)
            .finish_non_exhaustive()
    }
}

impl Icon {
    /// Every pixel is fully transparent.
    pub fn is_blank(&self) -> bool {
        self.rgba.as_chunks::<4>().0.iter().all(|p| p[3] == 0)
    }
}

/// Turn 32-bit BGRA colour pixels into RGBA.
///
/// When any pixel has alpha, the alpha channel is kept as it is. When none
/// has (older icons), transparency comes from `mask`, the icon's AND mask
/// converted to 32 bits per pixel: a set (white) mask pixel is transparent.
/// Without a mask every pixel is opaque. `None` if the sizes disagree.
pub fn bgra_to_rgba(colour: &[u8], mask: Option<&[u8]>) -> Option<Vec<u8>> {
    if !colour.len().is_multiple_of(4) || mask.is_some_and(|m| m.len() != colour.len()) {
        return None;
    }
    let has_alpha = colour.as_chunks::<4>().0.iter().any(|p| p[3] != 0);
    let mut out = Vec::with_capacity(colour.len());
    for (i, px) in colour.as_chunks::<4>().0.iter().enumerate() {
        let alpha = if has_alpha {
            px[3]
        } else {
            match mask {
                Some(m) if m[i * 4] != 0 || m[i * 4 + 1] != 0 || m[i * 4 + 2] != 0 => 0,
                _ => 255,
            }
        };
        out.extend_from_slice(&[px[2], px[1], px[0], alpha]);
    }
    Some(out)
}

/// Turn a monochrome icon into RGBA. `bits` is the icon's mask bitmap as
/// 32-bit pixels, `width` × `2 * height`: the AND mask on top, the XOR mask
/// below. Pixels the AND mask keeps take the XOR colour (black or white);
/// the rest are transparent, except "inverted screen" pixels, drawn black.
pub fn monochrome_to_rgba(bits: &[u8], width: u32, height: u32) -> Option<Vec<u8>> {
    let pixels = width as usize * height as usize;
    if bits.len() != pixels * 2 * 4 {
        return None;
    }
    let set = |i: usize| bits[i * 4] != 0 || bits[i * 4 + 1] != 0 || bits[i * 4 + 2] != 0;
    let mut out = Vec::with_capacity(pixels * 4);
    for i in 0..pixels {
        let and = set(i);
        let xor = set(pixels + i);
        let px = match (and, xor) {
            (false, false) => [0, 0, 0, 255],
            (false, true) => [255, 255, 255, 255],
            (true, false) => [0, 0, 0, 0],
            (true, true) => [0, 0, 0, 255],
        };
        out.extend_from_slice(&px);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpha_icons_keep_their_alpha_and_swap_red_and_blue() {
        // Two BGRA pixels: half-transparent blue, opaque red.
        let colour = [255, 0, 0, 128, 0, 0, 255, 255];
        let mask = [255; 8]; // ignored when alpha is present
        let rgba = bgra_to_rgba(&colour, Some(&mask)).expect("rgba");
        assert_eq!(rgba, vec![0, 0, 255, 128, 255, 0, 0, 255]);
    }

    #[test]
    fn icons_without_alpha_use_the_mask() {
        // Green then white, both with zero alpha.
        let colour = [0, 255, 0, 0, 255, 255, 255, 0];
        // First pixel kept (black mask), second transparent (white mask).
        let mask = [0, 0, 0, 0, 255, 255, 255, 0];
        let rgba = bgra_to_rgba(&colour, Some(&mask)).expect("rgba");
        assert_eq!(rgba, vec![0, 255, 0, 255, 255, 255, 255, 0]);
        // Without a mask everything is opaque.
        let rgba = bgra_to_rgba(&colour, None).expect("rgba");
        assert_eq!(rgba[3], 255);
        assert_eq!(rgba[7], 255);
    }

    #[test]
    fn mismatched_sizes_are_refused() {
        assert!(bgra_to_rgba(&[0; 7], None).is_none());
        assert!(bgra_to_rgba(&[0; 8], Some(&[0; 4])).is_none());
        assert!(monochrome_to_rgba(&[0; 8], 1, 2).is_none());
    }

    #[test]
    fn monochrome_icons_follow_and_and_xor() {
        // 4 pixels wide, 1 high: AND row then XOR row.
        let w = [255, 255, 255, 0];
        let b = [0, 0, 0, 0];
        let bits: Vec<u8> = [b, b, w, w, b, w, b, w].concat();
        let rgba = monochrome_to_rgba(&bits, 4, 1).expect("rgba");
        assert_eq!(
            rgba,
            vec![
                0, 0, 0, 255, // AND 0, XOR 0: black
                255, 255, 255, 255, // AND 0, XOR 1: white
                0, 0, 0, 0, // AND 1, XOR 0: transparent
                0, 0, 0, 255, // AND 1, XOR 1: inverted, drawn black
            ]
        );
    }

    #[test]
    fn blank_icons_are_detected() {
        let blank = Icon {
            width: 1,
            height: 1,
            rgba: vec![9, 9, 9, 0],
        };
        assert!(blank.is_blank());
        let seen = Icon {
            rgba: vec![9, 9, 9, 1],
            ..blank
        };
        assert!(!seen.is_blank());
    }
}
