//! A program's own icon, read out of its executable as RGBA pixels.
//!
//! The icon is extracted at the exact size asked for with
//! `SHDefExtractIconW`, then its colour and mask bitmaps are copied out with
//! `GetIconInfo` and `GetDIBits`. Icons with an alpha channel keep it; older
//! icons without one take their transparency from the AND mask. Every handle
//! is owned by a guard and freed on every path.
//!
//! None of these calls need COM, but they read files and can be slow on a
//! cold disk or a network share, so callers run them on a worker thread.

use std::path::Path;

use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAP, BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS, DeleteObject, GetDC, GetDIBits,
    GetObjectW, HBITMAP, HDC, HGDIOBJ, ReleaseDC,
};
use windows::Win32::UI::Shell::{
    SHDefExtractIconW, SHGSI_FLAGS, SHGetStockIconInfo, SHSTOCKICONID, SHSTOCKICONINFO,
    SIID_APPLICATION, SIID_SETTINGS,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateIcon, DestroyIcon, GetIconInfo, HICON, ICONINFO,
};
use windows::core::PCWSTR;

use crate::icon_pixels::{Icon, MAX_ICON_SIZE, StockIcon, bgra_to_rgba, monochrome_to_rgba};
use crate::wide::to_wide;

/// Owns an icon handle and destroys it on drop.
pub(crate) struct IconGuard(pub(crate) HICON);

impl Drop for IconGuard {
    fn drop(&mut self) {
        // SAFETY: the handle was created by this crate (SHDefExtractIconW or
        // CreateIcon), is owned by this guard alone and is destroyed once.
        unsafe {
            let _ = DestroyIcon(self.0);
        }
    }
}

/// Build an icon handle from straight RGBA pixels, `width` × `height`.
pub(crate) fn make_icon(rgba: &[u8], width: u32, height: u32) -> Option<IconGuard> {
    if width == 0 || height == 0 || width > MAX_ICON_SIZE || height > MAX_ICON_SIZE {
        return None;
    }
    let (w, h) = (width as usize, height as usize);
    if rgba.len() != w * h * 4 {
        return None;
    }
    // Colour bits as BGRA; the AND mask is all zeros because the alpha
    // channel decides transparency for 32-bit icons.
    let mut bgra = Vec::with_capacity(rgba.len());
    for px in rgba.as_chunks::<4>().0 {
        bgra.extend_from_slice(&[px[2], px[1], px[0], px[3]]);
    }
    let mask = vec![0u8; w.div_ceil(8).next_multiple_of(2) * h];
    // SAFETY: both buffers are live for the call and sized for a
    // `width`×`height` icon (1-bit mask rows padded to 16 bits, 32-bit
    // colour); the sizes were checked above and fit in i32.
    let icon = unsafe {
        CreateIcon(
            None,
            width as i32,
            height as i32,
            1,
            32,
            mask.as_ptr(),
            bgra.as_ptr(),
        )
    }
    .ok()?;
    Some(IconGuard(icon))
}

/// An icon handle for a notification balloon, built from `icon`.
pub(crate) fn balloon_icon(icon: Option<&Icon>) -> Option<IconGuard> {
    let icon = icon?;
    make_icon(&icon.rgba, icon.width, icon.height)
}

/// Owns a GDI bitmap handle (null is allowed and ignored).
struct BitmapGuard(HBITMAP);

impl Drop for BitmapGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: the bitmap came from GetIconInfo, which hands ownership
            // to the caller; it is not selected into any DC.
            unsafe {
                let _ = DeleteObject(HGDIOBJ(self.0.0));
            }
        }
    }
}

/// The screen device context, released on drop.
struct ScreenDc(HDC);

impl ScreenDc {
    fn get() -> Option<Self> {
        // SAFETY: asks for the whole screen's DC; no pointers are passed.
        let dc = unsafe { GetDC(None) };
        (!dc.is_invalid()).then_some(ScreenDc(dc))
    }
}

impl Drop for ScreenDc {
    fn drop(&mut self) {
        // SAFETY: releases the DC obtained from GetDC(None) in `get`.
        unsafe {
            ReleaseDC(None, self.0);
        }
    }
}

/// Width and height of a bitmap.
fn bitmap_size(bitmap: HBITMAP) -> Option<(u32, u32)> {
    let mut info = BITMAP::default();
    // SAFETY: `info` is a live, correctly sized BITMAP for GetObjectW to fill.
    let n = unsafe {
        GetObjectW(
            HGDIOBJ(bitmap.0),
            size_of::<BITMAP>() as i32,
            Some((&raw mut info).cast()),
        )
    };
    if n == 0 {
        return None;
    }
    let width = u32::try_from(info.bmWidth).ok()?;
    let height = u32::try_from(info.bmHeight).ok()?;
    (width > 0 && height > 0 && width <= MAX_ICON_SIZE * 2 && height <= MAX_ICON_SIZE * 4)
        .then_some((width, height))
}

/// A bitmap's pixels as top-down 32-bit BGRA rows.
fn bitmap_bits(dc: &ScreenDc, bitmap: HBITMAP, width: u32, height: u32) -> Option<Vec<u8>> {
    let mut info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: i32::try_from(width).ok()?,
            // Negative height asks for rows from the top down.
            biHeight: -i32::try_from(height).ok()?,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut bits = vec![0u8; width as usize * height as usize * 4];
    // SAFETY: `bits` holds exactly `height` rows of `width` 32-bit pixels,
    // which is what the header describes (32-bit rows need no padding);
    // `info` is live and the bitmap is not selected into any DC.
    let lines = unsafe {
        GetDIBits(
            dc.0,
            bitmap,
            0,
            height,
            Some(bits.as_mut_ptr().cast()),
            &mut info,
            DIB_RGB_COLORS,
        )
    };
    (u32::try_from(lines).ok() == Some(height)).then_some(bits)
}

/// Convert an icon handle to RGBA pixels.
fn icon_to_rgba(icon: HICON) -> Option<Icon> {
    let mut info = ICONINFO::default();
    // SAFETY: `icon` is a live icon; `info` is a live ICONINFO to fill. The
    // bitmaps it returns become ours and are freed by the guards below.
    unsafe { GetIconInfo(icon, &mut info) }.ok()?;
    let color = BitmapGuard(info.hbmColor);
    let mask = BitmapGuard(info.hbmMask);
    let dc = ScreenDc::get()?;

    if color.0.is_invalid() {
        // Monochrome icon: the mask bitmap is twice as tall, AND mask on top
        // and XOR mask below.
        let (width, double) = bitmap_size(mask.0)?;
        let height = double / 2;
        if height == 0 {
            return None;
        }
        let bits = bitmap_bits(&dc, mask.0, width, double)?;
        let rgba = monochrome_to_rgba(&bits, width, height)?;
        return Some(Icon {
            width,
            height,
            rgba,
        });
    }

    let (width, height) = bitmap_size(color.0)?;
    let colour_bits = bitmap_bits(&dc, color.0, width, height)?;
    let mask_bits = if mask.0.is_invalid() {
        None
    } else {
        bitmap_bits(&dc, mask.0, width, height)
    };
    let rgba = bgra_to_rgba(&colour_bits, mask_bits.as_deref())?;
    Some(Icon {
        width,
        height,
        rgba,
    })
}

/// Extract icon number `index` (negative: resource id) from `file` at
/// `size`×`size` pixels.
fn extract(file: &[u16], index: i32, size: u32) -> Option<Icon> {
    if !(1..=MAX_ICON_SIZE).contains(&size) {
        return None;
    }
    let mut large = HICON::default();
    // SAFETY: `file` is NUL-terminated and outlives the call; `large` is a
    // live local for the one icon asked for (the small icon is not asked
    // for, so its pointer is null and its size, the high word, is zero).
    let hr = unsafe {
        SHDefExtractIconW(
            PCWSTR(file.as_ptr()),
            index,
            0,
            Some(&raw mut large),
            None,
            size,
        )
    };
    // S_FALSE means the file has no icons.
    if hr.is_err() || hr.0 != 0 || large.is_invalid() {
        return None;
    }
    let guard = IconGuard(large);
    let icon = icon_to_rgba(guard.0)?;
    (!icon.is_blank()).then_some(icon)
}

/// The icon stored in a program file, `size`×`size` pixels, as straight
/// (not premultiplied) RGBA. `None` when the file cannot be read or has no
/// icon of its own.
pub fn program_icon(path: &Path, size: u32) -> Option<Icon> {
    let wide = to_wide(path.as_os_str()).ok()?;
    extract(&wide, 0, size)
}

/// One of Windows' own stock icons, for programs that have none of their
/// own: the generic program icon, or the Services gears for service hosts.
pub fn stock_icon(kind: StockIcon, size: u32) -> Option<Icon> {
    match kind {
        StockIcon::Program => shell_stock_icon(SIID_APPLICATION, size),
        StockIcon::Service => {
            // The gears of the Services console. Windows' own "settings"
            // stock icon is empty on some versions, so it is only a fallback.
            let root = std::env::var_os("SystemRoot");
            let gears = root.and_then(|r| {
                program_icon(&Path::new(&r).join("System32").join("filemgmt.dll"), size)
            });
            gears
                .or_else(|| shell_stock_icon(SIID_SETTINGS, size))
                .or_else(|| shell_stock_icon(SIID_APPLICATION, size))
        }
    }
}

fn shell_stock_icon(id: SHSTOCKICONID, size: u32) -> Option<Icon> {
    let mut info = SHSTOCKICONINFO {
        cbSize: size_of::<SHSTOCKICONINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: `info` is live with `cbSize` set; with no flags only the file
    // path and icon index are filled in, so no handle needs freeing.
    unsafe { SHGetStockIconInfo(id, SHGSI_FLAGS(0), &mut info) }.ok()?;
    let end = info
        .szPath
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(info.szPath.len());
    if end == 0 {
        return None;
    }
    let mut file = info.szPath[..end].to_vec();
    file.push(0);
    extract(&file, info.iIcon, size)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn system32(file: &str) -> std::path::PathBuf {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot");
        Path::new(&root).join("System32").join(file)
    }

    fn assert_visible(icon: &Icon, size: u32) {
        assert_eq!((icon.width, icon.height), (size, size));
        assert_eq!(icon.rgba.len(), (size * size * 4) as usize);
        let opaque = icon
            .rgba
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|p| p[3] > 0)
            .count();
        assert!(opaque > (size * size / 8) as usize, "only {opaque} pixels");
    }

    #[test]
    fn reads_notepads_icon() {
        for size in [16, 32] {
            let icon = program_icon(&system32("notepad.exe"), size).expect("notepad icon");
            assert_visible(&icon, size);
        }
    }

    #[test]
    fn reads_explorers_icon() {
        let root = std::env::var_os("SystemRoot").expect("SystemRoot");
        let icon = program_icon(&Path::new(&root).join("explorer.exe"), 32).expect("icon");
        assert_visible(&icon, 32);
    }

    #[test]
    fn stock_icons_exist() {
        for kind in [StockIcon::Program, StockIcon::Service] {
            let icon = stock_icon(kind, 16).expect("stock icon");
            assert_visible(&icon, 16);
        }
    }

    #[test]
    fn pixels_survive_a_round_trip_through_an_icon_handle() {
        let size = 16u32;
        let mut rgba = Vec::new();
        for i in 0..size * size {
            let alpha = if i % 3 == 0 { 0 } else { 255 };
            rgba.extend_from_slice(&[(i % 251) as u8, 80, 200, alpha]);
        }
        let handle = make_icon(&rgba, size, size).expect("icon");
        let back = icon_to_rgba(handle.0).expect("pixels");
        assert_eq!((back.width, back.height), (size, size));
        // Transparency is kept exactly; colour wherever it is visible.
        for (a, b) in rgba
            .as_chunks::<4>()
            .0
            .iter()
            .zip(back.rgba.as_chunks::<4>().0)
        {
            assert_eq!(a[3], b[3]);
            if a[3] == 255 {
                assert_eq!(a, b);
            }
        }
        assert!(make_icon(&rgba[..10], size, size).is_none());
        assert!(balloon_icon(None).is_none());
    }

    #[test]
    fn missing_files_and_bad_sizes_give_nothing() {
        assert!(program_icon(Path::new(r"C:\no\such\program.exe"), 16).is_none());
        assert!(program_icon(&system32("notepad.exe"), 0).is_none());
        assert!(program_icon(&system32("notepad.exe"), 4096).is_none());
    }
}
