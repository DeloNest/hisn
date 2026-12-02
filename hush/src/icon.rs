//! A program's icon as PNG bytes, read from the executable file (never by running it).
use crate::util::*;
use std::{
    mem::{size_of, zeroed},
    path::Path,
    ptr::null_mut,
};
use windows_sys::Win32::{
    Graphics::Gdi::{CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS},
    UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, PrivateExtractIconsW, HICON, ICONINFO},
};

fn pixels(bmp: windows_sys::Win32::Graphics::Gdi::HBITMAP) -> Option<(u32, u32, Vec<u8>)> {
    unsafe {
        let mut bm: BITMAP = zeroed();
        if GetObjectW(bmp as _, size_of::<BITMAP>() as i32, &mut bm as *mut _ as _) == 0 || bm.bmWidth <= 0 || bm.bmHeight <= 0 {
            return None;
        }
        let (w, h) = (bm.bmWidth as u32, bm.bmHeight as u32);
        let mut bi: BITMAPINFO = zeroed();
        bi.bmiHeader = BITMAPINFOHEADER { biSize: size_of::<BITMAPINFOHEADER>() as u32, biWidth: w as i32, biHeight: -(h as i32), biPlanes: 1, biBitCount: 32, biCompression: BI_RGB, ..zeroed() };
        let mut buf = vec![0u8; (w * h * 4) as usize];
        let dc = CreateCompatibleDC(null_mut());
        let ok = GetDIBits(dc, bmp, 0, h, buf.as_mut_ptr() as _, &mut bi, DIB_RGB_COLORS);
        DeleteDC(dc);
        (ok != 0).then_some((w, h, buf))
    }
}

/// Largest icon up to `size` pixels, as PNG.
pub fn png(exe: &Path, size: i32) -> Option<Vec<u8>> {
    let mut hicon: HICON = null_mut();
    let mut id = 0u32;
    let n = unsafe { PrivateExtractIconsW(wide(&exe.to_string_lossy()).as_ptr(), 0, size, size, &mut hicon, &mut id, 1, 0) };
    if n == 0 || n == u32::MAX || hicon.is_null() {
        return None;
    }
    let out = unsafe {
        let mut ii: ICONINFO = zeroed();
        let r = if GetIconInfo(hicon, &mut ii) != 0 && !ii.hbmColor.is_null() {
            let color = pixels(ii.hbmColor);
            let mask = if ii.hbmMask.is_null() { None } else { pixels(ii.hbmMask) };
            color.map(|(w, h, mut px)| {
                // Old icons keep transparency in a separate mask instead of the alpha channel.
                let no_alpha = px.chunks(4).all(|p| p[3] == 0);
                for (i, p) in px.chunks_mut(4).enumerate() {
                    p.swap(0, 2);
                    if no_alpha {
                        let transparent = mask.as_ref().is_some_and(|(_, _, m)| m.get(i * 4).copied().unwrap_or(0) > 127);
                        p[3] = if transparent { 0 } else { 255 };
                    }
                }
                (w, h, px)
            })
        } else {
            None
        };
        if !ii.hbmColor.is_null() {
            DeleteObject(ii.hbmColor as _);
        }
        if !ii.hbmMask.is_null() {
            DeleteObject(ii.hbmMask as _);
        }
        DestroyIcon(hicon);
        r
    };
    let (w, h, px) = out?;
    let mut bytes = vec![];
    {
        let mut enc = png::Encoder::new(&mut bytes, w, h);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut wr = enc.write_header().ok()?;
        wr.write_image_data(&px).ok()?;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_explorer_icon() {
        let p = std::path::PathBuf::from(std::env::var("SystemRoot").unwrap()).join("explorer.exe");
        let b = super::png(&p, 128).expect("icon");
        assert!(b.starts_with(b"\x89PNG"));
    }
}
