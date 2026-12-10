//! QR codes with the Stillpost mark riding the quiet centre — the one
//! renderer every native client links, so pairing codes, addresses and
//! verify links all carry the brand the same way. Error correction is
//! level H (30%), the mark box stays under a quarter of the code's
//! width, and every module the mark's card covers is knocked out before
//! the mark is drawn.
//!
//! The mark's geometry mirrors `protocol/assets/logo/stillpost-mark.svg`
//! (the canonical vector — a postmark: one ring, one seal, three waves).
//! Clients copy the asset from there at build time; this module mirrors
//! its shapes so the QR carries the mark without needing the file.

use qrcode::{EcLevel, QrCode};

/// Module colours (the web client's palette).
pub const DARK: [u8; 4] = [0x12, 0x15, 0x2a, 0xff];
pub const LIGHT: [u8; 4] = [0xff, 0xff, 0xff, 0xff];
/// The mark card's own off-white (canonical #F7F7F5).
const CARD: [u8; 4] = [0xf7, 0xf7, 0xf5, 0xff];
const INK: [u8; 4] = [0x23, 0x27, 0x46, 0xff];
const INK_SOFT: [u8; 4] = [0x7a, 0x81, 0x94, 0xff];
const SEAL: [u8; 4] = [0x2e, 0x8b, 0x7a, 0xff];

const QUIET_ZONE: usize = 4;
/// The mark box as a fraction of the code's total side.
const MARK_BOX: f64 = 0.22;

/// The dark-module matrix, quiet zone included. Row-major, true = dark.
pub fn matrix(payload: &str) -> Result<(usize, Vec<bool>), String> {
    let code = QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::H)
        .map_err(|e| format!("qr: {e}"))?;
    let n = code.width();
    let colors = code.to_colors();
    let total = n + QUIET_ZONE * 2;
    let mut grid = vec![false; total * total];
    for (i, c) in colors.iter().enumerate() {
        let (r, col) = (i / n, i % n);
        grid[(r + QUIET_ZONE) * total + col + QUIET_ZONE] = *c == qrcode::Color::Dark;
    }
    // The mark's card knocks out every module it covers, once, here —
    // every renderer below then just paints what the matrix says.
    let m = 1.0;
    for row in 0..total {
        for col in 0..total {
            if grid[row * total + col] && knocked_out(total, col, row, m) {
                grid[row * total + col] = false;
            }
        }
    }
    Ok((total, grid))
}

/// The mark card's rectangle inside a code of pixel side `size`:
/// (x, y, side) — the card covers 496/512 of the mark box, centred.
fn card_rect_px(size: f64, _m: f64) -> (f64, f64, f64) {
    let box_side = MARK_BOX * size;
    let card = box_side * 496.0 / 512.0;
    let c = size / 2.0;
    (c - card / 2.0, c - card / 2.0, card)
}

/// True when the module at (col, row) — already offset into the quiet
/// zone's coordinate space, where one module is `m` units — is knocked
/// out for the mark.
fn knocked_out(total: usize, col: usize, row: usize, m: f64) -> bool {
    let size = total as f64 * m;
    let (cx, cy, cs) = card_rect_px(size, m);
    let grow = 0.2 * m;
    let (x0, y0, x1, y1) = (cx - grow, cy - grow, cx + cs + grow, cy + cs + grow);
    let (mx0, my0) = (col as f64 * m, row as f64 * m);
    let (mx1, my1) = (mx0 + m, my0 + m);
    mx1 > x0 && mx0 < x1 && my1 > y0 && my0 < y1
}

/// SVG: crisp modules, one path for all dark squares, the mark as real
/// vector geometry with the canonical clip.
pub fn svg(payload: &str) -> Result<String, String> {
    let (total, grid) = matrix(payload)?;
    let mut dark = String::new();
    for (r, row) in grid.chunks(total).enumerate() {
        for (c, &d) in row.iter().enumerate() {
            if d {
                dark.push_str(&format!("M{c} {r}h1v1h-1z"));
            }
        }
    }
    let (cx, cy, cs) = card_rect_px(total as f64, 1.0);
    let rx = cs * 112.0 / 496.0;
    let s = cs / 496.0;
    Ok(format!(
        concat!(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {T} {T}\">",
            "<rect width=\"{T}\" height=\"{T}\" fill=\"#ffffff\"/>",
            "<path d=\"{D}\" fill=\"#12152a\"/>",
            "<clipPath id=\"spcard\"><rect x=\"{CX}\" y=\"{CY}\" width=\"{CS}\" height=\"{CS}\" rx=\"{RX}\"/></clipPath>",
            "<g clip-path=\"url(#spcard)\">",
            "<rect x=\"{CX}\" y=\"{CY}\" width=\"{CS}\" height=\"{CS}\" rx=\"{RX}\" fill=\"#f7f7f5\"/>",
            "<g transform=\"translate({TX} {TY}) scale({S})\" fill=\"none\" stroke=\"#232746\" stroke-width=\"15\" stroke-linecap=\"round\">",
            "<path d=\"M318 214 C 356 200, 392 228, 430 214 S 500 200, 522 214\"/>",
            "<path d=\"M318 256 C 356 242, 392 270, 430 256 S 500 242, 522 256\"/>",
            "<path d=\"M318 298 C 356 284, 392 312, 430 298 S 500 284, 522 298\"/>",
            "</g></g>",
            "<g transform=\"translate({TX} {TY}) scale({S})\">",
            "<circle cx=\"188\" cy=\"256\" r=\"128\" fill=\"none\" stroke=\"#232746\" stroke-width=\"44\"/>",
            "<circle cx=\"188\" cy=\"256\" r=\"88\" fill=\"none\" stroke=\"#7a8194\" stroke-width=\"13\"/>",
            "<circle cx=\"188\" cy=\"256\" r=\"40\" fill=\"#2e8b7a\"/>",
            "</g></svg>"
        ),
        T = total,
        D = dark,
        CX = fmt(cx),
        CY = fmt(cy),
        CS = fmt(cs),
        RX = fmt(rx),
        TX = fmt(cx - 8.0 * s),
        TY = fmt(cy - 8.0 * s),
        S = fmt(s),
    ))
}

fn fmt(v: f64) -> String {
    let s = format!("{v:.3}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// PNG (RGBA) of `size` × `size` pixels: the same composition rasterised
/// by hand — squares for modules, signed-distance shapes for the mark's
/// card, rings and dot, dense bezier sampling for the three waves.
pub fn png(payload: &str, size: u32) -> Result<Vec<u8>, String> {
    let size = size.max(64) as usize;
    let (total, grid) = matrix(payload)?;
    let m = size as f64 / total as f64;
    let mut px = vec![0u8; size * size * 4];
    let put = |px: &mut [u8], x: usize, y: usize, c: [u8; 4]| {
        let o = (y * size + x) * 4;
        px[o..o + 4].copy_from_slice(&c);
    };
    let fill = |px: &mut [u8], c: [u8; 4]| {
        for o in (0..px.len()).step_by(4) {
            px[o..o + 4].copy_from_slice(&c);
        }
    };
    fill(&mut px, LIGHT);

    // Dark modules — the matrix already carries the mark's knockout.
    for (r, row) in grid.chunks(total).enumerate() {
        for (c, &d) in row.iter().enumerate() {
            if !d {
                continue;
            }
            let (x0, y0) = (
                (c as f64 * m).floor() as usize,
                (r as f64 * m).floor() as usize,
            );
            let x1 = ((x0 as f64 + m) as usize).min(size);
            let y1 = ((y0 as f64 + m) as usize).min(size);
            for y in y0..y1 {
                for x in x0..x1 {
                    put(&mut px, x, y, DARK);
                }
            }
        }
    }

    // The mark.
    let (cx, cy, cs) = card_rect_px(size as f64, m);
    let rx = cs * 112.0 / 496.0;
    let half = cs / 2.0;
    let (mx, my) = (cx + half, cy + half);
    // Card (rounded rect, signed distance).
    for y in cy.floor() as usize..(cy + cs).ceil() as usize {
        for x in cx.floor() as usize..(cx + cs).ceil() as usize {
            let (dx, dy) = (x as f64 + 0.5 - mx, y as f64 + 0.5 - my);
            let qx = dx.abs() - (half - rx);
            let qy = dy.abs() - (half - rx);
            let d = f64::hypot(qx.max(0.0), qy.max(0.0)) + qx.max(qy).min(0.0) - rx;
            if d <= 0.0 {
                put(&mut px, x, y, CARD);
            }
        }
    }
    let scale = cs / 496.0;
    let stamp = |px: &mut [u8], x: f64, y: f64, rad: f64, c: [u8; 4]| {
        let r2 = rad * rad;
        for yy in (y - rad).floor() as isize..=(y + rad).ceil() as isize {
            for xx in (x - rad).floor() as isize..=(x + rad).ceil() as isize {
                if xx < 0 || yy < 0 || xx >= size as isize || yy >= size as isize {
                    continue;
                }
                let (dx, dy) = (xx as f64 + 0.5 - x, yy as f64 + 0.5 - y);
                if dx * dx + dy * dy > r2 {
                    continue;
                }
                // The card clips everything, exactly like the canonical
                // vector's clipPath — waves never bleed onto modules.
                let (pdx, pdy) = (xx as f64 + 0.5 - mx, yy as f64 + 0.5 - my);
                let qx = pdx.abs() - (half - rx);
                let qy = pdy.abs() - (half - rx);
                let d = f64::hypot(qx.max(0.0), qy.max(0.0)) + qx.max(qy).min(0.0) - rx;
                if d <= 0.0 {
                    put(px, xx as usize, yy as usize, c);
                }
            }
        }
    };
    // Three cancellation waves: each is a cubic then its smooth successor.
    for &w in &[214.0, 256.0, 298.0] {
        for seg in 0..2 {
            let (p0, p1, p2, p3) = if seg == 0 {
                ((318.0, w), (356.0, w - 14.0), (392.0, w + 14.0), (430.0, w))
            } else {
                ((430.0, w), (468.0, w - 14.0), (500.0, w - 14.0), (522.0, w))
            };
            let steps = 200;
            for i in 0..=steps {
                let t = i as f64 / steps as f64;
                let u = 1.0 - t;
                let b = |a: f64, b: f64, c: f64, d: f64| {
                    u * u * u * a + 3.0 * u * u * t * b + 3.0 * u * t * t * c + t * t * t * d
                };
                let x = mx + scale * (b(p0.0, p1.0, p2.0, p3.0) - 256.0);
                let y = my + scale * (b(p0.1, p1.1, p2.1, p3.1) - 256.0);
                stamp(&mut px, x, y, 7.5 * scale, INK);
            }
        }
    }
    // Seal: outer ring, inner ring, teal dot.
    let ring = |px: &mut [u8], r: f64, w: f64, c: [u8; 4]| {
        for yy in (my - r - w).floor() as isize..=(my + r + w).ceil() as isize {
            for xx in (mx - r - w).floor() as isize..=(mx + r + w).ceil() as isize {
                if xx < 0 || yy < 0 || xx >= size as isize || yy >= size as isize {
                    continue;
                }
                let dist = f64::hypot(xx as f64 + 0.5 - mx, yy as f64 + 0.5 - my) / scale;
                if (dist - r).abs() <= w / 2.0 {
                    put(px, xx as usize, yy as usize, c);
                }
            }
        }
    };
    ring(&mut px, 128.0, 44.0, INK);
    ring(&mut px, 88.0, 13.0, INK_SOFT);
    stamp(&mut px, mx, my, 40.0 * scale, SEAL);

    // Encode into a scratch buffer the encoder owns, then move the bytes out.
    let mut scratch = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut scratch, size as u32, size as u32);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().map_err(|e| format!("qr: {e}"))?;
        writer
            .write_image_data(&px)
            .map_err(|e| format!("qr: {e}"))?;
    }
    Ok(scratch)
}
