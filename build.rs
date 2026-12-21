use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn render_squircle_bgra(size: u32) -> Vec<u8> {
    let mut bgra = vec![0u8; (size * size * 4) as usize];
    let s = size as f32;
    let half = s * 0.5;
    let radius = s * 0.44;

    for y in 0..size {
        for x in 0..size {
            // Supersample 4x4 for crisp anti-aliasing
            let mut acc_b = 0.0f32;
            let mut acc_g = 0.0f32;
            let mut acc_r = 0.0f32;
            let mut acc_a = 0.0f32;

            for sy in 0..4 {
                for sx in 0..4 {
                    let px = x as f32 + (sx as f32 + 0.5) * 0.25;
                    let py = y as f32 + (sy as f32 + 0.5) * 0.25;

                    let nx = ((px - half) / radius).abs();
                    let ny = ((py - half) / radius).abs();
                    let sq = nx.powf(4.6) + ny.powf(4.6);

                    if sq <= 1.0 {
                        let u = px / s;
                        let v = py / s;
                        let t = (u * 0.55 + v * 0.45).clamp(0.0, 1.0);

                        // Apple Blue -> Cyan-Sapphire gradient
                        let mut r = 37.0 * (1.0 - t) + 14.0 * t;
                        let mut g = 99.0 * (1.0 - t) + 165.0 * t;
                        let mut b = 235.0 * (1.0 - t) + 233.0 * t;

                        // Subtle top inner sheen
                        if v < 0.48 {
                            let sheen = (1.0 - v / 0.48) * 0.14;
                            r += (255.0 - r) * sheen;
                            g += (255.0 - g) * sheen;
                            b += (255.0 - b) * sheen;
                        }

                        // Minimalist geometric MCP Bridge emblem in white
                        let cx = (px - half) / s;
                        let cy = (py - half) / s;

                        // Left node (-0.17, 0.06), Top node (0.0, -0.15), Right node (0.17, 0.06)
                        let d_l = ((cx + 0.17).powi(2) + (cy - 0.07).powi(2)).sqrt();
                        let d_t = (cx.powi(2) + (cy + 0.15).powi(2)).sqrt();
                        let d_r = ((cx - 0.17).powi(2) + (cy - 0.07).powi(2)).sqrt();

                        let seg1 = dist_to_seg(cx, cy, -0.17, 0.07, 0.0, -0.15);
                        let seg2 = dist_to_seg(cx, cy, 0.0, -0.15, 0.17, 0.07);
                        let seg3 = dist_to_seg(cx, cy, -0.17, 0.07, 0.17, 0.07);

                        let on_emblem =
                            d_l <= 0.065 || d_t <= 0.072 || d_r <= 0.065 || seg1 <= 0.026 || seg2 <= 0.026 || seg3 <= 0.022;

                        if on_emblem {
                            r = 255.0;
                            g = 255.0;
                            b = 255.0;
                        }

                        acc_r += r;
                        acc_g += g;
                        acc_b += b;
                        acc_a += 255.0;
                    }
                }
            }

            let idx = ((y * size + x) * 4) as usize;
            let n = 16.0f32;
            bgra[idx] = (acc_b / n).round().clamp(0.0, 255.0) as u8;
            bgra[idx + 1] = (acc_g / n).round().clamp(0.0, 255.0) as u8;
            bgra[idx + 2] = (acc_r / n).round().clamp(0.0, 255.0) as u8;
            bgra[idx + 3] = (acc_a / n).round().clamp(0.0, 255.0) as u8;
        }
    }
    bgra
}

fn dist_to_seg(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let dx = bx - ax;
    let dy = by - ay;
    let len2 = dx * dx + dy * dy;
    let t = if len2 > 0.0 {
        (((px - ax) * dx + (py - ay) * dy) / len2).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let proj_x = ax + t * dx;
    let proj_y = ay + t * dy;
    ((px - proj_x).powi(2) + (py - proj_y).powi(2)).sqrt()
}

fn build_dib_icon_payload(size: u32) -> Vec<u8> {
    let bgra = render_squircle_bgra(size);
    let mask_row_bytes = ((size + 31) / 32) * 4;
    let mask_bytes = (mask_row_bytes * size) as usize;

    let mut out = Vec::with_capacity(40 + bgra.len() + mask_bytes);
    // BITMAPINFOHEADER (40 bytes)
    out.extend_from_slice(&40u32.to_le_bytes()); // biSize
    out.extend_from_slice(&(size as i32).to_le_bytes()); // biWidth
    out.extend_from_slice(&((size * 2) as i32).to_le_bytes()); // biHeight (color + mask)
    out.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    out.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    out.extend_from_slice(&0u32.to_le_bytes()); // biCompression = BI_RGB
    out.extend_from_slice(&((bgra.len() + mask_bytes) as u32).to_le_bytes()); // biSizeImage
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());

    // Bottom-up pixel rows
    let row_len = (size * 4) as usize;
    for y in (0..size).rev() {
        let start = (y as usize) * row_len;
        out.extend_from_slice(&bgra[start..start + row_len]);
    }
    // AND mask (all zeros since 32-bit alpha channel is used)
    out.resize(out.len() + mask_bytes, 0);
    out
}

fn push_res_entry(buf: &mut Vec<u8>, res_type: u16, res_id: u16, data: &[u8]) {
    let data_size = data.len() as u32;
    let header_size = 32u32;
    buf.extend_from_slice(&data_size.to_le_bytes());
    buf.extend_from_slice(&header_size.to_le_bytes());
    buf.extend_from_slice(&0xFFFFu16.to_le_bytes());
    buf.extend_from_slice(&res_type.to_le_bytes());
    buf.extend_from_slice(&0xFFFFu16.to_le_bytes());
    buf.extend_from_slice(&res_id.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes()); // DataVersion
    buf.extend_from_slice(&0x1030u16.to_le_bytes()); // MemoryFlags
    buf.extend_from_slice(&0x0409u16.to_le_bytes()); // LanguageId (en-US)
    buf.extend_from_slice(&0u32.to_le_bytes()); // Version
    buf.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    buf.extend_from_slice(data);
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let cvtres = PathBuf::from(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\cvtres.exe");
    if !cvtres.is_file() {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let sizes = [16u32, 32, 48, 64];
    let payloads: Vec<(u32, Vec<u8>)> = sizes.iter().map(|&s| (s, build_dib_icon_payload(s))).collect();

    // Also emit standard .ico into OUT_DIR
    let mut res = Vec::new();
    // Empty 32-byte resource header marker required by .res format
    push_res_entry(&mut res, 0, 0, &[]);

    // RT_ICON = 3
    for (idx, (_, data)) in payloads.iter().enumerate() {
        push_res_entry(&mut res, 3, (idx + 1) as u16, data);
    }

    // RT_GROUP_ICON = 14
    let mut grp = Vec::new();
    grp.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    grp.extend_from_slice(&1u16.to_le_bytes()); // Type = ICON
    grp.extend_from_slice(&(payloads.len() as u16).to_le_bytes());
    for (idx, (sz, data)) in payloads.iter().enumerate() {
        grp.push(*sz as u8); // bWidth
        grp.push(*sz as u8); // bHeight
        grp.push(0); // bColorCount
        grp.push(0); // bReserved
        grp.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
        grp.extend_from_slice(&32u16.to_le_bytes()); // wBitCount
        grp.extend_from_slice(&(data.len() as u32).to_le_bytes()); // dwBytesInRes
        grp.extend_from_slice(&((idx + 1) as u16).to_le_bytes()); // nID
    }
    push_res_entry(&mut res, 14, 1, &grp);

    let res_path = out_dir.join("app_icon.res");
    let obj_path = out_dir.join("app_icon.obj");
    if fs::write(&res_path, &res).is_ok() {
        let status = Command::new(&cvtres)
            .arg("/MACHINE:X64")
            .arg("/NOLOGO")
            .arg(format!("/OUT:{}", obj_path.display()))
            .arg(&res_path)
            .status();
        if matches!(status, Ok(s) if s.success()) && obj_path.is_file() {
            println!("cargo:rustc-link-arg={}", obj_path.display());
        }
    }
}
