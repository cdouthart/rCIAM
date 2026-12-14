//! Minimal, dependency-free QR Code (Model 2, Error Correction Level M) SVG generator.
//!
//! Used to render TOTP enrollment QR codes inline in server-rendered HTML templates
//! without requiring external JavaScript CDNs or additional crate dependencies.

use std::fmt::Write;

/// QR Version metadata for Error Correction Level M (Versions 1..=15).
#[derive(Clone, Copy)]
struct VersionSpec {
    version: u8,
    data_codewords: usize,
    ec_per_block: usize,
    g1_blocks: usize,
    g1_data_cw: usize,
    g2_blocks: usize,
    g2_data_cw: usize,
    alignment_centers: &'static [usize],
}

const VERSIONS_M: &[VersionSpec] = &[
    VersionSpec {
        version: 1,
        data_codewords: 16,
        ec_per_block: 10,
        g1_blocks: 1,
        g1_data_cw: 16,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: &[],
    },
    VersionSpec {
        version: 2,
        data_codewords: 28,
        ec_per_block: 16,
        g1_blocks: 1,
        g1_data_cw: 28,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: &[6, 18],
    },
    VersionSpec {
        version: 3,
        data_codewords: 44,
        ec_per_block: 26,
        g1_blocks: 1,
        g1_data_cw: 44,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: &[6, 22],
    },
    VersionSpec {
        version: 4,
        data_codewords: 64,
        ec_per_block: 18,
        g1_blocks: 2,
        g1_data_cw: 32,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: &[6, 26],
    },
    VersionSpec {
        version: 5,
        data_codewords: 86,
        ec_per_block: 24,
        g1_blocks: 2,
        g1_data_cw: 43,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: &[6, 30],
    },
    VersionSpec {
        version: 6,
        data_codewords: 108,
        ec_per_block: 16,
        g1_blocks: 4,
        g1_data_cw: 27,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: &[6, 34],
    },
    VersionSpec {
        version: 7,
        data_codewords: 124,
        ec_per_block: 18,
        g1_blocks: 4,
        g1_data_cw: 31,
        g2_blocks: 0,
        g2_data_cw: 0,
        alignment_centers: &[6, 22, 38],
    },
    VersionSpec {
        version: 8,
        data_codewords: 154,
        ec_per_block: 22,
        g1_blocks: 2,
        g1_data_cw: 38,
        g2_blocks: 2,
        g2_data_cw: 39,
        alignment_centers: &[6, 24, 42],
    },
    VersionSpec {
        version: 9,
        data_codewords: 182,
        ec_per_block: 22,
        g1_blocks: 3,
        g1_data_cw: 36,
        g2_blocks: 2,
        g2_data_cw: 37,
        alignment_centers: &[6, 26, 46],
    },
    VersionSpec {
        version: 10,
        data_codewords: 216,
        ec_per_block: 26,
        g1_blocks: 4,
        g1_data_cw: 43,
        g2_blocks: 1,
        g2_data_cw: 44,
        alignment_centers: &[6, 28, 50],
    },
    VersionSpec {
        version: 11,
        data_codewords: 254,
        ec_per_block: 30,
        g1_blocks: 1,
        g1_data_cw: 50,
        g2_blocks: 4,
        g2_data_cw: 51,
        alignment_centers: &[6, 30, 54],
    },
    VersionSpec {
        version: 12,
        data_codewords: 290,
        ec_per_block: 22,
        g1_blocks: 6,
        g1_data_cw: 36,
        g2_blocks: 2,
        g2_data_cw: 37,
        alignment_centers: &[6, 32, 58],
    },
    VersionSpec {
        version: 13,
        data_codewords: 334,
        ec_per_block: 22,
        g1_blocks: 8,
        g1_data_cw: 37,
        g2_blocks: 1,
        g2_data_cw: 38,
        alignment_centers: &[6, 34, 62],
    },
    VersionSpec {
        version: 14,
        data_codewords: 365,
        ec_per_block: 24,
        g1_blocks: 4,
        g1_data_cw: 40,
        g2_blocks: 5,
        g2_data_cw: 41,
        alignment_centers: &[6, 26, 46, 66],
    },
    VersionSpec {
        version: 15,
        data_codewords: 415,
        ec_per_block: 24,
        g1_blocks: 5,
        g1_data_cw: 41,
        g2_blocks: 5,
        g2_data_cw: 42,
        alignment_centers: &[6, 26, 48, 70],
    },
];

/// Renders `data` as an inline `<svg>` QR code (Error Correction Level M, 4-module quiet zone).
/// Returns `None` if `data` exceeds the supported capacity (412 bytes).
pub fn render_qr_svg(data: &str) -> Option<String> {
    let bytes = data.as_bytes();
    let spec = VERSIONS_M.iter().find(|v| {
        let count_bits = if v.version <= 9 { 8 } else { 16 };
        let header_bits = 4 + count_bits;
        let total_bits = header_bits + bytes.len() * 8;
        total_bits <= v.data_codewords * 8
    })?;

    let data_cw = encode_byte_mode(bytes, spec);
    let interleaved = build_interleaved_codewords(&data_cw, spec);
    let size = (spec.version as usize) * 4 + 17;

    let mut base_modules = vec![false; size * size];
    let mut is_function = vec![false; size * size];
    place_function_patterns(spec, size, &mut base_modules, &mut is_function);
    place_data_bits(&interleaved, size, &mut base_modules, &is_function);

    let mut best_mask = 0u8;
    let mut best_penalty = u32::MAX;
    let mut best_modules = Vec::new();

    for mask in 0..8u8 {
        let mut candidate = base_modules.clone();
        apply_mask(mask, size, &mut candidate, &is_function);
        place_format_info(mask, size, &mut candidate);
        let penalty = evaluate_penalty(size, &candidate);
        if penalty < best_penalty {
            best_penalty = penalty;
            best_mask = mask;
            best_modules = candidate;
        }
    }
    let _ = best_mask;

    let quiet = 4usize;
    let total_size = size + quiet * 2;
    let mut path = String::with_capacity(size * size * 4);
    for r in 0..size {
        for c in 0..size {
            if best_modules[r * size + c] {
                let _ = write!(path, "M{},{}h1v1h-1z", c + quiet, r + quiet);
            }
        }
    }

    Some(format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total_size} {total_size}" width="200" height="200" role="img" aria-label="TOTP QR Code" shape-rendering="crispEdges"><rect width="{total_size}" height="{total_size}" fill="#ffffff"/><path d="{path}" fill="#111827"/></svg>"##
    ))
}

fn encode_byte_mode(bytes: &[u8], spec: &VersionSpec) -> Vec<u8> {
    let mut bits: Vec<u8> = Vec::with_capacity(spec.data_codewords * 8);
    // Mode: Byte (0100)
    push_bits(&mut bits, 0b0100, 4);
    // Character count
    let count_bits = if spec.version <= 9 { 8 } else { 16 };
    push_bits(&mut bits, bytes.len() as u32, count_bits);
    for &b in bytes {
        push_bits(&mut bits, b as u32, 8);
    }
    // Terminator (up to 4 zero bits)
    let capacity_bits = spec.data_codewords * 8;
    let term_len = (capacity_bits - bits.len()).min(4);
    push_bits(&mut bits, 0, term_len);
    // Pad to byte boundary
    while !bits.len().is_multiple_of(8) {
        bits.push(0);
    }

    let mut out = Vec::with_capacity(spec.data_codewords);
    for chunk in bits.as_chunks::<8>().0 {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | bit;
        }
        out.push(byte);
    }
    let mut pad_idx = 0;
    while out.len() < spec.data_codewords {
        out.push(if pad_idx % 2 == 0 { 0xEC } else { 0x11 });
        pad_idx += 1;
    }
    out
}

fn push_bits(bits: &mut Vec<u8>, val: u32, len: usize) {
    for i in (0..len).rev() {
        bits.push(((val >> i) & 1) as u8);
    }
}

fn build_interleaved_codewords(data_cw: &[u8], spec: &VersionSpec) -> Vec<u8> {
    let generator = rs_generator(spec.ec_per_block);
    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(spec.g1_blocks + spec.g2_blocks);
    let mut ec_blocks: Vec<Vec<u8>> = Vec::with_capacity(spec.g1_blocks + spec.g2_blocks);

    let mut offset = 0;
    for _ in 0..spec.g1_blocks {
        let block = &data_cw[offset..offset + spec.g1_data_cw];
        ec_blocks.push(rs_remainder(block, &generator));
        data_blocks.push(block);
        offset += spec.g1_data_cw;
    }
    for _ in 0..spec.g2_blocks {
        let block = &data_cw[offset..offset + spec.g2_data_cw];
        ec_blocks.push(rs_remainder(block, &generator));
        data_blocks.push(block);
        offset += spec.g2_data_cw;
    }

    let max_data_len = spec.g1_data_cw.max(spec.g2_data_cw);
    let mut out = Vec::with_capacity(
        spec.data_codewords + (spec.g1_blocks + spec.g2_blocks) * spec.ec_per_block,
    );
    for i in 0..max_data_len {
        for block in &data_blocks {
            if let Some(&b) = block.get(i) {
                out.push(b);
            }
        }
    }
    for i in 0..spec.ec_per_block {
        for ec in &ec_blocks {
            out.push(ec[i]);
        }
    }
    out
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            res ^= a;
        }
        let carry = a & 0x80;
        a <<= 1;
        if carry != 0 {
            a ^= 0x1D; // 0x11D without x^8 term
        }
        b >>= 1;
    }
    res
}

fn rs_generator(degree: usize) -> Vec<u8> {
    let mut poly = vec![1u8];
    let mut root = 1u8;
    for _ in 0..degree {
        let mut next = vec![0u8; poly.len() + 1];
        for (i, &coeff) in poly.iter().enumerate() {
            next[i] ^= coeff;
            next[i + 1] ^= gf_mul(coeff, root);
        }
        poly = next;
        root = gf_mul(root, 2);
    }
    poly
}

fn rs_remainder(data: &[u8], generator: &[u8]) -> Vec<u8> {
    let ec_len = generator.len() - 1;
    let mut rem = vec![0u8; ec_len];
    for &b in data {
        let factor = b ^ rem[0];
        rem.rotate_left(1);
        rem[ec_len - 1] = 0;
        for i in 0..ec_len {
            rem[i] ^= gf_mul(generator[i + 1], factor);
        }
    }
    rem
}

fn place_function_patterns(
    spec: &VersionSpec,
    size: usize,
    modules: &mut [bool],
    is_function: &mut [bool],
) {
    // Three finder patterns + separators
    draw_finder(0, 0, size, modules, is_function);
    draw_finder(0, size - 7, size, modules, is_function);
    draw_finder(size - 7, 0, size, modules, is_function);

    // Alignment patterns
    let centers = spec.alignment_centers;
    for &r in centers {
        for &c in centers {
            let overlaps_finder =
                (r <= 8 && c <= 8) || (r <= 8 && c >= size - 9) || (r >= size - 9 && c <= 8);
            if !overlaps_finder {
                draw_alignment(r, c, size, modules, is_function);
            }
        }
    }

    // Timing patterns
    for i in 8..(size - 8) {
        let dark = i % 2 == 0;
        set_fn(6, i, dark, size, modules, is_function);
        set_fn(i, 6, dark, size, modules, is_function);
    }

    // Dark module
    set_fn(size - 8, 8, true, size, modules, is_function);

    // Reserve format info areas
    for i in 0..9 {
        if i != 6 {
            is_function[8 * size + i] = true;
            is_function[i * size + 8] = true;
        }
    }
    for i in 0..8 {
        is_function[8 * size + (size - 1 - i)] = true;
        if i < 7 {
            is_function[(size - 1 - i) * size + 8] = true;
        }
    }

    // Version info for V >= 7
    if spec.version >= 7 {
        let v_bits = encode_version_info(spec.version);
        for i in 0..18 {
            let bit = ((v_bits >> i) & 1) != 0;
            let a = size - 11 + (i % 3);
            let b = i / 3;
            set_fn(b, a, bit, size, modules, is_function);
            set_fn(a, b, bit, size, modules, is_function);
        }
    }
}

fn set_fn(
    r: usize,
    c: usize,
    dark: bool,
    size: usize,
    modules: &mut [bool],
    is_function: &mut [bool],
) {
    modules[r * size + c] = dark;
    is_function[r * size + c] = true;
}

fn draw_finder(
    top: usize,
    left: usize,
    size: usize,
    modules: &mut [bool],
    is_function: &mut [bool],
) {
    for dr in -1i32..=7 {
        for dc in -1i32..=7 {
            let r = top as i32 + dr;
            let c = left as i32 + dc;
            if r < 0 || c < 0 || r >= size as i32 || c >= size as i32 {
                continue;
            }
            let dark = (0..=6).contains(&dr)
                && (0..=6).contains(&dc)
                && (dr == 0
                    || dr == 6
                    || dc == 0
                    || dc == 6
                    || (2..=4).contains(&dr) && (2..=4).contains(&dc));
            set_fn(r as usize, c as usize, dark, size, modules, is_function);
        }
    }
}

fn draw_alignment(
    center_r: usize,
    center_c: usize,
    size: usize,
    modules: &mut [bool],
    is_function: &mut [bool],
) {
    for dr in -2i32..=2 {
        for dc in -2i32..=2 {
            let r = (center_r as i32 + dr) as usize;
            let c = (center_c as i32 + dc) as usize;
            let dist = dr.abs().max(dc.abs());
            let dark = dist == 0 || dist == 2;
            set_fn(r, c, dark, size, modules, is_function);
        }
    }
}

fn place_data_bits(codewords: &[u8], size: usize, modules: &mut [bool], is_function: &[bool]) {
    let mut bit_idx = 0usize;
    let total_bits = codewords.len() * 8;
    let mut right = (size as i32) - 1;
    let mut upward = true;

    while right >= 1 {
        if right == 6 {
            right -= 1;
        }
        for step in 0..size {
            let r = if upward { size - 1 - step } else { step };
            for dx in 0..2 {
                let c = (right - dx) as usize;
                let idx = r * size + c;
                if !is_function[idx] {
                    let bit = if bit_idx < total_bits {
                        let byte = codewords[bit_idx / 8];
                        ((byte >> (7 - (bit_idx % 8))) & 1) != 0
                    } else {
                        false
                    };
                    modules[idx] = bit;
                    bit_idx += 1;
                }
            }
        }
        right -= 2;
        upward = !upward;
    }
}

fn apply_mask(mask: u8, size: usize, modules: &mut [bool], is_function: &[bool]) {
    for r in 0..size {
        for c in 0..size {
            let idx = r * size + c;
            if is_function[idx] {
                continue;
            }
            let invert = match mask {
                0 => (r + c).is_multiple_of(2),
                1 => r.is_multiple_of(2),
                2 => c.is_multiple_of(3),
                3 => (r + c).is_multiple_of(3),
                4 => (r / 2 + c / 3).is_multiple_of(2),
                5 => ((r * c) % 2) + ((r * c) % 3) == 0,
                6 => (((r * c) % 2) + ((r * c) % 3)).is_multiple_of(2),
                7 => (((r + c) % 2) + ((r * c) % 3)).is_multiple_of(2),
                _ => false,
            };
            if invert {
                modules[idx] = !modules[idx];
            }
        }
    }
}

fn place_format_info(mask: u8, size: usize, modules: &mut [bool]) {
    // EC Level M = 0b00, so 5-bit data is simply the 3-bit mask.
    let data = mask as u32;
    let mut rem = data << 10;
    for i in (10..=14).rev() {
        if (rem >> i) & 1 != 0 {
            rem ^= 0x537 << (i - 10);
        }
    }
    let bits = ((data << 10) | rem) ^ 0x5412;

    for i in 0..15 {
        let dark = ((bits >> i) & 1) != 0;
        // First copy (around top-left finder)
        if i < 6 {
            modules[8 * size + i] = dark;
        } else if i < 8 {
            modules[8 * size + (i + 1)] = dark;
        } else {
            modules[(14 - i) * size + 8] = dark;
        }

        // Second copy (top-right and bottom-left)
        if i < 8 {
            modules[8 * size + (size - 1 - i)] = dark;
        } else {
            modules[(size - 15 + i) * size + 8] = dark;
        }
    }
}

fn encode_version_info(version: u8) -> u32 {
    let data = version as u32;
    let mut rem = data << 12;
    for i in (12..=17).rev() {
        if (rem >> i) & 1 != 0 {
            rem ^= 0x1F25 << (i - 12);
        }
    }
    (data << 12) | rem
}

fn evaluate_penalty(size: usize, modules: &[bool]) -> u32 {
    let mut penalty = 0u32;

    // Rule 1: 5+ consecutive same-color modules in rows and columns
    for r in 0..size {
        let mut run = 1u32;
        for c in 1..size {
            if modules[r * size + c] == modules[r * size + c - 1] {
                run += 1;
            } else {
                if run >= 5 {
                    penalty += 3 + (run - 5);
                }
                run = 1;
            }
        }
        if run >= 5 {
            penalty += 3 + (run - 5);
        }
    }
    for c in 0..size {
        let mut run = 1u32;
        for r in 1..size {
            if modules[r * size + c] == modules[(r - 1) * size + c] {
                run += 1;
            } else {
                if run >= 5 {
                    penalty += 3 + (run - 5);
                }
                run = 1;
            }
        }
        if run >= 5 {
            penalty += 3 + (run - 5);
        }
    }

    // Rule 2: 2x2 same-color blocks
    for r in 0..(size - 1) {
        for c in 0..(size - 1) {
            let v = modules[r * size + c];
            if modules[r * size + c + 1] == v
                && modules[(r + 1) * size + c] == v
                && modules[(r + 1) * size + c + 1] == v
            {
                penalty += 3;
            }
        }
    }

    // Rule 4: Proportion of dark modules
    let dark_count = modules.iter().filter(|&&b| b).count();
    let total = size * size;
    let pct = (dark_count * 100) / total;
    let diff = pct.abs_diff(50);
    penalty += ((diff / 5) * 10) as u32;

    penalty
}

#[cfg(test)]
mod tests {
    use super::render_qr_svg;

    #[test]
    fn renders_valid_svg_for_otpauth_uri() {
        let uri = "otpauth://totp/rCIAM%20Admin%20Tenant:admin@example.com?secret=JBSWY3DPEHPK3PXP&issuer=rCIAM%20Admin%20Tenant&digits=6&period=30";
        let svg = render_qr_svg(uri);
        assert!(svg.is_some());
        if let Some(svg) = svg {
            assert!(svg.starts_with("<svg "));
            assert!(svg.ends_with("</svg>"));
            assert!(svg.contains("viewBox=\"0 0 "));
            assert!(svg.contains("<path d=\"M"));
        }
    }

    #[test]
    fn returns_none_when_data_exceeds_capacity() {
        let huge = "a".repeat(500);
        assert!(render_qr_svg(&huge).is_none());
    }
}
