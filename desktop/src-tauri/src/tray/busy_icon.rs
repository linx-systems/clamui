//! Busy frames for the tray: the app icon with a spinner badge.
//!
//! StatusNotifierItem has no native animation, so the tray swaps these
//! pixmaps on a timer while a scan or database update runs.

/// Edge length of the generated frames. Hosts scale pixmaps themselves; a
/// smaller frame keeps the D-Bus traffic per animation step low.
pub(super) const FRAME_SIZE: u32 = 64;
pub(super) const FRAME_COUNT: usize = 8;

const BADGE_CENTER: f32 = 0.72;
const BADGE_RADIUS: f32 = 0.27;
const BADGE_BORDER: f32 = 0.045;
const ARC_RADIUS: f32 = 0.15;
const ARC_WIDTH: f32 = 0.055;
/// Fraction of the full circle the spinner arc covers.
const ARC_SWEEP: f32 = 0.7;
const BADGE_FILL: [f32; 3] = [
    0x34 as f32 / 255.0,
    0x98 as f32 / 255.0,
    0xdb as f32 / 255.0,
];
const WHITE: [f32; 3] = [1.0, 1.0, 1.0];

/// Renders `FRAME_COUNT` RGBA frames of `FRAME_SIZE` square pixels.
pub(super) fn frames(rgba: &[u8], width: u32, height: u32) -> Vec<Vec<u8>> {
    let base = resample(rgba, width, height, FRAME_SIZE);
    (0..FRAME_COUNT)
        .map(|frame| {
            let mut pixels = base.clone();
            draw_badge(&mut pixels, FRAME_SIZE, frame);
            pixels
        })
        .collect()
}

/// Area-average resampling with premultiplied alpha, so transparent pixels
/// do not darken the edges of the icon.
fn resample(rgba: &[u8], width: u32, height: u32, size: u32) -> Vec<u8> {
    let mut out = vec![0; (size * size * 4) as usize];
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|pixels| pixels.checked_mul(4));
    if width == 0 || height == 0 || expected.is_none_or(|expected| rgba.len() < expected) {
        return out;
    }
    for y in 0..size {
        let y0 = (y * height) / size;
        let y1 = (((y + 1) * height) / size).max(y0 + 1).min(height);
        for x in 0..size {
            let x0 = (x * width) / size;
            let x1 = (((x + 1) * width) / size).max(x0 + 1).min(width);
            let mut sum = [0u64; 4];
            for sy in y0..y1 {
                for sx in x0..x1 {
                    let index = ((sy * width + sx) * 4) as usize;
                    let alpha = u64::from(rgba[index + 3]);
                    for channel in 0..3 {
                        sum[channel] += u64::from(rgba[index + channel]) * alpha;
                    }
                    sum[3] += alpha;
                }
            }
            let count = u64::from((y1 - y0) * (x1 - x0));
            let target = ((y * size + x) * 4) as usize;
            for channel in 0..3 {
                // Fully transparent areas keep black; their color is invisible.
                out[target + channel] = sum[channel].checked_div(sum[3]).unwrap_or(0) as u8;
            }
            out[target + 3] = (sum[3] / count) as u8;
        }
    }
    out
}

fn draw_badge(pixels: &mut [u8], size: u32, frame: usize) {
    let scale = size as f32;
    let center = BADGE_CENTER * scale;
    let radius = BADGE_RADIUS * scale;
    let border = BADGE_BORDER * scale;
    let arc_radius = ARC_RADIUS * scale;
    let arc_half_width = ARC_WIDTH * scale / 2.0;
    let rotation = frame as f32 / FRAME_COUNT as f32;
    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 + 0.5 - center;
            let dy = y as f32 + 0.5 - center;
            let distance = (dx * dx + dy * dy).sqrt();
            let disc = coverage(radius - distance);
            if disc <= 0.0 {
                continue;
            }
            let index = ((y * size + x) * 4) as usize;
            // White rim, so the badge separates from dark and light panels.
            blend(&mut pixels[index..index + 4], WHITE, disc);
            let fill = coverage(radius - border - distance);
            blend(&mut pixels[index..index + 4], BADGE_FILL, fill);
            // Clockwise angle from 12 o'clock, in turns.
            let angle = (dx.atan2(-dy) / std::f32::consts::TAU).rem_euclid(1.0);
            let offset = (angle - rotation).rem_euclid(1.0);
            if offset <= ARC_SWEEP {
                let ring = coverage(arc_half_width - (distance - arc_radius).abs());
                // Fade the tail so the direction of rotation is visible.
                let tail = 0.35 + 0.65 * (offset / ARC_SWEEP);
                blend(&mut pixels[index..index + 4], WHITE, ring * tail);
            }
        }
    }
}

/// Approximate anti-aliased coverage for a signed distance in pixels.
fn coverage(signed_distance: f32) -> f32 {
    (signed_distance + 0.5).clamp(0.0, 1.0)
}

fn blend(pixel: &mut [u8], color: [f32; 3], amount: f32) {
    if amount <= 0.0 {
        return;
    }
    let dst_alpha = f32::from(pixel[3]) / 255.0;
    let out_alpha = amount + dst_alpha * (1.0 - amount);
    for channel in 0..3 {
        let dst = f32::from(pixel[channel]) / 255.0;
        let value = (color[channel] * amount + dst * dst_alpha * (1.0 - amount)) / out_alpha;
        pixel[channel] = (value * 255.0).round().clamp(0.0, 255.0) as u8;
    }
    pixel[3] = (out_alpha * 255.0).round().clamp(0.0, 255.0) as u8;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixel(frame: &[u8], x: u32, y: u32) -> [u8; 4] {
        let index = ((y * FRAME_SIZE + x) * 4) as usize;
        frame[index..index + 4].try_into().unwrap()
    }

    #[test]
    fn frames_have_the_expected_count_and_size() {
        let source = vec![0x20; 128 * 128 * 4];
        let frames = frames(&source, 128, 128);
        assert_eq!(frames.len(), FRAME_COUNT);
        assert!(frames
            .iter()
            .all(|frame| frame.len() == (FRAME_SIZE * FRAME_SIZE * 4) as usize));
    }

    #[test]
    fn badge_leaves_the_icon_outside_it_untouched() {
        let source: Vec<u8> = [0x2c, 0x3e, 0x50, 0xff].repeat(128 * 128);
        let frames = frames(&source, 128, 128);
        for frame in &frames {
            assert_eq!(pixel(frame, 4, 4), [0x2c, 0x3e, 0x50, 0xff]);
        }
    }

    #[test]
    fn consecutive_frames_rotate_the_spinner() {
        let source = vec![0; 128 * 128 * 4];
        let frames = frames(&source, 128, 128);
        for pair in frames.windows(2) {
            assert_ne!(pair[0], pair[1]);
        }
        // The badge is opaque on a transparent icon.
        let center = (BADGE_CENTER * FRAME_SIZE as f32) as u32;
        assert_eq!(pixel(&frames[0], center, center)[3], 0xff);
    }

    #[test]
    fn resample_averages_with_premultiplied_alpha() {
        // One opaque red pixel next to three transparent black ones.
        let source = [
            0xff, 0, 0, 0xff, 0, 0, 0, 0, //
            0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(resample(&source, 2, 2, 1), vec![0xff, 0, 0, 0x3f]);
    }

    #[test]
    fn resample_tolerates_short_input() {
        assert_eq!(resample(&[1, 2, 3], 2, 2, 1), vec![0, 0, 0, 0]);
    }
}
