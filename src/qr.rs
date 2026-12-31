//! QR-коды: чтение с картинки (файл, снимок экрана, фото) и рисование.

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use image::imageops::{self, FilterType};
use image::{GrayImage, ImageFormat, ImageReader, Limits, Luma, Rgba, RgbaImage};
use qrcodegen::{QrCode, QrCodeEcc};
use rqrr::BitGrid;

/// Сторона, до которой уменьшается фото с телефона: целиком оно читалось бы слишком долго.
const MAX_SIDE: u32 = 1800;
/// Вторая попытка для большого фото, где код занимает малую часть.
const LARGE_SIDE: u32 = 2800;
/// Третья, в исходном размере: мелкий код на снимке большого экрана.
const FULL_SIDE: u32 = 8000;
/// Сколько ещё искать другие коды на картинке, когда один уже прочитан.
const MORE: Duration = Duration::from_millis(1500);
/// Сколько мест с непрочитанным кодом выпрямлять: в пёстрой картинке их бывают сотни.
const MAX_PLACES: usize = 24;
/// Белое поле вокруг кода в модулях: без него камера телефона код не находит.
const FRAME: i32 = 4;
/// Примерная сторона нарисованного кода в точках.
const DRAWN_SIDE: i32 = 640;

/// Тексты всех QR-кодов на картинке из файла.
pub fn read_file(path: &Path) -> Result<Vec<String>> {
    let mut reader = ImageReader::open(path).and_then(|r| r.with_guessed_format()).context("файл не открывается")?;
    let mut limits = Limits::default();
    limits.max_image_width = Some(20_000);
    limits.max_image_height = Some(20_000);
    limits.max_alloc = Some(512 * 1024 * 1024);
    reader.limits(limits);
    let picture = reader.decode().map_err(|_| anyhow!("картинка не читается, нужен файл PNG, JPG, WEBP, BMP или GIF"))?;
    Ok(read(&picture.into_rgba8()))
}

/// Тексты всех QR-кодов на картинке; пусто, если их не видно.
pub fn read(picture: &RgbaImage) -> Vec<String> {
    let (w, h) = picture.dimensions();
    let long = w.max(h);
    if w.min(h) == 0 {
        return Vec::new();
    }
    let started = Instant::now();
    let gray = on_white(picture);
    // крупное фото читается уменьшенным, мелкий снимок — увеличенным
    let mut sides = vec![long.min(MAX_SIDE)];
    if long > MAX_SIDE {
        sides.push(long.min(LARGE_SIDE));
    }
    if long > LARGE_SIDE {
        sides.push(long.min(FULL_SIDE));
    }
    for side in [1200, 800, 500, long * 2, long * 3] {
        if side <= MAX_SIDE && !sides.contains(&side) && (side < long || long < MAX_SIDE / 2) {
            sides.push(side);
        }
    }
    let mut all: Vec<String> = Vec::new();
    let mut places: Vec<Place> = Vec::new();
    let late = |all: &[String]| !all.is_empty() && started.elapsed() > MORE;
    for side in sides {
        let scaled = |x: u32| ((x as u64 * side as u64 / long as u64) as u32).max(1);
        let sized = if side == long { gray.clone() } else { imageops::resize(&gray, scaled(w), scaled(h), FilterType::Triangle) };
        // на тёмном фоне сайты рисуют код белым по чёрному
        for inverted in [false, true] {
            let (found, unread) = grids(&sized, inverted);
            add_new(&mut all, found);
            if late(&all) {
                return all;
            }
            places.extend(unread.into_iter().map(|p| p.scaled(long as f32 / side as f32)));
        }
    }
    // код виден, но не прочитался: вырезаем его из исходной картинки и выпрямляем
    places.sort_by_key(|p| std::cmp::Reverse(p.modules));
    places.truncate(MAX_PLACES);
    for place in places {
        for dot in [8, 6, 5] {
            let found = grids(&place.straight(&gray, dot), place.inverted).0;
            let done = !found.is_empty();
            add_new(&mut all, found);
            if late(&all) {
                return all;
            }
            if done {
                break;
            }
        }
    }
    all
}

fn add_new(all: &mut Vec<String>, found: Vec<String>) {
    for text in found {
        if !all.contains(&text) {
            all.push(text);
        }
    }
}

/// Где на картинке лежит код, который нашёлся, но не прочитался.
#[derive(Debug, Clone)]
struct Place {
    corners: [(f32, f32); 4],
    modules: usize,
    inverted: bool,
}

impl Place {
    fn scaled(mut self, k: f32) -> Place {
        self.corners.iter_mut().for_each(|c| *c = (c.0 * k, c.1 * k));
        self
    }

    /// Вырезает код так, будто его сняли ровно спереди; `dot` — сторона модуля в точках.
    fn straight(&self, gray: &GrayImage, dot: u32) -> GrayImage {
        let [a, b, c, d] = self.corners;
        // перевод единичного квадрата в четырёхугольник a, b, c, d
        let (dx1, dy1, dx2, dy2) = (b.0 - c.0, b.1 - c.1, d.0 - c.0, d.1 - c.1);
        let (sx, sy) = (a.0 - b.0 + c.0 - d.0, a.1 - b.1 + c.1 - d.1);
        let det = dx1 * dy2 - dx2 * dy1;
        let (g, h) = if det == 0.0 { (0.0, 0.0) } else { ((sx * dy2 - dx2 * sy) / det, (dx1 * sy - sx * dy1) / det) };
        let at = |u: f32, v: f32| {
            let w = g * u + h * v + 1.0;
            let x = (b.0 - a.0 + g * b.0) * u + (d.0 - a.0 + h * d.0) * v + a.0;
            let y = (b.1 - a.1 + g * b.1) * u + (d.1 - a.1 + h * d.1) * v + a.1;
            (x / w, y / w)
        };
        let side = (self.modules as u32 + 2 * FRAME as u32) * dot;
        let unit = |i: f32| (i / dot as f32 - FRAME as f32) / self.modules as f32;
        // сколько точек исходной картинки приходится на одну новую: столько и усредняем
        let step = ((b.0 - a.0).hypot(b.1 - a.1) / (self.modules as f32 * dot as f32)).max(1.0);
        let taps = (step.ceil() as i32 + 1).min(4);
        GrayImage::from_fn(side, side, |x, y| {
            let mut sum = 0.0;
            for i in 0..taps {
                for j in 0..taps {
                    let (px, py) = at(unit(x as f32 + (i as f32 + 0.5) / taps as f32), unit(y as f32 + (j as f32 + 0.5) / taps as f32));
                    sum += sample(gray, px, py).unwrap_or(255.0);
                }
            }
            Luma([(sum / (taps * taps) as f32) as u8])
        })
    }
}

/// Яркость между точками; `None` за краем картинки.
fn sample(gray: &GrayImage, x: f32, y: f32) -> Option<f32> {
    let (x, y) = (x - 0.5, y - 0.5);
    if x < 0.0 || y < 0.0 {
        return None;
    }
    let (x0, y0) = (x as u32, y as u32);
    let (fx, fy) = (x - x0 as f32, y - y0 as f32);
    let at = |x, y| gray.get_pixel_checked(x, y).map(|p| p[0] as f32);
    let (a, b, c, d) = (at(x0, y0)?, at(x0 + 1, y0)?, at(x0, y0 + 1)?, at(x0 + 1, y0 + 1)?);
    Some((a * (1.0 - fx) + b * fx) * (1.0 - fy) + (c * (1.0 - fx) + d * fx) * fy)
}

/// Прозрачные места становятся белыми.
fn on_white(picture: &RgbaImage) -> GrayImage {
    // некоторые программы кладут в буфер снимок с нулевой прозрачностью у всех точек: она не заполнена
    let unset = picture.pixels().all(|p| p[3] == 0);
    GrayImage::from_fn(picture.width(), picture.height(), |x, y| {
        let Rgba([r, g, b, a]) = *picture.get_pixel(x, y);
        let a = if unset { 255 } else { a };
        let light = (r as u32 * 299 + g as u32 * 587 + b as u32 * 114) / 1000;
        Luma([((light * a as u32 + 255 * (255 - a as u32)) / 255) as u8])
    })
}

/// Прочитанные тексты и места кодов, которые нашлись, но не прочитались.
fn grids(gray: &GrayImage, inverted: bool) -> (Vec<String>, Vec<Place>) {
    // снимок часто обрезан впритык к коду, поэтому поле вокруг добавляется
    let frame = (gray.width().max(gray.height()) / 12).max(16);
    let mut framed = GrayImage::from_pixel(gray.width() + 2 * frame, gray.height() + 2 * frame, Luma([255]));
    for (x, y, Luma([v])) in gray.enumerate_pixels() {
        framed.put_pixel(x + frame, y + frame, Luma([if inverted { 255 - v } else { *v }]));
    }
    let (w, h) = (framed.width() as usize, framed.height() as usize);
    let dark = dark_points(&framed);
    let (mut found, mut places) = (Vec::new(), Vec::new());
    // порог по мелким блокам видит код на тёмном экране телефона, порог библиотеки — ровный код с шумом
    for own in [true, false] {
        let mut picture = if own {
            rqrr::PreparedImage::prepare_from_bitmap(w, h, |x, y| dark[y * w + x])
        } else {
            rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| framed.as_raw()[y * w + x])
        };
        for grid in picture.detect_grids() {
            match grid.decode() {
                Ok((_, text)) => add_new(&mut found, vec![text]),
                Err(_) => {
                    let corners = grid.bounds.map(|p| (p.x as f32 - frame as f32, p.y as f32 - frame as f32));
                    places.push(Place { corners, modules: grid.grid.size(), inverted });
                }
            }
        }
    }
    (found, places)
}

/// Тёмные точки: порог для каждого блока 8×8 считается по нему и соседям, поэтому тень
/// и тёмный фон вокруг кода не мешают. Ровный блок сам порога не даёт и берёт его у соседей.
fn dark_points(gray: &GrayImage) -> Vec<bool> {
    const BLOCK: usize = 8;
    const CONTRAST: usize = 24;
    let (w, h) = (gray.width() as usize, gray.height() as usize);
    let raw = gray.as_raw();
    let (cols, rows) = (w.div_ceil(BLOCK), h.div_ceil(BLOCK));
    let mut levels = vec![0usize; cols * rows];
    for row in 0..rows {
        for col in 0..cols {
            let (mut sum, mut count, mut low, mut high) = (0usize, 0usize, 255usize, 0usize);
            for y in row * BLOCK..((row + 1) * BLOCK).min(h) {
                for v in &raw[y * w + col * BLOCK..y * w + ((col + 1) * BLOCK).min(w)] {
                    let v = *v as usize;
                    (sum, count, low, high) = (sum + v, count + 1, low.min(v), high.max(v));
                }
            }
            levels[row * cols + col] = if high - low > CONTRAST {
                sum / count
            } else if row > 0 && col > 0 {
                let near = (levels[(row - 1) * cols + col] + 2 * levels[row * cols + col - 1] + levels[(row - 1) * cols + col - 1]) / 4;
                if low < near { near } else { low / 2 }
            } else {
                low / 2
            };
        }
    }
    let mut dark = vec![false; w * h];
    for row in 0..rows {
        for col in 0..cols {
            let (r0, r1) = (row.saturating_sub(2), (row + 2).min(rows - 1));
            let (c0, c1) = (col.saturating_sub(2), (col + 2).min(cols - 1));
            let sum: usize = (r0..=r1).map(|r| levels[r * cols + c0..=r * cols + c1].iter().sum::<usize>()).sum();
            let level = sum / ((r1 - r0 + 1) * (c1 - c0 + 1));
            for y in row * BLOCK..((row + 1) * BLOCK).min(h) {
                for x in col * BLOCK..((col + 1) * BLOCK).min(w) {
                    dark[y * w + x] = raw[y * w + x] as usize <= level;
                }
            }
        }
    }
    dark
}
/// Рисует QR-код с белым полем вокруг.
pub fn draw(text: &str) -> Result<RgbaImage> {
    let code = QrCode::encode_text(text, QrCodeEcc::Medium).map_err(|_| anyhow!("для QR-кода получилось слишком много данных"))?;
    let modules = code.size() + 2 * FRAME;
    let dot = (DRAWN_SIDE / modules).max(3);
    let side = (modules * dot) as u32;
    Ok(RgbaImage::from_fn(side, side, |x, y| {
        let dark = code.get_module(x as i32 / dot - FRAME, y as i32 / dot - FRAME);
        if dark { Rgba([0, 0, 0, 255]) } else { Rgba([255, 255, 255, 255]) }
    }))
}

pub fn save(picture: &RgbaImage, path: &Path) -> Result<()> {
    picture.save_with_format(path, ImageFormat::Png).context("картинка не записалась")
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINK: &str = "otpauth://totp/VK:ivan%40example.ru?secret=JBSWY3DPEHPK3PXP&issuer=VK";

    #[test]
    fn reads_what_it_draws() {
        for text in [LINK.to_string(), format!("otpauth-migration://offline?data={}", "CiQKFEhlbGxvId6tvu8".repeat(30))] {
            assert_eq!(read(&draw(&text).unwrap()), [text]);
        }
    }

    #[test]
    fn reads_screenshots_and_photos() {
        let code = draw(LINK).unwrap();
        // обрезан впритык
        let modules = QrCode::encode_text(LINK, QrCodeEcc::Medium).unwrap().size() as u32;
        let dot = code.width() / (modules + 2 * FRAME as u32);
        let frame = FRAME as u32 * dot;
        let tight = imageops::crop_imm(&code, frame, frame, modules * dot, modules * dot).to_image();
        assert_eq!(read(&tight), [LINK], "без поля вокруг");
        // мелкий, как в углу страницы
        let small = imageops::resize(&code, 130, 130, FilterType::Triangle);
        assert_eq!(read(&small), [LINK], "мелкий");
        // белым по чёрному
        let mut dark = code.clone();
        imageops::invert(&mut dark);
        assert_eq!(read(&dark), [LINK], "на тёмном фоне");
        // чёрный код на прозрачном фоне
        let clear = RgbaImage::from_fn(code.width(), code.height(), |x, y| if code.get_pixel(x, y)[0] == 0 { Rgba([0, 0, 0, 255]) } else { Rgba([0, 0, 0, 0]) });
        assert_eq!(read(&clear), [LINK], "прозрачный фон");
        let mut unset = code.clone();
        unset.pixels_mut().for_each(|p| p[3] = 0);
        assert_eq!(read(&unset), [LINK], "прозрачность не заполнена");
        // большое серое фото, код в стороне и на боку
        let mut photo = RgbaImage::from_fn(3200, 2400, |x, y| {
            let v = 150 + ((x / 40 + y / 30) % 40) as u8;
            Rgba([v, v, v.saturating_sub(12), 255])
        });
        imageops::overlay(&mut photo, &imageops::rotate90(&code), 1900, 900);
        assert_eq!(read(&imageops::blur(&photo, 1.2)), [LINK], "фото");
    }

    /// Набор из десятка записей: код плотный, модули мелкие.
    fn dense() -> (String, RgbaImage) {
        let mut n = 5u32;
        let mut letter = || {
            n = n.wrapping_mul(1664525).wrapping_add(1013904223);
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[(n >> 20) as usize % 62] as char
        };
        let text = format!("otpauth-migration://offline?data={}", (0..1000).map(|_| letter()).collect::<String>());
        let code = draw(&text).unwrap();
        (text, code)
    }

    #[test]
    fn reads_dense_code_from_screenshots() {
        let (text, code) = dense();
        for side in [300, 640, 1000] {
            let shot = imageops::resize(&code, side, side, FilterType::Triangle);
            assert_eq!(read(&shot), [text.clone()], "{side} точек");
        }
    }

    #[test]
    fn reads_dense_code_from_dark_phone() {
        // экран телефона в тёмной теме, снятый с рук: наклон, поворот, тень и размытие
        let (text, code) = dense();
        let (sin, cos) = 0.12f32.sin_cos();
        let size = 1050.0;
        let photo = RgbaImage::from_fn(2000, 1500, |x, y| {
            let (dx, dy) = (x as f32 - 1050.0, y as f32 - 740.0);
            let (rx, ry) = (dx * cos + dy * sin, dy * cos - dx * sin);
            let k = size * (1.0 + 0.12 * rx / size);
            let at = |v: f32| ((v / k + 0.5) * code.width() as f32) as i32;
            let inside = |v: i32| (0..code.width() as i32).contains(&v);
            let (u, v) = (at(rx), at(ry));
            let light = if inside(u) && inside(v) { 45 + code.get_pixel(u as u32, v as u32)[0] as u32 * 2 / 3 } else { 35 };
            let v = (light * (80 + y / 75) / 100) as u8;
            Rgba([v, v, v, 255])
        });
        assert_eq!(read(&imageops::blur(&photo, 1.0)), [text]);
    }

    #[test]
    fn reads_several_codes_and_nothing() {
        let (one, two) = (draw("первый").unwrap(), draw("второй").unwrap());
        let mut both = RgbaImage::from_pixel(1500, 800, Rgba([255, 255, 255, 255]));
        imageops::overlay(&mut both, &one, 40, 60);
        imageops::overlay(&mut both, &two, 780, 60);
        let mut found = read(&both);
        found.sort();
        assert_eq!(found, ["второй", "первый"]);
        // крупный и мелкий на снимке большого экрана
        let mut screen = RgbaImage::from_pixel(3840, 2160, Rgba([245, 245, 245, 255]));
        imageops::overlay(&mut screen, &one, 300, 300);
        imageops::overlay(&mut screen, &imageops::resize(&two, 150, 150, FilterType::Triangle), 3000, 1700);
        let mut found = read(&screen);
        found.sort();
        assert_eq!(found, ["второй", "первый"]);
        assert!(read(&RgbaImage::from_pixel(300, 200, Rgba([240, 240, 240, 255]))).is_empty());
        assert!(read(&RgbaImage::new(0, 0)).is_empty());
    }

    #[test]
    fn files() {
        let dir = std::env::temp_dir().join(format!("kl-qr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("код.png");
        save(&draw(LINK).unwrap(), &path).unwrap();
        assert_eq!(read_file(&path).unwrap(), [LINK]);
        std::fs::write(&path, "не картинка").unwrap();
        assert!(read_file(&path).unwrap_err().to_string().contains("не читается"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
