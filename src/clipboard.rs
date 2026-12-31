//! Копирование в буфер обмена с автоочисткой через 30 секунд. Секреты не попадают в журнал
//! буфера Windows (Win+V) и в облако.

use std::path::PathBuf;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use anyhow::{anyhow, Result};
use arboard::{ImageData, SetExtWindows};
use image::RgbaImage;

pub const CLEAR_AFTER: Duration = Duration::from_secs(30);

enum Secret {
    Text(String),
    Picture(RgbaImage),
}

/// Последний скопированный секрет и его номер: таймеры прежних копирований буфер уже не трогают.
static LAST: Mutex<(u64, Option<Secret>)> = Mutex::new((0, None));

/// Текст из буфера, если он там есть.
pub fn text() -> Option<String> {
    arboard::Clipboard::new().ok()?.get_text().ok()
}

/// Снимок экрана или скопированная картинка.
pub fn picture() -> Option<RgbaImage> {
    let picture = arboard::Clipboard::new().ok()?.get_image().ok()?;
    RgbaImage::from_raw(picture.width as u32, picture.height as u32, picture.bytes.into_owned())
}

/// Файлы, скопированные в Проводнике.
pub fn files() -> Vec<PathBuf> {
    arboard::Clipboard::new().and_then(|mut cb| cb.get().file_list()).unwrap_or_default()
}

fn open() -> Result<arboard::Clipboard> {
    arboard::Clipboard::new().map_err(|e| anyhow!("буфер обмена недоступен: {e}"))
}

pub fn copy(text: &str) -> Result<()> {
    open()?.set_text(text.to_string()).map_err(|e| anyhow!("не удалось скопировать: {e}"))
}

/// Копирует секрет и очищает буфер через 30 секунд, если там всё ещё он. Повторное копирование
/// начинает отсчёт заново.
pub fn copy_secret(text: &str) -> Result<()> {
    copy_and_clear(Secret::Text(text.to_string()))
}

/// То же для картинки.
pub fn copy_secret_picture(picture: &RgbaImage) -> Result<()> {
    copy_and_clear(Secret::Picture(picture.clone()))
}

fn copy_and_clear(secret: Secret) -> Result<()> {
    let mut cb = open()?;
    let set = cb.set().exclude_from_history().exclude_from_cloud();
    match &secret {
        Secret::Text(text) => set.text(text.as_str()),
        Secret::Picture(p) => set.image(ImageData { width: p.width() as usize, height: p.height() as usize, bytes: p.as_raw().into() }),
    }
    .map_err(|e| anyhow!("не удалось скопировать: {e}"))?;
    let number = {
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        *last = (last.0 + 1, Some(secret));
        last.0
    };
    thread::spawn(move || {
        thread::sleep(CLEAR_AFTER);
        clear(Some(number));
    });
    Ok(())
}

/// Очищает буфер, если в нём всё ещё наш секрет. Вызывается и при выходе: таймер до конца не доживёт.
pub fn clear_secret() {
    clear(None);
}

fn clear(number: Option<u64>) {
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if number.is_some_and(|n| n != last.0) {
        return;
    }
    let Some(secret) = last.1.take() else { return };
    let Ok(mut cb) = arboard::Clipboard::new() else { return };
    let still_there = match &secret {
        Secret::Text(text) => cb.get_text().is_ok_and(|t| t == *text),
        Secret::Picture(p) => cb.get_image().is_ok_and(|i| (i.width, i.height) == (p.width() as usize, p.height() as usize) && *i.bytes == **p.as_raw()),
    };
    if still_there {
        let _ = cb.clear();
    }
}