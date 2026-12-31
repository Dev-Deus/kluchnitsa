//! Коды из приложения-аутентификатора (TOTP, RFC 6238): 6 цифр, шаг 30 секунд, SHA-1.
//! Ключ принимается текстом (base32, как его показывает сайт), ссылкой otpauth:// или набором
//! otpauth-migration://, которым Google Authenticator переносит много кодов сразу.

use base64::engine::{general_purpose::GeneralPurposeConfig, DecodePaddingMode, GeneralPurpose};
use base64::Engine;
use hmac::{Hmac, Mac};
use sha1::Sha1;

pub const STEP: u64 = 30;

const LINK: &str = "otpauth://";
const SET: &str = "otpauth-migration://";

const BY_COUNTER: &str = "код по счётчику";
/// Больше QR в одном наборе Google не бывает: число из испорченного QR не принимаем.
const MAX_PARTS: u64 = 100;

/// Код из ссылки или QR.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Found {
    pub service: String,
    pub login: String,
    /// Ключ в base32, как он хранится в базе.
    pub secret: String,
    /// Почему Ключница не сможет считать такие коды.
    pub problem: Option<String>,
}

/// Google делит большой набор на несколько QR: какой это по счёту, сколько их и номер самого набора.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Part {
    pub index: u64,
    pub total: u64,
    pub set: u64,
}

/// Что было в одном QR.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Scan {
    pub codes: Vec<Found>,
    pub part: Option<Part>,
    /// Сколько кодов в наборе испорчено.
    pub broken: usize,
}

fn starts_with(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len()).is_some_and(|x| x.eq_ignore_ascii_case(prefix))
}

/// Набор кодов из Google Authenticator, а не один ключ.
pub fn is_set(input: &str) -> bool {
    starts_with(input.trim(), SET)
}

/// Настройки из ссылки otpauth://, с которыми коды выходили бы неверными: не шесть цифр,
/// другой шаг, не SHA-1, счётчик вместо времени или свой вид кодов. `None` — обычный ключ.
pub fn unusual(input: &str) -> Option<String> {
    let raw = input.trim();
    let mut parts = Vec::new();
    if starts_with(raw, LINK) {
        match raw[LINK.len()..].split(['/', '?']).next().unwrap_or_default().to_lowercase().as_str() {
            "totp" => {}
            "hotp" => parts.push(BY_COUNTER.to_string()),
            "steam" => parts.push("код Steam Guard".to_string()),
            "yaotp" => parts.push("код Яндекс Ключа".to_string()),
            other => parts.push(format!("код вида {other}")),
        }
    }
    for (key, value) in query(raw).split('&').filter_map(|kv| kv.split_once('=')) {
        let value = percent_decode(value).trim().to_lowercase();
        if value.is_empty() {
            continue;
        }
        let plain: String = value.chars().filter(char::is_ascii_alphanumeric).collect();
        match key.to_lowercase().as_str() {
            "digits" if value.parse() != Ok(6u32) => parts.push(format!("цифр {value}")),
            "period" if value.parse() != Ok(30u32) => parts.push(format!("шаг {value} с")),
            "algorithm" if plain.trim_start_matches("hmac") != "sha1" => parts.push(value.to_uppercase()),
            "encoder" if plain == "steam" => parts.push("код Steam Guard".to_string()),
            _ => {}
        }
    }
    (!parts.is_empty()).then(|| parts.join(", "))
}

/// Параметры ссылки без хвоста после «#».
fn query(link: &str) -> &str {
    link.split_once('?').map(|(_, q)| q.split('#').next().unwrap_or(q)).unwrap_or_default()
}

fn param<'a>(link: &'a str, name: &str) -> Option<&'a str> {
    query(link).split('&').find_map(|kv| kv.split_once('=').filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v))
}

/// Достаёт ключ из ввода пользователя и проверяет, что он читается.
/// Возвращает ключ в виде base32 без пробелов, заглавными буквами.
pub fn normalize_secret(input: &str) -> Option<String> {
    let raw = input.trim();
    if starts_with(raw, LINK) {
        if unusual(raw).is_some() {
            return None;
        }
        return clean_secret(&percent_decode(&param(raw, "secret")?.replace('+', " ")), 1);
    }
    // набранный вручную ключ короче десяти байт — почти наверняка обрывок
    clean_secret(raw, 10)
}

fn clean_secret(secret: &str, least: usize) -> Option<String> {
    let cleaned: String = secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .collect::<String>()
        .to_uppercase();
    (base32_decode(&cleaned)?.len() >= least).then_some(cleaned)
}

/// Разбирает текст QR-кода. `None`, если он не про одноразовые коды.
pub fn scan(text: &str) -> Option<Scan> {
    let raw = text.trim();
    if is_set(raw) {
        return read_set(raw);
    }
    if !starts_with(raw, LINK) {
        return None;
    }
    let secret = clean_secret(&percent_decode(&param(raw, "secret")?.replace('+', " ")), 1)?;
    let path = raw[LINK.len()..].split(['?', '#']).next().unwrap_or_default();
    let label = percent_decode(path.split_once('/').map(|(_, l)| l).unwrap_or_default());
    let issuer = param(raw, "issuer").map(|v| percent_decode(&v.replace('+', " "))).unwrap_or_default();
    let (service, login) = names(&issuer, &label);
    Some(Scan { codes: vec![Found { service, login, secret, problem: unusual(raw) }], ..Default::default() })
}

/// Сервис и логин из подписи кода «VK:ivan». Подпись без двоеточия — логин, а без сервиса рядом — название.
fn names(issuer: &str, label: &str) -> (String, String) {
    let (issuer, label) = (issuer.trim(), label.trim().trim_matches(':'));
    let same = |a: &str, b: &str| a.to_lowercase() == b.to_lowercase();
    match label.split_once(':') {
        Some((service, login)) => {
            let service = if issuer.is_empty() { service.trim() } else { issuer };
            (service.to_string(), login.trim_start_matches(':').trim().to_string())
        }
        _ if issuer.is_empty() || same(issuer, label) => (label.to_string(), String::new()),
        _ => (issuer.to_string(), label.to_string()),
    }
}

// ---------- набор Google Authenticator: base64 от protobuf ----------

enum Value<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}

fn varint(data: &mut &[u8]) -> Option<u64> {
    let mut out = 0u64;
    for shift in (0..64).step_by(7) {
        let (first, rest) = data.split_first()?;
        *data = rest;
        out |= ((first & 0x7f) as u64) << shift;
        if first & 0x80 == 0 {
            return Some(out);
        }
    }
    None
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if n > data.len() {
        return None;
    }
    let (head, rest) = data.split_at(n);
    *data = rest;
    Some(head)
}

fn fields(mut data: &[u8]) -> Option<Vec<(u64, Value<'_>)>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let tag = varint(&mut data)?;
        let value = match tag & 7 {
            0 => Value::Number(varint(&mut data)?),
            1 => {
                take(&mut data, 8)?;
                continue;
            }
            2 => {
                let n = varint(&mut data)?;
                Value::Bytes(take(&mut data, usize::try_from(n).ok()?)?)
            }
            5 => {
                take(&mut data, 4)?;
                continue;
            }
            _ => return None,
        };
        out.push((tag >> 3, value));
    }
    Some(out)
}

fn read_set(link: &str) -> Option<Scan> {
    let any_padding = GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent);
    let text = percent_decode(param(link, "data")?).replace([' ', '-'], "+").replace('_', "/");
    let data = GeneralPurpose::new(&base64::alphabet::STANDARD, any_padding).decode(text).ok()?;
    let mut scan = Scan::default();
    let (mut total, mut index, mut set) = (0, 0, 0);
    for (number, value) in fields(&data)? {
        match (number, value) {
            (1, Value::Bytes(one)) => match read_one(one) {
                Some(code) => scan.codes.push(code),
                None => scan.broken += 1,
            },
            (3, Value::Number(n)) => total = n,
            (4, Value::Number(n)) => index = n,
            (5, Value::Number(n)) => set = n,
            _ => {}
        }
    }
    scan.part = (total > 1 && total <= MAX_PARTS && index < total).then(|| Part { index: index + 1, total, set });
    (!scan.codes.is_empty()).then_some(scan)
}

fn read_one(data: &[u8]) -> Option<Found> {
    let (mut secret, mut name, mut issuer, mut problems) = (String::new(), String::new(), String::new(), Vec::new());
    for (number, value) in fields(data)? {
        match (number, value) {
            (1, Value::Bytes(b)) => secret = base32_encode(b),
            (2, Value::Bytes(b)) => name = String::from_utf8_lossy(b).into_owned(),
            (3, Value::Bytes(b)) => issuer = String::from_utf8_lossy(b).into_owned(),
            (4, Value::Number(n)) if n > 1 => problems.push(match n {
                2 => "SHA256".to_string(),
                3 => "SHA512".to_string(),
                _ => "MD5".to_string(),
            }),
            (5, Value::Number(n)) if n > 1 => problems.push(format!("цифр {}", if n == 3 { 7 } else { 8 })),
            (6, Value::Number(1)) => problems.push(BY_COUNTER.to_string()),
            _ => {}
        }
    }
    if secret.is_empty() {
        return None;
    }
    let (service, login) = names(&issuer, &name);
    Some(Found { service, login, secret, problem: (!problems.is_empty()).then(|| problems.join(", ")) })
}

/// Ссылка otpauth:// для аутентификатора; из неё же рисуется QR.
pub fn link(service: &str, login: &str, secret: &str) -> String {
    // двоеточие в подписи отделяет сервис от логина
    let part = |s: &str| percent_encode(&s.replace(':', " "));
    let (service, login) = (part(service.trim()), part(login.trim()));
    let label = if login.is_empty() { service.clone() } else { format!("{service}:{login}") };
    format!("otpauth://totp/{label}?secret={secret}&issuer={service}")
}

/// Один и тот же ключ, даже если записан по-разному: сайт и аутентификатор по-разному
/// округляют последнюю букву, а нули в конце ключа на коды не влияют.
pub fn same_key(a: &str, b: &str) -> bool {
    let key = |s: &str| {
        let mut key = base32_decode(s).unwrap_or_default();
        // длинный ключ перед счётом сжимается, и нули в нём уже значат
        if key.len() <= 64 {
            key.truncate(key.iter().rposition(|x| *x != 0).map_or(0, |i| i + 1));
        }
        key
    };
    a == b && !a.is_empty() || !key(a).is_empty() && key(a) == key(b)
}

/// Ключ группами по четыре: так его удобно набирать.
pub fn grouped(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    chars.chunks(4).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join(" ")
}

pub fn code_at(secret: &str, unix_time: u64) -> Option<String> {
    let key = base32_decode(secret)?;
    let counter = unix_time / STEP;
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(&key).ok()?;
    mac.update(&counter.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let bin = ((hash[offset] as u32 & 0x7f) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);
    Some(format!("{:06}", bin % 1_000_000))
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Секунд до смены кода.
pub fn seconds_left(unix_time: u64) -> u64 {
    STEP - unix_time % STEP
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut bits: u64 = 0;
    let mut nbits = 0u32;
    let mut out = Vec::new();
    for c in s.chars() {
        let v = match c {
            'A'..='Z' => c as u64 - 'A' as u64,
            '2'..='7' => c as u64 - '2' as u64 + 26,
            'a'..='z' => c as u64 - 'a' as u64,
            _ => return None,
        };
        bits = (bits << 5) | v;
        nbits += 5;
        if nbits >= 8 {
            nbits -= 8;
            out.push(((bits >> nbits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn base32_encode(data: &[u8]) -> String {
    const LETTERS: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    data.chunks(5)
        .flat_map(|chunk| {
            let bits = chunk.iter().chain([0; 5].iter()).take(5).fold(0u64, |acc, b| (acc << 8) | *b as u64);
            let letters = (chunk.len() * 8).div_ceil(5);
            (0..letters).map(move |i| LETTERS[(bits >> (35 - 5 * i) & 31) as usize] as char)
        })
        .collect()
}

fn percent_encode(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok().filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
            if let Some(b) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Набор, какой показывает Google Authenticator: для проверок.
#[cfg(test)]
pub fn set_for_tests(codes: &[(&str, &str, &str)], part: (u8, u8)) -> String {
    let field = |number: u8, bytes: &[u8]| [&[number << 3 | 2, bytes.len() as u8], bytes].concat();
    let mut data = Vec::new();
    for (issuer, name, secret) in codes {
        let one = [field(1, &base32_decode(secret).unwrap()), field(2, name.as_bytes()), field(3, issuer.as_bytes()), vec![0x20, 1, 0x28, 1, 0x30, 2]].concat();
        data.extend(field(1, &one));
    }
    data.extend([0x10, 1, 0x18, part.1, 0x20, part.0 - 1, 0x28, 0xAC, 0x02]);
    format!("otpauth-migration://offline?data={}", percent_encode(&base64::engine::general_purpose::STANDARD.encode(data)))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Тестовый ключ из RFC 6238: ASCII "12345678901234567890".
    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn rfc6238_vectors() {
        // В RFC коды восьмизначные, шестизначный код — это последние 6 цифр.
        assert_eq!(code_at(RFC_SECRET, 59).unwrap(), "287082");
        assert_eq!(code_at(RFC_SECRET, 1111111109).unwrap(), "081804");
        assert_eq!(code_at(RFC_SECRET, 1234567890).unwrap(), "005924");
        assert_eq!(code_at(RFC_SECRET, 2000000000).unwrap(), "279037");
    }

    #[test]
    fn base32_both_ways() {
        assert_eq!(base32_encode(b"12345678901234567890"), RFC_SECRET);
        for data in [&b"f"[..], b"fo", b"foo", b"foob", b"fooba", b"foobar"] {
            assert_eq!(base32_decode(&base32_encode(data)).unwrap(), data);
        }
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
    }

    #[test]
    fn secret_from_text_and_link() {
        assert_eq!(normalize_secret("jbsw y3dp ehpk 3pxp").as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(
            normalize_secret("otpauth://totp/VK:ivan?secret=JBSWY3DPEHPK3PXP&issuer=VK").as_deref(),
            Some("JBSWY3DPEHPK3PXP")
        );
        let odd = "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&digits=8&period=60";
        assert!(normalize_secret(odd).is_none());
        assert_eq!(unusual(odd).as_deref(), Some("цифр 8, шаг 60 с"));
        let counter = "otpauth://hotp/X?secret=JBSWY3DPEHPK3PXP&counter=1";
        assert!(normalize_secret(counter).is_none());
        assert_eq!(unusual(counter).as_deref(), Some(BY_COUNTER));
        assert!(normalize_secret("otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30").is_some());
        for usual in ["digits=&period=&algorithm=", "digits=06", "algorithm=SHA-1", "algorithm=SHA%2D1", "algorithm=HmacSHA1"] {
            assert_eq!(unusual(&format!("otpauth://totp/X?secret=JBSWY3DPEHPK3PXP&{usual}")), None, "{usual}");
        }
        for (link, what) in [("steam/X?secret=JBSWY3DPEHPK3PXP", "Steam"), ("yaotp/X?secret=JBSWY3DPEHPK3PXP", "Яндекс"), ("motp/X?secret=JBSWY3DPEHPK3PXP", "motp"), ("totp/X?secret=JBSWY3DPEHPK3PXP&encoder=steam", "Steam")] {
            let link = format!("otpauth://{link}");
            assert!(unusual(&link).unwrap().contains(what) && normalize_secret(&link).is_none(), "{link}");
        }
        assert_eq!(normalize_secret("otpauth://totp/X?secret=jbsw+y3dp+ehpk+3pxp#конец").as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert!(normalize_secret("JBSWY3DP").is_none(), "обрывок");
        assert!(normalize_secret("не ключ").is_none());
        assert!(normalize_secret("").is_none());
    }

    #[test]
    fn names_from_link() {
        let one = |text: &str| {
            let c = scan(text).unwrap().codes.remove(0);
            (c.service, c.login)
        };
        let pair = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(one("otpauth://totp/VK:ivan%40example.ru?secret=JBSWY3DPEHPK3PXP&issuer=VK"), pair("VK", "ivan@example.ru"));
        assert_eq!(one("otpauth://totp/GitHub%3Aivan?secret=JBSWY3DPEHPK3PXP"), pair("GitHub", "ivan"));
        assert_eq!(one("otpauth://totp/ivan?issuer=Epic+Games&secret=jbswy3dpehpk3pxp"), pair("Epic Games", "ivan"));
        assert_eq!(one("otpauth://totp/%D0%AF%D0%BD%D0%B4%D0%B5%D0%BA%D1%81?secret=JBSWY3DPEHPK3PXP"), pair("Яндекс", ""));
        assert_eq!(one("otpauth://totp/VK::ivan?secret=JBSWY3DPEHPK3PXP"), pair("VK", "ivan"));
        assert_eq!(one("otpauth://totp/яндекс?secret=JBSWY3DPEHPK3PXP&issuer=Яндекс"), pair("яндекс", ""));
        assert_eq!(percent_decode("a%+4b%20c%"), "a%+4b c%");
        assert!(scan("https://example.ru").is_none());
        assert!(scan("otpauth://totp/X").is_none());
        assert!(scan("").is_none());
    }

    #[test]
    fn link_is_read_back() {
        for (service, login) in [("VK", "ivan@example.ru"), ("Госуслуги", "+7 900 000-12-12"), ("Epic Games & Co", ""), ("a?b=c/д", "x&y%20")] {
            let scan = scan(&link(service, login, RFC_SECRET)).unwrap();
            let expected = Found { service: service.into(), login: login.into(), secret: RFC_SECRET.into(), problem: None };
            assert_eq!(scan, Scan { codes: vec![expected], ..Default::default() });
        }
        assert_eq!(scan(&link("Форум: почта", "ivan", RFC_SECRET)).unwrap().codes[0].login, "ivan");
        assert_eq!(grouped("JBSWY3DPEHPK3PXPA"), "JBSW Y3DP EHPK 3PXP A");
    }

    #[test]
    fn google_set() {
        let text = set_for_tests(&[("VK", "VK:ivan@example.ru", RFC_SECRET), ("", "Steam:ivan_games", "JBSWY3DPEHPK3PXP")], (2, 3));
        let scan = scan(&text).unwrap();
        assert_eq!(scan.part, Some(Part { index: 2, total: 3, set: 300 }));
        let found: Vec<_> = scan.codes.iter().map(|c| (c.service.as_str(), c.login.as_str(), c.secret.as_str(), c.problem.is_none())).collect();
        assert_eq!(found, [("VK", "ivan@example.ru", RFC_SECRET, true), ("Steam", "ivan_games", "JBSWY3DPEHPK3PXP", true)]);
        assert!(super::scan("otpauth-migration://offline?data=CjEKCkhello%3D").is_none(), "битый набор не читается");
        assert!(is_set(&text) && !is_set("otpauth://totp/X"));
    }

    #[test]
    fn google_set_with_unusual_codes() {
        // восемь цифр, SHA256, по счётчику
        let one = [&[0x0A, 10][..], b"1234567890", &[0x12, 1, b'X', 0x20, 2, 0x28, 2, 0x30, 1]].concat();
        let data = [&[0x0A, one.len() as u8][..], &one].concat();
        let text = format!("otpauth-migration://offline?data={}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(data));
        let code = scan(&text).unwrap().codes.remove(0);
        assert_eq!(code.problem.as_deref(), Some("SHA256, цифр 8, код по счётчику"));
        assert_eq!((code.service.as_str(), code.login.as_str()), ("X", ""));
    }

    #[test]
    fn damaged_google_set() {
        let text = |tail: &[u8]| {
            let good = [&[0x0A, 10][..], b"1234567890"].concat();
            let data = [&[0x0A, good.len() as u8][..], &good, &[0x0A, 3, 0x12, 1, b'X'], tail].concat();
            format!("otpauth-migration://offline?data={}", percent_encode(&base64::engine::general_purpose::STANDARD.encode(data)))
        };
        let read = |tail: &[u8]| scan(&text(tail)).unwrap();
        assert_eq!((read(&[]).codes.len(), read(&[]).broken), (1, 1), "код без ключа посчитан");
        let minus_one = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
        assert_eq!(read(&[&[0x18, 2, 0x20][..], &minus_one].concat()).part, None, "номер −1");
        assert_eq!(read(&[&[0x18][..], &minus_one].concat()).part, None, "частей слишком много");
        assert_eq!(read(&[0x18, 3, 0x20, 4]).part, None, "пятая из трёх");
        assert!(read(&[0x18, 3, 0x20, 2]).part.is_some());
    }

    #[test]
    fn same_keys() {
        assert!(same_key(RFC_SECRET, RFC_SECRET));
        assert!(same_key("GEZDGNBVGY3TQOJQGB", "GEZDGNBVGY3TQOJQGA"));
        assert!(!same_key(RFC_SECRET, "JBSWY3DPEHPK3PXP"));
        let (long, longer) = (base32_encode(&[7; 65]), base32_encode(&[&[7u8; 65][..], &[0]].concat()));
        assert!(!same_key(&long, &longer) && code_at(&long, 59) != code_at(&longer, 59));
        assert!(!same_key("", "") && !same_key("", RFC_SECRET) && !same_key("не ключ", "тоже"));
    }

    #[test]
    fn countdown() {
        assert_eq!(seconds_left(0), 30);
        assert_eq!(seconds_left(29), 1);
        assert_eq!(seconds_left(30), 30);
    }
}
