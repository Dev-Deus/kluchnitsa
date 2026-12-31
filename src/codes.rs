//! Коды из QR: чтение картинок, подбор записей и перенос кода обратно в аутентификатор.
//! Окно показывает каждый прочитанный код. У того, что уже есть в базе, выбрана его запись, у нового —
//! запись с тем же сервисом и логином. В базу всё попадает разом, по кнопке «Сохранить».

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use image::RgbaImage;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use crate::model::{Account, CategoryKind, Vault};
use crate::totp::{self, Found, Scan};
use crate::{clipboard, open_in_vault, qr, search, strings, util, view, with_app, App, AppWindow, QrData, QrRow};

pub const DIALOG_KEY: i32 = 6;
const DIALOG_QR: i32 = 10;
const DIALOG_EXPORT: i32 = 11;

/// Запись, в которую ляжет код.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Target {
    Account(u64),
    /// Номер в `Intake::drafts`.
    New(usize),
}

/// Запись, которую завели прямо в окне: в базу она попадёт вместе с кодом.
#[derive(Debug, Clone)]
struct Draft {
    service: String,
    login: String,
    person: u64,
    category: u64,
}

#[derive(Clone)]
struct Row {
    code: Found,
    /// Записи, в которых этот код лежит сейчас; обычно одна.
    homes: Vec<u64>,
    /// Выбранная запись. В одной записи помещается один код.
    target: Option<Target>,
    /// Запись выбрал человек, а не программа: подбор её больше не меняет.
    manual: bool,
    /// Запись, которую отдали другому коду: освободится — вернётся.
    lost: Option<Target>,
    /// Записи того же сервиса: в списке они первые.
    close: Vec<u64>,
}

impl Row {
    fn home(&self) -> Option<Target> {
        self.homes.first().map(|id| Target::Account(*id))
    }

    fn stays(&self) -> bool {
        self.home() == self.target
    }

    fn same_code(&self, code: &Found) -> bool {
        (&self.code.service, &self.code.login) == (&code.service, &code.login) && self.same_key(&code.secret)
    }

    fn same_key(&self, secret: &str) -> bool {
        totp::same_key(&self.code.secret, secret)
    }

    fn name(&self) -> &str {
        [&self.code.service, &self.code.login].into_iter().find(|x| !x.is_empty()).map(String::as_str).unwrap_or("Без названия")
    }
}

/// Всё, что прочитано в открытом окне.
#[derive(Default)]
pub struct Intake {
    rows: Vec<Row>,
    drafts: Vec<Draft>,
    /// Какие части набора загружены: по номеру набора, сколько всего и какие есть.
    parts: BTreeMap<u64, (u64, BTreeSet<u64>)>,
    /// Испорченные коды и QR не про коды.
    broken: usize,
    foreign: usize,
    new_people: Vec<u64>,
    new_categories: Vec<u64>,
}

#[derive(Debug, Default, PartialEq)]
struct Saved {
    /// Сколько кодов легло в записи, новые и переехавшие вместе.
    codes: usize,
    created: usize,
    /// Сколько кодов убрано из базы совсем.
    removed: usize,
    /// Прежний ключ заменён или убран: нужна копия базы.
    lost: bool,
    last: Option<(u64, u64)>,
}
/// «VK · ivan»
fn label(service: &str, login: &str) -> String {
    match (service.trim(), login.trim()) {
        ("", login) => login.to_string(),
        (service, "") => service.to_string(),
        (service, login) => format!("{service} · {login}"),
    }
}

/// «VK · ivan (Личный)», если профилей несколько.
fn title(v: &Vault, a: &Account) -> String {
    let own = label(&a.service, &a.login);
    match v.person(a.person_id).filter(|_| v.people.len() > 1) {
        Some(p) => format!("{own} ({})", p.name),
        None => own,
    }
}
// ---------- подбор записи ----------

/// Слова названия без окончаний адреса: «github.com» и «GitHub» — одно и то же.
fn words(name: &str) -> Vec<String> {
    const EMPTY: [&str; 12] = ["www", "com", "ru", "org", "net", "io", "app", "dev", "su", "рф", "http", "https"];
    let lower = name.to_lowercase().replace('ё', "е");
    let all: Vec<String> = lower.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).map(String::from).collect();
    let own: Vec<String> = all.iter().filter(|w| !EMPTY.contains(&w.as_str())).cloned().collect();
    let own = if own.is_empty() { all } else { own };
    // «Тинькофф» → «т-банк» → «т», «банк»
    own.into_iter()
        .flat_map(|w| match search::known_name(&w) {
            Some(name) => name.split('.').next().unwrap_or(name).split('-').map(String::from).collect(),
            None => vec![w],
        })
        .collect()}

fn host(url: &str) -> &str {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    rest.split(['/', '?', '#', ':']).next().unwrap_or_default()
}

/// Насколько название из QR похоже на запись: 2 — то же самое, 1 — одно входит в другое целыми словами.
fn service_fits(service: &str, a: &Account) -> u8 {
    let code = words(service);
    if code.is_empty() {
        return 0;
    }
    let (own, site) = (words(&a.service), words(host(&a.url)));
    if code.concat() == own.concat() || code.concat() == site.concat() {
        return 2;
    }
    let inside = |a: &[String], b: &[String]| !a.is_empty() && a.iter().all(|w| b.contains(w));
    (inside(&code, &own) || inside(&own, &code) || inside(&code, &site)) as u8
}

fn login_fits(login: &str, a: &Account) -> bool {
    let login = login.trim().to_lowercase();
    if login.is_empty() {
        return false;
    }
    let phone = search::phone_digits(&login);
    [&a.login, &a.email, &a.phone].iter().any(|own| own.trim().to_lowercase() == login || (phone.is_some() && search::phone_digits(own) == phone))
}

/// Запись, у которой совпали сервис и логин, и все записи того же сервиса.
fn fit(v: &Vault, code: &Found) -> (Option<u64>, Vec<u64>) {
    let mut close: Vec<(&Account, u8)> =
        v.accounts.iter().filter(|a| !a.is_key()).map(|a| (a, service_fits(&code.service, a))).filter(|(_, n)| *n > 0).collect();
    close.sort_by_key(|(a, n)| (!login_fits(&code.login, a), std::cmp::Reverse(*n)));
    let same: Vec<_> = close.iter().filter(|(a, _)| login_fits(&code.login, a)).collect();
    let best = same.first().map(|(_, n)| *n).unwrap_or(0);
    let mut best = same.iter().filter(|(_, n)| *n == best);
    let exact = match (best.next(), best.next()) {
        (Some((a, _)), None) => Some(a.id),
        _ => None,
    };
    (exact, close.iter().map(|(a, _)| a.id).collect())
}

impl Intake {
    /// Добавляет прочитанное к списку. База здесь не меняется.
    fn add(&mut self, v: &Vault, scans: Vec<Scan>) {
        for scan in scans {
            self.broken += scan.broken;
            if let Some(part) = scan.part {
                let (total, have) = self.parts.entry(part.set).or_default();
                *total = part.total;
                have.insert(part.index);
            }
            for code in scan.codes {
                self.add_code(v, code);
            }
        }
        self.guess(v);
        // новые сверху, за ними те, что уже есть, и те, что не подойдут
        self.rows.sort_by_key(|r| (r.code.problem.is_some(), !r.homes.is_empty()));
    }

    fn add_code(&mut self, v: &Vault, code: Found) {
        if self.rows.iter().any(|r| r.same_code(&code)) {
            return;
        }
        let mut row = Row { code, homes: Vec::new(), target: None, manual: false, lost: None, close: Vec::new() };
        if row.code.problem.is_none() {
            let (exact, close) = fit(v, &row.code);
            row.homes = v.accounts.iter().filter(|a| !a.is_key() && row.same_key(&a.totp_secret)).map(|a| a.id).collect();
            row.homes.sort_by_key(|id| Some(*id) != exact);
            row.close = close;
            if let Some(home) = row.home() {
                if self.taken(home, &row.code.secret) {
                    row.lost = Some(home);
                } else {
                    row.target = Some(home);
                }
            }
        }
        self.rows.push(row);
    }

    /// Подбирает записи новым кодам, которым их ещё не выбрали: сначала тем, у кого совпали и сервис,
    /// и логин, потом тем, у кого похожая запись одна. Порядок кодов в QR на это не влияет.
    fn guess(&mut self, v: &Vault) {
        let open = |r: &Row| !r.manual && r.lost.is_none() && r.homes.is_empty() && r.code.problem.is_none();
        self.rows.iter_mut().filter(|r| open(r)).for_each(|r| r.target = None);
        for sure in [true, false] {
            for i in 0..self.rows.len() {
                let row = &self.rows[i];
                if !open(row) || row.target.is_some() {
                    continue;
                }
                let found = if sure {
                    fit(v, &row.code).0
                } else if let [only] = row.close[..] {
                    Some(only)
                } else {
                    None
                };
                let free = found.and_then(|id| v.account(id)).filter(|a| a.totp_secret.is_empty()).map(|a| Target::Account(a.id));
                self.rows[i].target = free.filter(|t| !self.taken(*t, &row.code.secret));
            }
        }
    }

    /// Запись уже выбрана для другого кода.
    fn taken(&self, target: Target, secret: &str) -> bool {
        self.holder(target, secret).is_some()
    }

    fn holder(&self, target: Target, secret: &str) -> Option<&Row> {
        self.rows.iter().find(|r| r.target == Some(target) && !r.same_key(secret))
    }

    /// Выбирает запись для кода. Код, который её занимал, остаётся без записи, но получит её обратно,
    /// как только она освободится.
    fn choose(&mut self, i: usize, target: Option<Target>) {
        let Some(secret) = self.rows.get(i).map(|r| r.code.secret.clone()) else { return };
        for (n, row) in self.rows.iter_mut().enumerate() {
            if n == i {
                (row.target, row.manual, row.lost) = (target, true, None);
            } else if target.is_some() && row.target == target && !row.same_key(&secret) {
                (row.lost, row.target) = (row.target, None);
            }
        }
        for n in 0..self.rows.len() {
            let row = &self.rows[n];
            if let Some(back) = row.lost.filter(|t| !self.taken(*t, &row.code.secret)) {
                (self.rows[n].target, self.rows[n].lost) = (Some(back), None);
            }
        }
    }

    /// Записи, из которых код уйдёт: все прежние, кроме выбранной и тех, где он нужен другой строке.
    fn leaves(&self, row: &Row) -> Vec<u64> {
        if row.stays() {
            return Vec::new();
        }
        let kept = |id: u64| self.rows.iter().any(|r| r.target == Some(Target::Account(id)) && r.same_key(&row.code.secret));
        row.homes.iter().copied().filter(|id| !kept(*id)).collect()
    }

    /// Чужой ключ, который пропадёт из записи: сам он ни в какой другой записи не останется.
    fn replaces(&self, v: &Vault, id: u64, secret: &str) -> bool {
        let Some(a) = v.account(id).filter(|a| !a.totp_secret.is_empty() && !totp::same_key(&a.totp_secret, secret)) else { return false };
        !self.rows.iter().any(|r| r.target.is_some_and(|t| t != Target::Account(id)) && r.same_key(&a.totp_secret))
    }

    /// Варианты для кода и пометки справа: заведённые здесь, записи того же сервиса, потом остальные.
    fn options(&self, v: &Vault, row: &Row) -> Vec<(Target, String, String)> {
        let several = v.people.len() > 1;
        let hint = |target: Target, person: u64, more: &str| {
            let person = v.person(person).filter(|_| several).map(|p| p.name.clone()).unwrap_or_default();
            let busy = match self.holder(target, &row.code.secret) {
                Some(other) => format!("для {}", other.name()),
                None => more.to_string(),
            };
            [person, busy].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" · ")
        };
        let mut others: Vec<&Account> = v.accounts.iter().filter(|a| !a.is_key() && !row.close.contains(&a.id)).collect();
        others.sort_by_key(|a| (a.service.to_lowercase(), a.login.to_lowercase()));
        let new = self.drafts.iter().enumerate().map(|(i, d)| (Target::New(i), label(&d.service, &d.login), hint(Target::New(i), d.person, "новая")));
        let close = row.close.iter().filter_map(|id| v.account(*id));
        new.chain(close.chain(others).map(|a| {
            let target = Target::Account(a.id);
            let more = if self.replaces(v, a.id, &row.code.secret) { "есть другой код" } else { "" };
            (target, label(&a.service, &a.login), hint(target, a.person_id, more))
        }))
        .collect()
    }

    /// Короткая пометка под кодом и нужно ли обратить на неё внимание.
    fn note(&self, v: &Vault, row: &Row) -> (String, bool) {
        if let Some(problem) = &row.code.problem {
            return (format!("не подойдёт: {problem}"), true);
        }
        let names = |ids: &[u64]| ids.iter().filter_map(|id| v.account(*id)).map(|a| format!("«{}»", title(v, a))).collect::<Vec<_>>().join(", ");
        if row.stays() && !row.homes.is_empty() {
            let more = names(&row.homes[1..]);
            return (if more.is_empty() { "уже есть".into() } else { format!("уже есть, ещё в {more}") }, false);
        }
        let from = names(&self.leaves(row));
        let mut parts = Vec::new();
        let mut warn = false;
        match row.target {
            None => {
                if let Some(other) = row.lost.and_then(|t| self.holder(t, &row.code.secret)) {
                    parts.push(format!("запись отдана коду {}", other.name()));
                    warn = true;
                } else if row.homes.is_empty() {
                    let own = row.close.iter().filter_map(|id| v.account(*id)).find(|a| login_fits(&row.code.login, a) && !a.totp_secret.is_empty());
                    parts.extend(own.map(|a| format!("в «{}» другой код", a.service)));
                }
                if !from.is_empty() {
                    parts.push(format!("уберётся из {from}"));
                    warn = true;
                }
            }
            Some(target) => {
                match target {
                    Target::New(_) => parts.push("новая запись".to_string()),
                    Target::Account(id) => {
                        let Some(a) = v.account(id) else { return ("этой записи уже нет".into(), true) };
                        if self.replaces(v, id, &row.code.secret) {
                            parts.push("заменит другой код".to_string());
                            warn = true;
                        } else if !row.manual && !login_fits(&row.code.login, a) {
                            parts.push(if row.code.login.is_empty() || a.login.is_empty() { "проверь запись" } else { "логин другой, проверь" }.to_string());
                            warn = true;
                        }
                    }
                }
                if !from.is_empty() {
                    parts.push(format!("переедет из {from}"));
                }
            }
        }
        (parts.join(", "), warn)
    }

    /// Сколько кодов изменится в базе.
    fn changes(&self) -> usize {
        self.rows.iter().filter(|r| !r.stays()).count()
    }

    /// Раскладывает коды по выбранным записям. Код без записи не сохраняется, а если он был в базе — убирается.
    /// Список не меняется: если база не запишется, его можно сохранить ещё раз.
    fn apply(&self, v: &mut Vault, now: &str) -> Result<Saved> {
        let moved: Vec<&Row> = self.rows.iter().filter(|r| !r.stays()).collect();
        for target in moved.iter().filter_map(|r| r.target) {
            if let Target::Account(id) = target {
                v.account(id).context("Одной из выбранных записей уже нет, выбери другую")?;
            }
        }
        let mut saved = Saved::default();
        let kept = |secret: &str| self.rows.iter().any(|r| r.target.is_some() && r.same_key(secret));
        for row in &moved {
            let gone = self.leaves(row);
            for id in &gone {
                let Some(a) = v.account_mut(*id) else { continue };
                a.totp_secret.clear();
                a.updated = now.to_string();
            }
            if row.target.is_none() && !gone.is_empty() && !kept(&row.code.secret) {
                saved.removed += 1;
                saved.lost = true;
            }
        }
        let mut created: HashMap<usize, u64> = HashMap::new();
        for row in moved {
            let id = match row.target {
                None => continue,
                Some(Target::Account(id)) => id,
                Some(Target::New(i)) => *created.entry(i).or_insert_with(|| create(v, &self.drafts[i], now)),
            };
            let a = v.account_mut(id).context("записи уже нет")?;
            saved.lost |= !a.totp_secret.is_empty() && !kept(&a.totp_secret);
            a.totp_secret = row.code.secret.clone();
            a.updated = now.to_string();
            saved.codes += 1;
            saved.last = Some((a.person_id, id));
        }
        saved.created = created.len();
        Ok(saved)
    }

    fn stats(&self) -> String {
        let unfit = self.rows.iter().filter(|r| r.code.problem.is_some()).count();
        let known = self.rows.iter().filter(|r| !r.homes.is_empty()).count();
        let mut parts = vec![format!("Всего {}", self.rows.len()), format!("Уже есть {known}"), format!("Новых {}", self.rows.len() - known - unfit)];
        if unfit > 0 {
            parts.push(format!("Не подойдут {unfit}"));
        }
        parts.join(" · ")
    }

    /// Чего не хватает: частей набора, испорченных кодов, QR не про коды.
    fn missing(&self) -> String {
        let mut parts = Vec::new();
        for (total, have) in self.parts.values() {
            let left: Vec<String> = (1..=*total).filter(|i| !have.contains(i)).map(|i| i.to_string()).collect();
            if !left.is_empty() {
                parts.push(format!("Загрузи ещё QR {} из {total}", left.join(", ")));
            }
        }
        for (what, n) in [("Испорченных кодов", self.broken), ("QR не про коды", self.foreign)] {
            if n > 0 {
                parts.push(format!("{what}: {n}"));
            }
        }
        parts.join(" · ")
    }
}
fn create(v: &mut Vault, d: &Draft, now: &str) -> u64 {
    let id = v.alloc_id();
    let shared_version = v.latest_version(d.person, d.category).filter(|_| v.is_shared_category(d.category));
    let color = Some(view::random_color(v.used_colors(d.person)));
    v.accounts.push(Account {
        id,
        person_id: d.person,
        category_id: d.category,
        service: d.service.clone(),
        login: d.login.clone(),
        shared_version,
        color,
        created: now.to_string(),
        updated: now.to_string(),
        ..Default::default()
    });
    id
}

// ---------- окно «Коды из QR» ----------

fn data(ui: &AppWindow) -> QrData<'_> {
    ui.global::<QrData>()
}

pub fn open(s: &mut App, ui: &AppWindow) {
    s.intake = Intake::default();
    data(ui).set_new_row(-1);
    show(s, ui);
}

fn show(s: &App, ui: &AppWindow) {
    let d = data(ui);
    let rows: Vec<QrRow> = s
        .intake
        .rows
        .iter()
        .map(|row| {
            let options = s.intake.options(&s.vault, row);
            let index = options.iter().position(|(t, _, _)| Some(*t) == row.target).map(|i| i as i32).unwrap_or(-1);
            let login = if row.code.service.is_empty() { "" } else { row.code.login.as_str() };
            let (note, warn) = s.intake.note(&s.vault, row);
            QrRow {
                title: row.name().into(),
                login: login.into(),
                hints: strings(options.iter().map(|(_, _, hint)| hint.clone()).collect()),
                options: strings(options.into_iter().map(|(_, text, _)| text).collect()),
                index,
                note: note.into(),
                warn,
                fits: row.code.problem.is_none(),
            }
        })
        .collect();
    // те же строки обновляются на месте: список не прыгает, пока в нём выбирают
    let shown = d.get_rows();
    if shown.row_count() == rows.len() {
        rows.into_iter().enumerate().for_each(|(i, row)| shown.set_row_data(i, row));
    } else {
        d.set_rows(ModelRc::new(VecModel::from(rows)));
    }
    d.set_stats(if s.intake.rows.is_empty() { SharedString::new() } else { s.intake.stats().into() });
    d.set_missing(s.intake.missing().into());
    d.set_changes(s.intake.changes() as i32);
    ui.set_dialog_error(SharedString::new());
    ui.set_dialog(DIALOG_QR);
}

/// Прочитанное с картинок: тексты QR и то, что прочитать не вышло.
#[derive(Default)]
pub struct Texts {
    pub found: Vec<String>,
    pub failed: Vec<String>,
}
/// Тексты QR-кодов из файлов. Негодный файл остальным не мешает.
pub fn read_files(files: &[PathBuf]) -> Texts {
    let mut texts = Texts::default();
    for file in files {
        let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        match qr::read_file(file) {
            Ok(found) if found.is_empty() => texts.failed.push(format!("{name}: QR не читается, нужен целиком, крупно и без бликов")),
            Ok(found) => texts.found.extend(found),
            Err(e) => texts.failed.push(format!("{name}: {e:#}")),
        }
    }
    texts
}

/// Что лежит в буфере: снимок экрана, скопированные файлы или сама ссылка.
pub enum Pasted {
    Picture(RgbaImage),
    Files(Vec<PathBuf>),
    Link(String),
}

impl Pasted {
    pub fn take() -> Result<Pasted> {
        if let Some(picture) = clipboard::picture() {
            return Ok(Pasted::Picture(picture));
        }
        let files = clipboard::files();
        if !files.is_empty() {
            return Ok(Pasted::Files(files));
        }
        let link = clipboard::text().filter(|t| totp::scan(t).is_some());
        link.map(Pasted::Link).context("В буфере нет картинки. Нажми Win+Shift+S и обведи QR")
    }

    pub fn read(self) -> Texts {
        let found = match self {
            Pasted::Files(files) => return read_files(&files),
            Pasted::Link(link) => vec![link],
            Pasted::Picture(picture) => qr::read(&picture),
        };
        let failed = if found.is_empty() { vec!["QR на снимке не читается. Обведи его целиком, мелкий сначала увеличь".to_string()] } else { Vec::new() };
        Texts { found, failed }
    }
}

/// Номер последнего чтения: ответ на прежнее, от которого отказались, никуда не попадёт.
static READS: AtomicU64 = AtomicU64::new(0);

/// Дольше картинку не ждём: в пёстром фото без QR поиск может затянуться.
const PATIENCE: Duration = Duration::from_secs(15);

/// Читает картинки в стороне, чтобы окно не замирало, и отдаёт результат окну, которое было открыто.
pub fn read_later(ui: &AppWindow, read: impl FnOnce() -> Texts + Send + 'static) {
    let d = data(ui);
    if d.get_busy() {
        return;
    }
    d.set_busy(true);
    ui.set_dialog_error(SharedString::new());
    let number = READS.fetch_add(1, Ordering::SeqCst) + 1;
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || send.send(read()));
    std::thread::spawn(move || {
        let texts = receive.recv_timeout(PATIENCE).unwrap_or_else(|_| Texts { failed: vec!["QR на картинке не нашёлся".to_string()], ..Default::default() });
        let _ = slint::invoke_from_event_loop(move || {
            with_app(move |s, ui| {
                // окно закрыли или программу заблокировали, пока картинка читалась
                if READS.load(Ordering::SeqCst) != number {
                    return;
                }
                data(ui).set_busy(false);
                take(s, ui, texts);
                view::refresh(s, ui);
            })
        });
    });
}
/// Прочитанное попадает в открытое окно: один код — в поле ключа, набор — в список.
pub fn take(s: &mut App, ui: &AppWindow, texts: Texts) {
    let mut scans: Vec<Scan> = texts.found.iter().filter_map(|t| totp::scan(t)).collect();
    let foreign = texts.found.len() - scans.len();
    let mut errors = texts.failed;
    if scans.is_empty() {
        if foreign > 0 {
            errors.push("Этот QR не для одноразовых кодов".to_string());
        }
        ui.set_dialog_error(errors.join("\n").into());
        return;
    }
    if ui.get_dialog() == DIALOG_KEY {
        if let [Scan { codes, part: None, .. }] = &mut scans[..] {
            if codes.len() == 1 {
                into_field(s, ui, codes.remove(0));
                return;
            }
        }
        open(s, ui);
    }
    // строки меняют порядок, а форма новой записи остаётся у своего кода
    let forming = usize::try_from(data(ui).get_new_row()).ok().and_then(|i| s.intake.rows.get(i)).map(|r| r.code.clone());
    s.intake.foreign += foreign;
    s.intake.add(&s.vault, scans);
    let row = forming.and_then(|code| s.intake.rows.iter().position(|r| r.same_code(&code)));
    data(ui).set_new_row(row.map(|i| i as i32).unwrap_or(-1));
    show(s, ui);
    ui.set_dialog_error(errors.join("\n").into());
}
fn into_field(s: &App, ui: &AppWindow, code: Found) {
    let name = label(&code.service, &code.login);
    if let Some(problem) = code.problem {
        ui.set_dialog_error(format!("{name}: не подойдёт, {problem}. Нужны обычные коды: 6 цифр, шаг 30 с, SHA-1").into());
        return;
    }
    let account = s.vault.account(s.codes_for);
    let fits = account.is_some_and(|a| code.service.is_empty() || service_fits(&code.service, a) > 0);
    let old = account.map(|a| a.totp_secret.as_str()).unwrap_or_default();
    let (what, warn) = if !fits {
        ("название другое, проверь", true)
    } else if totp::same_key(old, &code.secret) {
        ("уже есть в этой записи", false)
    } else if !old.is_empty() {
        ("заменит другой код", true)
    } else {
        ("", false)
    };
    ui.set_totp_input(totp::grouped(&code.secret).into());
    ui.set_totp_note([name.as_str(), what].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" — ").into());
    ui.set_totp_note_warn(warn);
    ui.set_dialog_error(SharedString::new());
}
/// Выбор в списке; `option` меньше нуля — оставить без записи.
pub fn pick(s: &mut App, ui: &AppWindow, row: i32, option: i32) {
    let i = row.max(0) as usize;
    let Some(r) = s.intake.rows.get(i) else { return };
    let target = usize::try_from(option).ok().and_then(|n| s.intake.options(&s.vault, r).get(n).map(|(t, _, _)| *t));
    s.intake.choose(i, target);
    show(s, ui);
}

pub fn save(s: &mut App, ui: &AppWindow) {
    if data(ui).get_new_row() >= 0 {
        ui.set_dialog_error("Сначала закончи с новой записью".into());
        return;
    }
    if s.intake.changes() == 0 {
        return;
    }
    let before = s.vault.clone();
    let result = s.intake.apply(&mut s.vault, &util::now()).and_then(|saved| {
        if saved.lost { s.save_keeping_copy()? } else { s.save()? }
        Ok(saved)
    });
    let saved = match result {
        Ok(saved) => saved,
        Err(e) => {
            // на диск не записалось: в памяти тоже остаётся как было
            s.vault = before;
            ui.set_dialog_error(format!("{e:#}").into());
            return;
        }
    };
    forget(s, ui);
    ui.set_dialog(0);
    if let Some((person, account)) = saved.last.filter(|_| saved.codes == 1) {
        open_in_vault(s, ui, person, 0, account);
    }
    let count = |name: &str, n: usize| (n > 0).then(|| format!("{name} {n}"));
    let parts: Vec<String> = [count("кодов сохранено", saved.codes), count("новых записей", saved.created), count("кодов убрано", saved.removed)].into_iter().flatten().collect();
    view::status(ui, format!("Готово: {}", parts.join(", ")));
}
/// Ключи не остаются в памяти окна после закрытия.
pub fn forget(s: &mut App, ui: &AppWindow) {
    READS.fetch_add(1, Ordering::SeqCst);
    s.intake = Intake::default();
    let d = data(ui);
    d.set_rows(ModelRc::default());
    d.set_stats(SharedString::new());
    d.set_missing(SharedString::new());
    d.set_changes(0);
    d.set_new_row(-1);
    d.set_new_service(SharedString::new());
    d.set_new_login(SharedString::new());
    d.set_busy(false);
    d.set_picture(slint::Image::default());
    d.set_export_key(SharedString::new());
    d.set_export_name(SharedString::new());
    ui.set_codes_text(SharedString::new());
    ui.set_totp_input(SharedString::new());
    ui.set_totp_note(SharedString::new());
}
// ---------- новая запись в том же окне ----------

pub fn open_new(s: &mut App, ui: &AppWindow, row: i32) {
    let Some(r) = s.intake.rows.get(row.max(0) as usize) else { return };
    // заведённую для этого кода запись можно поправить
    let draft = match r.target {
        Some(Target::New(n)) => s.intake.drafts[n].clone(),
        _ => Draft { service: r.code.service.clone(), login: r.code.login.clone(), person: s.person, category: s.category },
    };
    let d = data(ui);
    s.intake.new_people = s.vault.people.iter().map(|p| p.id).collect();
    d.set_new_people(strings(s.vault.people.iter().map(|p| p.name.clone()).collect()));
    d.set_new_person(s.intake.new_people.iter().position(|p| *p == draft.person).unwrap_or(0) as i32);
    d.set_new_service(draft.service.into());
    d.set_new_login(draft.login.into());
    new_categories(s, ui, draft.category);
    d.set_new_error(SharedString::new());
    d.set_new_row(row);
    ui.set_dialog_error(SharedString::new());
}

pub fn cancel_new(ui: &AppWindow) {
    data(ui).set_new_row(-1);
    ui.set_dialog_error(SharedString::new());
}

/// Категории выбранного профиля. Без явного выбора — со своим паролем: общий новой записи не навязывается.
fn new_categories(s: &mut App, ui: &AppWindow, wanted: u64) {
    let d = data(ui);
    let person = s.intake.new_people.get(d.get_new_person().max(0) as usize).copied().unwrap_or(s.person);
    let own: Vec<_> = s.vault.categories_of(person).collect();
    let index = own.iter().position(|c| c.id == wanted).or_else(|| own.iter().position(|c| c.kind == CategoryKind::Individual)).unwrap_or(0);
    d.set_new_categories(strings(own.iter().map(|c| c.name.clone()).collect()));
    s.intake.new_categories = own.iter().map(|c| c.id).collect();
    d.set_new_category(index as i32);
}
pub fn new_person_changed(s: &mut App, ui: &AppWindow) {
    new_categories(s, ui, 0);
}

pub fn create_new(s: &mut App, ui: &AppWindow) {
    let d = data(ui);
    let chosen = |list: &[u64], i: i32| list.get(i.max(0) as usize).copied();
    let (Some(person), Some(category)) = (chosen(&s.intake.new_people, d.get_new_person()), chosen(&s.intake.new_categories, d.get_new_category())) else {
        d.set_new_error("Выбери профиль и категорию".into());
        return;
    };
    let draft = Draft { service: d.get_new_service().trim().to_string(), login: d.get_new_login().trim().to_string(), person, category };
    if draft.service.is_empty() {
        d.set_new_error("Впиши название сервиса".into());
        return;
    }
    let lower = |service: &str, login: &str| (service.trim().to_lowercase(), login.trim().to_lowercase());
    let own = lower(&draft.service, &draft.login);
    if s.vault.accounts.iter().any(|a| a.person_id == person && !a.is_key() && lower(&a.service, &a.login) == own) {
        d.set_new_error("Такая запись уже есть: выбери её в списке".into());
        return;
    }
    let i = d.get_new_row().max(0) as usize;
    let current = s.intake.rows.get(i).and_then(|r| r.target);
    let twin = |(n, x): (usize, &Draft)| x.person == person && lower(&x.service, &x.login) == own && current != Some(Target::New(n));
    if s.intake.drafts.iter().enumerate().any(twin) {
        d.set_new_error("Такую запись здесь уже завели: выбери её в списке".into());
        return;
    }
    let target = match current {
        // эту же запись завели раньше для этого кода: поправить, а не плодить
        Some(Target::New(n)) => {
            s.intake.drafts[n] = draft;
            Target::New(n)
        }
        _ => {
            s.intake.drafts.push(draft);
            Target::New(s.intake.drafts.len() - 1)
        }
    };
    s.intake.choose(i, Some(target));
    d.set_new_row(-1);
    show(s, ui);
}
// ---------- перенос в аутентификатор ----------

/// Название, логин и ссылка для аутентификатора.
fn export_link(a: &Account) -> (String, String) {
    let login = [&a.login, &a.email, &a.phone].into_iter().find(|x| !x.trim().is_empty()).cloned().unwrap_or_default();
    (label(&a.service, &login), totp::link(&a.service, &login, &a.totp_secret))
}

pub fn open_export(s: &mut App, ui: &AppWindow) -> Result<()> {
    let a = s.selected_account()?;
    if a.totp_secret.is_empty() {
        bail!("У этой записи нет ключа для кодов");
    }
    let (name, link) = export_link(a);
    let picture = qr::draw(&link)?;
    let pixels = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(picture.as_raw(), picture.width(), picture.height());
    let d = data(ui);
    d.set_picture(slint::Image::from_rgba8(pixels));
    d.set_export_key(totp::grouped(&a.totp_secret).into());
    d.set_export_name(name.into());
    d.set_export_tab(0);
    ui.set_codes_owner(a.service.clone().into());
    s.codes_for = a.id;
    ui.set_dialog_error(SharedString::new());
    ui.set_dialog(DIALOG_EXPORT);
    Ok(())
}

fn exported(s: &App) -> Result<&Account> {
    s.vault.account(s.codes_for).filter(|a| !a.totp_secret.is_empty()).context("ключа для кодов уже нет")
}

/// Картинка с QR и имя файла для неё.
pub fn export_picture(s: &App) -> Result<(RgbaImage, String)> {
    let a = exported(s)?;
    let name: String = a.service.chars().map(|c| if c.is_control() || r#"\/:*?"<>|"#.contains(c) { ' ' } else { c }).collect();
    Ok((qr::draw(&export_link(a).1)?, format!("QR {}.png", name.trim())))
}

pub fn copy_picture(s: &App, ui: &AppWindow) -> Result<()> {
    clipboard::copy_secret_picture(&export_picture(s)?.0)?;
    view::status(ui, "Картинка скопирована. Буфер очистится через 30 секунд");
    Ok(())
}

pub fn copy_key(s: &App, ui: &AppWindow) -> Result<()> {
    clipboard::copy_secret(&exported(s)?.totp_secret)?;
    view::status(ui, "Ключ скопирован. Буфер очистится через 30 секунд");
    Ok(())
}

pub fn copy_link(s: &App, ui: &AppWindow) -> Result<()> {
    clipboard::copy_secret(&export_link(exported(s)?).1)?;
    view::status(ui, "Ссылка скопирована. Буфер очистится через 30 секунд");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo;

    const KEYS: [&str; 6] = ["GEZDGNBVGY3TQOJQ", "MFRGGZDFMZTWQ2LK", "NNWG23TPOBYXE43U", "OV3HO6DZPIYTEMZU", "GU3DOOBZGAYTEMZU", "KRSXG5BAO5XXEZBA"];

    fn account(v: &Vault, person: &str, service: &str) -> u64 {
        let person = v.find_person_by_name(person).unwrap();
        v.accounts.iter().find(|a| a.person_id == person && a.service == service).unwrap().id
    }

    fn code(service: &str, login: &str, n: usize) -> Found {
        Found { service: service.into(), login: login.into(), secret: KEYS[n].into(), problem: None }
    }

    fn read(v: &Vault, codes: Vec<Found>) -> Intake {
        let mut intake = Intake::default();
        intake.add(v, vec![Scan { codes, ..Default::default() }]);
        intake
    }

    fn row<'a>(i: &'a Intake, service: &str) -> (usize, &'a Row) {
        i.rows.iter().enumerate().find(|(_, r)| r.code.service == service).unwrap()
    }

    fn secret(v: &Vault, id: u64) -> &str {
        &v.account(id).unwrap().totp_secret
    }

    #[test]
    fn matching_codes_find_their_accounts() {
        let mut v = demo::vault();
        let ozon = account(&v, "Личный", "Ozon");
        let login = v.account(ozon).unwrap().login.clone();
        let i = read(&v, vec![code("OZON.ru", &login.to_uppercase(), 0), code("Неизвестный", "кто-то", 1)]);
        assert_eq!(row(&i, "OZON.ru").1.target, Some(Target::Account(ozon)));
        assert_eq!(i.note(&v, row(&i, "OZON.ru").1), (String::new(), false));
        assert_eq!(row(&i, "Неизвестный").1.target, None);
        assert_eq!(i.stats(), "Всего 2 · Уже есть 0 · Новых 2");
        assert_eq!(secret(&v, ozon), "", "до кнопки база не меняется");
        let saved = i.apply(&mut v, "2026-12-31").unwrap();
        assert_eq!((saved.codes, saved.created, saved.removed, saved.lost), (1, 0, 0, false));
        assert_eq!(secret(&v, ozon), KEYS[0]);
        assert!(!v.accounts.iter().any(|a| a.totp_secret == KEYS[1]));
    }

    #[test]
    fn known_codes_are_shown_and_can_move() {
        let mut v = demo::vault();
        let (vk, ozon) = (account(&v, "Личный", "VK"), account(&v, "Личный", "Ozon"));
        let key = secret(&v, vk).to_string();
        let mut i = read(&v, vec![Found { secret: key.clone(), ..code("ВКонтакте", "", 0) }, code("Форум", "ivan", 1)]);
        assert_eq!(i.stats(), "Всего 2 · Уже есть 1 · Новых 1");
        assert_eq!(i.rows[0].code.service, "Форум", "новые сверху");
        assert_eq!((i.rows[1].homes.as_slice(), i.rows[1].target), (&[vk][..], Some(Target::Account(vk))));
        assert_eq!(i.note(&v, &i.rows[1]), ("уже есть".to_string(), false));
        assert_eq!(i.changes(), 0, "код без записи не сохраняется");
        i.choose(1, Some(Target::Account(ozon)));
        assert!(i.note(&v, &i.rows[1]).0.starts_with("переедет из «VK"), "{:?}", i.note(&v, &i.rows[1]));
        assert_eq!(i.changes(), 1);
        let saved = i.apply(&mut v, "2026-12-31").unwrap();
        assert_eq!((saved.codes, saved.removed, saved.lost), (1, 0, false));
        assert_eq!((secret(&v, vk), secret(&v, ozon)), ("", key.as_str()));
        // теперь убрать совсем
        let mut i = read(&v, vec![Found { secret: key.clone(), ..code("VK", "", 0) }]);
        i.choose(0, None);
        assert_eq!(i.note(&v, &i.rows[0]), ("уберётся из «Ozon · ivan@example.ru (Личный)»".to_string(), true));
        let saved = i.apply(&mut v, "2026-12-31").unwrap();
        assert_eq!((saved.codes, saved.removed, saved.lost), (0, 1, true));
        assert!(!v.accounts.iter().any(|a| a.totp_secret == key));
    }

    #[test]
    fn same_key_written_differently_is_known() {
        // у ключа из 18 букв две последние двоичные цифры лишние: сайт и Google пишут их по-разному
        let mut v = demo::vault();
        let ozon = account(&v, "Личный", "Ozon");
        v.account_mut(ozon).unwrap().totp_secret = "GEZDGNBVGY3TQOJQGB".into();
        let i = read(&v, vec![Found { secret: "GEZDGNBVGY3TQOJQGA".into(), ..code("Ozon", "ivan@example.ru", 0) }]);
        assert_eq!(totp::code_at("GEZDGNBVGY3TQOJQGB", 59), totp::code_at("GEZDGNBVGY3TQOJQGA", 59));
        assert_eq!(i.rows[0].homes, [ozon]);
        assert_eq!(i.changes(), 0);
    }

    #[test]
    fn busy_account_is_replaced_only_by_choice() {
        let mut v = demo::vault();
        let vk = account(&v, "Личный", "VK");
        let (login, old) = (v.account(vk).unwrap().login.clone(), secret(&v, vk).to_string());
        // в телефоне два VK: один уже в базе, второй с другим ключом
        let mut i = read(&v, vec![code("VK", &login, 0), Found { secret: old.clone(), ..code("VK", &login, 0) }]);
        assert_eq!((i.rows.len(), i.rows[0].target, i.rows[1].target), (2, None, Some(Target::Account(vk))));
        assert_eq!(i.note(&v, &i.rows[0]), ("в «VK» другой код".to_string(), false));
        i.choose(0, Some(Target::Account(vk)));
        assert_eq!(i.rows[1].target, None, "прежний код освобождает запись");
        assert_eq!(i.note(&v, &i.rows[0]), ("заменит другой код".to_string(), true));
        assert!(i.note(&v, &i.rows[1]).0.starts_with("запись отдана коду VK, уберётся из"), "{:?}", i.note(&v, &i.rows[1]));
        let saved = i.apply(&mut v, "2026-12-31").unwrap();
        assert!(saved.lost && saved.codes == 1 && saved.removed == 1);
        assert_eq!(secret(&v, vk), KEYS[0]);
    }

    #[test]
    fn two_codes_change_places() {
        let mut v = demo::vault();
        let (vk, steam) = (account(&v, "Личный", "VK"), account(&v, "Личный", "Steam"));
        v.account_mut(vk).unwrap().totp_secret = KEYS[0].into();
        v.account_mut(steam).unwrap().totp_secret = KEYS[1].into();
        let mut i = read(&v, vec![code("А", "", 0), code("Б", "", 1)]);
        let (a, b) = (row(&i, "А").0, row(&i, "Б").0);
        i.choose(a, Some(Target::Account(steam)));
        i.choose(b, Some(Target::Account(vk)));
        assert_eq!(i.note(&v, &i.rows[a]), ("переедет из «VK · +7 900 000-12-12 (Личный)»".to_string(), false));
        let saved = i.apply(&mut v, "2026-12-31").unwrap();
        assert_eq!((saved.codes, saved.removed, saved.lost), (2, 0, false));
        assert_eq!((secret(&v, vk), secret(&v, steam)), (KEYS[1], KEYS[0]));
    }

    #[test]
    fn similar_names() {
        let a = |service: &str, url: &str| Account { service: service.into(), url: url.into(), ..Default::default() };
        assert_eq!(service_fits("GitHub", &a("github.com", "")), 2);
        assert_eq!(service_fits("GitHub", &a("Код", "https://www.github.com/login")), 2);
        assert_eq!(service_fits("Google", &a("Google Play", "")), 1);
        assert_eq!(service_fits("Ubisoft Connect", &a("Ubisoft", "")), 1);
        assert_eq!(service_fits("VK", &a("ВКонтакте", "")), 2);
        assert_eq!(service_fits("OK", &a("Facebook", "facebook.com")), 0, "часть слова — не совпадение");
        assert_eq!((service_fits("Тинькофф", &a("Т-Банк", "")), service_fits("Стимул", &a("Steam", ""))), (2, 0));
        assert_eq!(service_fits("", &a("VK", "")), 0);
        let phone = Account { login: "+7 900 000-12-12".into(), ..Default::default() };
        assert!(login_fits("8 (900) 000-12-12", &phone));
        assert!(!login_fits("", &Account::default()));
    }

    #[test]
    fn unclear_codes_wait_for_choice() {
        let mut v = demo::vault();
        let person = v.people[0].id;
        let category = v.categories_of(person).find(|c| c.kind == CategoryKind::Individual).unwrap().id;
        for login in ["one@example.ru", "two@example.ru"] {
            let id = v.alloc_id();
            v.accounts.push(Account { id, person_id: person, category_id: category, service: "Почтамт".into(), login: login.into(), ..Default::default() });
        }
        let steam = account(&v, "Личный", "Steam");
        v.account_mut(steam).unwrap().totp_secret.clear();
        let i = read(&v, vec![code("Почтамт", "", 0), code("Steam", "другой", 1), code("Почтамт", "two@example.ru", 2)]);
        assert_eq!(i.rows[0].target, None, "подходят две записи");
        assert_eq!(i.rows[1].target, Some(Target::Account(steam)), "единственная похожая предлагается");
        assert_eq!(i.note(&v, &i.rows[1]), ("логин другой, проверь".to_string(), true));
        assert!(i.rows[2].target.is_some(), "логин совпал только у одной");
        let options = i.options(&v, &i.rows[0]);
        assert!(options[0].1.starts_with("Почтамт") && options[1].1.starts_with("Почтамт"), "похожие первыми: {options:?}");
    }

    #[test]
    fn new_record_with_code() {
        let mut v = demo::vault();
        let before = v.accounts.len();
        let person = v.find_person_by_name("Рабочий").unwrap();
        let (shared, own) = {
            let of = |kind| v.categories_of(person).find(|c| c.kind == kind).unwrap().id;
            (of(CategoryKind::Shared), of(CategoryKind::Individual))
        };
        let mut i = read(&v, vec![code("Форум", "ivan", 0), code("Касса", "ivan", 1), code("Лишний", "", 2)]);
        for (service, category) in [("Форум", own), ("Касса", shared), ("Брошенная", own)] {
            i.drafts.push(Draft { service: service.into(), login: "ivan".into(), person, category });
        }
        i.choose(0, Some(Target::New(0)));
        i.choose(1, Some(Target::New(1)));
        assert_eq!(i.note(&v, &i.rows[0]).0, "новая запись");
        let saved = i.apply(&mut v, "2026-12-31").unwrap();
        assert_eq!((saved.codes, saved.created, saved.removed, saved.lost), (2, 2, 0, false));
        assert_eq!(v.accounts.len(), before + 2, "запись, которую не выбрали, не появляется");
        let forum = v.account(account(&v, "Рабочий", "Форум")).unwrap();
        assert_eq!((forum.totp_secret.as_str(), forum.login.as_str(), forum.category_id), (KEYS[0], "ivan", own));
        let kassa = v.account(account(&v, "Рабочий", "Касса")).unwrap();
        assert_eq!(kassa.shared_version, v.latest_version(person, shared));
        assert!(v.effective_password(kassa).is_some());
    }

    #[test]
    fn set_in_several_pictures() {
        let v = demo::vault();
        let mut i = Intake::default();
        let part = |n: usize, index: u64| Scan { codes: vec![code(&format!("Сайт {n}"), "", n)], part: Some(totp::Part { index, total: 3, set: 7 }), broken: 0 };
        i.add(&v, vec![part(0, 1)]);
        assert_eq!(i.missing(), "Загрузи ещё QR 2, 3 из 3");
        i.add(&v, vec![part(1, 3), part(0, 1), part(2, 2)]);
        assert_eq!((i.rows.len(), i.missing().as_str()), (3, ""), "повтор не удваивается");
        let odd = Found { problem: Some("цифр 8".into()), ..code("Банк", "", 3) };
        i.add(&v, vec![Scan { codes: vec![odd], ..Default::default() }]);
        assert_eq!(i.stats(), "Всего 4 · Уже есть 0 · Новых 3 · Не подойдут 1");
        assert_eq!(i.note(&v, &i.rows[3]), ("не подойдёт: цифр 8".to_string(), true));
    }

    #[test]
    fn choice_survives_next_picture() {
        let mut v = demo::vault();
        let ozon = account(&v, "Личный", "Ozon");
        v.account_mut(ozon).unwrap().totp_secret = KEYS[1].into();
        let mut i = read(&v, vec![code("Форум", "", 0)]);
        i.choose(0, Some(Target::Account(ozon)));
        i.add(&v, vec![Scan { codes: vec![code("Озон", "", 1), code("Новый", "", 2)], ..Default::default() }]);
        assert_eq!(row(&i, "Форум").1.target, Some(Target::Account(ozon)), "выбор не слетает");
        assert_eq!(row(&i, "Озон").1.target, None, "запись уже отдана другому коду");
    }

    #[test]
    fn exact_match_wins_over_similar() {
        // чужой логин стоит в QR раньше своего
        let mut v = demo::vault();
        let person = v.people[0].id;
        let category = v.categories_of(person).find(|c| c.kind == CategoryKind::Individual).unwrap().id;
        let id = v.alloc_id();
        v.accounts.push(Account { id, person_id: person, category_id: category, service: "Google".into(), login: "ivan@example.ru".into(), ..Default::default() });
        let (work, own) = (code("Google", "work@example.ru", 0), code("Google", "ivan@example.ru", 1));
        for codes in [vec![work.clone(), own.clone()], vec![own.clone(), work.clone()]] {
            let i = read(&v, codes);
            let target = |login: &str| i.rows.iter().find(|r| r.code.login == login).unwrap().target;
            assert_eq!((target("ivan@example.ru"), target("work@example.ru")), (Some(Target::Account(id)), None));
        }
        // то же, когда свой пришёл со второй картинкой; выбор человека остаётся
        let mut i = read(&v, vec![work.clone()]);
        assert_eq!(i.rows[0].target, Some(Target::Account(id)));
        i.add(&v, vec![Scan { codes: vec![own.clone()], ..Default::default() }]);
        assert_eq!(i.rows.iter().find(|r| r.target.is_some()).unwrap().code.login, "ivan@example.ru");
        let mut i = read(&v, vec![work]);
        i.choose(0, Some(Target::Account(id)));
        i.add(&v, vec![Scan { codes: vec![own], ..Default::default() }]);
        assert_eq!(i.rows.iter().find(|r| r.target.is_some()).unwrap().code.login, "work@example.ru");
    }

    #[test]
    fn displaced_code_gets_its_record_back() {
        let mut v = demo::vault();
        let (steam, ozon) = (account(&v, "Личный", "Steam"), account(&v, "Личный", "Ozon"));
        v.account_mut(steam).unwrap().totp_secret = KEYS[0].into();
        v.account_mut(ozon).unwrap().totp_secret = KEYS[1].into();
        let mut i = read(&v, vec![code("Steam", "", 0), code("Ozon", "", 1)]);
        let (a, b) = (row(&i, "Steam").0, row(&i, "Ozon").0);
        i.choose(a, Some(Target::Account(ozon)));
        assert_eq!(i.note(&v, &i.rows[b]), ("запись отдана коду Steam, уберётся из «Ozon · ivan@example.ru (Личный)»".to_string(), true));
        assert!(i.options(&v, &i.rows[b]).iter().any(|(t, _, hint)| *t == Target::Account(ozon) && hint.contains("для Steam")));
        i.choose(a, Some(Target::Account(steam)));
        assert_eq!((i.changes(), i.rows[b].target), (0, Some(Target::Account(ozon))), "передумал — всё как было");
        // новый код тоже предупреждает, что остался без записи
        let mut i = read(&v, vec![code("Хабр", "ivan_dev", 2), code("Форум", "", 3)]);
        let habr = i.rows[0].target;
        assert!(habr.is_some());
        i.choose(1, habr);
        assert_eq!(i.note(&v, &i.rows[0]), ("запись отдана коду Форум".to_string(), true));
        i.choose(1, None);
        assert_eq!(i.rows[0].target, habr);
    }

    #[test]
    fn one_key_in_two_records() {
        let mut v = demo::vault();
        let (steam, ozon, habr) = (account(&v, "Личный", "Steam"), account(&v, "Личный", "Ozon"), account(&v, "Личный", "Хабр"));
        v.account_mut(steam).unwrap().totp_secret = KEYS[0].into();
        v.account_mut(ozon).unwrap().totp_secret = KEYS[0].into();
        let mut i = read(&v, vec![code("Steam", "ivan_games", 0)]);
        assert_eq!(i.note(&v, &i.rows[0]).0, "уже есть, ещё в «Ozon · ivan@example.ru (Личный)»");
        i.choose(0, Some(Target::Account(habr)));
        assert!(i.note(&v, &i.rows[0]).0.contains("«Steam") && i.note(&v, &i.rows[0]).0.contains("«Ozon"));
        let mut copy = v.clone();
        i.apply(&mut copy, "").unwrap();
        assert_eq!((secret(&copy, steam), secret(&copy, ozon), secret(&copy, habr)), ("", "", KEYS[0]));
        i.choose(0, None);
        let saved = i.apply(&mut v, "").unwrap();
        assert_eq!((saved.removed, saved.lost), (1, true));
        assert!(!v.accounts.iter().any(|a| a.totp_secret == KEYS[0]), "убран отовсюду");
    }

    #[test]
    fn one_key_under_two_names() {
        let mut v = demo::vault();
        let (steam, habr) = (account(&v, "Личный", "Steam"), account(&v, "Личный", "Хабр"));
        v.account_mut(steam).unwrap().totp_secret = KEYS[0].into();
        let mut i = read(&v, vec![code("Steam", "", 0), code("Steam старый", "", 0)]);
        assert_eq!((i.rows.len(), i.changes()), (2, 0));
        i.choose(1, Some(Target::Account(habr)));
        assert_eq!(i.note(&v, &i.rows[1]).0, "", "из прежней записи он не уходит");
        i.choose(1, None);
        assert_eq!(i.note(&v, &i.rows[1]), (String::new(), false));
        let saved = i.apply(&mut v, "").unwrap();
        assert_eq!((saved.removed, saved.lost, secret(&v, steam)), (0, false, KEYS[0]));
    }

    #[test]
    fn list_survives_failed_save() {
        let mut v = demo::vault();
        let i = read(&v, vec![code("Хабр", "ivan_dev", 0)]);
        i.apply(&mut v, "").unwrap();
        assert_eq!((i.rows.len(), i.changes()), (1, 1), "можно сохранить ещё раз");
    }

    #[test]
    fn random_choices_never_lose_a_code_silently() {
        let mut n = 11u64;
        let mut dice = |limit: usize| {
            n = n.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (n >> 33) as usize % limit
        };
        for _ in 0..3000 {
            let mut v = demo::vault();
            let ids: Vec<u64> = v.accounts.iter().filter(|a| !a.is_key()).map(|a| a.id).take(6).collect();
            v.accounts.iter_mut().for_each(|a| a.totp_secret.clear());
            for id in &ids {
                if dice(2) == 0 {
                    v.account_mut(*id).unwrap().totp_secret = KEYS[dice(6)].into();
                }
            }
            let mut i = read(&v, (0..5).map(|k| code(&format!("Код {k}"), "", dice(6))).collect());
            for _ in 0..dice(8) {
                let target = (dice(5) > 0).then(|| Target::Account(ids[dice(6)]));
                i.choose(dice(i.rows.len()), target);
            }
            let before: Vec<(u64, String)> = ids.iter().map(|id| (*id, secret(&v, *id).to_string())).collect();
            let notes: Vec<(Option<Target>, String)> = i.rows.iter().map(|r| (r.target, i.note(&v, r).0)).collect();
            let saved = i.apply(&mut v, "").unwrap();
            for r in &i.rows {
                if let Some(Target::Account(id)) = r.target {
                    assert_eq!(secret(&v, id), r.code.secret, "что выбрано, то и лежит");
                }
            }
            for (id, key) in before.iter().filter(|(_, k)| !k.is_empty()) {
                let gone = !v.accounts.iter().any(|a| a.totp_secret == *key);
                assert!(!gone || saved.lost, "пропал без копии базы");
                let said = notes.iter().any(|(t, note)| (*t == Some(Target::Account(*id)) && note.contains("заменит")) || note.contains("уберётся"));
                assert!(!gone || said, "пропал без пометки: {notes:?}");
            }
        }
    }

    #[test]
    fn export_is_read_back() {        let v = demo::vault();
        for a in v.accounts.iter().filter(|a| !a.totp_secret.is_empty()) {
            let texts = qr::read(&qr::draw(&export_link(a).1).unwrap());
            let code = totp::scan(&texts[0]).unwrap().codes.remove(0);
            assert_eq!((&code.secret, &code.service), (&a.totp_secret, &a.service));
            assert_eq!(fit(&v, &code).0, Some(a.id), "свой же код находит свою запись");
        }
    }
}