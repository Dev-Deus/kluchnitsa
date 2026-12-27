//! Модель данных базы: профили, категории, общие пароли с версиями и аккаунты.
//! База целиком хранится в одном читаемом JSON-файле.

use serde::{Deserialize, Serialize};

use crate::view::PALETTE_SIZE;

pub const FORMAT_VERSION: u32 = 1;

/// Категория, с которой начинает новый профиль: записи без категории не бывает.
pub const PLAIN_CATEGORY: &str = "Разное";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CategoryKind {
    /// Один общий пароль на всю категорию, с версиями.
    Shared,
    /// У каждого аккаунта свой пароль.
    Individual,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Person {
    pub id: u64,
    pub name: String,
    #[serde(default)]
    pub color: u8,
}

/// Категория одного профиля. Одинаковые названия в разных профилях — это разные категории.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Category {
    pub id: u64,
    /// Чья категория. 0 — базу сохранила версия до 1.2.1: тогда категории были общими на все профили.
    #[serde(default)]
    pub person_id: u64,
    pub name: String,
    #[serde(default)]
    pub color: u8,
    pub kind: CategoryKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedVersion {
    pub version: u32,
    pub password: String,
    #[serde(default)]
    pub created: String,
}

/// Общий пароль одного профиля в одной категории. Версии идут по возрастанию.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedPassword {
    pub person_id: u64,
    pub category_id: u64,
    pub versions: Vec<SharedVersion>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BackupCode {
    pub code: String,
    #[serde(default)]
    pub used: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Account {
    pub id: u64,
    pub person_id: u64,
    pub category_id: u64,
    pub service: String,
    pub url: String,
    pub login: String,
    /// Свой пароль. Для категорий с общим паролем пустой.
    pub password: String,
    /// Версия общего пароля, на которой сейчас аккаунт.
    pub shared_version: Option<u32>,
    /// К чему привязан аккаунт: телефон и почта, оба необязательны.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub phone: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub email: String,
    /// Привязка другого вида («Вход через Яндекс ID»). До версии 1.2.0 здесь были и телефон с почтой.
    pub bind: String,
    pub note: String,
    /// Ключ для кодов из приложения-аутентификатора (base32).
    pub totp_secret: String,
    pub backup_codes: Vec<BackupCode>,
    /// Ключи активации и лицензии. Если они есть, это запись с ключами: пароля у неё нет.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
    pub created: String,
    pub updated: String,
    /// Когда последний раз меняли свой пароль (для общего пароля смотрим дату версии).
    pub password_changed: String,
    /// Свой цвет значка; если не задан, берётся цвет категории.
    pub color: Option<u8>,
}

impl Account {
    /// Запись с ключами, а не аккаунт с паролем.
    pub fn is_key(&self) -> bool {
        !self.keys.is_empty()
    }

    /// Слова, по которым запись с ключами находится в поиске. Сами ключи в поиск не попадают.
    pub fn kind_words(&self) -> &'static str {
        if self.is_key() {
            "ключ лицензия"
        } else {
            ""
        }
    }

    /// Текст, по которому запись находится в поиске. Паролей и ключей в нём нет.
    pub fn search_text(&self) -> String {
        // телефон ищут в любой записи, поэтому рядом лежат его цифры подряд
        let digits = |text: &str| crate::search::phone_digits(text).unwrap_or_default();
        let (phone, login) = (digits(&self.phone), digits(&self.login));
        [self.kind_words(), &self.service, &self.url, &self.login, &login, &self.phone, &phone, &self.email, &self.bind, &self.note].join(" ")
    }

    /// Раскладывает прежнюю привязку одной строкой на телефон и почту. Если в строке было
    /// ещё что-то важное, она остаётся в `bind` целиком.
    pub fn split_bind(&mut self) {
        if self.bind.is_empty() || !self.phone.is_empty() || !self.email.is_empty() {
            return;
        }
        let (phone, email, rest) = split_bind(&self.bind);
        self.phone = phone;
        self.email = email;
        self.bind = rest;
    }
}

/// Слова, которые только подписывают телефон или почту: без них привязка ничего не теряет.
const BIND_LABELS: [&str; 19] = [
    "почта", "почту", "почте", "email", "e", "mail", "телефон", "тел", "номер", "код", "коды", "приходит", "приходят", "по", "смс", "sms", "на", "и",
    "привязка",
];

/// «Код по СМС на +7 900 000-12-12» → телефон, почта и остаток. Два телефона или две почты
/// в одной строке не разбираются: непонятно, какие из них главные.
pub fn split_bind(text: &str) -> (String, String, String) {
    let is_email = |w: &str| matches!(w.split_once('@'), Some((name, host)) if !name.is_empty() && host.contains('.') && !host.contains('@'));
    let word = |w: &str| w.trim_matches(|c: char| !c.is_alphanumeric()).to_string();
    let mut emails: Vec<String> = text.split([' ', '\n', '\t', ',', ';']).map(word).filter(|w| is_email(w)).collect();
    emails.dedup();
    let mut rest = text.to_string();
    for e in &emails {
        rest = rest.replace(e.as_str(), " ");
    }
    let mut phones = phones_in(&rest);
    phones.dedup();
    for p in &phones {
        rest = rest.replace(p.as_str(), " ");
    }
    if emails.len() > 1 || phones.len() > 1 || (emails.is_empty() && phones.is_empty()) {
        return (String::new(), String::new(), text.to_string());
    }
    let only_labels = rest.to_lowercase().split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).all(|w| BIND_LABELS.contains(&w));
    let rest = if only_labels { String::new() } else { text.to_string() };
    (phones.pop().unwrap_or_default(), emails.pop().unwrap_or_default(), rest)
}

/// Телефоны в тексте: «+» и 10–15 цифр, 11 цифр с 7 или 8 в начале либо 10 цифр с 9 в начале.
fn phones_in(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut run = String::new();
    let mut before = ' ';
    let mut last = ' ';
    for c in text.chars().chain(['\n']) {
        if c.is_ascii_digit() || "+()- \u{a0}".contains(c) {
            if run.is_empty() {
                before = last;
            }
            run.push(c);
        } else {
            let digits: String = run.chars().filter(char::is_ascii_digit).collect();
            let piece = run.trim_matches(|c: char| !c.is_ascii_digit() && c != '+' && c != '(').trim_end_matches('(').to_string();
            let glued = (before.is_alphanumeric() && run.starts_with(|c: char| c.is_ascii_digit())) || (c.is_alphanumeric() && run.ends_with(|c: char| c.is_ascii_digit()));
            let good = match piece.strip_prefix('+') {
                Some(tail) => (10..=15).contains(&digits.len()) && !tail.contains('+'),
                None => !piece.contains('+') && ((digits.len() == 11 && digits.starts_with(['7', '8'])) || (digits.len() == 10 && digits.starts_with('9'))),
            };
            if good && !glued {
                out.push(piece);
            }
            run.clear();
        }
        last = c;
    }
    out
}

/// Ключи из текста: каждый с новой строки. Пустые строки и повторы пропускаются.
pub fn parse_keys(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if !out.iter().any(|k| k == line) {
            out.push(line.to_string());
        }
    }
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vault {
    pub format: u32,
    #[serde(default)]
    pub modified: String,
    #[serde(default)]
    pub changes: u64,
    #[serde(default)]
    pub next_id: u64,
    #[serde(default)]
    pub people: Vec<Person>,
    #[serde(default)]
    pub categories: Vec<Category>,
    #[serde(default)]
    pub shared: Vec<SharedPassword>,
    #[serde(default)]
    pub accounts: Vec<Account>,
}

impl Vault {
    /// Пустая база для первого запуска: «Я» и три привычные категории.
    pub fn new_default() -> Vault {
        let mut v = Vault {
            format: FORMAT_VERSION,
            modified: String::new(),
            changes: 0,
            next_id: 1,
            people: Vec::new(),
            categories: Vec::new(),
            shared: Vec::new(),
            accounts: Vec::new(),
        };
        let me = v.alloc_id();
        v.people.push(Person { id: me, name: "Личный".into(), color: 0 });
        for (name, color, kind) in [
            ("Доверенные", 0u8, CategoryKind::Shared),
            ("Недоверенные", 5, CategoryKind::Shared),
            ("Уникальные", 1, CategoryKind::Individual),
        ] {
            let id = v.alloc_id();
            v.categories.push(Category { id, person_id: me, name: name.into(), color, kind });
        }
        v
    }

    /// Приводит базу, сохранённую прошлыми версиями, к нынешнему виду. Вызывается после чтения файла.
    pub fn upgrade(&mut self) {
        self.accounts.iter_mut().for_each(Account::split_bind);
        self.find_category_owners();
        self.split_common_categories();
        self.fill_empty_people();
    }

    /// Профили, у которых в категории есть записи или общий пароль, в порядке списка профилей.
    fn category_users(&self, id: u64) -> Vec<u64> {
        let used = |p: u64| self.accounts.iter().any(|a| a.person_id == p && a.category_id == id) || self.shared.iter().any(|s| s.person_id == p && s.category_id == id);
        self.people.iter().map(|p| p.id).filter(|p| used(*p)).collect()
    }

    /// Находит хозяина категориям, у которых его нет: базу сохранила версия, где категории были общими.
    fn find_category_owners(&mut self) {
        let Some(first) = self.people.first().map(|p| p.id) else { return };
        let lost: Vec<u64> = self.categories.iter().filter(|c| self.person(c.person_id).is_none()).map(|c| c.id).collect();
        let (used, empty): (Vec<u64>, Vec<u64>) = lost.into_iter().partition(|id| !self.category_users(*id).is_empty());
        for id in used {
            let owner = self.category_users(id)[0];
            self.categories.iter_mut().filter(|c| c.id == id).for_each(|c| c.person_id = owner);
        }
        // пустые достаются первому профилю, если категории с таким названием у него ещё нет
        for id in empty {
            let name = self.category(id).map(|c| c.name.clone()).unwrap_or_default();
            if self.find_category_by_name(first, &name).is_some() {
                self.categories.retain(|c| c.id != id);
            } else {
                self.categories.iter_mut().filter(|c| c.id == id).for_each(|c| c.person_id = first);
            }
        }
    }

    /// Категория, которой пользуются несколько профилей, остаётся у хозяина, а остальные получают
    /// свои такие же: записи, общие пароли, версии, название и цвет сохраняются.
    fn split_common_categories(&mut self) {
        let all: Vec<u64> = self.categories.iter().map(|c| c.id).collect();
        for id in all {
            let Some(common) = self.category(id).cloned() else { continue };
            for person in self.category_users(id) {
                if person == common.person_id {
                    continue;
                }
                let own = self.find_category_by_name(person, &common.name).and_then(|x| self.category(x));
                // объединять можно только категории без общего пароля: у общих разный счёт версий
                let target = match own.filter(|c| c.kind == CategoryKind::Individual && common.kind == CategoryKind::Individual) {
                    Some(c) => c.id,
                    None => {
                        let name = self.free_category_name(person, &common.name);
                        let new = self.alloc_id();
                        let after = self.categories.iter().rposition(|c| c.id == id).unwrap_or(0);
                        self.categories.insert(after + 1, Category { id: new, person_id: person, name, ..common.clone() });
                        new
                    }
                };
                self.accounts.iter_mut().filter(|a| a.person_id == person && a.category_id == id).for_each(|a| a.category_id = target);
                self.shared.iter_mut().filter(|s| s.person_id == person && s.category_id == id).for_each(|s| s.category_id = target);
            }
        }
    }

    fn free_category_name(&self, person: u64, name: &str) -> String {
        let mut free = name.to_string();
        let mut n = 2;
        while self.find_category_by_name(person, &free).is_some() {
            free = format!("{name} {n}");
            n += 1;
        }
        free
    }

    /// У каждого профиля есть хотя бы одна категория.
    pub fn fill_empty_people(&mut self) {
        let empty: Vec<u64> = self.people.iter().map(|p| p.id).filter(|p| self.categories_of(*p).next().is_none()).collect();
        for person_id in empty {
            let id = self.alloc_id();
            let color = (id % PALETTE_SIZE as u64) as u8;
            self.categories.push(Category { id, person_id, name: PLAIN_CATEGORY.into(), color, kind: CategoryKind::Individual });
        }
    }

    /// Категории профиля в том порядке, в каком они стоят в списке.
    pub fn categories_of(&self, person: u64) -> impl Iterator<Item = &Category> {
        self.categories.iter().filter(move |c| c.person_id == person)
    }

    /// Свои цвета записей профиля.
    pub fn used_colors(&self, person: u64) -> Vec<u8> {
        self.accounts.iter().filter(|a| a.person_id == person).filter_map(|a| a.color).collect()
    }

    /// Переставляет категорию на место `to` в списке её профиля. `false` — она уже там.
    pub fn move_category(&mut self, id: u64, to: usize) -> bool {
        let Some(person) = self.category(id).map(|c| c.person_id) else { return false };
        let mine: Vec<usize> = (0..self.categories.len()).filter(|i| self.categories[*i].person_id == person).collect();
        let Some(from) = mine.iter().position(|i| self.categories[*i].id == id) else { return false };
        let to = to.min(mine.len() - 1);
        if from == to {
            return false;
        }
        let category = self.categories.remove(mine[from]);
        self.categories.insert(mine[to], category);
        true
    }

    pub fn alloc_id(&mut self) -> u64 {
        let max_used = self
            .people
            .iter()
            .map(|p| p.id)
            .chain(self.categories.iter().map(|c| c.id))
            .chain(self.accounts.iter().map(|a| a.id))
            .max()
            .unwrap_or(0);
        if self.next_id <= max_used {
            self.next_id = max_used + 1;
        }
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    pub fn person(&self, id: u64) -> Option<&Person> {
        self.people.iter().find(|p| p.id == id)
    }

    pub fn category(&self, id: u64) -> Option<&Category> {
        self.categories.iter().find(|c| c.id == id)
    }

    pub fn account(&self, id: u64) -> Option<&Account> {
        self.accounts.iter().find(|a| a.id == id)
    }

    pub fn account_mut(&mut self, id: u64) -> Option<&mut Account> {
        self.accounts.iter_mut().find(|a| a.id == id)
    }

    pub fn is_shared_category(&self, category_id: u64) -> bool {
        self.category(category_id).map(|c| c.kind == CategoryKind::Shared).unwrap_or(false)
    }

    pub fn shared_for(&self, person_id: u64, category_id: u64) -> Option<&SharedPassword> {
        self.shared.iter().find(|s| s.person_id == person_id && s.category_id == category_id)
    }

    pub fn latest_version(&self, person_id: u64, category_id: u64) -> Option<u32> {
        self.shared_for(person_id, category_id)
            .and_then(|s| s.versions.iter().map(|v| v.version).max())
    }

    /// Создаёт следующую версию общего пароля и возвращает её номер.
    pub fn add_shared_version(&mut self, person_id: u64, category_id: u64, password: &str, now: &str) -> u32 {
        let next = self.latest_version(person_id, category_id).unwrap_or(0) + 1;
        self.insert_shared_version(person_id, category_id, next, password, now);
        next
    }

    pub fn insert_shared_version(&mut self, person_id: u64, category_id: u64, version: u32, password: &str, now: &str) {
        let entry = SharedVersion { version, password: password.to_string(), created: now.to_string() };
        if let Some(sp) = self.shared.iter_mut().find(|s| s.person_id == person_id && s.category_id == category_id) {
            sp.versions.retain(|v| v.version != version);
            sp.versions.push(entry);
            sp.versions.sort_by_key(|v| v.version);
        } else {
            self.shared.push(SharedPassword { person_id, category_id, versions: vec![entry] });
        }
    }

    /// Исправляет пароль уже существующей версии (например, опечатку). Дата версии остаётся:
    /// сам пароль на сайтах не менялся. Возвращает, у скольких аккаунтов он исправился.
    pub fn fix_shared_version(&mut self, person_id: u64, category_id: u64, version: u32, password: &str) -> Option<usize> {
        let sp = self.shared.iter_mut().find(|s| s.person_id == person_id && s.category_id == category_id)?;
        sp.versions.iter_mut().find(|v| v.version == version)?.password = password.to_string();
        Some(self.accounts_on_version(person_id, category_id, version))
    }

    pub fn accounts_on_version(&self, person_id: u64, category_id: u64, version: u32) -> usize {
        self.accounts
            .iter()
            .filter(|a| a.person_id == person_id && a.category_id == category_id && self.account_version(a) == Some(version))
            .count()
    }

    pub fn shared_version_password(&self, person_id: u64, category_id: u64, version: u32) -> Option<&str> {
        self.shared_for(person_id, category_id)
            .and_then(|s| s.versions.iter().find(|v| v.version == version))
            .map(|v| v.password.as_str())
    }

    pub fn find_shared_version_by_password(&self, person_id: u64, category_id: u64, password: &str) -> Option<u32> {
        self.shared_for(person_id, category_id)
            .and_then(|s| s.versions.iter().rev().find(|v| v.password == password))
            .map(|v| v.version)
    }

    /// Версия общего пароля, на которой аккаунт (для категорий с общим паролем).
    pub fn account_version(&self, a: &Account) -> Option<u32> {
        if a.is_key() || !self.is_shared_category(a.category_id) {
            return None;
        }
        a.shared_version.or_else(|| self.latest_version(a.person_id, a.category_id))
    }

    /// Пароль, которым на самом деле входят в аккаунт.
    pub fn effective_password(&self, a: &Account) -> Option<String> {
        if a.is_key() {
            return None;
        }
        if self.is_shared_category(a.category_id) {
            let v = self.account_version(a)?;
            self.shared_version_password(a.person_id, a.category_id, v).map(str::to_string)
        } else {
            Some(a.password.clone())
        }
    }

    pub fn shared_version(&self, person_id: u64, category_id: u64, version: u32) -> Option<&SharedVersion> {
        self.shared_for(person_id, category_id)
            .and_then(|s| s.versions.iter().find(|v| v.version == version))
    }

    /// Когда в последний раз менялся пароль, которым входят в аккаунт.
    pub fn password_since(&self, a: &Account) -> String {
        if a.is_key() {
            return String::new();
        }
        if self.is_shared_category(a.category_id) {
            return self
                .account_version(a)
                .and_then(|n| self.shared_version(a.person_id, a.category_id, n))
                .map(|v| v.created.clone())
                .unwrap_or_default();
        }
        [&a.password_changed, &a.created, &a.updated]
            .into_iter()
            .find(|s| !s.is_empty())
            .cloned()
            .unwrap_or_default()
    }

    /// Аккаунт ещё на старой версии общего пароля.
    pub fn is_old(&self, a: &Account) -> bool {
        match (self.account_version(a), self.latest_version(a.person_id, a.category_id)) {
            (Some(cur), Some(latest)) => cur < latest,
            _ => false,
        }
    }

    pub fn find_person_by_name(&self, name: &str) -> Option<u64> {
        let n = name.trim().to_lowercase();
        self.people.iter().find(|p| p.name.trim().to_lowercase() == n).map(|p| p.id)
    }

    pub fn find_category_by_name(&self, person: u64, name: &str) -> Option<u64> {
        let n = name.trim().to_lowercase();
        self.categories_of(person).find(|c| c.name.trim().to_lowercase() == n).map(|c| c.id)
    }

    pub fn delete_account(&mut self, id: u64) {
        self.accounts.retain(|a| a.id != id);
    }

    /// Удаляет профиль вместе с его категориями, аккаунтами и общими паролями. Возвращает, сколько аккаунтов ушло.
    pub fn delete_person(&mut self, id: u64) -> usize {
        let before = self.accounts.len();
        self.accounts.retain(|a| a.person_id != id);
        self.shared.retain(|s| s.person_id != id);
        self.categories.retain(|c| c.person_id != id);
        self.people.retain(|p| p.id != id);
        before - self.accounts.len()
    }

    /// Удаляет категорию вместе с её аккаунтами и общим паролем. Другие профили не меняются.
    pub fn delete_category(&mut self, id: u64) -> usize {
        let before = self.accounts.len();
        self.accounts.retain(|a| a.category_id != id);
        self.shared.retain(|s| s.category_id != id);
        self.categories.retain(|c| c.id != id);
        before - self.accounts.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault_with_shared() -> (Vault, u64, u64) {
        let mut v = Vault::new_default();
        let me = v.people[0].id;
        let trusted = v.categories[0].id;
        v.add_shared_version(me, trusted, "old-pass", "t1");
        v.add_shared_version(me, trusted, "new-pass", "t2");
        (v, me, trusted)
    }

    #[test]
    fn versions_and_effective_password() {
        let (mut v, me, trusted) = vault_with_shared();
        assert_eq!(v.latest_version(me, trusted), Some(2));
        let id = v.alloc_id();
        v.accounts.push(Account { id, person_id: me, category_id: trusted, service: "Ozon".into(), shared_version: Some(1), ..Default::default() });
        let a = v.account(id).unwrap().clone();
        assert!(v.is_old(&a));
        assert_eq!(v.effective_password(&a).as_deref(), Some("old-pass"));
        v.account_mut(id).unwrap().shared_version = Some(2);
        let a = v.account(id).unwrap().clone();
        assert!(!v.is_old(&a));
        assert_eq!(v.effective_password(&a).as_deref(), Some("new-pass"));
    }

    #[test]
    fn individual_password() {
        let mut v = Vault::new_default();
        let me = v.people[0].id;
        let unique = v.categories[2].id;
        let id = v.alloc_id();
        v.accounts.push(Account { id, person_id: me, category_id: unique, password: "own".into(), ..Default::default() });
        let a = v.account(id).unwrap().clone();
        assert_eq!(v.effective_password(&a).as_deref(), Some("own"));
        assert!(!v.is_old(&a));
    }

    #[test]
    fn key_record_has_no_password_even_in_shared_category() {
        let (mut v, me, trusted) = vault_with_shared();
        let id = v.alloc_id();
        v.accounts.push(Account { id, person_id: me, category_id: trusted, service: "Антивирус".into(), keys: vec!["AAAA-1111".into()], created: "2020-01-01T10:00:00+03:00".into(), ..Default::default() });
        let a = v.account(id).unwrap();
        assert!(a.is_key());
        assert_eq!(v.effective_password(a), None);
        assert_eq!(v.account_version(a), None);
        assert!(!v.is_old(a));
        assert_eq!(v.password_since(a), "");
    }

    #[test]
    fn keys_are_saved_only_when_present() {
        let plain = serde_json::to_string(&Account::default()).unwrap();
        assert!(!plain.contains("keys"), "обычная запись не меняет вид файла");
        let key = Account { keys: vec!["AAAA-1111".into()], ..Default::default() };
        let back: Account = serde_json::from_str(&serde_json::to_string(&key).unwrap()).unwrap();
        assert_eq!(back.keys, key.keys);
    }

    #[test]
    fn old_bind_is_split_without_losses() {
        let cases = [
            ("Почта ivan@example.ru", ("", "ivan@example.ru", "")),
            ("Код по СМС на +7 900 000-12-12", ("+7 900 000-12-12", "", "")),
            ("8 (900) 000-12-12, ivan.p@mail.example.ru", ("8 (900) 000-12-12", "ivan.p@mail.example.ru", "")),
            ("79000001212@example.ru", ("", "79000001212@example.ru", "")),
            ("Вход через Яндекс ID", ("", "", "Вход через Яндекс ID")),
            ("Рабочий телефон +7 900 000-12-12", ("+7 900 000-12-12", "", "Рабочий телефон +7 900 000-12-12")),
            ("a@example.ru или b@example.ru", ("", "", "a@example.ru или b@example.ru")),
            ("ИНН 123456789012", ("", "", "ИНН 123456789012")),
            ("id79000001212", ("", "", "id79000001212")),
            ("", ("", "", "")),
        ];
        for (text, (phone, email, rest)) in cases {
            assert_eq!(split_bind(text), (phone.to_string(), email.to_string(), rest.to_string()), "{text}");
        }
    }

    #[test]
    fn upgrade_fills_empty_fields_only() {
        let mut v = Vault::new_default();
        v.accounts.push(Account { id: 10, bind: "Телефон +7 900 000-12-12".into(), ..Default::default() });
        v.accounts.push(Account { id: 11, bind: "Почта old@example.ru".into(), email: "new@example.ru".into(), ..Default::default() });
        v.upgrade();
        v.upgrade();
        assert_eq!((v.accounts[0].phone.as_str(), v.accounts[0].bind.as_str()), ("+7 900 000-12-12", ""));
        assert_eq!((v.accounts[1].email.as_str(), v.accounts[1].bind.as_str()), ("new@example.ru", "Почта old@example.ru"));
        assert!(crate::search::matches(&v.accounts[0].search_text(), "9000001212"));
    }

    #[test]
    fn categories_change_places() {
        let mut v = Vault::new_default();
        let ids: Vec<u64> = v.categories.iter().map(|c| c.id).collect();
        let order = |v: &Vault| v.categories.iter().map(|c| c.id).collect::<Vec<_>>();
        assert!(v.move_category(ids[2], 0));
        assert_eq!(order(&v), [ids[2], ids[0], ids[1]]);
        assert!(v.move_category(ids[2], 99), "дальше конца — значит в конец");
        assert_eq!(order(&v), ids);
        assert!(!v.move_category(ids[1], 1));
        assert!(!v.move_category(777, 0));
    }

    #[test]
    fn typo_in_shared_password_is_fixed_in_place() {
        let (mut v, me, trusted) = vault_with_shared();
        for n in [1, 1, 2] {
            let id = v.alloc_id();
            v.accounts.push(Account { id, person_id: me, category_id: trusted, shared_version: Some(n), ..Default::default() });
        }
        assert_eq!(v.fix_shared_version(me, trusted, 1, "old-pass-1"), Some(2));
        assert_eq!(v.shared_version_password(me, trusted, 1), Some("old-pass-1"));
        assert_eq!(v.shared_version_password(me, trusted, 2), Some("new-pass"));
        assert_eq!(v.shared_version(me, trusted, 1).unwrap().created, "t1", "дата версии не меняется");
        assert_eq!(v.latest_version(me, trusted), Some(2), "новая версия не появилась");
        assert_eq!(v.fix_shared_version(me, trusted, 9, "x"), None);
    }

    #[test]
    fn keys_are_read_one_per_line() {
        assert_eq!(parse_keys(" AAAA-1111 \r\n\nBB, B;2\nAAAA-1111\n"), vec!["AAAA-1111", "BB, B;2"]);
        assert!(parse_keys(" \n ").is_empty());
    }

    #[test]
    fn delete_person_and_category_take_their_accounts() {
        let mut v = crate::demo::vault();
        let family = v.find_person_by_name("Семейный").unwrap();
        let family_accounts = v.accounts.iter().filter(|a| a.person_id == family).count();
        assert!(family_accounts > 0);
        assert_eq!(v.delete_person(family), family_accounts);
        assert!(v.person(family).is_none());
        assert!(v.shared.iter().all(|s| s.person_id != family));

        assert!(v.categories.iter().all(|c| c.person_id != family));

        let (me, work) = (v.people[0].id, v.people[1].id);
        let unique = v.find_category_by_name(me, "Уникальные").unwrap();
        let unique_accounts = v.accounts.iter().filter(|a| a.category_id == unique).count();
        let of_work = |v: &Vault| (v.accounts.iter().filter(|a| a.person_id == work).count(), v.categories_of(work).count());
        let before = of_work(&v);
        assert!(unique_accounts > 0 && before.0 > 0);
        assert_eq!(v.delete_category(unique), unique_accounts);
        assert!(v.category(unique).is_none());
        assert!(v.accounts.iter().all(|a| a.category_id != unique));
        assert_eq!(of_work(&v), before, "удаление категории не трогает другой профиль");
        assert!(v.find_category_by_name(work, "Уникальные").is_some());
    }

    /// База версии 1.2.0: категории общие, хозяина у них нет.
    fn common_categories() -> Vault {
        let mut v = Vault::new_default();
        v.categories.iter_mut().for_each(|c| c.person_id = 0);
        for name in ["Рабочий", "Новый"] {
            let id = v.alloc_id();
            v.people.push(Person { id, name: name.into(), color: 0 });
        }
        let (me, work) = (v.people[0].id, v.people[1].id);
        let (trusted, unique) = (v.categories[0].id, v.categories[2].id);
        for (person, n, password) in [(me, 3, "my-3"), (me, 4, "my-4"), (work, 1, "work-1"), (work, 2, "work-2")] {
            v.insert_shared_version(person, trusted, n, password, "t");
        }
        for (person_id, category_id, service, shared_version) in [(me, trusted, "Ozon", Some(3)), (work, trusted, "Jira", Some(1)), (work, unique, "VPN", None)] {
            let id = v.alloc_id();
            v.accounts.push(Account { id, person_id, category_id, service: service.into(), shared_version, password: if shared_version.is_none() { "own".into() } else { String::new() }, ..Default::default() });
        }
        v
    }

    fn picture(v: &Vault) -> Vec<(String, Vec<String>)> {
        v.people.iter().map(|p| (p.name.clone(), v.categories_of(p.id).map(|c| c.name.clone()).collect())).collect()
    }

    fn passwords(v: &Vault) -> Vec<(String, u64, Option<String>, bool, String)> {
        v.accounts.iter().map(|a| (a.service.clone(), a.person_id, v.effective_password(a), v.is_old(a), v.category(a.category_id).map(|c| c.name.clone()).unwrap_or_default())).collect()
    }

    #[test]
    fn common_categories_are_split_between_people() {
        let mut v = common_categories();
        let before = passwords(&v);
        v.upgrade();
        assert_eq!(passwords(&v), before, "записи, пароли и версии на месте");
        let names = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // «Уникальные» есть только у рабочего профиля, пустые «Недоверенные» достались первому, новый профиль начинает с «Разного»
        let expected = vec![
            ("Личный".to_string(), names(&["Доверенные", "Недоверенные"])),
            ("Рабочий".to_string(), names(&["Доверенные", "Уникальные"])),
            ("Новый".to_string(), names(&["Разное"])),
        ];
        assert_eq!(picture(&v), expected);
        for a in &v.accounts {
            assert_eq!(v.category(a.category_id).unwrap().person_id, a.person_id, "{}", a.service);
        }
        assert!(v.shared.iter().all(|s| v.category(s.category_id).unwrap().person_id == s.person_id));

        let once = serde_json::to_string(&v).unwrap();
        v.upgrade();
        assert_eq!(serde_json::to_string(&v).unwrap(), once, "второй раз раскладывать нечего");

        // прежняя версия открыла и сохранила новую базу: хозяева пропали, а запись попала в чужую категорию
        let (me, work) = (v.people[0].id, v.people[1].id);
        let mine = v.find_category_by_name(me, "Доверенные").unwrap();
        v.insert_shared_version(work, mine, 1, "work-other", "t");
        let id = v.alloc_id();
        v.accounts.push(Account { id, person_id: work, category_id: mine, service: "Confluence".into(), shared_version: Some(1), ..Default::default() });
        v.categories.iter_mut().for_each(|c| c.person_id = 0);
        let before = passwords(&v).into_iter().map(|x| (x.0, x.1, x.2)).collect::<Vec<_>>();
        v.upgrade();
        assert_eq!(passwords(&v).into_iter().map(|x| (x.0, x.1, x.2)).collect::<Vec<_>>(), before);
        assert_eq!(picture(&v)[1].1, names(&["Доверенные 2", "Доверенные", "Уникальные"]), "две общие категории не смешиваются");
        assert!(v.accounts.iter().all(|a| v.category(a.category_id).unwrap().person_id == a.person_id));
        assert!(v.people.iter().all(|p| v.categories_of(p.id).next().is_some()));
    }

    #[test]
    fn each_person_orders_own_categories() {
        let mut v = crate::demo::vault();
        let (me, work) = (v.people[0].id, v.people[1].id);
        let order = |v: &Vault, p: u64| v.categories_of(p).map(|c| c.name.clone()).collect::<Vec<_>>();
        let (mine, theirs) = (order(&v, me), order(&v, work));
        let last = v.categories_of(work).last().unwrap().id;
        assert!(v.move_category(last, 0));
        assert_eq!(order(&v, work), theirs.iter().rev().cloned().collect::<Vec<_>>());
        assert_eq!(order(&v, me), mine);
        assert!(v.move_category(last, 9));
        assert_eq!(order(&v, work), theirs);
    }

    #[test]
    fn find_version_by_password() {
        let (v, me, trusted) = vault_with_shared();
        assert_eq!(v.find_shared_version_by_password(me, trusted, "old-pass"), Some(1));
        assert_eq!(v.find_shared_version_by_password(me, trusted, "nope"), None);
    }
}
