use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;

use redb::{
    Database, ReadOnlyTable, ReadableTable, StorageError, Table, TableDefinition, WriteTransaction,
};

use crate::access::ReadAccess;
use crate::event::{Event, KIND_DELETION, SerializedEvent, is_indexable_tag, is_replaceable};
use crate::subscription::Filter;

type KindKey = (u32, u64, &'static str);
type AuthorKey = (&'static str, u32, u64, &'static str);
type TagKey = (&'static str, &'static str, u64, &'static str);

const EVENTS: TableDefinition<&str, &[u8]> = TableDefinition::new("events");
const IDX_KIND: TableDefinition<KindKey, ()> = TableDefinition::new("idx_kind");
const IDX_AUTHOR: TableDefinition<AuthorKey, ()> = TableDefinition::new("idx_author");
const IDX_TAG: TableDefinition<TagKey, ()> = TableDefinition::new("idx_tag");
const ALLOWED_PUBKEYS: TableDefinition<&str, ()> = TableDefinition::new("allowed_pubkeys");

/// Sorts after every hex id, so it closes a range over ids.
const ID_END: &str = "\x7f";

#[derive(Debug)]
pub struct DbError(Box<redb::Error>);

impl<E: Into<redb::Error>> From<E> for DbError {
    fn from(e: E) -> Self {
        Self(Box::new(e.into()))
    }
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "db: {}", self.0)
    }
}

type DbResult<T> = Result<T, DbError>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteOutcome {
    Stored,
    Duplicate,
    Deleted,
}

pub struct StoredEvent {
    pub id: String,
    pub created_at: u64,
    pub raw: String,
}

pub struct Db {
    inner: Database,
}

impl Db {
    pub fn open(path: &str) -> DbResult<Self> {
        let db = Self {
            inner: Database::create(path)?,
        };
        let tx = db.inner.begin_write()?;
        tx.open_table(ALLOWED_PUBKEYS)?;
        EventTables::open(&tx)?.build_missing_tag_index()?;
        tx.commit()?;
        Ok(db)
    }

    pub fn is_whitelisted(&self, pubkey: &str) -> DbResult<bool> {
        let table = self.inner.begin_read()?.open_table(ALLOWED_PUBKEYS)?;
        Ok(table.get(pubkey)?.is_some())
    }

    pub fn add_pubkey(&self, pubkey: &str) -> DbResult<()> {
        let tx = self.inner.begin_write()?;
        tx.open_table(ALLOWED_PUBKEYS)?.insert(pubkey, ())?;
        Ok(tx.commit()?)
    }

    pub fn remove_pubkey(&self, pubkey: &str) -> DbResult<()> {
        let tx = self.inner.begin_write()?;
        tx.open_table(ALLOWED_PUBKEYS)?.remove(pubkey)?;
        Ok(tx.commit()?)
    }

    pub fn list_allowed_pubkeys(&self) -> DbResult<Vec<String>> {
        let table = self.inner.begin_read()?.open_table(ALLOWED_PUBKEYS)?;
        let mut pubkeys = Vec::new();
        for entry in table.iter()? {
            pubkeys.push(entry?.0.value().to_string());
        }
        Ok(pubkeys)
    }

    pub fn list_unique_authors(&self) -> DbResult<Vec<String>> {
        let table = self.inner.begin_read()?.open_table(IDX_AUTHOR)?;
        let mut authors: Vec<String> = Vec::new();
        for entry in table.iter()? {
            let (key, _) = entry?;
            let (pubkey, ..) = key.value();
            if authors.last().is_none_or(|last| last != pubkey) {
                authors.push(pubkey.to_string());
            }
        }
        Ok(authors)
    }

    pub fn count_events_by_kind(&self) -> DbResult<Vec<(u32, u64)>> {
        let table = self.inner.begin_read()?.open_table(IDX_KIND)?;
        let mut counts: Vec<(u32, u64)> = Vec::new();
        for entry in table.iter()? {
            let (key, _) = entry?;
            let (kind, ..) = key.value();
            match counts.last_mut() {
                Some((last, count)) if *last == kind => *count += 1,
                _ => counts.push((kind, 1)),
            }
        }
        Ok(counts)
    }

    pub fn get_events_by_kind(&self, kind: u32) -> DbResult<Vec<Vec<u8>>> {
        let tx = self.inner.begin_read()?;
        let index = tx.open_table(IDX_KIND)?;
        let events = tx.open_table(EVENTS)?;
        let mut results = Vec::new();
        for entry in index.range((kind, 0, "")..=(kind, u64::MAX, ID_END))? {
            let (key, _) = entry?;
            if let Some(raw) = events.get(key.value().2)? {
                results.push(raw.value().to_vec());
            }
        }
        Ok(results)
    }

    pub fn write_event_batch(&self, batch: &[Arc<SerializedEvent>]) -> DbResult<Vec<WriteOutcome>> {
        let tx = self.inner.begin_write()?;
        let mut tables = EventTables::open(&tx)?;
        let outcomes = batch
            .iter()
            .map(|event| tables.write(event))
            .collect::<DbResult<_>>()?;
        drop(tables);
        tx.commit()?;
        Ok(outcomes)
    }

    /// Returns the newest matches first, up to `max_limit` or the filter's own lower limit.
    pub fn query(
        &self,
        filter: &Filter,
        allowed_kinds: &[u32],
        max_limit: u32,
        access: &ReadAccess,
    ) -> DbResult<Vec<StoredEvent>> {
        let limit = filter.limit.unwrap_or(max_limit).min(max_limit) as usize;
        if filter.never_match || limit == 0 {
            return Ok(Vec::new());
        }

        let since = filter.since.unwrap_or(0);
        let until = filter.until.unwrap_or(u64::MAX);
        let tx = self.inner.begin_read()?;
        let mut scan = Scan {
            events: tx.open_table(EVENTS)?,
            filter,
            access,
            limit,
            seen: HashSet::new(),
            found: Vec::new(),
        };

        if let Some(ids) = &filter.ids {
            for prefix in ids.iter().filter(|id| !id.is_empty()) {
                let end = format!("{prefix}{ID_END}");
                let range = tx.open_table(EVENTS)?.range(prefix.as_str()..=&end)?;
                scan.collect(range.map(|e| e.map(|(k, _)| k.value().to_string())))?;
            }
            return Ok(scan.found);
        }

        if filter.authors.is_none()
            && let Some((name, values)) = filter.generic_tags.iter().next()
        {
            let index = tx.open_table(IDX_TAG)?;
            for value in values {
                let (name, value) = (name.as_str(), value.as_str());
                let range = index.range((name, value, since, "")..=(name, value, until, ID_END))?;
                scan.collect(range.rev().map(|e| e.map(|(k, _)| k.value().3.to_string())))?;
            }
            return Ok(scan.found);
        }

        let kinds = filter.kinds.as_deref().unwrap_or(allowed_kinds);
        let kinds = kinds.iter().copied().filter(|k| access.can_read_kind(*k));

        if let Some(authors) = &filter.authors
            && authors.iter().all(|a| a.len() == 64)
        {
            let index = tx.open_table(IDX_AUTHOR)?;
            for author in authors.iter().map(String::as_str) {
                for kind in kinds.clone() {
                    let range =
                        index.range((author, kind, since, "")..=(author, kind, until, ID_END))?;
                    scan.collect(range.rev().map(|e| e.map(|(k, _)| k.value().3.to_string())))?;
                }
            }
            return Ok(scan.found);
        }

        let index = tx.open_table(IDX_KIND)?;
        for kind in kinds {
            let range = index.range((kind, since, "")..=(kind, until, ID_END))?;
            scan.collect(range.rev().map(|e| e.map(|(k, _)| k.value().2.to_string())))?;
        }
        Ok(scan.found)
    }
}

struct Scan<'a> {
    events: ReadOnlyTable<&'static str, &'static [u8]>,
    filter: &'a Filter,
    access: &'a ReadAccess<'a>,
    limit: usize,
    seen: HashSet<String>,
    found: Vec<StoredEvent>,
}

impl Scan<'_> {
    /// Merges up to `limit` matches from one index range, keeping the newest `limit` overall.
    fn collect(&mut self, ids: impl Iterator<Item = Result<String, StorageError>>) -> DbResult<()> {
        let mut taken = 0;
        for id in ids {
            let id = id?;
            if !self.seen.insert(id.clone()) {
                continue;
            }
            let Some(raw) = self.events.get(id.as_str())? else {
                continue;
            };
            let Some(event) = parse_stored(&id, raw.value()) else {
                continue;
            };
            if !self.filter.matches_event(&event) || !self.access.can_read(&event) {
                continue;
            }
            self.found.push(StoredEvent {
                id,
                created_at: event.created_at,
                raw: String::from_utf8_lossy(raw.value()).into_owned(),
            });
            taken += 1;
            if taken == self.limit {
                break;
            }
        }

        self.found
            .sort_by(|a, b| (b.created_at, &a.id).cmp(&(a.created_at, &b.id)));
        self.found.truncate(self.limit);
        Ok(())
    }
}

struct EventTables<'tx> {
    events: Table<'tx, &'static str, &'static [u8]>,
    by_kind: Table<'tx, KindKey, ()>,
    by_author: Table<'tx, AuthorKey, ()>,
    by_tag: Table<'tx, TagKey, ()>,
}

impl<'tx> EventTables<'tx> {
    fn open(tx: &'tx WriteTransaction) -> DbResult<Self> {
        Ok(Self {
            events: tx.open_table(EVENTS)?,
            by_kind: tx.open_table(IDX_KIND)?,
            by_author: tx.open_table(IDX_AUTHOR)?,
            by_tag: tx.open_table(IDX_TAG)?,
        })
    }

    fn build_missing_tag_index(&mut self) -> DbResult<()> {
        if self.by_tag.first()?.is_some() {
            return Ok(());
        }
        for entry in self.events.iter()? {
            let (id, raw) = entry?;
            if let Some(event) = parse_stored(id.value(), raw.value()) {
                for key in tag_keys(&event) {
                    self.by_tag.insert(key, ())?;
                }
            }
        }
        Ok(())
    }

    fn write(&mut self, serialized: &SerializedEvent) -> DbResult<WriteOutcome> {
        let event = &serialized.event;
        if self.events.get(event.id.as_str())?.is_some() {
            return Ok(WriteOutcome::Duplicate);
        }
        if self.is_deleted(event)? {
            return Ok(WriteOutcome::Deleted);
        }
        if is_replaceable(event.kind) {
            if self.has_newer_version(event)? {
                return Ok(WriteOutcome::Duplicate);
            }
            self.remove_versions(&event.pubkey, event.kind, u64::MAX)?;
        }

        self.insert(serialized)?;
        if event.kind == KIND_DELETION {
            self.apply_deletion(event)?;
        }
        Ok(WriteOutcome::Stored)
    }

    fn insert(&mut self, serialized: &SerializedEvent) -> DbResult<()> {
        let event = &serialized.event;
        self.events
            .insert(event.id.as_str(), serialized.raw.as_bytes())?;
        self.by_kind.insert(kind_key(event), ())?;
        self.by_author.insert(author_key(event), ())?;
        for key in tag_keys(event) {
            self.by_tag.insert(key, ())?;
        }
        Ok(())
    }

    fn remove(&mut self, event: &Event) -> DbResult<()> {
        self.events.remove(event.id.as_str())?;
        self.by_kind.remove(kind_key(event))?;
        self.by_author.remove(author_key(event))?;
        for key in tag_keys(event) {
            self.by_tag.remove(key)?;
        }
        Ok(())
    }

    fn load(&self, id: &str) -> DbResult<Option<Event>> {
        let raw = self.events.get(id)?;
        Ok(raw.and_then(|raw| parse_stored(id, raw.value())))
    }

    fn has_newer_version(&self, event: &Event) -> DbResult<bool> {
        let (pubkey, kind) = (event.pubkey.as_str(), event.kind);
        let from = (pubkey, kind, event.created_at, "");
        for entry in self
            .by_author
            .range(from..=(pubkey, kind, u64::MAX, ID_END))?
        {
            let (key, _) = entry?;
            let (_, _, created_at, id) = key.value();
            if created_at > event.created_at || id < event.id.as_str() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn remove_versions(&mut self, pubkey: &str, kind: u32, until: u64) -> DbResult<()> {
        let mut ids = Vec::new();
        for entry in self
            .by_author
            .range((pubkey, kind, 0, "")..=(pubkey, kind, until, ID_END))?
        {
            ids.push(entry?.0.value().3.to_string());
        }
        for id in ids {
            if let Some(event) = self.load(&id)? {
                self.remove(&event)?;
            }
        }
        Ok(())
    }

    fn apply_deletion(&mut self, deletion: &Event) -> DbResult<()> {
        for id in deletion.tag_values("e") {
            if let Some(target) = self.load(id)?
                && target.pubkey == deletion.pubkey
                && target.kind != KIND_DELETION
            {
                self.remove(&target)?;
            }
        }
        for address in deletion.tag_values("a") {
            if let Some((kind, _)) = address.split_once(':')
                && let Ok(kind) = kind.parse()
                && is_replaceable(kind)
                && address == replaceable_address(kind, &deletion.pubkey)
            {
                self.remove_versions(&deletion.pubkey, kind, deletion.created_at)?;
            }
        }
        Ok(())
    }

    fn is_deleted(&self, event: &Event) -> DbResult<bool> {
        if event.kind == KIND_DELETION {
            return Ok(false);
        }
        if self.has_deletion(&event.pubkey, "e", &event.id, 0)? {
            return Ok(true);
        }
        if !is_replaceable(event.kind) {
            return Ok(false);
        }
        let address = replaceable_address(event.kind, &event.pubkey);
        self.has_deletion(&event.pubkey, "a", &address, event.created_at)
    }

    fn has_deletion(&self, pubkey: &str, tag: &str, value: &str, since: u64) -> DbResult<bool> {
        for entry in self
            .by_tag
            .range((tag, value, since, "")..=(tag, value, u64::MAX, ID_END))?
        {
            let (key, _) = entry?;
            let (_, _, created_at, id) = key.value();
            let deletion = (pubkey, KIND_DELETION, created_at, id);
            if self.by_author.get(deletion)?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn parse_stored(id: &str, raw: &[u8]) -> Option<Event> {
    serde_json::from_slice(raw)
        .inspect_err(|e| eprintln!("corrupt event in db (id={id}): {e}"))
        .ok()
}

fn replaceable_address(kind: u32, pubkey: &str) -> String {
    format!("{kind}:{pubkey}:")
}

fn kind_key(event: &Event) -> (u32, u64, &str) {
    (event.kind, event.created_at, &event.id)
}

fn author_key(event: &Event) -> (&str, u32, u64, &str) {
    (&event.pubkey, event.kind, event.created_at, &event.id)
}

fn tag_keys(event: &Event) -> impl Iterator<Item = (&str, &str, u64, &str)> {
    event
        .tags
        .iter()
        .filter(|tag| is_indexable_tag(tag))
        .map(|tag| {
            (
                tag[0].as_str(),
                tag[1].as_str(),
                event.created_at,
                event.id.as_str(),
            )
        })
}
