use std::collections::HashMap;

use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, Visitor};

use crate::event::{Event, is_indexable_name};

const MAX_FILTER_LIST: usize = 50;

#[derive(Debug, Clone)]
pub struct Filter {
    pub ids: Option<Vec<String>>,
    pub authors: Option<Vec<String>>,
    pub kinds: Option<Vec<u32>>,
    pub since: Option<u64>,
    pub until: Option<u64>,
    pub limit: Option<u32>,
    pub generic_tags: HashMap<String, Vec<String>>,
    /// Set by a tag filter we can't index. Ignoring it would match every event instead.
    pub never_match: bool,
}

impl<'de> Deserialize<'de> for Filter {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_map(FilterVisitor)
    }
}

struct FilterVisitor;

impl<'de> Visitor<'de> for FilterVisitor {
    type Value = Filter;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        formatter.write_str("a filter object")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut ids = None;
        let mut authors = None;
        let mut kinds = None;
        let mut since = None;
        let mut until = None;
        let mut limit = None;
        let mut generic_tags = HashMap::new();
        let mut never_match = false;

        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "ids" => ids = Some(map.next_value()?),
                "authors" => authors = Some(map.next_value()?),
                "kinds" => kinds = Some(map.next_value()?),
                "since" => since = Some(map.next_value()?),
                "until" => until = Some(map.next_value()?),
                "limit" => limit = Some(map.next_value()?),
                _ => match key.strip_prefix('#') {
                    Some(name) if is_indexable_name(name) => {
                        generic_tags.insert(name.to_string(), map.next_value()?);
                    }
                    tag => {
                        map.next_value::<de::IgnoredAny>()?;
                        never_match |= tag.is_some();
                    }
                },
            }
        }

        Ok(Filter {
            ids,
            authors,
            kinds,
            since,
            until,
            limit,
            generic_tags,
            never_match,
        })
    }
}

impl Filter {
    pub fn is_oversized(&self) -> bool {
        fn too_long<T>(opt: &Option<Vec<T>>) -> bool {
            opt.as_ref().is_some_and(|v| v.len() > MAX_FILTER_LIST)
        }
        too_long(&self.ids)
            || too_long(&self.authors)
            || too_long(&self.kinds)
            || self
                .generic_tags
                .values()
                .any(|v| v.len() > MAX_FILTER_LIST)
    }

    pub fn matches_event(&self, event: &Event) -> bool {
        !self.never_match
            && matches_prefix(&self.ids, &event.id)
            && matches_prefix(&self.authors, &event.pubkey)
            && self.kinds.as_ref().is_none_or(|k| k.contains(&event.kind))
            && self.since.is_none_or(|since| event.created_at >= since)
            && self.until.is_none_or(|until| event.created_at <= until)
            && self.generic_tags.iter().all(|(name, wanted)| {
                event
                    .tag_values(name)
                    .any(|value| wanted.iter().any(|w| w == value))
            })
    }
}

fn matches_prefix(prefixes: &Option<Vec<String>>, value: &str) -> bool {
    prefixes.as_ref().is_none_or(|prefixes| {
        prefixes
            .iter()
            .any(|p| !p.is_empty() && value.starts_with(p.as_str()))
    })
}

pub struct Subscription {
    pub filters: Vec<Filter>,
}

impl Subscription {
    pub fn matches(&self, event: &Event) -> bool {
        self.filters.iter().any(|f| f.matches_event(event))
    }
}
