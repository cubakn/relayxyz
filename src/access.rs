use std::collections::HashSet;

use crate::event::Event;

const DM_KINDS: [u32; 2] = [4, 1059];

pub struct ReadAccess<'a> {
    authed: Option<&'a HashSet<String>>,
}

impl<'a> ReadAccess<'a> {
    pub fn unrestricted() -> Self {
        Self { authed: None }
    }

    pub fn for_pubkeys(authed: &'a HashSet<String>) -> Self {
        Self {
            authed: Some(authed),
        }
    }

    /// False if this client can't read any event of `kind`, whoever wrote it.
    pub fn can_read_kind(&self, kind: u32) -> bool {
        !DM_KINDS.contains(&kind) || self.authed.is_none_or(|authed| !authed.is_empty())
    }

    pub fn can_read(&self, event: &Event) -> bool {
        let Some(authed) = self.authed else {
            return true;
        };
        !DM_KINDS.contains(&event.kind)
            || authed.contains(&event.pubkey)
            || event.tag_values("p").any(|p| authed.contains(p))
    }
}
