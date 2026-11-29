use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

/// Hybrid Logical Clock timestamp providing causal + total deterministic ordering
/// across offline desktop (CachyOS) and mobile (Android) edits.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct HlcTimestamp {
    pub wall_ms: u64,
    pub logical: u32,
    pub node_id: u64,
}

impl Ord for HlcTimestamp {
    fn cmp(&self, other: &Self) -> Ordering {
        self.wall_ms
            .cmp(&other.wall_ms)
            .then_with(|| self.logical.cmp(&other.logical))
            .then_with(|| self.node_id.cmp(&other.node_id))
    }
}

impl PartialOrd for HlcTimestamp {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct HlcClock {
    node_id: u64,
    last: HlcTimestamp,
}

impl HlcClock {
    pub fn new(node_id: u64) -> Self {
        Self {
            node_id,
            last: HlcTimestamp {
                wall_ms: 0,
                logical: 0,
                node_id,
            },
        }
    }

    pub fn from_state(node_id: u64, last: HlcTimestamp) -> Self {
        Self { node_id, last }
    }

    pub fn node_id(&self) -> u64 {
        self.node_id
    }

    pub fn last(&self) -> HlcTimestamp {
        self.last
    }

    pub fn tick(&mut self) -> HlcTimestamp {
        self.tick_at(now_unix_ms())
    }

    pub fn tick_at(&mut self, physical_ms: u64) -> HlcTimestamp {
        if physical_ms > self.last.wall_ms {
            self.last = HlcTimestamp {
                wall_ms: physical_ms,
                logical: 0,
                node_id: self.node_id,
            };
        } else {
            self.last = HlcTimestamp {
                wall_ms: self.last.wall_ms,
                logical: self.last.logical.saturating_add(1),
                node_id: self.node_id,
            };
        }
        self.last
    }

    pub fn receive(&mut self, remote: HlcTimestamp) -> HlcTimestamp {
        self.receive_at(remote, now_unix_ms())
    }

    pub fn receive_at(&mut self, remote: HlcTimestamp, physical_ms: u64) -> HlcTimestamp {
        let max_wall = physical_ms.max(self.last.wall_ms).max(remote.wall_ms);
        let logical = if max_wall == self.last.wall_ms && max_wall == remote.wall_ms {
            self.last.logical.max(remote.logical).saturating_add(1)
        } else if max_wall == self.last.wall_ms {
            self.last.logical.saturating_add(1)
        } else if max_wall == remote.wall_ms {
            remote.logical.saturating_add(1)
        } else {
            0
        };
        self.last = HlcTimestamp {
            wall_ms: max_wall,
            logical,
            node_id: self.node_id,
        };
        self.last
    }
}
