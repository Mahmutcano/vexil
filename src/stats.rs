//! Counters, the recent-event ring buffer and admin overrides.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use dashmap::DashMap;
use serde::Serialize;

use crate::botauth::unix_now;
use crate::config::Action;

#[derive(Default)]
pub struct Counters {
    pub requests: AtomicU64,
    pub allowed: AtomicU64,
    pub challenged: AtomicU64,
    pub challenges_solved: AtomicU64,
    pub challenges_failed: AtomicU64,
    pub denied: AtomicU64,
    pub labyrinth: AtomicU64,
    pub verified_bots: AtomicU64,
    pub spoofed: AtomicU64,
    pub traps: AtomicU64,
    pub shared_cookies: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub decision_micros_total: AtomicU64,
}

fn inc(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    pub ts: i64,
    pub ip: String,
    pub method: String,
    pub path: String,
    pub user_agent: String,
    pub action: Action,
    pub enforced: bool,
    pub score: u32,
    pub bot: Option<String>,
    pub reasons: Vec<String>,
}

pub struct Stats {
    pub started: Instant,
    pub c: Counters,
    pub per_bot: DashMap<String, u64>,
    events: Mutex<VecDeque<Event>>,
    pub overrides: DashMap<IpAddr, (Action, i64)>,
    pub traps: DashMap<IpAddr, i64>,
}

const EVENT_CAP: usize = 2000;

impl Default for Stats {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            c: Counters::default(),
            per_bot: DashMap::new(),
            events: Mutex::new(VecDeque::with_capacity(EVENT_CAP)),
            overrides: DashMap::new(),
            traps: DashMap::new(),
        }
    }
}

impl Stats {
    pub fn record(&self, ev: Event, micros: u64) {
        inc(&self.c.requests);
        self.c
            .decision_micros_total
            .fetch_add(micros, Ordering::Relaxed);
        if ev.enforced {
            match ev.action {
                Action::Allow => inc(&self.c.allowed),
                Action::Challenge => inc(&self.c.challenged),
                Action::Deny => inc(&self.c.denied),
                Action::Labyrinth => inc(&self.c.labyrinth),
            }
        } else {
            inc(&self.c.allowed);
        }
        if let Some(b) = &ev.bot {
            *self.per_bot.entry(b.clone()).or_insert(0) += 1;
        }
        if let Ok(mut q) = self.events.lock() {
            if q.len() >= EVENT_CAP {
                q.pop_front();
            }
            q.push_back(ev);
        }
    }

    pub fn recent(&self, limit: usize, only_flagged: bool) -> Vec<Event> {
        match self.events.lock() {
            Ok(q) => q
                .iter()
                .rev()
                .filter(|e| {
                    !only_flagged || e.action != Action::Allow || e.score > 0 || e.bot.is_some()
                })
                .take(limit)
                .cloned()
                .collect(),
            Err(_) => vec![],
        }
    }

    pub fn override_for(&self, ip: IpAddr) -> Option<Action> {
        let now = unix_now();
        let hit = self.overrides.get(&ip).map(|e| *e);
        match hit {
            Some((a, exp)) if exp == 0 || exp > now => Some(a),
            Some(_) => {
                self.overrides.remove(&ip);
                None
            }
            None => None,
        }
    }

    pub fn mark_trap(&self, ip: IpAddr, ttl: u64) {
        if self.traps.insert(ip, unix_now() + ttl as i64).is_none() {
            inc(&self.c.traps);
        }
    }

    pub fn is_trapped(&self, ip: IpAddr) -> bool {
        self.traps
            .get(&ip)
            .map(|e| *e > unix_now())
            .unwrap_or(false)
    }

    pub fn gc(&self) {
        let now = unix_now();
        self.traps.retain(|_, e| *e > now);
        self.overrides.retain(|_, (_, e)| *e == 0 || *e > now);
    }

    pub fn snapshot(&self, extra: serde_json::Value) -> serde_json::Value {
        let g = |c: &AtomicU64| c.load(Ordering::Relaxed);
        let req = g(&self.c.requests);
        let mut bots: Vec<(String, u64)> = self
            .per_bot
            .iter()
            .map(|e| (e.key().clone(), *e.value()))
            .collect();
        bots.sort_by_key(|b| std::cmp::Reverse(b.1));
        bots.truncate(25);
        serde_json::json!({
            "uptime_secs": self.started.elapsed().as_secs(),
            "requests": req,
            "allowed": g(&self.c.allowed),
            "challenged": g(&self.c.challenged),
            "challenges_solved": g(&self.c.challenges_solved),
            "challenges_failed": g(&self.c.challenges_failed),
            "denied": g(&self.c.denied),
            "labyrinth": g(&self.c.labyrinth),
            "verified_bots": g(&self.c.verified_bots),
            "spoofed": g(&self.c.spoofed),
            "traps": g(&self.c.traps),
            "shared_cookies_revoked": g(&self.c.shared_cookies),
            "upstream_errors": g(&self.c.upstream_errors),
            "avg_decision_micros": g(&self.c.decision_micros_total).checked_div(req).unwrap_or(0),
            "active_traps": self.traps.len(),
            "bots": bots.into_iter().map(|(name, count)| serde_json::json!({"name": name, "count": count})).collect::<Vec<_>>(),
            "runtime": extra,
        })
    }

    pub fn inc_solved(&self) {
        inc(&self.c.challenges_solved)
    }
    pub fn inc_failed(&self) {
        inc(&self.c.challenges_failed)
    }
    pub fn inc_verified(&self) {
        inc(&self.c.verified_bots)
    }
    pub fn inc_spoofed(&self) {
        inc(&self.c.spoofed)
    }
    pub fn inc_shared(&self) {
        inc(&self.c.shared_cookies)
    }
    pub fn inc_upstream_error(&self) {
        inc(&self.c.upstream_errors)
    }
}
