//! Alert when someone uses a canary: a highlighted line in stdout and, if set, a webhook.
use std::{
    collections::HashMap,
    io::Write,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Semaphore;

use crate::{
    lock::Take,
    log::{Event, Log},
};

const MINUTE: Duration = Duration::from_secs(60);
/// Across all canaries. Each alert scans the log: without this cap, using thousands at once would take the wall down.
const PER_MINUTE: u32 = 30;

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Better via CANARYWALL_ALERT_WEBHOOK: the URL is usually secret.
    #[serde(serialize_with = "crate::settings::is_set")]
    pub webhook: Option<String>,
    /// At most one alert per canary within this window.
    every_minutes: u64,
}

impl Default for Config {
    fn default() -> Self {
        Self { webhook: None, every_minutes: 60 }
    }
}

pub struct Alert {
    cfg: Config,
    client: reqwest::Client,
    status: Mutex<Status>,
    /// One log search at a time; at most a couple of minutes' worth wait.
    turn: Semaphore,
}

#[derive(Default)]
struct Status {
    alerted: HashMap<String, Instant>,
    /// When the current minute started and how many alerts it has had.
    minute: Option<(Instant, u32)>,
}

enum Trigger {
    Fire,
    /// The cap has just been reached.
    FireAtCap,
    Skip,
}

impl Status {
    fn due(&mut self, canary: &str, deadline: Duration, now: Instant) -> Trigger {
        let hace = |t: &Instant| now.saturating_duration_since(*t);
        if self.alerted.get(canary).is_some_and(|t| hace(t) < deadline) {
            return Trigger::Skip;
        }
        let (start, n) = self.minute.filter(|(t, _)| hace(t) < MINUTE).unwrap_or((now, 0));
        self.minute = Some((start, n.saturating_add(1)));
        if n >= PER_MINUTE {
            // It does not mark itself as alerted: if used again after the minute, it alerts.
            return if n == PER_MINUTE { Trigger::FireAtCap } else { Trigger::Skip };
        }
        // With the per-minute cap, only one window's worth fits here.
        self.alerted.retain(|_, t| hace(t) < deadline);
        self.alerted.insert(canary.into(), now);
        Trigger::Fire
    }
}

impl Alert {
    pub fn new(mut cfg: Config, client: reqwest::Client) -> Self {
        cfg.webhook = cfg.webhook.filter(|w| !w.trim().is_empty());
        Self { cfg, client, status: Mutex::default(), turn: Semaphore::new(1) }
    }

    /// `use`: the event of whoever presents the key now.
    pub fn canary_used(self: Arc<Self>, usage: Event, log: Arc<Log>) {
        let deadline = Duration::from_secs(self.cfg.every_minutes * 60);
        let canary = usage.presented_key.clone().unwrap_or_default();
        let due = self.status.take().due(&canary, deadline, Instant::now());
        match due {
            Trigger::Skip => return,
            Trigger::Fire => {}
            Trigger::FireAtCap => {
                let text = format!(
                    "canarywall: more than {PER_MINUTE} canaries used in a minute. Until it passes the other \
                     alerts stay silent; every use is still in the log."
                );
                tokio::spawn(async move { self.send(json!({ "text": text })).await });
                return;
            }
        }
        // In the background: the attacker must not notice the wait.
        tokio::spawn(async move {
            let leak = {
                let _turno = self.turn.acquire().await;
                tokio::task::spawn_blocking(move || log.leak(&canary)).await.ok().flatten()
            };
            self.notify(usage, leak).await;
        });
    }

    async fn notify(&self, usage: Event, leak: Option<Event>) {
        let ip = |e: &Event| if e.ip.is_empty() { "IP not stored".into() } else { e.ip.clone() };
        let origin = match &leak {
            Some(f) => format!("leaked in {} to {} on {}", f.trap, ip(f), f.time),
            None => "the hit where it leaked is no longer in the log".into(),
        };
        let text = format!(
            "canarywall: a canary is in use. Presented by {} at {}; {origin}.",
            ip(&usage),
            usage.trap
        );
        self.send(json!({ "text": text, "usage": usage, "leak": leak })).await;
    }

    async fn send(&self, payload: Value) {
        let _ = writeln!(std::io::stdout(), "*** ALERT *** {payload}");

        if let Some(url) = &self.cfg.webhook {
            let sending = self
                .client
                .post(url)
                .timeout(Duration::from_secs(5))
                .header("content-type", "application/json")
                .body(payload.to_string());
            if let Err(e) = sending.send().await.and_then(|r| r.error_for_status()) {
                eprintln!("alert webhook: {:?}", e.without_url());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_minute_cap_and_one_per_canary() {
        let (mut e, t, deadline) = (Status::default(), Instant::now(), Duration::from_secs(3600));
        let mut notify = |c: &str, s: u64| matches!(e.due(c, deadline, t + Duration::from_secs(s)), Trigger::Fire);
        assert!(notify("a", 0) && !notify("a", 1), "one per canary");
        assert_eq!((1..100).filter(|i| notify(&format!("b{i}"), 2)).count(), 29);
        assert!(!notify("silent", 59) && notify("silent", 61), "the silenced one alerts afterwards");
        assert!(!notify("a", 3599) && notify("a", 3600));
    }

    #[test]
    fn the_cap_is_announced_once_per_minute() {
        let (mut e, t) = (Status::default(), Instant::now());
        let mut caps = 0;
        for i in 0..200u64 {
            let now = t + Duration::from_secs(i / 100 * 60);
            caps += u32::from(matches!(e.due(&i.to_string(), MINUTE, now), Trigger::FireAtCap));
        }
        assert_eq!(caps, 2);
    }

    #[test]
    fn what_is_remembered_does_not_grow_forever() {
        let (mut e, t) = (Status::default(), Instant::now());
        for i in 0..100_000u64 {
            e.due(&i.to_string(), MINUTE, t + Duration::from_millis(i * 10));
        }
        assert!(e.alerted.len() <= 60, "{}", e.alerted.len());
    }
}
