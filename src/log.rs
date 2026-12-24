//! Event log (JSONL and stdout) and personal-data retention.
use std::{
    fs::File,
    io::{BufRead, BufReader, BufWriter, Read, Write},
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::{DateTime, Local, TimeDelta};
use serde::{Deserialize, Serialize};

use crate::{lock::Take, origin::Source};

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    file: String,
    /// Days that IP, user-agent and query are kept. 0: never stored.
    pub personal_data_days: u32,
    /// Hits that are kept; the oldest are erased.
    max_events: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self { file: "events.jsonl".into(), personal_data_days: 14, max_events: 100_000 }
    }
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct Event {
    pub time: String,
    pub ip: String,
    /// Where `ip` comes from. The rest are stored as they arrived: they may be forged.
    pub ip_source: Source,
    /// The request carried the secret header of the proxy in front.
    pub ip_verified: bool,
    pub ip_connection: String,
    pub cf_connecting_ip: Option<String>,
    pub x_real_ip: Option<String>,
    pub x_forwarded_for: Option<String>,
    pub method: String,
    pub host: String,
    pub x_forwarded_host: Option<String>,
    pub path: String,
    pub user_agent: String,
    /// The pattern that matched.
    pub trap: String,
    /// Key delivered on this hit.
    pub canary: Option<String>,
    /// Key the visitor brings; masked if it is not a canary of ours.
    pub presented_key: Option<String>,
    pub canary_used: bool,
    /// HTTP status of the response; 0 in a log entry from before it was stored.
    pub status: u16,
    /// What it wrote in the gateway, if stored: the `id` in the prompts file.
    pub prompt: Option<String>,
    /// Line number, counting those already erased: it does not change while the wall stays up.
    #[serde(skip)]
    pub position: u64,
}

impl Event {
    fn anonymize(&mut self) {
        for c in [&mut self.ip, &mut self.ip_connection, &mut self.user_agent] {
            c.clear();
        }
        // The prompt expires at the same time, in its own file.
        for c in [&mut self.cf_connecting_ip, &mut self.x_real_ip, &mut self.x_forwarded_for, &mut self.prompt] {
            *c = None;
        }
        if let Some(i) = self.path.find('?') {
            self.path.truncate(i);
        }
    }

    fn line(&self) -> String {
        serde_json::to_string(self).unwrap_or_default() + "\n"
    }
}

pub struct Log {
    cfg: Config,
    /// With no file (read-only disk, no permissions) stdout remains.
    log: Mutex<Inner>,
}

struct Inner {
    file: Option<File>,
    lines: usize,
    /// Lines erased from the front since it started.
    dropped: u64,
}

impl Log {
    pub fn new(cfg: Config) -> Self {
        let log = open_file(&cfg.file)
            .map_err(|e| eprintln!("{}: {e}. Events will only go to stdout.", cfg.file))
            .ok();
        let lines = File::open(&cfg.file).and_then(|f| count_lines(BufReader::new(f))).unwrap_or(0);
        Self { log: Mutex::new(Inner { file: log, lines, dropped: 0 }), cfg }
    }

    /// With 0 days no IP is stored, not even in memory.
    pub fn keeps_ips(&self) -> bool {
        self.cfg.personal_data_days > 0
    }

    pub fn record(&self, e: &mut Event) {
        if self.cfg.personal_data_days == 0 {
            e.anonymize();
        }
        let line = e.line();
        // If the log fails, it is reported and serving continues.
        let mut log = self.log.take();
        match log.file.as_mut().map(|f| f.write_all(line.as_bytes())) {
            Some(Ok(())) => log.lines += 1,
            Some(Err(e)) => eprintln!("log: {e}"),
            None => {}
        }
        drop(log);
        let _ = std::io::stdout().write_all(line.as_bytes());
    }

    /// The hit on which a canary was delivered, if it is still in the log.
    pub fn leak(&self, canary: &str) -> Option<Event> {
        // Line by line, without parsing the rest: the whole log often does not fit in memory.
        let find = format!("\"canary\":\"{canary}\"");
        let mut f = BufReader::new(File::open(&self.cfg.file).ok()?);
        let mut line = Vec::new();
        while f.read_until(b'\n', &mut line).ok()? > 0 {
            let found = std::str::from_utf8(&line).ok().filter(|l| l.contains(&find));
            if let Some(e) = found.and_then(|l| serde_json::from_str::<Event>(l).ok()) {
                if e.canary.as_deref() == Some(canary) {
                    return Some(e);
                }
            }
            line.clear();
        }
        None
    }

    pub fn events(&self) -> Vec<Event> {
        // The lock is only taken to open: if the file changes while reading, the previous one is kept.
        let (file, dropped) = {
            let log = self.log.take();
            (File::open(&self.cfg.file), log.dropped)
        };
        let mut text = String::new();
        if let Err(e) = file.and_then(|mut f| f.read_to_string(&mut text)) {
            if e.kind() != std::io::ErrorKind::NotFound {
                eprintln!("log: {e}");
            }
        }
        (dropped..)
            .zip(text.lines())
            .filter_map(|(position, l)| Some(Event { position, ..serde_json::from_str(l).ok()? }))
            .collect()
    }

    /// Erases old personal data on start and every 6 hours, and checks every minute whether there are too many hits.
    /// Runs on another thread: with a large file, the site need not wait.
    pub async fn expire(self: Arc<Self>) {
        let mut minute = 0u32;
        loop {
            let r = self.clone();
            let clean = move || {
                if minute == 0 {
                    r.anonymize_old()?;
                }
                r.truncate()
            };
            match tokio::task::spawn_blocking(clean).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => eprintln!("retention: {e}"),
                Err(e) => eprintln!("retention: {e}"),
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
            minute = (minute + 1) % 360;
        }
    }

    /// Keeps the last `max_events` when it goes 10% over, to avoid rewriting too often.
    fn truncate(&self) -> std::io::Result<()> {
        let max = self.cfg.max_events;
        let mut log = self.log.take();
        if log.lines <= max + max / 10 {
            return Ok(());
        }
        let excess = log.lines - max;
        self.replace_file(&mut log, |f, fresh| {
            let mut line = Vec::new();
            for _ in 0..excess {
                line.clear();
                f.read_until(b'\n', &mut line)?;
            }
            std::io::copy(f, fresh)?;
            Ok(true)
        })?;
        log.lines = max;
        log.dropped += excess as u64;
        Ok(())
    }

    /// With the log held: no one writes to the file on its way out. `copy` moves from the old to the new, line
    /// by line, and says whether anything changed.
    fn replace_file(
        &self,
        log: &mut Inner,
        copy: impl FnOnce(&mut BufReader<File>, &mut BufWriter<File>) -> std::io::Result<bool>,
    ) -> std::io::Result<()> {
        let fresh = format!("{}.new", self.cfg.file);
        let mut out = BufWriter::new(File::create(&fresh)?);
        let changed = copy(&mut BufReader::new(File::open(&self.cfg.file)?), &mut out)?;
        out.flush()?;
        if !changed {
            return std::fs::remove_file(&fresh);
        }
        std::fs::rename(&fresh, &self.cfg.file)?;
        log.file = Some(open_file(&self.cfg.file)?);
        Ok(())
    }

    fn anonymize_old(&self) -> std::io::Result<()> {
        let ratelimit = Local::now() - TimeDelta::days(self.cfg.personal_data_days.into());
        let old = |e: &Event| DateTime::parse_from_rfc3339(&e.time).map_or(true, |h| h < ratelimit);
        // With the log held no event comes in while it is being rewritten.
        let mut log = self.log.take();
        if log.file.is_none() {
            return Ok(());
        }
        self.replace_file(&mut log, |f, fresh| {
            let (mut changed, mut l) = (false, Vec::new());
            while f.read_until(b'\n', &mut l)? > 0 {
                // An unreadable line is emptied but still holds its place: the numbers do not move.
                match serde_json::from_slice::<Event>(&l) {
                    Ok(mut e) if old(&e) => {
                        e.anonymize();
                        let line = e.line();
                        changed |= line.as_bytes() != l;
                        fresh.write_all(line.as_bytes())?;
                    }
                    Ok(_) => fresh.write_all(&l)?,
                    Err(_) => {
                        changed |= l != b"\n";
                        fresh.write_all(b"\n")?;
                    }
                }
                l.clear();
            }
            Ok(changed)
        })
    }
}

fn count_lines(mut f: impl BufRead) -> std::io::Result<usize> {
    let mut n = 0;
    loop {
        let b = f.fill_buf()?;
        let read_buf = b.len();
        if read_buf == 0 {
            return Ok(n);
        }
        n += b.iter().filter(|b| **b == b'\n').count();
        f.consume(read_buf);
    }
}

fn open_file(file: &str) -> std::io::Result<File> {
    File::options().create(true).append(true).open(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(max: usize) -> Log {
        let dir = std::env::temp_dir().join(format!("canarywall-registro-{:x}", rand::random::<u128>()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("events.jsonl").to_str().unwrap().to_string();
        Log::new(Config { file, max_events: max, ..Default::default() })
    }

    fn record(r: &Log, from: usize, to: usize) {
        for i in from..to {
            let time = Local::now().to_rfc3339();
            r.record(&mut Event { time, path: format!("/{i}"), status: 200, ..Default::default() });
        }
    }

    #[test]
    fn the_file_does_not_grow_forever_and_each_hit_keeps_its_number() {
        let r = log(100);
        record(&r, 0, 110);
        r.truncate().unwrap();
        assert_eq!(r.events().len(), 110, "with a margin, to avoid rewriting on every hit");
        record(&r, 110, 115);
        r.truncate().unwrap();
        record(&r, 115, 118);
        let ev = r.events();
        assert_eq!(ev.len(), 103);
        for (e, n) in ev.iter().zip(15u64..) {
            assert_eq!((e.position, &e.path, e.status), (n, &format!("/{n}"), 200));
        }
    }

    #[test]
    fn on_start_it_counts_what_was_already_there() {
        let r = log(100);
        record(&r, 0, 130);
        let other = Log::new(Config { file: r.cfg.file.clone(), max_events: 100, ..Default::default() });
        other.truncate().unwrap();
        assert_eq!(other.events().len(), 100);
        assert_eq!(other.events()[0].path, "/30");
    }

    #[test]
    fn an_old_log_entry_does_not_report_the_status() {
        let e: Event = serde_json::from_str(r#"{"hora":"x","ruta":"/.env"}"#).unwrap();
        assert_eq!(e.status, 0);
    }

    #[test]
    fn finds_the_leak_of_each_canary() {
        let r = log(1000);
        assert!(r.leak("sk-a").is_none(), "with nothing recorded");
        record(&r, 0, 50);
        for (n, c) in ["sk-a", "sk-ab"].iter().enumerate() {
            r.record(&mut Event { canary: Some(c.to_string()), path: format!("/f{n}"), ..Default::default() });
        }
        // Writing it elsewhere does not count as a leak.
        let falso = r#"x","canary":"sk-z"#;
        r.record(&mut Event { user_agent: falso.into(), presented_key: Some("sk-ab".into()), ..Default::default() });
        record(&r, 50, 60);
        assert_eq!(r.leak("sk-a").unwrap().path, "/f0");
        assert_eq!(r.leak("sk-ab").unwrap().path, "/f1");
        assert!(r.leak("sk-z").is_none());
    }

    #[test]
    fn old_data_is_anonymized_without_moving_the_numbers() {
        let r = log(1000);
        let hace = |days| (Local::now() - TimeDelta::days(days)).to_rfc3339();
        for (days, path) in [(30, "/old?a=1"), (1, "/new?a=1")] {
            r.record(&mut Event { time: hace(days), ip: "203.0.113.1".into(), path: path.into(), ..Default::default() });
        }
        std::fs::File::options().append(true).open(&r.cfg.file).unwrap().write_all(b"rota\n").unwrap();
        record(&r, 0, 1);
        r.anonymize_old().unwrap();
        let ev = r.events();
        assert_eq!((ev[0].ip.as_str(), ev[0].path.as_str()), ("", "/old"));
        assert_eq!((ev[1].ip.as_str(), ev[1].path.as_str()), ("203.0.113.1", "/new?a=1"));
        assert_eq!((ev.len(), ev[2].position), (3, 3), "the broken line still holds its place");
        // New entries go to the new file, and with no change it is left untouched.
        record(&r, 1, 2);
        r.anonymize_old().unwrap();
        assert_eq!(r.events().len(), 4);
        assert!(!std::path::Path::new(&format!("{}.new", r.cfg.file)).exists());
    }
}
