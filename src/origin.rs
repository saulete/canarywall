//! Who the visitor is when there are proxies in front.
//!
//! A header like CF-Connecting-IP can be written by anyone who reaches the wall without going
//! through Cloudflare. Checking whether the connection comes from a Cloudflare IP is not enough: with a platform
//! in between, the connection is always the platform's, and those IPs are shared by all its customers.
//! That is why a secret header, added only by Cloudflare, is required.
use std::net::IpAddr;

use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};

use crate::canary::const_eq;

#[derive(Deserialize, Serialize, Clone, Copy, Default, PartialEq, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    CfConnectingIp,
    XRealIp,
    XForwardedFor,
    #[default]
    Connection,
}

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// The first one carrying a valid IP is used; if none, the connection.
    pub sources: Option<Vec<Source>>,
    /// Trusted proxies that each add an entry to X-Forwarded-For.
    pub xff_hops: usize,
    /// Header the proxy in front uses to prove it is really itself.
    pub secret_header: String,
    /// Its value. Better via CANARYWALL_ORIGIN_SECRET.
    #[serde(serialize_with = "crate::settings::is_set")]
    pub secret: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            sources: None,
            xff_hops: 1,
            secret_header: "x-origin-auth".into(),
            secret: None,
        }
    }
}

#[derive(Debug)]
pub struct Origin {
    pub ip: IpAddr,
    pub source: Source,
    pub connection: IpAddr,
    /// The request carries the secret header: it comes from the proxy in front.
    pub verified: bool,
    /// It looks like a proxy's IP, not the visitor's: no good for rate limiting.
    pub dubious: bool,
    /// Its X-Forwarded-* headers count. With a secret configured, only those of whoever carries it.
    pub reliable: bool,
}

impl Config {
    pub fn validate(&mut self) -> Result<(), String> {
        if self.xff_hops == 0 {
            return Err("`xff_hops` must be 1 or more".into());
        }
        self.secret = self.secret.take().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        if self.secret.as_ref().is_some_and(|s| s.len() < 32) {
            return Err("the origin secret needs 32 characters or more".into());
        }
        if self.secret.is_none() && self.list().contains(&Source::CfConnectingIp) {
            eprintln!(
                "origin: without CANARYWALL_ORIGIN_SECRET, CF-Connecting-IP is not used, because \
                 anyone could forge it. See examples/cloudflare.toml."
            );
        }
        Ok(())
    }

    fn list(&self) -> &[Source] {
        self.sources.as_deref().unwrap_or_default()
    }

    pub fn resolve(&self, headers: &HeaderMap, connection: IpAddr) -> Origin {
        let verified = self.verifies(headers);
        // With a secret, whoever does not carry it does not come via the proxy: none of its headers count.
        let reliable = verified || self.secret.is_none();
        let found = self.list().iter().find_map(|&f| {
            let ip = match f {
                Source::CfConnectingIp if verified => single(headers, "cf-connecting-ip"),
                Source::XRealIp if reliable => single(headers, "x-real-ip"),
                Source::XForwardedFor if reliable => self.hop(headers),
                Source::Connection => Some(connection),
                _ => None,
            }?;
            Some((ip.to_canonical(), f))
        });
        let (ip, source) = found.unwrap_or((connection, Source::Connection));
        // Whoever sets only "connection" says there is no proxy in front: they are believed.
        let direct = self.list() == [Source::Connection];
        let forwarded = ["cf-connecting-ip", "x-real-ip", "x-forwarded-for", "forwarded", "via"]
            .iter()
            .any(|n| headers.contains_key(*n));
        let dubious = source == Source::Connection && !direct && (forwarded || is_internal(ip));
        Origin { ip, source, connection, verified, dubious, reliable }
    }

    fn verifies(&self, headers: &HeaderMap) -> bool {
        let Some(secret) = &self.secret else {
            return false;
        };
        let mut values = headers.get_all(&self.secret_header).iter();
        let (Some(v), None) = (values.next(), values.next()) else {
            return false;
        };
        const_eq(v.as_bytes(), secret.as_bytes())
    }

    /// Counts from the right: what is on the left could have been written by the visitor.
    /// With fewer entries than hops, the request did not arrive by the expected path.
    fn hop(&self, headers: &HeaderMap) -> Option<IpAddr> {
        let xff = join(headers, "x-forwarded-for")?;
        let entries: Vec<&str> = xff.split(',').map(str::trim).collect();
        entries[entries.len().checked_sub(self.xff_hops)?].parse().ok()
    }
}

fn is_internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || (a == 100 && b & 0xC0 == 64)
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// A repeated header is suspicious: it is not used.
fn single(headers: &HeaderMap, name: &str) -> Option<IpAddr> {
    let mut every = headers.get_all(name).iter();
    let v = every.next()?;
    if every.next().is_some() {
        return None;
    }
    v.to_str().ok()?.trim().parse().ok()
}

/// All the lines of a header, in order and comma-separated.
pub fn join(headers: &HeaderMap, name: &str) -> Option<String> {
    let v: Vec<_> = headers
        .get_all(name)
        .iter()
        .map(|v| String::from_utf8_lossy(v.as_bytes()))
        .collect();
    (!v.is_empty()).then(|| v.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderName, HeaderValue};

    const SECRET: &str = "0123456789abcdef0123456789abcdef";
    const EDGE: &str = "100.64.0.9";

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (n, v) in pairs {
            h.append(n.parse::<HeaderName>().unwrap(), HeaderValue::from_str(v).unwrap());
        }
        h
    }

    fn config(sources: &[Source], hops: usize, secret: Option<&str>) -> Config {
        Config {
            sources: Some(sources.to_vec()),
            xff_hops: hops,
            secret: secret.map(Into::into),
            ..Default::default()
        }
    }

    fn cloudflare() -> Config {
        use Source::*;
        config(&[CfConnectingIp, XForwardedFor, Connection], 2, Some(SECRET))
    }

    fn ip(c: &Config, pairs: &[(&str, &str)]) -> (String, Source) {
        let o = c.resolve(&headers(pairs), EDGE.parse().unwrap());
        (o.ip.to_string(), o.source)
    }

    #[test]
    fn cf_counts_with_the_secret() {
        let o = [("cf-connecting-ip", "203.0.113.7"), ("x-origin-auth", SECRET)];
        assert_eq!(ip(&cloudflare(), &o), ("203.0.113.7".into(), Source::CfConnectingIp));
        assert!(cloudflare().resolve(&headers(&o), EDGE.parse().unwrap()).verified);
    }

    #[test]
    fn without_the_secret_no_header_counts() {
        let fake = [
            ("cf-connecting-ip", "6.6.6.6"),
            ("x-real-ip", "6.6.6.6"),
            ("x-forwarded-for", "6.6.6.6, 6.6.6.6, 6.6.6.6"),
        ];
        assert_eq!(ip(&cloudflare(), &fake), (EDGE.into(), Source::Connection));
        for bad in ["", "x", &SECRET[1..], &SECRET.to_uppercase()] {
            let mut hdrs = fake.to_vec();
            hdrs.push(("x-origin-auth", bad));
            assert_eq!(ip(&cloudflare(), &hdrs), (EDGE.into(), Source::Connection), "{bad}");
        }
    }

    #[test]
    fn a_repeated_secret_does_not_count() {
        let o = [("cf-connecting-ip", "6.6.6.6"), ("x-origin-auth", "x"), ("x-origin-auth", SECRET)];
        assert_eq!(ip(&cloudflare(), &o).1, Source::Connection);
    }

    #[test]
    fn cf_without_a_configured_secret_never_counts() {
        let c = config(&[Source::CfConnectingIp], 1, None);
        let o = [("cf-connecting-ip", "6.6.6.6"), ("x-origin-auth", "")];
        assert_eq!(ip(&c, &o), (EDGE.into(), Source::Connection));
    }

    #[test]
    fn cf_repeated_or_invalid_falls_through_to_the_next() {
        let base = [("x-origin-auth", SECRET), ("x-forwarded-for", "203.0.113.7, 172.67.0.9")];
        for extra in [
            vec![("cf-connecting-ip", "<script>")],
            vec![("cf-connecting-ip", "1.1.1.1"), ("cf-connecting-ip", "2.2.2.2")],
        ] {
            let every: Vec<_> = base.iter().copied().chain(extra).collect();
            assert_eq!(ip(&cloudflare(), &every), ("203.0.113.7".into(), Source::XForwardedFor));
        }
    }

    #[test]
    fn xff_is_counted_from_the_right() {
        let f = |hops, xff| ip(&config(&[Source::XForwardedFor], hops, None), &[("x-forwarded-for", xff)]);
        assert_eq!(f(1, "6.6.6.6, 203.0.113.7").0, "203.0.113.7");
        assert_eq!(f(2, "6.6.6.6, 203.0.113.7, 10.0.0.1").0, "203.0.113.7");
        assert_eq!(f(1, "2001:db8::1").0, "2001:db8::1");
        assert_eq!(f(1, "::ffff:203.0.113.7").0, "203.0.113.7");
        // Fewer entries than hops, empty or garbage: the connection.
        for (hops, xff) in [(2, "6.6.6.6"), (1, ""), (1, "a, b"), (1, "203.0.113.7,"), (1, "1.2.3.4:80")] {
            assert_eq!(f(hops, xff), (EDGE.into(), Source::Connection), "{xff}");
        }
    }

    #[test]
    fn xff_across_several_lines_is_a_single_list() {
        let c = config(&[Source::XForwardedFor], 1, None);
        let o = [("x-forwarded-for", "6.6.6.6"), ("x-forwarded-for", "203.0.113.7")];
        assert_eq!(ip(&c, &o).0, "203.0.113.7");
    }

    #[test]
    fn dubious_only_if_it_looks_like_a_proxy() {
        let public_ip: IpAddr = "203.0.113.7".parse().unwrap();
        let internal_ip: IpAddr = "172.17.0.1".parse().unwrap();
        let xff = headers(&[("x-forwarded-for", "garbage")]);
        let empty = HeaderMap::new();
        let defaults = Config::default();
        assert!(!defaults.resolve(&empty, public_ip).dubious);
        assert!(defaults.resolve(&xff, public_ip).dubious);
        assert!(defaults.resolve(&empty, internal_ip).dubious);
        // Whoever declares there is no proxy in front lets no one slip away.
        assert!(!config(&[Source::Connection], 1, None).resolve(&xff, internal_ip).dubious);
    }

    #[test]
    fn validate_rejects_what_it_cannot_protect() {
        assert!(config(&[], 0, None).validate().is_err());
        assert!(config(&[], 1, Some("corto")).validate().is_err());
        let mut empty = config(&[], 1, Some("  "));
        assert!(empty.validate().is_ok() && empty.secret.is_none());
        assert!(cloudflare().validate().is_ok());
    }
}
