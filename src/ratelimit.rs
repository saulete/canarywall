//! Ritmo por IP, generoso y orientativo. No es un WAF: ante la duda, deja pasar.
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Mutex, Once},
    time::{Duration, Instant},
};

use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};

use crate::{lock::Take, origin::Origin};

const MAX_IPS: usize = 50_000;
/// Si en este tiempo ha llegado algo verificado, el proxy de delante funciona.
const PROXY_ALIVE: Duration = Duration::from_secs(600);

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Peticiones por minuto y por IP; también es la ráfaga máxima. 0: sin límite.
    per_minute: u32,
    /// Cabecera que vale "true" en bots verificados. Vacía: nadie está exento.
    pub verified_bot_header: String,
}

impl Default for Config {
    fn default() -> Self {
        Self { per_minute: 1200, verified_bot_header: String::new() }
    }
}

pub struct Limiter {
    cfg: Config,
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
    warned: Once,
    verified: Mutex<Option<Instant>>,
}

impl Limiter {
    pub fn new(cfg: Config) -> Self {
        Self { cfg, buckets: Mutex::default(), warned: Once::new(), verified: Mutex::default() }
    }

    pub fn allow(&self, origin: &Origin, headers: &HeaderMap, now: Instant) -> bool {
        // Solo cuenta la marca de quien viene por el proxy: las demás son inventadas.
        if self.cfg.per_minute == 0 || (origin.verified && self.is_verified_bot(headers)) {
            return true;
        }
        if origin.verified {
            *self.verified.take() = Some(now);
        }
        // Una IP dudosa no se limita, para no castigar a todos los que comparten proxy. Pero si
        // el proxy de delante se está identificando, lo que llega sin identificar se lo ha saltado.
        let proxy_alive = (*self.verified.take())
            .is_some_and(|t| now.saturating_duration_since(t) < PROXY_ALIVE);
        if origin.dubious && (origin.verified || !proxy_alive) {
            self.warned.call_once(|| {
                eprintln!(
                    "límite por IP: hay visitas cuya IP parece la de un proxy; no se les aplica. \
                     Revisa [origin] en la config."
                )
            });
            return true;
        }
        let cap = f64::from(self.cfg.per_minute);
        let remaining = |(tokens, seen): (f64, Instant)| {
            (tokens + now.saturating_duration_since(seen).as_secs_f64() * cap / 60.0).min(cap)
        };
        let ip = network(origin.ip);
        let mut buckets = self.buckets.take();
        if buckets.len() >= MAX_IPS && !buckets.contains_key(&ip) {
            buckets.retain(|_, c| remaining(*c) < cap);
            if buckets.len() >= MAX_IPS {
                return true;
            }
        }
        let bucket = buckets.entry(ip).or_insert((cap, now));
        let tokens = remaining(*bucket);
        let pasa = tokens >= 1.0;
        *bucket = (if pasa { tokens - 1.0 } else { tokens }, now);
        pasa
    }

    fn is_verified_bot(&self, headers: &HeaderMap) -> bool {
        let name = &self.cfg.verified_bot_header;
        !name.is_empty()
            && headers.get(name).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"true"))
    }
}

/// En IPv6 un mismo visitante suele tener un /64 entero.
fn network(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & (!0u128 << 64)).into(),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::origin::Source;

    fn ratelimit(per_minute: u32) -> Limiter {
        Limiter::new(Config { per_minute, verified_bot_header: "cf-verified-bot".into() })
    }

    fn from_ip(ip: &str) -> Origin {
        let ip: IpAddr = ip.parse().unwrap();
        Origin { ip, source: Source::Connection, connection: ip, verified: false, dubious: false, reliable: true }
    }

    fn pasan(l: &Limiter, o: &Origin, n: usize, now: Instant) -> usize {
        (0..n).filter(|_| l.allow(o, &HeaderMap::new(), now)).count()
    }

    #[test]
    fn rafaga_y_recarga() {
        let (l, o, t) = (ratelimit(60), from_ip("203.0.113.7"), Instant::now());
        assert_eq!(pasan(&l, &o, 100, t), 60);
        assert_eq!(pasan(&l, &o, 100, t + Duration::from_secs(10)), 10);
        // La recarga no pasa del tope por mucho que se espere.
        assert_eq!(pasan(&l, &o, 100, t + Duration::from_secs(3600)), 60);
    }

    #[test]
    fn cada_ip_tiene_su_cuenta_y_en_v6_cada_red() {
        let (l, t) = (ratelimit(5), Instant::now());
        assert_eq!(pasan(&l, &from_ip("203.0.113.7"), 9, t), 5);
        assert_eq!(pasan(&l, &from_ip("203.0.113.8"), 9, t), 5);
        assert_eq!(pasan(&l, &from_ip("2001:db8:0:1::1"), 3, t), 3);
        assert_eq!(pasan(&l, &from_ip("2001:db8:0:1:ffff::2"), 9, t), 2);
        assert_eq!(pasan(&l, &from_ip("2001:db8:0:2::1"), 9, t), 5);
    }

    #[test]
    fn cero_lo_apaga() {
        assert_eq!(pasan(&ratelimit(0), &from_ip("203.0.113.7"), 500, Instant::now()), 500);
    }

    #[test]
    fn la_marca_de_bot_solo_vale_si_viene_por_el_proxy() {
        let (l, t) = (ratelimit(5), Instant::now());
        let mut headers = HeaderMap::new();
        headers.insert("cf-verified-bot", "true".parse().unwrap());
        let fake = from_ip("203.0.113.7");
        assert_eq!((0..9).filter(|_| l.allow(&fake, &headers, t)).count(), 5);
        let good = Origin { verified: true, ..from_ip("203.0.113.8") };
        assert_eq!((0..9).filter(|_| l.allow(&good, &headers, t)).count(), 9);
    }

    #[test]
    fn la_ip_dudosa_solo_se_limita_si_el_proxy_se_identifica() {
        let (l, t) = (ratelimit(5), Instant::now());
        let dubious = Origin { dubious: true, ..from_ip("100.64.0.9") };
        assert_eq!(pasan(&l, &dubious, 50, t), 50);
        // Llega tráfico verificado: quien no se identifica se ha saltado el proxy.
        assert!(l.allow(&Origin { verified: true, ..from_ip("203.0.113.7") }, &HeaderMap::new(), t));
        assert_eq!(pasan(&l, &dubious, 50, t), 5);
        // Una verificada sin IP válida no paga por ellas.
        let no_ip = Origin { verified: true, dubious: true, ..from_ip("100.64.0.9") };
        assert_eq!(pasan(&l, &no_ip, 50, t), 50);
        // Si deja de llegar (la regla se ha borrado), vuelve a abrirse.
        assert_eq!(pasan(&l, &dubious, 50, t + PROXY_ALIVE), 50);
    }

    #[test]
    fn con_el_mapa_lleno_deja_pasar_a_los_nuevos() {
        let (l, t) = (ratelimit(5), Instant::now());
        for i in 0..MAX_IPS as u32 {
            l.allow(&from_ip(&std::net::Ipv4Addr::from(0x0B00_0000 + i).to_string()), &HeaderMap::new(), t);
        }
        assert_eq!(pasan(&l, &from_ip("203.0.113.7"), 50, t), 50);
        // Al rato, las cuentas ya recargadas dejan sitio.
        assert_eq!(pasan(&l, &from_ip("203.0.113.7"), 50, t + Duration::from_secs(60)), 5);
    }
}
