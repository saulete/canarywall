//! Ritmo por IP, generoso y orientativo. No es un WAF: ante la duda, deja pasar.
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv6Addr},
    sync::{Mutex, Once},
    time::{Duration, Instant},
};

use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};

use crate::{cerrojo::Coge, origen::Origen};

const MAX_IPS: usize = 50_000;
/// Si en este tiempo ha llegado algo verificado, el proxy de delante funciona.
const PROXY_VIVO: Duration = Duration::from_secs(600);

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Peticiones por minuto y por IP; también es la ráfaga máxima. 0: sin límite.
    por_minuto: u32,
    /// Cabecera que vale "true" en bots verificados. Vacía: nadie está exento.
    pub cabecera_bot_verificado: String,
}

impl Default for Config {
    fn default() -> Self {
        Self { por_minuto: 1200, cabecera_bot_verificado: String::new() }
    }
}

pub struct Limite {
    cfg: Config,
    cubos: Mutex<HashMap<IpAddr, (f64, Instant)>>,
    aviso: Once,
    verificada: Mutex<Option<Instant>>,
}

impl Limite {
    pub fn new(cfg: Config) -> Self {
        Self { cfg, cubos: Mutex::default(), aviso: Once::new(), verificada: Mutex::default() }
    }

    pub fn deja_pasar(&self, origen: &Origen, cab: &HeaderMap, ahora: Instant) -> bool {
        // Solo cuenta la marca de quien viene por el proxy: las demás son inventadas.
        if self.cfg.por_minuto == 0 || (origen.verificada && self.es_bot_verificado(cab)) {
            return true;
        }
        if origen.verificada {
            *self.verificada.coge() = Some(ahora);
        }
        // Una IP dudosa no se limita, para no castigar a todos los que comparten proxy. Pero si
        // el proxy de delante se está identificando, lo que llega sin identificar se lo ha saltado.
        let proxy_vivo = (*self.verificada.coge())
            .is_some_and(|t| ahora.saturating_duration_since(t) < PROXY_VIVO);
        if origen.dudosa && (origen.verificada || !proxy_vivo) {
            self.aviso.call_once(|| {
                eprintln!(
                    "límite por IP: hay visitas cuya IP parece la de un proxy; no se les aplica. \
                     Revisa [origen] en la config."
                )
            });
            return true;
        }
        let tope = f64::from(self.cfg.por_minuto);
        let queda = |(fichas, visto): (f64, Instant)| {
            (fichas + ahora.saturating_duration_since(visto).as_secs_f64() * tope / 60.0).min(tope)
        };
        let ip = red(origen.ip);
        let mut cubos = self.cubos.coge();
        if cubos.len() >= MAX_IPS && !cubos.contains_key(&ip) {
            cubos.retain(|_, c| queda(*c) < tope);
            if cubos.len() >= MAX_IPS {
                return true;
            }
        }
        let cubo = cubos.entry(ip).or_insert((tope, ahora));
        let fichas = queda(*cubo);
        let pasa = fichas >= 1.0;
        *cubo = (if pasa { fichas - 1.0 } else { fichas }, ahora);
        pasa
    }

    fn es_bot_verificado(&self, cab: &HeaderMap) -> bool {
        let nombre = &self.cfg.cabecera_bot_verificado;
        !nombre.is_empty()
            && cab.get(nombre).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"true"))
    }
}

/// En IPv6 un mismo visitante suele tener un /64 entero.
fn red(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & (!0u128 << 64)).into(),
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::origen::Fuente;

    fn limite(por_minuto: u32) -> Limite {
        Limite::new(Config { por_minuto, cabecera_bot_verificado: "cf-verified-bot".into() })
    }

    fn de(ip: &str) -> Origen {
        let ip: IpAddr = ip.parse().unwrap();
        Origen { ip, fuente: Fuente::Conexion, conexion: ip, verificada: false, dudosa: false, fiable: true }
    }

    fn pasan(l: &Limite, o: &Origen, n: usize, ahora: Instant) -> usize {
        (0..n).filter(|_| l.deja_pasar(o, &HeaderMap::new(), ahora)).count()
    }

    #[test]
    fn rafaga_y_recarga() {
        let (l, o, t) = (limite(60), de("203.0.113.7"), Instant::now());
        assert_eq!(pasan(&l, &o, 100, t), 60);
        assert_eq!(pasan(&l, &o, 100, t + Duration::from_secs(10)), 10);
        // La recarga no pasa del tope por mucho que se espere.
        assert_eq!(pasan(&l, &o, 100, t + Duration::from_secs(3600)), 60);
    }

    #[test]
    fn cada_ip_tiene_su_cuenta_y_en_v6_cada_red() {
        let (l, t) = (limite(5), Instant::now());
        assert_eq!(pasan(&l, &de("203.0.113.7"), 9, t), 5);
        assert_eq!(pasan(&l, &de("203.0.113.8"), 9, t), 5);
        assert_eq!(pasan(&l, &de("2001:db8:0:1::1"), 3, t), 3);
        assert_eq!(pasan(&l, &de("2001:db8:0:1:ffff::2"), 9, t), 2);
        assert_eq!(pasan(&l, &de("2001:db8:0:2::1"), 9, t), 5);
    }

    #[test]
    fn cero_lo_apaga() {
        assert_eq!(pasan(&limite(0), &de("203.0.113.7"), 500, Instant::now()), 500);
    }

    #[test]
    fn la_marca_de_bot_solo_vale_si_viene_por_el_proxy() {
        let (l, t) = (limite(5), Instant::now());
        let mut cab = HeaderMap::new();
        cab.insert("cf-verified-bot", "true".parse().unwrap());
        let falso = de("203.0.113.7");
        assert_eq!((0..9).filter(|_| l.deja_pasar(&falso, &cab, t)).count(), 5);
        let bueno = Origen { verificada: true, ..de("203.0.113.8") };
        assert_eq!((0..9).filter(|_| l.deja_pasar(&bueno, &cab, t)).count(), 9);
    }

    #[test]
    fn la_ip_dudosa_solo_se_limita_si_el_proxy_se_identifica() {
        let (l, t) = (limite(5), Instant::now());
        let dudosa = Origen { dudosa: true, ..de("100.64.0.9") };
        assert_eq!(pasan(&l, &dudosa, 50, t), 50);
        // Llega tráfico verificado: quien no se identifica se ha saltado el proxy.
        assert!(l.deja_pasar(&Origen { verificada: true, ..de("203.0.113.7") }, &HeaderMap::new(), t));
        assert_eq!(pasan(&l, &dudosa, 50, t), 5);
        // Una verificada sin IP válida no paga por ellas.
        let sin_ip = Origen { verificada: true, dudosa: true, ..de("100.64.0.9") };
        assert_eq!(pasan(&l, &sin_ip, 50, t), 50);
        // Si deja de llegar (la regla se ha borrado), vuelve a abrirse.
        assert_eq!(pasan(&l, &dudosa, 50, t + PROXY_VIVO), 50);
    }

    #[test]
    fn con_el_mapa_lleno_deja_pasar_a_los_nuevos() {
        let (l, t) = (limite(5), Instant::now());
        for i in 0..MAX_IPS as u32 {
            l.deja_pasar(&de(&std::net::Ipv4Addr::from(0x0B00_0000 + i).to_string()), &HeaderMap::new(), t);
        }
        assert_eq!(pasan(&l, &de("203.0.113.7"), 50, t), 50);
        // Al rato, las cuentas ya recargadas dejan sitio.
        assert_eq!(pasan(&l, &de("203.0.113.7"), 50, t + Duration::from_secs(60)), 5);
    }
}
