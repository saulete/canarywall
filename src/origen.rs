//! Quién es el visitante cuando hay proxies delante.
//!
//! Una cabecera como CF-Connecting-IP la puede escribir cualquiera que llegue al muro sin pasar
//! por Cloudflare. Mirar si la conexión viene de una IP de Cloudflare no basta: con una plataforma
//! en medio la conexión es siempre la de la plataforma, y esas IP las comparten todos sus clientes.
//! Por eso se exige una cabecera secreta que solo añade Cloudflare.
use std::net::IpAddr;

use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};

use crate::canario::iguales;

#[derive(Deserialize, Serialize, Clone, Copy, Default, PartialEq, Debug)]
#[serde(rename_all = "kebab-case")]
pub enum Fuente {
    CfConnectingIp,
    XRealIp,
    XForwardedFor,
    #[default]
    Conexion,
}

#[derive(Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Se usa la primera que traiga una IP válida; si ninguna, la conexión.
    pub fuentes: Option<Vec<Fuente>>,
    /// Proxies de confianza que añaden una entrada a X-Forwarded-For.
    pub xff_saltos: usize,
    /// Cabecera con la que el proxy de delante demuestra que es él.
    pub cabecera_secreta: String,
    /// Su valor. Mejor por CANARYWALL_SECRETO_ORIGEN.
    #[serde(serialize_with = "crate::ajustes::puesto")]
    pub secreto: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            fuentes: None,
            xff_saltos: 1,
            cabecera_secreta: "x-origin-auth".into(),
            secreto: None,
        }
    }
}

#[derive(Debug)]
pub struct Origen {
    pub ip: IpAddr,
    pub fuente: Fuente,
    pub conexion: IpAddr,
    /// La petición trae la cabecera secreta: viene del proxy de delante.
    pub verificada: bool,
    /// Parece la IP de un proxy y no la del visitante: no sirve para limitar.
    pub dudosa: bool,
    /// Valen sus cabeceras X-Forwarded-*. Con secreto configurado, solo las de quien lo trae.
    pub fiable: bool,
}

impl Config {
    pub fn valida(&mut self) -> Result<(), String> {
        if self.xff_saltos == 0 {
            return Err("`xff_saltos` tiene que ser 1 o más".into());
        }
        self.secreto = self.secreto.take().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        if self.secreto.as_ref().is_some_and(|s| s.len() < 32) {
            return Err("el secreto de origen necesita 32 caracteres o más".into());
        }
        if self.secreto.is_none() && self.lista().contains(&Fuente::CfConnectingIp) {
            eprintln!(
                "origen: sin CANARYWALL_SECRETO_ORIGEN no se usa CF-Connecting-IP, porque \
                 cualquiera podría inventársela. Mira ejemplos/cloudflare.toml."
            );
        }
        Ok(())
    }

    fn lista(&self) -> &[Fuente] {
        self.fuentes.as_deref().unwrap_or_default()
    }

    pub fn resuelve(&self, cab: &HeaderMap, conexion: IpAddr) -> Origen {
        let verificada = self.verifica(cab);
        // Con secreto, quien no lo trae no viene por el proxy: ninguna de sus cabeceras vale.
        let fiable = verificada || self.secreto.is_none();
        let hallada = self.lista().iter().find_map(|&f| {
            let ip = match f {
                Fuente::CfConnectingIp if verificada => unica(cab, "cf-connecting-ip"),
                Fuente::XRealIp if fiable => unica(cab, "x-real-ip"),
                Fuente::XForwardedFor if fiable => self.salto(cab),
                Fuente::Conexion => Some(conexion),
                _ => None,
            }?;
            Some((ip.to_canonical(), f))
        });
        let (ip, fuente) = hallada.unwrap_or((conexion, Fuente::Conexion));
        // Quien pone solo "conexion" dice que no hay proxy delante: se le cree.
        let directo = self.lista() == [Fuente::Conexion];
        let reenviada = ["cf-connecting-ip", "x-real-ip", "x-forwarded-for", "forwarded", "via"]
            .iter()
            .any(|n| cab.contains_key(*n));
        let dudosa = fuente == Fuente::Conexion && !directo && (reenviada || es_interna(ip));
        Origen { ip, fuente, conexion, verificada, dudosa, fiable }
    }

    fn verifica(&self, cab: &HeaderMap) -> bool {
        let Some(secreto) = &self.secreto else {
            return false;
        };
        let mut valores = cab.get_all(&self.cabecera_secreta).iter();
        let (Some(v), None) = (valores.next(), valores.next()) else {
            return false;
        };
        iguales(v.as_bytes(), secreto.as_bytes())
    }

    /// Cuenta desde la derecha: lo de la izquierda lo pudo escribir el visitante.
    /// Con menos entradas que saltos, la petición no vino por el camino esperado.
    fn salto(&self, cab: &HeaderMap) -> Option<IpAddr> {
        let xff = junta(cab, "x-forwarded-for")?;
        let entradas: Vec<&str> = xff.split(',').map(str::trim).collect();
        entradas[entradas.len().checked_sub(self.xff_saltos)?].parse().ok()
    }
}

fn es_interna(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || (a == 100 && b & 0xC0 == 64)
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

/// Una cabecera repetida es sospechosa: no se usa.
fn unica(cab: &HeaderMap, nombre: &str) -> Option<IpAddr> {
    let mut todas = cab.get_all(nombre).iter();
    let v = todas.next()?;
    if todas.next().is_some() {
        return None;
    }
    v.to_str().ok()?.trim().parse().ok()
}

/// Todas las líneas de una cabecera, en orden y separadas por comas.
pub fn junta(cab: &HeaderMap, nombre: &str) -> Option<String> {
    let v: Vec<_> = cab
        .get_all(nombre)
        .iter()
        .map(|v| String::from_utf8_lossy(v.as_bytes()))
        .collect();
    (!v.is_empty()).then(|| v.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderName, HeaderValue};

    const SECRETO: &str = "0123456789abcdef0123456789abcdef";
    const EDGE: &str = "100.64.0.9";

    fn cab(pares: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (n, v) in pares {
            h.append(n.parse::<HeaderName>().unwrap(), HeaderValue::from_str(v).unwrap());
        }
        h
    }

    fn config(fuentes: &[Fuente], saltos: usize, secreto: Option<&str>) -> Config {
        Config {
            fuentes: Some(fuentes.to_vec()),
            xff_saltos: saltos,
            secreto: secreto.map(Into::into),
            ..Default::default()
        }
    }

    fn cloudflare() -> Config {
        use Fuente::*;
        config(&[CfConnectingIp, XForwardedFor, Conexion], 2, Some(SECRETO))
    }

    fn ip(c: &Config, pares: &[(&str, &str)]) -> (String, Fuente) {
        let o = c.resuelve(&cab(pares), EDGE.parse().unwrap());
        (o.ip.to_string(), o.fuente)
    }

    #[test]
    fn cf_vale_con_el_secreto() {
        let o = [("cf-connecting-ip", "203.0.113.7"), ("x-origin-auth", SECRETO)];
        assert_eq!(ip(&cloudflare(), &o), ("203.0.113.7".into(), Fuente::CfConnectingIp));
        assert!(cloudflare().resuelve(&cab(&o), EDGE.parse().unwrap()).verificada);
    }

    #[test]
    fn sin_el_secreto_no_vale_ninguna_cabecera() {
        let falsas = [
            ("cf-connecting-ip", "6.6.6.6"),
            ("x-real-ip", "6.6.6.6"),
            ("x-forwarded-for", "6.6.6.6, 6.6.6.6, 6.6.6.6"),
        ];
        assert_eq!(ip(&cloudflare(), &falsas), (EDGE.into(), Fuente::Conexion));
        for malo in ["", "x", &SECRETO[1..], &SECRETO.to_uppercase()] {
            let mut con = falsas.to_vec();
            con.push(("x-origin-auth", malo));
            assert_eq!(ip(&cloudflare(), &con), (EDGE.into(), Fuente::Conexion), "{malo}");
        }
    }

    #[test]
    fn el_secreto_repetido_no_vale() {
        let o = [("cf-connecting-ip", "6.6.6.6"), ("x-origin-auth", "x"), ("x-origin-auth", SECRETO)];
        assert_eq!(ip(&cloudflare(), &o).1, Fuente::Conexion);
    }

    #[test]
    fn cf_sin_secreto_configurado_nunca_vale() {
        let c = config(&[Fuente::CfConnectingIp], 1, None);
        let o = [("cf-connecting-ip", "6.6.6.6"), ("x-origin-auth", "")];
        assert_eq!(ip(&c, &o), (EDGE.into(), Fuente::Conexion));
    }

    #[test]
    fn cf_repetida_o_invalida_cae_a_la_siguiente() {
        let base = [("x-origin-auth", SECRETO), ("x-forwarded-for", "203.0.113.7, 172.67.0.9")];
        for extra in [
            vec![("cf-connecting-ip", "<script>")],
            vec![("cf-connecting-ip", "1.1.1.1"), ("cf-connecting-ip", "2.2.2.2")],
        ] {
            let todas: Vec<_> = base.iter().copied().chain(extra).collect();
            assert_eq!(ip(&cloudflare(), &todas), ("203.0.113.7".into(), Fuente::XForwardedFor));
        }
    }

    #[test]
    fn xff_se_cuenta_desde_la_derecha() {
        let f = |saltos, xff| ip(&config(&[Fuente::XForwardedFor], saltos, None), &[("x-forwarded-for", xff)]);
        assert_eq!(f(1, "6.6.6.6, 203.0.113.7").0, "203.0.113.7");
        assert_eq!(f(2, "6.6.6.6, 203.0.113.7, 10.0.0.1").0, "203.0.113.7");
        assert_eq!(f(1, "2001:db8::1").0, "2001:db8::1");
        assert_eq!(f(1, "::ffff:203.0.113.7").0, "203.0.113.7");
        // Menos entradas que saltos, vacías o basura: la conexión.
        for (saltos, xff) in [(2, "6.6.6.6"), (1, ""), (1, "a, b"), (1, "203.0.113.7,"), (1, "1.2.3.4:80")] {
            assert_eq!(f(saltos, xff), (EDGE.into(), Fuente::Conexion), "{xff}");
        }
    }

    #[test]
    fn xff_en_varias_lineas_es_una_sola_lista() {
        let c = config(&[Fuente::XForwardedFor], 1, None);
        let o = [("x-forwarded-for", "6.6.6.6"), ("x-forwarded-for", "203.0.113.7")];
        assert_eq!(ip(&c, &o).0, "203.0.113.7");
    }

    #[test]
    fn dudosa_solo_si_parece_un_proxy() {
        let publica: IpAddr = "203.0.113.7".parse().unwrap();
        let interna: IpAddr = "172.17.0.1".parse().unwrap();
        let xff = cab(&[("x-forwarded-for", "basura")]);
        let nada = HeaderMap::new();
        let por_defecto = Config::default();
        assert!(!por_defecto.resuelve(&nada, publica).dudosa);
        assert!(por_defecto.resuelve(&xff, publica).dudosa);
        assert!(por_defecto.resuelve(&nada, interna).dudosa);
        // Quien declara que no hay proxy delante no deja escapar a nadie.
        assert!(!config(&[Fuente::Conexion], 1, None).resuelve(&xff, interna).dudosa);
    }

    #[test]
    fn valida_rechaza_lo_que_no_protege() {
        assert!(config(&[], 0, None).valida().is_err());
        assert!(config(&[], 1, Some("corto")).valida().is_err());
        let mut vacio = config(&[], 1, Some("  "));
        assert!(vacio.valida().is_ok() && vacio.secreto.is_none());
        assert!(cloudflare().valida().is_ok());
    }
}
