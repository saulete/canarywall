//! Quién es el visitante cuando hay proxies delante.
//!
//! Una cabecera como CF-Connecting-IP la puede escribir cualquiera que llegue al muro sin pasar
//! por Cloudflare. Mirar si la conexión viene de una IP de Cloudflare no basta: con una plataforma
//! en medio la conexión es siempre la de la plataforma, y esas IP las comparten todos sus clientes.
//! Por eso se exige una cabecera secreta que solo añade Cloudflare.
use std::net::IpAddr;

use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};

use crate::canary::iguales;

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
    /// Se usa la primera que traiga una IP válida; si ninguna, la conexión.
    pub sources: Option<Vec<Source>>,
    /// Proxies de confianza que añaden una entrada a X-Forwarded-For.
    pub xff_hops: usize,
    /// Cabecera con la que el proxy de delante demuestra que es él.
    pub secret_header: String,
    /// Su valor. Mejor por CANARYWALL_ORIGIN_SECRET.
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
pub struct Origen {
    pub ip: IpAddr,
    pub source: Source,
    pub connection: IpAddr,
    /// La petición trae la cabecera secreta: viene del proxy de delante.
    pub verificada: bool,
    /// Parece la IP de un proxy y no la del visitante: no sirve para limitar.
    pub dudosa: bool,
    /// Valen sus cabeceras X-Forwarded-*. Con secreto configurado, solo las de quien lo trae.
    pub reliable: bool,
}

impl Config {
    pub fn validate(&mut self) -> Result<(), String> {
        if self.xff_hops == 0 {
            return Err("`xff_hops` tiene que ser 1 o más".into());
        }
        self.secret = self.secret.take().map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        if self.secret.as_ref().is_some_and(|s| s.len() < 32) {
            return Err("el secreto de origen necesita 32 caracteres o más".into());
        }
        if self.secret.is_none() && self.lista().contains(&Source::CfConnectingIp) {
            eprintln!(
                "origen: sin CANARYWALL_ORIGIN_SECRET no se usa CF-Connecting-IP, porque \
                 cualquiera podría inventársela. Mira ejemplos/cloudflare.toml."
            );
        }
        Ok(())
    }

    fn lista(&self) -> &[Source] {
        self.sources.as_deref().unwrap_or_default()
    }

    pub fn resolve(&self, cab: &HeaderMap, connection: IpAddr) -> Origen {
        let verificada = self.verifica(cab);
        // Con secreto, quien no lo trae no viene por el proxy: ninguna de sus cabeceras vale.
        let reliable = verificada || self.secret.is_none();
        let hallada = self.lista().iter().find_map(|&f| {
            let ip = match f {
                Source::CfConnectingIp if verificada => unica(cab, "cf-connecting-ip"),
                Source::XRealIp if reliable => unica(cab, "x-real-ip"),
                Source::XForwardedFor if reliable => self.salto(cab),
                Source::Connection => Some(connection),
                _ => None,
            }?;
            Some((ip.to_canonical(), f))
        });
        let (ip, source) = hallada.unwrap_or((connection, Source::Connection));
        // Quien pone solo "conexion" dice que no hay proxy delante: se le cree.
        let directo = self.lista() == [Source::Connection];
        let reenviada = ["cf-connecting-ip", "x-real-ip", "x-forwarded-for", "forwarded", "via"]
            .iter()
            .any(|n| cab.contains_key(*n));
        let dudosa = source == Source::Connection && !directo && (reenviada || is_internal(ip));
        Origen { ip, source, connection, verificada, dudosa, reliable }
    }

    fn verifica(&self, cab: &HeaderMap) -> bool {
        let Some(secret) = &self.secret else {
            return false;
        };
        let mut values = cab.get_all(&self.secret_header).iter();
        let (Some(v), None) = (values.next(), values.next()) else {
            return false;
        };
        iguales(v.as_bytes(), secret.as_bytes())
    }

    /// Cuenta desde la derecha: lo de la izquierda lo pudo escribir el visitante.
    /// Con menos entradas que saltos, la petición no vino por el camino esperado.
    fn salto(&self, cab: &HeaderMap) -> Option<IpAddr> {
        let xff = join(cab, "x-forwarded-for")?;
        let entradas: Vec<&str> = xff.split(',').map(str::trim).collect();
        entradas[entradas.len().checked_sub(self.xff_hops)?].parse().ok()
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

/// Una cabecera repetida es sospechosa: no se usa.
fn unica(cab: &HeaderMap, name: &str) -> Option<IpAddr> {
    let mut todas = cab.get_all(name).iter();
    let v = todas.next()?;
    if todas.next().is_some() {
        return None;
    }
    v.to_str().ok()?.trim().parse().ok()
}

/// Todas las líneas de una cabecera, en orden y separadas por comas.
pub fn join(cab: &HeaderMap, name: &str) -> Option<String> {
    let v: Vec<_> = cab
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

    const SECRETO: &str = "0123456789abcdef0123456789abcdef";
    const EDGE: &str = "100.64.0.9";

    fn cab(pares: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (n, v) in pares {
            h.append(n.parse::<HeaderName>().unwrap(), HeaderValue::from_str(v).unwrap());
        }
        h
    }

    fn config(sources: &[Source], saltos: usize, secret: Option<&str>) -> Config {
        Config {
            sources: Some(sources.to_vec()),
            xff_hops: saltos,
            secret: secret.map(Into::into),
            ..Default::default()
        }
    }

    fn cloudflare() -> Config {
        use Source::*;
        config(&[CfConnectingIp, XForwardedFor, Connection], 2, Some(SECRETO))
    }

    fn ip(c: &Config, pares: &[(&str, &str)]) -> (String, Source) {
        let o = c.resolve(&cab(pares), EDGE.parse().unwrap());
        (o.ip.to_string(), o.source)
    }

    #[test]
    fn cf_vale_con_el_secreto() {
        let o = [("cf-connecting-ip", "203.0.113.7"), ("x-origin-auth", SECRETO)];
        assert_eq!(ip(&cloudflare(), &o), ("203.0.113.7".into(), Source::CfConnectingIp));
        assert!(cloudflare().resolve(&cab(&o), EDGE.parse().unwrap()).verificada);
    }

    #[test]
    fn sin_el_secreto_no_vale_ninguna_cabecera() {
        let falsas = [
            ("cf-connecting-ip", "6.6.6.6"),
            ("x-real-ip", "6.6.6.6"),
            ("x-forwarded-for", "6.6.6.6, 6.6.6.6, 6.6.6.6"),
        ];
        assert_eq!(ip(&cloudflare(), &falsas), (EDGE.into(), Source::Connection));
        for malo in ["", "x", &SECRETO[1..], &SECRETO.to_uppercase()] {
            let mut con = falsas.to_vec();
            con.push(("x-origin-auth", malo));
            assert_eq!(ip(&cloudflare(), &con), (EDGE.into(), Source::Connection), "{malo}");
        }
    }

    #[test]
    fn el_secreto_repetido_no_vale() {
        let o = [("cf-connecting-ip", "6.6.6.6"), ("x-origin-auth", "x"), ("x-origin-auth", SECRETO)];
        assert_eq!(ip(&cloudflare(), &o).1, Source::Connection);
    }

    #[test]
    fn cf_sin_secreto_configurado_nunca_vale() {
        let c = config(&[Source::CfConnectingIp], 1, None);
        let o = [("cf-connecting-ip", "6.6.6.6"), ("x-origin-auth", "")];
        assert_eq!(ip(&c, &o), (EDGE.into(), Source::Connection));
    }

    #[test]
    fn cf_repetida_o_invalida_cae_a_la_siguiente() {
        let base = [("x-origin-auth", SECRETO), ("x-forwarded-for", "203.0.113.7, 172.67.0.9")];
        for extra in [
            vec![("cf-connecting-ip", "<script>")],
            vec![("cf-connecting-ip", "1.1.1.1"), ("cf-connecting-ip", "2.2.2.2")],
        ] {
            let todas: Vec<_> = base.iter().copied().chain(extra).collect();
            assert_eq!(ip(&cloudflare(), &todas), ("203.0.113.7".into(), Source::XForwardedFor));
        }
    }

    #[test]
    fn xff_se_cuenta_desde_la_derecha() {
        let f = |saltos, xff| ip(&config(&[Source::XForwardedFor], saltos, None), &[("x-forwarded-for", xff)]);
        assert_eq!(f(1, "6.6.6.6, 203.0.113.7").0, "203.0.113.7");
        assert_eq!(f(2, "6.6.6.6, 203.0.113.7, 10.0.0.1").0, "203.0.113.7");
        assert_eq!(f(1, "2001:db8::1").0, "2001:db8::1");
        assert_eq!(f(1, "::ffff:203.0.113.7").0, "203.0.113.7");
        // Menos entradas que saltos, vacías o basura: la conexión.
        for (saltos, xff) in [(2, "6.6.6.6"), (1, ""), (1, "a, b"), (1, "203.0.113.7,"), (1, "1.2.3.4:80")] {
            assert_eq!(f(saltos, xff), (EDGE.into(), Source::Connection), "{xff}");
        }
    }

    #[test]
    fn xff_en_varias_lineas_es_una_sola_lista() {
        let c = config(&[Source::XForwardedFor], 1, None);
        let o = [("x-forwarded-for", "6.6.6.6"), ("x-forwarded-for", "203.0.113.7")];
        assert_eq!(ip(&c, &o).0, "203.0.113.7");
    }

    #[test]
    fn dudosa_solo_si_parece_un_proxy() {
        let publica: IpAddr = "203.0.113.7".parse().unwrap();
        let interna: IpAddr = "172.17.0.1".parse().unwrap();
        let xff = cab(&[("x-forwarded-for", "basura")]);
        let nada = HeaderMap::new();
        let defaults = Config::default();
        assert!(!defaults.resolve(&nada, publica).dudosa);
        assert!(defaults.resolve(&xff, publica).dudosa);
        assert!(defaults.resolve(&nada, interna).dudosa);
        // Quien declara que no hay proxy delante no deja escapar a nadie.
        assert!(!config(&[Source::Connection], 1, None).resolve(&xff, interna).dudosa);
    }

    #[test]
    fn valida_rechaza_lo_que_no_protege() {
        assert!(config(&[], 0, None).validate().is_err());
        assert!(config(&[], 1, Some("corto")).validate().is_err());
        let mut vacio = config(&[], 1, Some("  "));
        assert!(vacio.validate().is_ok() && vacio.secret.is_none());
        assert!(cloudflare().validate().is_ok());
    }
}
