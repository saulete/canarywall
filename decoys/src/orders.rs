//! Where a command line carries its secret: `mysql -pX`, `docker login -p X`, `ENV DB_PASSWORD X`…
//!
//! It goes word by word, so it is the same for a line of text and for a list of arguments.
use crate::mask::is_secret_name;

#[derive(Clone, Copy, Default, PartialEq)]
enum Order {
    #[default]
    None,
    MySql,
    /// `docker login`, `az login`… and `mongosh`: `-p X`.
    Login,
    /// `sshpass -p X ssh -p 22`: only up to the command it runs. `prompt`: the word that follows is what to wait for.
    Sshpass { prompt: bool },
    Redis,
    Sqlcmd,
    Curl,
    Git,
    Config,
    /// `set -gx NAME X`: with nothing but `set` it may be plain English.
    Set,
    Identified,
    /// The next word that is not an option is a name.
    Name { env: bool },
}

/// Where the secret is, starting from the word just read.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(crate) struct Found {
    /// From this byte of the word on. If the word ends there, it is what follows.
    pub from: usize,
    /// It has to be glued to it: a space means there is no secret.
    pub glued: bool,
    /// Only what goes after the colon.
    pub colon: bool,
    /// It goes on to the end of the line.
    pub line: bool,
    /// Without quotes it is not one.
    pub quoted: bool,
}

#[derive(Default)]
pub(crate) struct Orders(Order);

impl Orders {
    pub fn word(&mut self, w: &str) -> Option<Found> {
        let next = Found { from: w.len(), glued: false, colon: false, line: false, quoted: false };
        if let Some(found) = self.option(w, next) {
            if matches!(self.0, Order::Sshpass { .. }) {
                self.0 = Order::None;
            }
            return Some(found);
        }
        match self.0 {
            Order::Sshpass { prompt } if prompt || w.starts_with('-') => {
                self.0 = Order::Sshpass { prompt: !prompt && w == "-P" };
                return None;
            }
            Order::Sshpass { .. } => self.0 = Order::None,
            Order::Set if w.starts_with('-') => self.0 = Order::Name { env: false },
            Order::Name { .. } if w.starts_with('-') => return None,
            Order::Name { env } => {
                self.0 = Order::None;
                // «the env password policy» is not a Dockerfile.
                if is_secret_name(w) && !(env && w.contains(|c: char| c.is_lowercase())) {
                    return Some(Found { line: env, ..next });
                }
            }
            _ => {}
        }
        // The longest name in the list is shorter than this, and most words are none of them.
        let base = w.rsplit(['/', '\\']).next().filter(|b| b.len() < 40 && b.is_ascii())?.to_ascii_lowercase();
        let base = base.strip_suffix(".exe").unwrap_or(&base);
        self.0 = match (base, self.0) {
            ("requirepass" | "masterauth", _) => return Some(next),
            ("password", _) | ("by", Order::Identified) => return Some(Found { quoted: true, ..next }),
            ("login", _) => Order::Login,
            ("sshpass", _) => Order::Sshpass { prompt: false },
            ("redis-cli", _) => Order::Redis,
            ("sqlcmd", _) => Order::Sqlcmd,
            ("curl", _) => Order::Curl,
            ("git", _) => Order::Git,
            ("identified", _) => Order::Identified,
            ("env", _) => Order::Name { env: true },
            ("setx" | "setenv" | "fastcgi_param" | "proxy_set_header", _) | ("config", Order::Git) | ("set", Order::Config) => Order::Name { env: false },
            ("config" | "configure", _) => Order::Config,
            ("set", _) => Order::Set,
            (b, _) if b.starts_with("mysql") || b.starts_with("mariadb") => Order::MySql,
            (b, _) if b.starts_with("mongo") => Order::Login,
            (_, Order::Git | Order::Config | Order::Set) => Order::None,
            (_, same) => same,
        };
        None
    }

    fn option(&self, w: &str, next: Found) -> Option<Found> {
        let short = |o: &str| w.strip_prefix(o).map(|rest| Found { from: w.len() - rest.strip_prefix('=').unwrap_or(rest).len(), ..next });
        match self.0 {
            // `mysql -p shop` asks for it, and «shop» is the database.
            Order::MySql => short("-p").map(|f| Found { glued: true, ..f }),
            Order::Login | Order::Sshpass { prompt: false } => short("-p"),
            Order::Redis => short("-a"),
            Order::Sqlcmd => short("-P"),
            Order::Curl => {
                // `-sSLu`: the ones before it take nothing.
                let before = w.strip_prefix('-')?.bytes().take_while(|b| b"#0123468BfgGiIjJkLlMnNOpqRsSvZa".contains(b)).count();
                matches!(w.as_bytes().get(1 + before), Some(b'u' | b'U')).then_some(Found { from: before + 2, colon: true, ..next })
            }
            _ => None,
        }
    }
}
