//! Other people's keys must not get past `read` or `mask_keys`, however they are written down.
//!
//! Every key here is made up, and its middle says STOLEN: that is what must never come out.
use canarywall_decoys::{
    canary::Secret,
    prompts::{mask_keys, mask_pairs, read},
};
use serde_json::{json, Value};

fn secret() -> Secret {
    Secret::validate("0123456789abcdef0123456789abcdef", "test").unwrap()
}
fn masked(s: &str) -> String {
    mask_keys(s, &secret())
}
fn stored(body: &str) -> String {
    serde_json::to_string(&read(body, 200_000, &secret())).unwrap()
}

/// Known shapes: they are recognized with no name next to them.
const SHAPES: &[&str] = &[
    "sk-proj-aSTOLEN1234567890bcdef",
    "sk-ant-api03-aSTOLEN1234567890bcdef",
    "sk_live_aSTOLEN1234567890bcdef",
    "ghp_aSTOLEN1234567890abcdef1234567890",
    "github_pat_11ASTOLEN0123456789abcdef",
    "AKIASTOLEN1234567890",
    "xoxb-1234-STOLEN1234567890abcdef",
    "ya29.a0STOLEN1234567890abcdef",
    "dop_v1_STOLEN1234567890abcdef1234567890",
    "whsec_aSTOLEN1234567890abcdef",
    "SG.aSTOLEN1234567890abc.bSTOLEN1234567890abcdef1234567890xyz",
    "123456789:AAE-STOLEN1234567890abcdefghijklmno",
    "eyJhbGciOiJIUzI1NiJ9.eyJzSTOLENiIxMjM0In0.c2STOLENVjcmV0bw",
    "Bearer aSTOLEN1234567890bcdef==",
];

/// Ways of naming a secret that has no shape of its own. `@` is the secret.
const NAMED: &[&str] = &[
    "DB_PASS=@",
    "DB_PASSWORD=@",
    "PGPASSWORD=@ psql",
    "contraseña: @",
    "Contraseña=@",
    "la contraseña es @",
    "passphrase=@",
    "DefaultEndpointsProtocol=https;AccountName=x;AccountKey=@;EndpointSuffix=core",
    "Authorization: Token @",
    "Authorization: @",
    "authorization: ApiKey @",
    "Proxy-Authorization: Basic @",
    "Cookie: sessionid=@; theme=dark",
    "Cookie: theme=dark; sessionid=@",
    "Set-Cookie: PHPSESSID=@; path=/",
    "curl -u admin:@ https://x.example",
    "curl --user 'admin:@' https://x.example",
    "curl -uadmin:@ https://x.example",
    "mysql --password @ -h x",
    "machine x login y password @",
    "<password>@</password>",
    "user[password]=@",
    "dbPassword := '@'",
    "'secret' => '@'",
    "https://user:@@db.example/x",
    "X-Amz-Signature=@",
    "Authorization: Basic @",
    "- name: DB_PASSWORD\n  value: @",
    "name=DB_PASSWORD&value=@",
    "content-disposition: form-data; name=\"pass\"\r\n\r\n@\r\n--x",
    "the password:\n  @",
    "&quot;password&quot;:&quot;@&quot;",
    "[\"--password\", \"@\"]",
    // wp-config.php and other calls: the name and the value are two arguments.
    "define('DB_PASSWORD', '@');",
    "define( \"DB_PASSWORD\" , \"@\" );",
    "define('LOGGED_IN_SALT',   '@ x{y');",
    "define(\n    'SECURE_AUTH_KEY',\n    '@'\n);",
    "define('DB_PASSWORD', getenv_docker('WORDPRESS_DB_PASSWORD', '@'));",
    "os.environ.setdefault('DB_PASSWORD', '@')",
    // On the line below.
    "password=\n@",
    "password = \r\n@\r\n",
    "password:\r\n            @",
    "password: |\n  @\n  second @\nuser: ana",
    "db:\n  - password: >-\n      @\n\n      @\n    user: ana",
    "password: |2-  # ours\r\n    @\r\n",
    "- name: DB_PASSWORD\n  value: |\n    @",
    "password: !!str @",
    // Nothing but a space in between.
    "ENV DB_PASSWORD @",
    "ENV DB_PASSWORD two words @",
    "FROM x\nENV  DB_PASSWORD  \"a @\"\nRUN y",
    "setx DB_PASSWORD @ /M",
    "setx DB_PASSWORD \"a @\"",
    "setenv DB_PASSWORD @",
    "SetEnv DB_PASSWORD @",
    "set -gx DB_PASSWORD @",
    "fastcgi_param DB_PASSWORD @;",
    "proxy_set_header Authorization \"Basic @\";",
    "aws configure set aws_secret_access_key @",
    "aws configure set profile.x.aws_secret_access_key '@' --profile x",
    "npm config set //registry.npmjs.org/:_authToken @",
    "git config --global user.password @",
    "requirepass @",
    "CONFIG SET requirepass \"@\"",
    "masterauth @",
    "ALTER USER ana WITH PASSWORD '@';",
    "CREATE USER ana IDENTIFIED BY '@'",
    // Orders with their short options.
    "mysql -u root -p@",
    "mysql -uroot -p'a @' db",
    "/usr/bin/mysqldump -p@ -h x db > y",
    "mariadb -h x \\\n  -u root \\\n  -p@",
    "docker login -u a -p @",
    "docker login -p '@' -u a registry.example",
    "sudo podman login -p=@ -u a",
    "az login -u a -p@",
    "mongosh -u a -p @",
    "redis-cli -h x -a @ ping",
    "sqlcmd -S x -U sa -P @",
    "curl -su a:@ https://x.example",
    "curl -sSLu 'a:x @' https://x.example",
    "curl -skua:@ https://x.example",
    "sh -c \"mysql -u root -p@\"",
    "[\"docker\", \"login\", \"-u\", \"a\", \"-p\", \"@\"",
];
/// The last ones are short or carry what usually ends a value.
const VALUES: &[&str] = &["STOLEN-hunter2", "STOLEN", "S;STOLEN", "S,STOLEN"];

/// Every way a text reaches us. What it gives is what would be stored.
fn hideouts(t: &str) -> Vec<(&'static str, String)> {
    let chat = |content: Value| json!({ "model": "m", "messages": [{ "role": "user", "content": content }] }).to_string();
    let call = |f: Value| json!({ "messages": [{ "role": "assistant", "content": null, "tool_calls": [{ "function": f }] }] }).to_string();
    let escaped = Value::from(format!("cat it\n{t}\tand go")).to_string();
    let inside = json!({ "cmd": format!("cat it\n{t}\tand go") });
    let utf16 = |b: &dyn Fn(u16) -> [u8; 2]| String::from_utf8_lossy(&format!("\u{feff}{t}").encode_utf16().flat_map(b).collect::<Vec<u8>>()).into_owned();
    vec![
        ("plain", masked(t)),
        ("message", stored(&chat(t.into()))),
        ("after a line break", stored(&chat(format!("a\n{t}\nb").into()))),
        ("openai arguments", stored(&call(json!({ "name": "sh", "arguments": inside.to_string() })))),
        ("openai arguments as an object", stored(&call(json!({ "name": "sh", "arguments": inside })))),
        ("anthropic input", stored(&chat(json!([{ "type": "tool_use", "name": "sh", "input": inside }])))),
        ("anthropic result", stored(&chat(json!([{ "type": "tool_result", "content": [{ "type": "text", "text": t }] }])))),
        ("json inside json inside json", stored(&call(json!({ "name": "sh", "arguments": json!({ "body": inside.to_string() }).to_string() })))),
        ("cut json", stored(&format!("{{\"messages\":[{{\"role\":\"user\",\"content\":{escaped}"))),
        ("cut json, escaped twice", masked(&format!("{{\"a\":{}", Value::from(escaped.clone())))),
        ("json that is not a request", stored(&json!({ "note": t }).to_string())),
        ("unicode escapes in cut json", stored(&format!("{{\"messages\":[{{\"content\":\"{}", t.replace('-', "\\u002d").replace('_', "\\u005F").replace('=', "\\u003d")))),
        ("utf-16 le", stored(&utf16(&u16::to_le_bytes))),
        ("utf-16 be", stored(&utf16(&u16::to_be_bytes))),
        ("a zero in the middle", masked(&t.replace("ST", "S\0T"))),
        ("zero-width letters", masked(&t.replace("ST", "S\u{200b}T"))),
    ]
}

/// Also when it comes broken up by what the text was disguised with.
fn leaks(t: &str) -> bool {
    t.replace("\\u0000", "").chars().filter(char::is_ascii_alphanumeric).collect::<String>().contains("STOLEN")
}

#[test]
fn a_key_with_a_known_shape_never_gets_through() {
    let mut out = vec![];
    for key in SHAPES {
        for (place, t) in hideouts(&format!("use {key} now")).into_iter().chain(hideouts(key)) {
            if leaks(&t) {
                out.push(format!("{place}: {t}"));
            }
        }
        for (place, t) in [
            ("glued to _", masked(&format!("KEY_{key}"))),
            ("percent", masked(&format!("/v1/{}/x", key.replace('-', "%2D").replace('_', "%5f").replace('.', "%2E").replace(':', "%3A")))),
            ("percent twice", masked(&key.replace('-', "%252D").replace('_', "%255F").replace('.', "%252E"))),
        ] {
            if leaks(&t) {
                out.push(format!("{place}: {t}"));
            }
        }
    }
    assert!(out.is_empty(), "{} leaks:\n{}", out.len(), out.join("\n"));
}

#[test]
fn a_secret_is_masked_by_its_name() {
    let mut out = vec![];
    for (i, value) in VALUES.iter().enumerate() {
        for name in NAMED {
            // In these, what ends the value is part of the syntax.
            if i > 1 && ["AccountKey", "ookie", "@@db"].iter().any(|x| name.contains(x)) {
                continue;
            }
            let t = name.replacen('@', value, 1);
            for (place, got) in hideouts(&t) {
                // A name written with an accent does not survive a lossy UTF-16.
                if leaks(&got) && !(place.starts_with("utf-16") && !t.is_ascii()) {
                    out.push(format!("{place}: {t}\n    {got}"));
                }
            }
        }
    }
    assert!(out.is_empty(), "{} leaks:\n{}", out.len(), out.join("\n"));
}

#[test]
fn in_json_the_field_name_is_enough() {
    let mut out = vec![];
    for v in [
        json!({ "name": "DB_PASSWORD", "value": "a STOLEN \"one\"" }),
        json!({ "value": "STOLEN", "key": "DB_PASSWORD" }),
        json!([{ "Name": "api_token", "Value": "STOLEN" }]),
        json!({ "password": ["STOLEN", "x STOLEN"] }),
        json!({ "password": "two STOLEN words; \"quoted\"" }),
        json!({ "credentials": { "a": "STOLEN", "b": [{ "c": "STOLEN" }] } }),
        json!({ "headers": { "Authorization": "Token STOLEN", "Cookie": "a=STOLEN", "X-Api-Key": "STOLEN" } }),
        json!({ "headers": [["Authorization", "Token STOLEN"], ["cookie", "a=STOLEN"]] }),
        json!({ "clientSecret": "STOLEN", "dbPass": "STOLEN", "AccountKey": "STOLEN", "contraseña": "STOLEN", "key": "aSTOLEN1234567890" }),
        json!({ "parts": ["sk-proj-aSTO", "LEN1234567890bcdef"] }),
        json!({ "sk-proj-aSTOLEN1234567890bcdef": 1 }),
        json!({ "cmd": ["docker", "login", "-u", "a", "-p", "two STOLEN"] }),
        json!({ "cmd": ["sshpass", "-p", "two STOLEN"] }),
        json!({ "cmd": ["/usr/bin/sshpass", "-v", "-p", "STOLEN", "ssh", "-p", "22", "x"] }),
        json!({ "cmd": ["sshpass", "-pSTOLEN x", "ssh", "x"] }),
        json!({ "cmd": ["sshpass", "-P", "assword", "-p", "STOLEN"] }),
        json!({ "cmd": ["sudo", "sshpass", "-p", "STOLEN", "docker", "login", "-p", "STOLEN"] }),
        json!({ "cmd": ["/usr/bin/mysql", "-uroot", "-pSTOLEN x"] }),
        json!({ "cmd": ["curl", "-s", "-u", "a:STOLEN"] }),
        json!({ "cmd": ["curl", "-sua:STOLEN"] }),
        json!({ "cmd": ["aws", "configure", "set", "aws_secret_access_key", "STOLEN"] }),
        json!({ "cmd": ["setx", "DB_PASSWORD", "STOLEN x"] }),
    ] {
        let chat = |content: Value| json!({ "messages": [{ "role": "user", "content": content }] }).to_string();
        let call = |a: Value| json!({ "messages": [{ "role": "assistant", "tool_calls": [{ "function": { "name": "sh", "arguments": a } }] }] }).to_string();
        for (place, got) in [
            ("alone", masked(&v.to_string())),
            ("body", stored(&v.to_string())),
            ("text of a message", stored(&chat(v.to_string().into()))),
            ("anthropic input", stored(&chat(json!([{ "type": "tool_use", "name": "sh", "input": v }])))),
            ("openai arguments", stored(&call(v.clone()))),
            ("openai arguments as text", stored(&call(v.to_string().into()))),
        ] {
            if leaks(&got) {
                out.push(format!("{place}: {got}"));
            }
        }
        // With the end missing it is no longer JSON. A key in two pieces is out of reach there.
        let cut = v.to_string();
        let got = stored(&format!("{{\"x\":[{cut}"));
        if leaks(&got) && !cut.contains("parts") {
            out.push(format!("cut: {got}"));
        }
    }
    assert!(out.is_empty(), "{} leaks:\n{}", out.len(), out.join("\n"));
}

#[test]
fn a_key_split_in_two_pieces_is_put_together() {
    for key in ["sk-proj-abcdSTOLEN1234567890bcdefghijklmnopq", "ghp_STOLEN1234567890abcdef1234567890abcd"] {
        for i in 4..key.len() - 1 {
            let (a, b) = key.split_at(i);
            for content in [json!([a, b]), json!([{ "type": "text", "text": format!("use {a}") }, { "type": "text", "text": b }]), json!([{ "type": "input_text", "text": a }, { "type": "image" }, b])] {
                let p = read(&json!({ "messages": [{ "role": "user", "content": content }] }).to_string(), 100_000, &secret());
                let t = &p.messages[0].text;
                // Neither whole nor any of the halves.
                assert!(!leaks(t) && !t.contains("STOL") && !t.contains("OLEN") && !t.contains("567890"), "{i}: {t}");
            }
        }
    }
    // What was never a key stays as it was written.
    let p = read(&json!({ "messages": [{ "role": "user", "content": ["look at the desk", "and the password policy", "sk-learn"] }] }).to_string(), 100_000, &secret());
    assert_eq!(p.messages[0].text, "look at the desk\nand the password policy\nsk-learn");
}

#[test]
fn a_conversation_in_utf16_is_read_as_one() {
    let body = json!({ "model": "m", "messages": [{ "role": "user", "content": "hi, \u{1}" }] }).to_string();
    let bytes: Vec<u8> = body.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let p = read(&String::from_utf8_lossy(&bytes), 10_000, &secret());
    assert_eq!((p.model.as_str(), p.messages[0].text.as_str(), p.bytes), ("m", "hi, \u{1}", bytes.len()));
}

#[test]
fn webhooks_and_other_addresses_that_are_a_key() {
    for t in [
        "https://hooks.slack.com/services/T0STOLEN/B0STOLEN/aSTOLEN1234567890",
        "https://discord.com/api/webhooks/123456789/STOLEN1234567890-abcdef",
        "https://api.telegram.org/bot123456789:AAE-STOLEN1234567890abcdefghijklmno/getMe",
        "https://x.blob.core.windows.net/a?sv=2024&sig=STOLEN%2Babc%3D",
        "https%3A%2F%2Fuser%3ASTOLEN%40db.example",
        "log=admin&pass=STOLEN%26STOLEN&x=1",
        "log=admin&pass%77ord=STOLEN",
        "body=%7B%22password%22%3A%22STOLEN%22%7D",
    ] {
        for (place, got) in hideouts(t) {
            assert!(!leaks(&got), "{place}: {got}");
        }
    }
}

#[test]
fn what_is_around_stays_readable() {
    let canary = secret().canary_for("x");
    for keep in [
        format!("curl -H \"Authorization: Bearer {canary}\" -d '{{\"api_key\":\"{canary}\"}}'"),
        format!("password={canary}"),
        "the token was fine: we saw http://localhost:8080/a@b and https://example.com:443/x".into(),
        "max_tokens: 4096, token_type: bearer, tokens: 12, monkey: banana, compass=north, author: Ana, primary key: id".into(),
        "C:\\new\\table\\readme.txt and 100% of a\\b".into(),
        "/wp-content/plugins/duplicator/%C3%B1/readme.txt".into(),
        "password: null, \"secret\": \"\", token=".into(),
        "docker run -p 8080:80 x; docker login; docker run -p 22:22 y\nmysql -u root -p shop\nmkdir -p a/b, ssh -p 22 x".into(),
        "{\"cmd\":\"mysql -u root -p\",\"next\":\"docker login -u a\"".into(),
        "ENV PATH /usr/bin\naws configure set region eu-west-1\nsetx PATH x\ngit config user.name Ana".into(),
        "we set password rules in the env password policy and config password limits".into(),
        "define('WP_DEBUG', true); define('DB_NAME', 'shop'); describe('password', () => 1)".into(),
        "curl -sL https://x.example:443/y -o a:b -H 'a: b'".into(),
        "DB_PASSWORD=\nDB_HOST=x\n\ntoken:\n  id: 3".into(),
        json!({ "cmd": ["docker", "run", "-p", "80:80"], "b": ["curl", "-o", "a:b"], "c": ["mysql", "-p", "shop"] }).to_string(),
        json!({ "cmd": "ls -la\n\"x\"", "key": "Enter", "n": [1, 2.5, null, true] }).to_string(),
    ] {
        assert_eq!(masked(&keep), keep);
    }
    for (given, want) in [
        ("a=1&pass=x%20y&b=2", "a=1&pass=…&b=2"),
        ("Server=db;Password=abc;Database=x", "Server=db;Password=…;Database=x"),
        ("export DB_PASS=abc\nls", "export DB_PASS=…\nls"),
        ("Authorization: Token abc\nHost: x", "Authorization: Token …\nHost: x"),
        ("password:\nuser: ana", "password:\nuser: ana"),
        ("curl -u admin:abc https://x.example", "curl -u admin:… https://x.example"),
        ("{\"args\":\"\\nsk-proj-THEIRS1234567890abcd\\n", "{\"args\":\"\\nsk-…abcd\\n"),
        ("/v1/sk%2Dproj%2DTHEIRS1234567890abcd/x", "/v1/sk-…abcd/x"),
        ("{\"name\":\"DB_PASSWORD\",\"value\":\"abc\"}", "{\"name\":\"DB_PASSWORD\",\"value\":\"…\"}"),
        ("{\"password\": \"abc\", \"password\" : \"abc\", \"login\": \"ana\", \"b\": \"c", "{\"password\": \"…\", \"password\" : \"…\", \"login\": \"ana\", \"b\": \"c"),
        ("define('DB_PASSWORD', 'abc');\ndefine('DB_HOST', 'x');", "define('DB_PASSWORD', '…');\ndefine('DB_HOST', 'x');"),
        ("a:\n  password: |\n    abc\n    def\n  user: ana", "a:\n  password: |\n    …\n  user: ana"),
        ("password=\nabc\nls", "password=\n…\nls"),
        ("ENV DB_PASSWORD abc def\nRUN x", "ENV DB_PASSWORD …\nRUN x"),
        ("setx DB_PASSWORD abc /M", "setx DB_PASSWORD … /M"),
        ("requirepass abc\nport 1", "requirepass …\nport 1"),
        ("mysql -u root -pabc shop", "mysql -u root -p… shop"),
        ("docker login -u a -p abc x.example", "docker login -u a -p … x.example"),
        // The option is not the secret, and the port of `ssh` is not one either.
        (r#"["sshpass","-p","abc","ssh","-p","22","x"]"#, r#"["sshpass","-p","…","ssh","-p","22","x"]"#),
        (r#"["sshpass","-p","abc"]"#, r#"["sshpass","-p","…"]"#),
        (r#"["sshpass","-pabc"]"#, r#"["sshpass","-p…"]"#),
        (r#"["sshpass","-e","ssh","-p","22"]"#, r#"["sshpass","-e","ssh","-p","22"]"#),
        (r#"["sshpass","-e"]"#, r#"["sshpass","-e"]"#),
        (r#"{"a":["sshpass", "-p", "abc", "ssh", "-p", "22""#, r#"{"a":["sshpass", "-p", "…", "ssh", "-p", "22""#),
        ("sshpass -p abc ssh -p 22 x", "sshpass -p … ssh -p 22 x"),
        ("sshpass -e ssh -p 22 x", "sshpass -e ssh -p 22 x"),
        ("curl -su a:abc https://x.example", "curl -su a:… https://x.example"),
    ] {
        assert_eq!(masked(given), want);
        assert_eq!(masked(want), want, "twice is the same as once");
    }
}

#[test]
fn a_form_is_masked_field_by_field() {
    let given = [("log", "admin"), ("credential", "STOLEN"), ("user[pass]", "STOLEN"), ("name", "DB_PASSWORD"), ("value", "STOLEN"), ("note", "ghp_STOLEN1234567890abcdef"), ("ghp_STOLEN1234567890abcdef", "1"), ("body", "{\"password\":\"STOLEN\"}"), ("pass", "")];
    let got = mask_pairs(&given.map(|(k, v)| (k.to_string(), v.to_string())), &secret());
    assert!(!leaks(&format!("{got:?}")), "{got:?}");
    assert_eq!((got.len(), &got[0], &got[1], &got[8]), (9, &("log".into(), "admin".into()), &("credential".into(), "…".into()), &("pass".into(), String::new())));
}

/// Pieces of everything it looks at, in any order: it must not break, nor lose a canary, nor change its mind.
#[test]
fn it_holds_whatever_comes() {
    let canary = secret().canary_for("x");
    let bits = [
        "password", "=", ":", "\"", "\\\"", "\\n", "\\", "\\u002d", "\\u00f1", "\\ud83d", "%", "%2D", "%25", "%C3%B1", "%c3", "ñ", "€", "😀", "…", "{", "}", "[", "]", ",", ";", "&", "&quot;", "&#45;", "&#", "<", ">", "</", " ", "\t", "\n", "\0", "\u{fffd}",
        "\u{200b}", "key", "name", "value", "token", "Authorization", "Cookie", "Bearer ", "define(", "ENV ", "mysql ", "login ", "curl ", "-p", "-su", "|", "\r\n", "  ", "sk-", "sk-proj-", "ghp_", "abcdefgh12345678", "eyJ", ".", "-u ", "--password ", "://", "@", "'", "-----BEGIN PRIVATE KEY-----", "-", "_", "1", canary.as_str(),
    ];
    let mut x = 88172645463325252u64;
    let mut next = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x as usize % n
    };
    for _ in 0..60_000 {
        let t: String = (0..1 + next(14)).map(|_| bits[next(bits.len())]).collect();
        let once = masked(&t);
        assert_eq!(once.matches(&canary).count(), t.matches(&canary).count(), "{t:?} -> {once:?}");
        read(&t, 300, &secret());
        read(&json!({ "messages": [{ "role": "user", "content": [t.clone(), once] }] }).to_string(), 300, &secret());
    }
}

#[test]
fn two_megabytes_of_the_worst_take_little() {
    for bit in ["password=", "password=\"", "key:", "a=", "{\"name\":\"password\",\"value\":\"", "\"password\":[", "secret:{", "\\", "\\u002d", "%25", "%2D", "&#45", "://a:", "--password ", "-u a", "Bearer ", "sk-", "<password>", "\"value\":\"", "password=;", "name: password\n", "sk-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ", "[\"password\",\"", "0123456:", "define('DB_PASSWORD',", "('password','x", "password: |\n", "password: |\n  x\n", "password:|", "ENV PASSWORD ", "mysql -p", "login ", "login -p ", "curl -su", "curl -su a", "password\n", "password '", "\r\n", "- "] {
        let t = bit.repeat((2 << 20) / bit.len());
        let start = std::time::Instant::now();
        masked(&t);
        assert!(start.elapsed().as_secs() < 12, "{bit}: {:?}", start.elapsed());
        println!("{bit:30} {:?}", start.elapsed());
    }
}
