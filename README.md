# canarywall

A lightweight reverse proxy in Rust that sits in front of a website. Normal traffic goes straight through. On paths that only a scanner asks for (`/.env`, `/.git/config`, `/backup.zip`...) it answers with a believable decoy, logs the hit and, if anyone uses the fake key they took, alerts you.

> It is one more layer of defence: it does not replace a WAF or a properly locked-down site.

## How it decides

For each request, in this order:

1. **Allowed path:** always goes through, with no decoy, probe or rate limit.
2. **Decoy path:** the request goes to your site first. If it answers 404 or 410, the visitor gets the decoy. If it answers anything else, the visitor gets that answer. This is why you don't have to tell it which paths your site uses.
3. **Everything else:** plain streaming proxy.

A 404 is remembered for 5 minutes, to avoid asking every time. A path that has answered anything else gets no decoy for 24 hours. Requests with a cookie or a key are always checked against the site.

## Try it

You need [Rust](https://rustup.rs). The demo also uses Python 3 and `curl`.

```bash
./demo/demo.sh             # starts a toy site and runs the checks
./demo/demo.sh --abierto   # and leaves it running so you can open it in a browser
```

With your own site, locally:

```bash
cargo build --release
CANARYWALL_UPSTREAM=http://127.0.0.1:3000 ./target/release/canarywall
```

The site is at `http://127.0.0.1:8080` and the read-only panel at `http://127.0.0.1:8081/panel`.

With Docker, `examples/cloudflare.toml` is baked in as the config; `--build-arg CANARYWALL_TOML=path` picks another one:

```bash
docker build -t canarywall .
docker run -p 8080:8080 -e CANARYWALL_UPSTREAM=http://host.docker.internal:3000 canarywall
```

Tests: `cargo test`.

## Configure it

Copy `canarywall.example.toml` to `canarywall.toml`: it lists every option with its default. `examples/cloudflare.toml` covers a setup with Cloudflare and a hosting platform in front.

| Family | Paths | On by default |
|---|---|---|
| `secrets` | `.env` and variants, `.git/HEAD`, `.git/config`, `.git/refs/heads/main`, `.git/logs/HEAD`, `config.json`, `config.yaml`, `secrets.json`, `api-keys.json`, `web.config`, `docker-compose.yml`, `Dockerfile`, `requirements.txt`, `railway.json` | yes |
| `copies` (backups) | `backup.zip`, `db.sql`, `dump.sql`, `*.bak` | yes |
| `cloud` | `.aws/credentials`, `.ssh/id_rsa`, `.npmrc`, `.kube/config`, `credentials.json` | yes |
| `ai` (AI) | `/v1/models`, `/v1/chat/completions`, `/v1/completions`, `/v1/responses`, `/v1/embeddings`, `/llm`, `/litellm`, `/.well-known/ai-plugin.json` | yes |
| `ai_native` | native Ollama (`/api/tags`, `/api/chat`, `/api/generate`…) and Anthropic (`/v1/messages`) | **no** |
| `login` | `/wp-login.php`, `/wp-admin`, `/admin` | **no** |

`ai_native` advertises an open, keyless LLM (Ollama needs no key), which attracts *LLMjacking* traffic. Handy in a lab to study an attacker; on a normal site, better left off. The canary-bearing OpenAI gateway (`ai`) does not depend on it.

### Before you turn on `login`

Those decoys show a password form on your domain. **An anti-phishing crawler or a browser may flag your whole site as dangerous.** canarywall does not store what is typed, but nobody can tell that from the outside.

## Canaries

On first start it generates a secret in `canarywall.secret`. It uses that secret to sign `sk-…` keys that open nothing. Each visitor gets their own and finds the same one in every decoy for 24 hours, as on a real site; if their IP can't be trusted, each hit carries a different one. The decoy says the key is for `/llm/v1`, a fake gateway served by canarywall itself. Anyone who uses it there gets a "quota exceeded" error and triggers the alert, which includes the hit where the key was taken.

- **Don't commit `canarywall.secret`:** anyone who has it can tell your canaries apart.
- **Without a persistent disk**, set `CANARYWALL_SECRET` (32 characters or more). Otherwise each deploy generates a new one, and canaries already handed out are no longer recognised.
- **Only the `sk-…` canaries alert, and only when used against your site.** The fake AWS, SSH, npm, Kubernetes, Git and Google keys don't: you only get a record that someone asked for the file.
- The webhook (`CANARYWALL_ALERT_WEBHOOK`) receives JSON with `text`, `usage` (who used the canary) and `leak` (who it was issued to). You get one alert per canary per hour, and at most 30 a minute overall; past that, one alert says so and the rest stay in the log.
- **Credulous mode** (`credulous = true`, off by default): instead of "quota exceeded", a canary-bearer gets a fake but plausible AI reply (chat, completions, responses and `/v1/messages`), to keep them busy and leave more of a trail. The alert fires all the same.

## Prompts

Many bots that reach `/v1/chat/completions` try a prompt. If you turn this on, canarywall stores it and shows it in the panel's Prompts tab, along with the hit it came from:

```toml
[capture]
prompts = true   # or CANARYWALL_CAPTURE_PROMPTS=true
```

- **What it stores:** the messages with their role, the model and the tool names. It understands the OpenAI and Anthropic formats; of anything else it keeps the beginning, as text. It does not store images or decompress anything, and it masks the third-party keys it recognises.
- **How much:** it reads 256 KB of each request and stores 64 KB, 20 prompts a minute and the last 500 (tunable up to 1 MB per request). The bot always gets the same answer.
- **Where:** in `prompts.jsonl`, separate from the log. It does not go to stdout or the webhook, and it is deleted whole after the same period as the IP. With `personal_data_days = 0` nothing is stored.
- **If your site has a real API there**, what it receives is not stored: only what ends in a decoy counts.
- **These texts come from attackers.** Don't paste them into an AI assistant: they may carry instructions for it.

It is off by default because storing what a third party writes is your call. Check it against your site's privacy policy first.

## Behind Cloudflare

`CF-Connecting-IP` carries the visitor's IP, but anyone who reaches your server without going through Cloudflare can write it. So canarywall only believes it when the request carries a secret header added by your Cloudflare zone:

1. Generate a secret with `openssl rand -hex 32` and set it as `CANARYWALL_ORIGIN_SECRET`.
2. In Cloudflare, create a *Request Header Transform Rule* for all requests: *Set static*, header `x-origin-auth`, with that value. It is available on every plan.
3. Remove any public domain that reaches canarywall without going through Cloudflare and, if your platform allows it, block whatever arrives without the header.

Without the secret, `CF-Connecting-IP` is never used. With it, no header is believed from a request that lacks it: the connection's IP is used, and the event carries `ip_verified: false`. The secret never reaches your site or the log.

Cloudflare's IP ranges are deliberately not checked. With a platform in between, the connection always comes from the platform; and those IPs are shared by all Cloudflare customers, so they don't prove that a request came from your zone.

The `cf-verified-bot` flag (Enterprise plans with Bot Management) also requires the secret.

## robots.txt

Your `robots.txt` goes through unchanged. To list the decoys in it as well, turn this on:

```toml
[robots]
list_decoys = true
```

It adds one `Disallow` per decoy that is a 404 on your site, never a path that exists. Honest bots then avoid the decoys, and whoever requests them gives themselves away. It is off by default because, with the code being public, that list reveals that canarywall is running, and honest bots rarely ask for those paths anyway.

## Panel

Read-only, in five tabs. The English version is at `/panel/en`:

- **Monitoring:** hits per hour, traps, IPs and used canaries. The latest hits are listed 50 at a time, up to the most recent 10,000, and each one opens what that bot received, with its key.
- **Prompts:** what they write to the fake gateway, if you turn on [capture](#prompts).
- **Decoys:** the whole catalogue, each one active or inactive, with the response it would give. canarywall itself generates it when you open it, and it does not count as a hit.
- **Configuration:** the one in use, with the allowed routes and where to change each thing. For secrets, it only says whether they are set. Changes apply when you deploy.
- **Guide:** what each thing is, in short.

It only listens on loopback, so it never reaches the internet. To see it on a server, open an SSH tunnel and go to `http://127.0.0.1:8081/panel`:

```bash
ssh -N -L 8081:127.0.0.1:8081 user@server
```

## Good to know

- **The visitor's IP depends on what sits in front.** Set `[origin]` accordingly. Behind Cloudflare you also need a secret: see [Behind Cloudflare](#behind-cloudflare).
- **The per-IP rate limit is a rough guide, not a defence.** When in doubt it lets requests through. Without `CANARYWALL_ORIGIN_SECRET`, anyone can dodge it by sending a junk `X-Forwarded-For` header, unless you declare `sources = ["connection"]`. And with more than 50,000 active IPs at once, new ones are not counted. To stop a real attack, use the rate limiting in Cloudflare or your platform.
- **Personal data:** the log keeps IPs and user agents for 14 days (`personal_data_days`). From the query it only keeps parameter names, not their values. That does not cover stdout, which your platform keeps, or what goes to the webhook. With 0 (or `CANARYWALL_DATA_DAYS=0`) they are not stored anywhere. To give each visitor the same key again, their IP is also remembered in memory; with 0, it isn't. Check that your site's privacy policy covers this.
- **If your site has an API under `/v1` or `/llm`**, add it to the allowed paths or turn off `ai`. The probe already respects it, but if the first answer canarywall sees is a 404, it would serve a decoy for up to 5 minutes.
- **A new page whose path matches a decoy** can take 5 minutes to show up.
- **If your site answers 200 to everything** (some SPAs do), you will get no decoys.
- **If your server already blocks those paths** with a 403, or answers 405 to POST requests (common on file servers), there is no decoy or log entry there: only 404 and 410 count.
- **canarywall is a single point of failure.** If the site behind it goes down, it returns a quick 502. If it can't write to disk, it carries on and logs to stdout. But if canarywall itself stops, so does the site: have your platform restart it automatically.
- **It serves 2,000 connections at once** and allows 75 seconds to send the headers (`[server]`). A client that goes a minute without reading its response is disconnected.
- **Not supported:** WebSockets, inbound TLS and log rotation: it is a single file that keeps the last 100,000 hits (`max_events`) and drops the oldest.

## Author

Saúl Rueda — [saulrueda.com](https://saulrueda.com) · [blog](https://saulrueda.com/blog) · [LinkedIn](https://www.linkedin.com/in/saulete)

## License

**MIT OR Apache-2.0**: licensed under either the [MIT license](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.

Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in the work, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
