#!/bin/bash
# Levanta una web de juguete y tres muros en 127.0.0.1 y hace la prueba de humo.
# Con --abierto deja en marcha el principal para verlo en el navegador (Ctrl-C para parar).
# DEMO_MAS=100 suma 100 a todos los puertos, para pasarla con otra demo abierta.
cd "$(dirname "$0")/.." || exit 1
export PATH="$HOME/.cargo/bin:$PATH"
unset PORT CANARYWALL_CONFIG CANARYWALL_ORIGIN_SECRET CANARYWALL_DATA_DAYS CANARYWALL_SECRET CANARYWALL_UPSTREAM CANARYWALL_ALERT_WEBHOOK CANARYWALL_CAPTURE_PROMPTS
D=${DEMO_MAS:-0}
UPP=$((9000+D)); MP=$((8080+D)); PP=$((8081+D)); RP=$((8090+D)); RPP=$((8091+D)); LP=$((8092+D)); LPP=$((8093+D))
T=target/demo-$D; rm -rf "$T"; mkdir -p "$T"
W=http://127.0.0.1:$UPP
M=http://127.0.0.1:$MP    # principal: canarywall.example.toml
R=http://127.0.0.1:$RP    # examples/cloudflare.toml, con webhook
L=http://127.0.0.1:$LP    # límite bajo, login encendido y un log con un evento viejo
SO=secreto-de-origen-de-la-demo-0123456789
V0=(-H "X-Origin-Auth: $SO")
fallos=0
ok() { if [ "$1" = 0 ]; then echo "  OK    $2"; else echo "  FALLO $2"; fallos=$((fallos+1)); fi; }
igual() { [ "$1" = "$2" ]; ok $? "$3 ($1)"; }
campo() { tail -1 "$1" | python3 -c "import json,sys; print(json.load(sys.stdin)['$2'])"; }
key() { grep -o 'sk-[A-Za-z0-9]*' "$1" | head -1; }
codigo() { curl -s -m 30 -o /dev/null -w '%{http_code}' "$@"; }
eventos() { wc -l <"$1" | tr -d ' '; }
espera() { curl -s --retry 20 --retry-delay 1 --retry-connrefused -o /dev/null "$1"; }

for p in $UPP $MP $PP $RP $RPP $LP $LPP $((8094+D)) $((8095+D)); do
  lsof -nP -iTCP:$p -sTCP:LISTEN >/dev/null && { echo "El puerto $p está ocupado"; exit 1; }
done
cargo build --release --quiet || exit 1
BIN=${CARGO_TARGET_DIR:-./target}/release/canarywall

python3 demo/upstream.py $UPP "$T/webhook.log" 2>"$T/upstream.log" & UP=$!
trap 'kill $UP $MU $RW $LI 2>/dev/null' EXIT
espera $W/

sed -e "s/:9000/:$UPP/" -e "s/:8080/:$MP/" -e "s/:8081/:$PP/" \
    -e "s#\"canarywall.secret\"#\"$T/canarywall.secret\"#" -e "s#\"events.jsonl\"#\"$T/events.jsonl\"#" \
    -e 's#^paths = \[\]#paths = ["/publico.bak", "/assets/*", "re:/v[0-9]+/descargas/.*\\\\.bak"]#' \
    canarywall.example.toml >"$T/canarywall.toml"
E1=$T/events.jsonl
principal() { CANARYWALL_CONFIG="$T/canarywall.toml" $BIN >>"$T/stdout.log" 2>>"$T/stderr.log" & MU=$!; espera http://127.0.0.1:$PP/panel; }
principal

sed -e 's/0\.0\.0\.0/127.0.0.1/' -e "s/:8081/:$RPP/" examples/cloudflare.toml >"$T/cloudflare.toml"
cat >>"$T/cloudflare.toml" <<FIN
[proxy]
timeout_seconds = 5
[log]
file = "$T/cloudflare.jsonl"
[capture]
file = "$T/prompts.jsonl"
FIN
E2=$T/cloudflare.jsonl
CANARYWALL_CONFIG="$T/cloudflare.toml" CANARYWALL_UPSTREAM=$W PORT=$RP CANARYWALL_ALERT_WEBHOOK=$W/webhook CANARYWALL_CAPTURE_PROMPTS=true \
  CANARYWALL_SECRET=secreto-de-la-demo-que-no-vale-para-nada CANARYWALL_ORIGIN_SECRET=$SO $BIN >"$T/cloudflare.out" 2>&1 & RW=$!
espera http://127.0.0.1:$RPP/panel

E3=$T/ratelimit.jsonl
echo '{"time":"2020-01-01T00:00:00.000+00:00","ip":"203.0.113.99","user_agent":"viejo","x_forwarded_for":null,"method":"GET","host":"web.example","path":"/.env?correo=ana","trap":"/.env","canary":null}' >"$E3"
cat >"$T/ratelimit.toml" <<FIN
upstream = "$W"
listen = "127.0.0.1:$LP"
panel = "127.0.0.1:$LPP"
secret = "$T/ratelimit.secret"
[decoys]
login = true
[origin]
sources = ["cf-connecting-ip"]
secret = "$SO"
[robots]
list_decoys = true
[ratelimit]
per_minute = 60
verified_bot_header = "cf-verified-bot"
[log]
file = "$E3"
FIN
CANARYWALL_CONFIG="$T/ratelimit.toml" $BIN >"$T/ratelimit.out" 2>&1 & LI=$!
espera http://127.0.0.1:$LPP/panel

echo "== (a) Ruta legítima"
curl -si $M/ | tee "$T/a.txt"; echo
grep -q 'REAL page' "$T/a.txt"; ok $? "se ve la página real"

echo "== (b) Ruta trampa /.env"
curl -si -A 'escaner-demo/1.0' $M/.env | tee "$T/b.txt"; echo
C=$(key "$T/b.txt")
echo "-- en el log:"; grep -F -- "$C" "$E1"
[ -n "$C" ] && grep -qF -- "$C" "$E1"; ok $? "canario en el log"
[ -n "$C" ] && grep -qF -- "$C" "$T/stdout.log"; ok $? "canario en stdout"

echo "== Catálogo"
mal=0; : >"$T/decoys.txt"
for r in .env .env.production api/.env .git/HEAD .git/config config.json.bak web.config docker-compose.yml backup.zip db.sql dump.sql \
         .aws/credentials .ssh/id_rsa .npmrc .kube/config credentials.json v1/models llm litellm/v1/models .well-known/ai-plugin.json; do
  n=$(eventos "$E1"); curl -s -m 1 $M/$r >>"$T/decoys.txt"
  [ "$(eventos "$E1")" = $((n+1)) ] || { echo "  sin cebo: /$r"; mal=1; }
done
n=$(eventos "$E1"); curl -s -d '{}' $M/v1/chat/completions -o /dev/null; [ "$(eventos "$E1")" = $((n+1)) ] || mal=1
ok $mal "21 rutas del catálogo sirven su cebo"
! grep -aqiE '<form|password"' "$T/decoys.txt"; ok $? "ningún cebo por defecto lleva formulario"
n=$(eventos "$E1"); [ "$(codigo $M/wp-login.php) $(codigo $M/admin) $(eventos "$E1")" = "404 404 $n" ]; ok $? "login apagado por defecto: 404 de la web"
curl -s $M/backup.zip -o "$T/b.zip"; python3 -c "import sys,zipfile; z=zipfile.ZipFile('$T/b.zip'); sys.exit(z.testzip() is not None or b'LLM_API_KEY=sk-' not in z.read('.env'))"; ok $? "backup.zip es un zip válido con canario dentro (y gotea)"
curl -s $M/.ssh/id_rsa >"$T/id_rsa"; chmod 600 "$T/id_rsa"; ssh-keygen -y -f "$T/id_rsa" | grep -q '^ssh-rsa '; ok $? "ssh-keygen lee la id_rsa"
E=$(curl -sI $M/.env | tr -d '\r' | awk 'tolower($1)=="etag:"{print $2}')
igual "$(codigo -H "If-None-Match: $E" $M/.env)" 304 "un fichero ya descargado: 304, como uno de verdad"

echo "== Cebo solo si la web da 404"
n=$(eventos "$E1"); curl -s $M/config.json | grep -q 'public site config' && [ "$(eventos "$E1")" = "$n" ]; ok $? "/config.json existe en la web: pasa y no se registra"
igual "$(grep -c 'GET /.aws/credentials' "$T/upstream.log")" 1 "primer /.aws/credentials: un sondeo"
curl -s $M/.aws/credentials -o /dev/null
igual "$(grep -c 'GET /.aws/credentials' "$T/upstream.log")" 1 "segundo: sale de la caché"
curl -s -H 'Cookie: session=1' $M/credentials.json | grep -q 'real, only with session'; ok $? "un 404 anónimo en caché no tapa la página de quien tiene sesión"
curl -s $M/credentials.json | grep -q 'File not found'; ok $? "ruta que ya se ha visto viva: su 404 pasa sin cebo"
curl -s -H 'Host: wp.example' $L/wp-login.php | grep -q 'real WordPress'; ok $? "login encendido, WordPress real: pasa"
curl -s -m 1 -H 'Host: otra.example' $L/wp-login.php | grep -qi '<!doctype'; ok $? "login encendido, sin WordPress: cebo"
curl -s -m 1 -d 'username=x&password=NO-GUARDAR' $L/admin -o /dev/null
grep -q '"method":"POST".*"/admin"' "$E3" && ! grep -q NO-GUARDAR "$E3"; ok $? "POST al login falso registrado sin lo tecleado"
curl -s --path-as-is "$M/x/../%2Eenv" | grep -q LLM_API_KEY; ok $? "/x/../%2Eenv también cae"

echo "== Rutas permitidas"
n=$(eventos "$E1")
curl -s $M/publico.bak | grep -q 'File not found'; ok $? "exacta: /publico.bak"
curl -s $M/assets/viejo/app.bak | grep -q 'File not found'; ok $? "carpeta: /assets/*"
curl -s $M/v2/descargas/manual.bak | grep -q 'File not found'; ok $? "regex: /v[0-9]+/descargas/*.bak"
igual "$(eventos "$E1")" "$n" "ninguna de las tres se registra"
curl -s -m 1 $M/v2/otra/manual.bak -o /dev/null; igual "$(eventos "$E1")" $((n+1)) "la regex casa la ruta entera: /v2/otra/ sí es cebo"

echo "== Canarios"
de() { curl -s "${V0[@]}" -H "CF-Connecting-IP: $1" "$R$2" >"$T/c2.txt"; key "$T/c2.txt"; }
D1=$(de 198.51.100.70 /.env)
[ -n "$D1" ] && [ "$D1" = "$(de 198.51.100.70 /db.sql)" ] && [ "$D1" = "$(de 198.51.100.70 /.env)" ]; ok $? "el mismo visitante ve siempre la misma clave, también en otro cebo"
D2=$(de 198.51.100.71 /.env); [ -n "$D2" ] && [ "$D1" != "$D2" ]; ok $? "otro visitante, otro canario"
igual "$(stat -c %a "$T/canarywall.secret" 2>/dev/null || stat -f %Lp "$T/canarywall.secret")" 600 "el secreto se genera al arrancar, con permisos cerrados"
S=$(cat "$T/canarywall.secret"); kill $MU; wait $MU 2>/dev/null; mv "$E1" "$T/antes.jsonl"; principal
igual "$(cat "$T/canarywall.secret")" "$S" "reiniciar conserva el secreto" | sed 's/ (.*//'
[ "$(cat "$T/canarywall.secret")" = "$S" ] || fallos=$((fallos+1))
igual "$(codigo -H "Authorization: Bearer $C" -d '{}' $M/llm/v1/chat/completions)" 429 "reconoce el canario tras reiniciar y sin el log"
igual "$(codigo -H "Authorization: Bearer $C" $L/llm/v1/models)" 401 "otro despliegue no lo reconoce"
sleep 0.5; grep -q 'ALERT.*no longer in the log' "$T/stdout.log"; ok $? "sin webhook, línea destacada en stdout"
! git grep -qE 'sk-[A-Za-z0-9]{48}|AKIA[A-Z2-7]{16}'; ok $? "ningún canario en el repo"

echo "== robots.txt"
curl -s $M/robots.txt | cmp -s - demo/sitio/robots.txt; ok $? "por defecto, el de la web sin tocar"
curl -s $L/robots.txt >"$T/robots.txt"
grep -q '^Sitemap: https://web.example' "$T/robots.txt" && grep -qxF 'Disallow: /.env$' "$T/robots.txt" && grep -qxF 'Disallow: /llm$' "$T/robots.txt"; ok $? "con list_decoys: el de la web, más los cebos"
! grep -q 'config.json' "$T/robots.txt"; ok $? "no lista /config.json, que en esta web existe"

echo "== Límite por IP"
pide() { curl -s -o /dev/null -w '%{http_code}\n' "$@" | sort | uniq -c | tr -s ' \n' ' '; }
igual "$(pide "$L/?[1-90]")" " 90 200 " "IP dudosa y nada verificado aún: no se limita"
pide "${V0[@]}" -H 'CF-Connecting-IP: 198.51.100.50' "$L/?[1-90]" | tee "$T/lim.txt"; echo
grep -q ' 200' "$T/lim.txt" && grep -q ' 429' "$T/lim.txt"; ok $? "pasada la ráfaga, 429"
igual "$(codigo "${V0[@]}" -H 'CF-Connecting-IP: 198.51.100.51' $L/)" 200 "otra IP no lo nota"
igual "$(codigo "${V0[@]}" -H 'CF-Connecting-IP: 198.51.100.50' $L/favicon.ico)" 404 "una ruta permitida no cuenta"
igual "$(codigo "${V0[@]}" -H 'CF-Connecting-IP: 198.51.100.50' -H 'CF-Verified-Bot: true' $L/)" 200 "bot verificado, exento"
pide -H 'CF-Verified-Bot: true' -H 'X-Forwarded-For: basura' "$L/?[1-90]" | tee "$T/lim2.txt"; echo
grep -q ' 429' "$T/lim2.txt"; ok $? "quien se salta el proxy no se libra con cabeceras inventadas"

echo "== Retención"
! grep -qE '203.0.113.99|viejo|correo=ana' "$E3" && grep -q '2020-01-01' "$E3"; ok $? "el evento viejo queda sin IP, user-agent ni query"

echo "== Seguir en pie (fail-open)"
FP=$((8094+D)); F=http://127.0.0.1:$FP
printf 'upstream = "%s"\nlisten = "127.0.0.1:%s"\npanel = "127.0.0.1:%s"\nsecret = "/no/existe/s"\n[log]\nfile = "/no/existe/e.jsonl"\n' "$W" $FP $((8095+D)) >"$T/sin-disco.toml"
CANARYWALL_DATA_DAYS=0 CANARYWALL_CONFIG="$T/sin-disco.toml" $BIN >"$T/sin-disco.out" 2>&1 & SD=$!
espera $F/
curl -s $F/ | grep -q 'REAL page' && curl -s $F/.env >"$T/sd.txt" && grep -qF -- "$(key "$T/sd.txt")" "$T/sin-disco.out"; ok $? "sin poder escribir en disco: la web pasa y los eventos salen por stdout"
curl -s $F/drip >"$T/sd-drip.txt" & G=$!; sleep 0.7; kill $SD; wait $G; wait $SD
R0=$?; igual "$R0 $(grep -c chunk "$T/sd-drip.txt")" "0 4" "al parar termina la petición en curso"
! grep -q '"ip":"[^"]\|curl' "$T/sin-disco.out"; ok $? "con CANARYWALL_DATA_DAYS=0 no se guarda ni IP ni user-agent"

echo "== Proxy"
curl -s -w 'ttfb=%{time_starttransfer} total=%{time_total}\n' $M/drip | tee "$T/drip.txt"
LC_ALL=C awk -F'[= ]' '/^ttfb/{exit !($2<0.5 && $4>1.5)}' "$T/drip.txt"; ok $? "respuesta en streaming"
head -c 20000000 /dev/urandom >"$T/subida.bin"
[ "$(curl -s --data-binary @"$T/subida.bin" $M/eco)" = "$(shasum -a 256 "$T/subida.bin" | cut -d' ' -f1)" ]; ok $? "subida de 20 MB intacta"
rm -f "$T/subida.bin"
igual "$(codigo $M/panel)" 404 "/panel no existe en el puerto público"

echo "== Panel (puerto local)"
curl -s -A '<script>alert(1)</script>' -o /dev/null $M/.env
P=http://127.0.0.1:$PP
curl -s $P/panel >"$T/panel.html"; curl -s $P/panel/data >"$T/data.json"; curl -s $P/panel/decoys >"$T/decoys.json"; n=$(eventos "$E1")
grep -q '/panel/panel.js' "$T/panel.html" && python3 - "$T/data.json" "$P" "$T/decoys.json" <<'PY'
import base64, json, sys, urllib.parse, urllib.request
d = json.load(open(sys.argv[1]))
pide = lambda i: json.load(urllib.request.urlopen(sys.argv[2] + "/panel/decoy?id=" + urllib.parse.quote(i)))
groups = json.load(open(sys.argv[3]))["groups"]
decoys = [c for g in groups for c in g["decoys"]]
r = {c["id"]: pide(c["id"]) for c in decoys}
inactivos = [g["where"].split()[-1] for g in groups if all(c["inactive"] for c in g["decoys"])]
sys.exit(not (d["uses"] == 1 and "<script>" in d["latest"]["rows"][0]["browser"] and sorted(inactivos) == ["ai_native", "login"]
              and b"LLM_API_KEY=sk-" in base64.b64decode(r["GET /.env"]["body"])
              and all(r[c["id"]]["status"] == c["status"] for c in decoys)))
PY
ok $? "cuentas, la respuesta de cada cebo y los de login, inactivos"
curl -s $P/panel/config | python3 -c '
import json, sys
d = json.load(sys.stdin)
paths = [(p["path"], p["where"].split()[-1]) for p in d["allowed"]]
sys.exit(paths[:3] != [("/publico.bak", "paths"), ("/assets/*", "paths"), ("re:/v[0-9]+/descargas/.*\\.bak", "paths")] or len(paths) != 10)'
ok $? "la configuración que se ve es la cargada"
igual "$(eventos "$E1")" "$n" "mirar los cebos en el panel no cuenta como toque"
de 198.51.100.72 /.env >/dev/null; curl -s "http://127.0.0.1:$RPP/panel/hits" | python3 -c '
import base64, json, sys, urllib.parse, urllib.request
f = json.load(sys.stdin)["rows"][0]
q = urllib.parse.urlencode({"n": f["n"], "time": f["time"]})
r = json.load(urllib.request.urlopen("http://127.0.0.1:" + sys.argv[1] + "/panel/hit?" + q))
sys.exit(f["status"] != 200 or f["ip"] != "198.51.100.72" or base64.b64decode(r["body"]) != open(sys.argv[2], "rb").read())' $RPP "$T/c2.txt"
ok $? "desde un toque se ve lo que recibió ese bot, con su clave"
curl -sI $P/panel/data | grep -qi '^content-type: application/json'; ok $? "lo que mandan los bots sale como JSON, nunca como HTML"
mal=0; for r in panel panel/data panel/decoys panel/decoy panel/config panel/hits panel/hit panel/prompts panel/prompt panel/panel.js; do [ "$(codigo -H 'Host: malo.example' $P/$r) $(codigo -X POST $P/$r)" = "403 405" ] || mal=1; done
ok $mal "solo lectura y solo desde local"
mal=0; for r in panel panel/data panel/decoys panel/decoy panel/config; do curl -s "http://127.0.0.1:$RPP/$r?id=GET%20/.env" | grep -qF -e "$SO" -e secreto-de-la-demo -e "$W/webhook" && mal=1; done
ok $mal "los secretos no salen en el panel"

echo "== Prompts"
prompt() { curl -s "${V0[@]}" -H 'CF-Connecting-IP: 198.51.100.80' -H 'Content-Type: application/json' -o /dev/null -w '%{http_code}' -d "$2" "$1/v1/chat/completions"; }
igual "$(prompt $R '{"model":"gpt-4o","messages":[{"role":"system","content":"agente"},{"role":"user","content":"<b>FRASE-DEL-BOT</b> sk-DEOTRO1234567890abc"}]}')" 401 "al bot se le contesta lo de siempre"
sleep 0.5; curl -s "http://127.0.0.1:$RPP/panel/prompts" | python3 -c '
import json, sys, urllib.request
d = json.load(sys.stdin); f = d["rows"][0]
p = json.load(urllib.request.urlopen("http://127.0.0.1:" + sys.argv[1] + "/panel/prompt?id=" + f["id"]))
m = p["messages"]
sys.exit(not (d["active"] and (f["ip"], f["model"], f["messages"], f["key"]) == ("198.51.100.80", "gpt-4o", 2, "none")
              and [x["role"] for x in m] == ["system", "user"] and "<b>FRASE-DEL-BOT</b>" in m[1]["text"] and "DEOTRO" not in m[1]["text"]))' $RPP
ok $? "se ve en el panel, con la clave ajena tapada"
! grep -q FRASE-DEL-BOT "$E2" "$T/cloudflare.out"; ok $? "el texto no sale por el registro ni por stdout"
prompt $M '{"prompt":"NO-GUARDAR"}' >/dev/null; sleep 0.3; ! grep -rq NO-GUARDAR "$T" && [ ! -e prompts.jsonl ]; ok $? "apagada, que es como viene, no guarda nada"

echo "== Detrás de Cloudflare y otro proxy"
# Visitante 203.0.113.7 -> Cloudflare 172.67.0.9 -> plataforma -> muro
via_cf() { curl -s -H "X-Origin-Auth: $SO" -H 'Host: web.example' -H 'X-Forwarded-Host: web.example' -H 'X-Forwarded-Proto: https' "$@"; }
via_cf -H 'CF-Connecting-IP: 203.0.113.7' -H 'X-Real-IP: 172.67.0.9' -H 'X-Forwarded-For: 6.6.6.6, 203.0.113.7, 172.67.0.9' $R/.env >"$T/r.env"
igual "$(campo "$E2" ip) $(campo "$E2" ip_source)" "203.0.113.7 cf-connecting-ip" "IP del visitante por CF-Connecting-IP"
igual "$(campo "$E2" x_real_ip) | $(campo "$E2" x_forwarded_for) | $(campo "$E2" ip_connection)" "172.67.0.9 | 6.6.6.6, 203.0.113.7, 172.67.0.9 | 127.0.0.1" "las demás IP también quedan"
igual "$(campo "$E2" host)" "web.example" "Host original en el log"
via_cf -H 'X-Forwarded-For: 6.6.6.6, 203.0.113.7, 172.67.0.9' $R/.env -o /dev/null
igual "$(campo "$E2" ip) $(campo "$E2" ip_source)" "203.0.113.7 x-forwarded-for" "sin CF, XFF ignora la entrada falsificada"
via_cf -H 'CF-Connecting-IP: <script>' -H 'X-Forwarded-For: 6.6.6.6' $R/.env -o /dev/null
igual "$(campo "$E2" ip) $(campo "$E2" ip_source)" "127.0.0.1 connection" "CF inválida y XFF corto: usa la conexión"
for auth in 'X-Nada: x' 'X-Origin-Auth: inventado'; do
  curl -s -H "$auth" -H 'CF-Connecting-IP: 6.6.6.6' -H 'X-Forwarded-For: 6.6.6.6, 6.6.6.6, 6.6.6.6' $R/.env -o /dev/null
  igual "$(campo "$E2" ip) $(campo "$E2" ip_verified)" "127.0.0.1 False" "directo al origen, sin el secreto: la IP falsa no cuela"
done
curl -s -H 'CF-Connecting-IP: 6.6.6.6' -H 'X-Real-IP: 6.6.6.6' -H 'X-Forwarded-For: 6.6.6.6' $M/.env -o /dev/null
igual "$(campo "$E1" ip)" "127.0.0.1" "sin proxy de confianza, las cabeceras falsas no cambian la IP"
via_cf -H 'X-Forwarded-For: 203.0.113.7' $R/headers >"$T/cab.txt"
grep -qx 'host: web.example' "$T/cab.txt" && grep -qx 'x-forwarded-host: web.example' "$T/cab.txt" \
  && grep -qx 'x-forwarded-proto: https' "$T/cab.txt" && grep -qx 'x-forwarded-for: 203.0.113.7, 127.0.0.1' "$T/cab.txt"
ok $? "la web recibe el Host público, proto https y la cadena XFF"
! grep -qi 'x-origin-auth' "$T/cab.txt" && ! grep -rqF "$SO" "$E2" "$T/cloudflare.out"; ok $? "el secreto de origen no llega ni a la web ni al log"

echo "== Huella"
DELATA='\b(canarywall|wall|proxy|trap|upstream|rust|axum|hyper|reqwest|tokio)\b'
fijas() { curl -s -o /dev/null -D - "$@" | tr -d '\r' | grep -iE '^(server|x-powered-by):' | sort; }
real=$(fijas $M/); mal=0
for u in .env .git/config db.sql llm llm/v1/models; do
  [ -n "$real" ] && [ "$(fijas -m 1 $M/$u)" = "$real" ] || mal=1
  curl -si -m 1 $M/$u | grep -iE "$DELATA" && mal=1
done
ok $mal "los cebos llevan las mismas Server y X-Powered-By, y nada delata el muro"

echo "== Uso del canario, con webhook"
K=$(key "$T/r.env")
grep -qx 'LLM_API_BASE=https://web.example/llm/v1' "$T/r.env"; ok $? "el .env lleva a la pasarela falsa"
usa() { via_cf -H 'CF-Connecting-IP: 198.51.100.4' -w ' %{http_code}\n' "$@"; }
usa -H 'Authorization: Bearer sk-REALDEOTRO1234567890' $R/llm/v1/models | tee "$T/ajena.txt"
grep -q ' 401$' "$T/ajena.txt" && ! grep -q REALDEOTRO "$E2" "$T/cloudflare.out" && ! grep -q ALERT "$T/cloudflare.out"
ok $? "una clave ajena: 401, enmascarada y sin alerta"
usa -H "Authorization: Bearer $K" -d '{}' $R/llm/v1/chat/completions | tee "$T/usage.txt"
grep -q '"code": "insufficient_quota"' "$T/usage.txt" && grep -q '^ 429$' "$T/usage.txt"; ok $? "el canario: cuota agotada"
usa -H "X-Api-Key: $K" $R/v1/models -o /dev/null; sleep 1
grep -o 'ALERT.*' "$T/cloudflare.out" | cut -c1-60
[ "$(grep -c ALERT "$T/cloudflare.out")" = 1 ] && [ "$(eventos "$T/webhook.log")" = 1 ]; ok $? "dos usos, un solo aviso (stdout y webhook)"
python3 - "$T/webhook.log" "$K" <<'PY'
import json, sys
a = json.load(open(sys.argv[1]))
print(" ", a["text"])
sys.exit(not (a["usage"]["ip"] == "198.51.100.4" and a["leak"]["ip"] == "203.0.113.7" and a["leak"]["canary"] == sys.argv[2]))
PY
ok $? "el aviso dice quién lo usa y quién se lo llevó"

echo "== Web con problemas"
r=$(curl -s -m 30 -o /dev/null -w '%{http_code} %{time_total}' $R/hung); echo "  colgada: $r s"
[ "${r%% *}" = 502 ]; ok $? "web colgada: 502 en vez de esperar"
kill $UP; wait $UP 2>/dev/null
curl -si -m 10 $M/ | tee "$T/502.txt"
grep -q '^HTTP/1.1 502' "$T/502.txt" && ! grep -qiE "$DELATA" "$T/502.txt"; ok $? "web caída: 502 genérico"
igual "$(codigo $M/.env) $(codigo $M/nunca-vista.bak)" "200 502" "web caída: cebo solo donde ya constaba el 404"

echo; echo "Fallos: $fallos"
if [ "$1" = --abierto ]; then
  python3 demo/upstream.py $UPP "$T/webhook.log" 2>>"$T/upstream.log" & UP=$!
  echo "En marcha: $M/  $M/.env  $M/llm  $M/robots.txt  http://127.0.0.1:$PP/panel  (Ctrl-C para parar)"
  wait $MU
fi
exit $((fallos > 0))
