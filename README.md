# canarywall

**Español** · [English](README.en.md)

Proxy inverso ligero en Rust que se pone delante de una web. El tráfico normal pasa tal cual. En las rutas que solo busca un escáner (`/.env`, `/.git/config`, `/backup.zip`...) responde con un cebo creíble, lo registra y, si alguien usa la clave falsa que se llevó, avisa.

> Es una capa más de defensa: no sustituye a un WAF ni a tener la web bien cerrada.

## Cómo decide

Por cada petición, en este orden:

1. **Ruta permitida:** pasa siempre, sin cebo, sondeo ni límite.
2. **Ruta de cebo:** la petición va primero a tu web. Si contesta 404 o 410, sale el cebo. Si contesta otra cosa, el visitante recibe esa respuesta. Por eso no hace falta decirle qué rutas usa tu web.
3. **Lo demás:** proxy normal, en streaming.

El 404 se recuerda 5 minutos para no preguntar cada vez. Una ruta que haya contestado otra cosa no lleva cebo durante 24 horas. Las visitas con cookie o clave siempre se consultan a la web.

## Probarlo

Necesita [Rust](https://rustup.rs). La demo usa además Python 3 y `curl`.

```bash
./demo/demo.sh             # levanta una web de juguete y pasa las comprobaciones
./demo/demo.sh --abierto   # y la deja en marcha para verla en el navegador
```

Con tu web en local:

```bash
cargo build --release
CANARYWALL_UPSTREAM=http://127.0.0.1:3000 ./target/release/canarywall
```

La web queda en `http://127.0.0.1:8080` y el panel, de solo lectura, en `http://127.0.0.1:8081/panel`.

Con Docker, `ejemplos/cloudflare.toml` queda dentro como config; `--build-arg CANARYWALL_TOML=ruta` pone otra:

```bash
docker build -t canarywall .
docker run -p 8080:8080 -e CANARYWALL_UPSTREAM=http://host.docker.internal:3000 canarywall
```

Los tests: `cargo test`.

## Configurarlo

Copia `canarywall.example.toml` a `canarywall.toml`: lista todas las opciones con su valor por defecto. En `ejemplos/cloudflare.toml` hay un caso con Cloudflare y una plataforma delante.

| Familia | Rutas | Por defecto |
|---|---|---|
| `secretos` | `.env` y variantes, `.git/HEAD`, `.git/config`, `config.json`, `web.config`, `docker-compose.yml` | sí |
| `copias` | `backup.zip`, `db.sql`, `dump.sql`, `*.bak` | sí |
| `nube` | `.aws/credentials`, `.ssh/id_rsa`, `.npmrc`, `.kube/config`, `credentials.json` | sí |
| `ia` | `/v1/models`, `/v1/chat/completions`, `/llm`, `/litellm`, `/.well-known/ai-plugin.json` | sí |
| `ia_nativa` | Ollama (`/api/tags`, `/api/chat`, `/api/generate`…) y Anthropic (`/v1/messages`) nativos | **no** |
| `login` | `/wp-login.php`, `/wp-admin`, `/admin` | **no** |

`ia_nativa` anuncia un LLM abierto sin canario (Ollama no pide clave), lo que atrae tráfico de *LLMjacking*. Útil en un laboratorio para estudiar a un atacante; en una web normal, mejor dejarlo apagado. La pasarela OpenAI con canario (`ia`) no depende de él.

### Antes de encender `login`

Esos cebos enseñan un formulario con contraseña en tu dominio. **Un rastreador antiphishing o un navegador pueden marcar toda tu web como peligrosa.** El muro no guarda lo que se teclea, pero desde fuera eso no se ve.

## Canarios

En el primer arranque se genera un secreto en `canarywall.secreto`. Con él se firman claves `sk-…` que no abren nada. Cada visitante recibe la suya y la encuentra igual en todos los cebos durante 24 horas, como en una web de verdad; si su IP no es de fiar, cada toque lleva una distinta. El cebo dice que esa clave es para `/llm/v1`, una pasarela falsa del propio muro. Quien la use ahí recibe «cuota agotada» y salta la alerta, con el toque en que se la llevó.

- **No subas `canarywall.secreto` al repo:** quien lo tenga puede distinguir tus canarios.
- **Sin disco persistente**, define `CANARYWALL_SECRETO` (32 caracteres o más). Si no, cada despliegue genera otro y los canarios ya entregados dejan de reconocerse.
- **Solo avisan los canarios `sk-…` y solo si se usan contra tu web.** Las claves falsas de AWS, SSH, npm, Kubernetes, Git y Google no avisan: solo queda registrado que alguien pidió el fichero.
- El webhook (`CANARYWALL_ALERTA_WEBHOOK`) recibe un JSON con `text`, `uso` y `fuga`. Sale un aviso por canario y hora, y 30 por minuto entre todos; si se pasa, llega uno que lo dice y el resto queda en el registro.
- **Modo crédulo** (`credulo = true`, apagado por defecto): en lugar de «cuota agotada», a quien trae un canario le da una respuesta de IA falsa pero plausible (chat, completions, responses y `/v1/messages`), para que siga enredado y deje más rastro. La alerta salta igual.

## Prompts

Muchos bots que llegan a `/v1/chat/completions` prueban con un prompt. Si lo enciendes, el muro lo guarda y lo enseña en la pestaña Prompts del panel, con el toque del que salió:

```toml
[captura]
prompts = true   # o CANARYWALL_CAPTURA_PROMPTS=true
```

- **Qué guarda:** los mensajes con su rol, el modelo y los nombres de las herramientas. Entiende los formatos de OpenAI y Anthropic; de lo demás queda el principio, como texto. No guarda imágenes ni descomprime nada, y tapa las claves ajenas que reconoce.
- **Cuánto:** lee 256 KB de cada petición y guarda 64 KB, 20 prompts por minuto y los últimos 500 (ajustable hasta 1 MB por petición). Al bot se le contesta siempre lo mismo.
- **Dónde:** en `prompts.jsonl`, aparte del registro. No sale por stdout ni por el webhook, y se borra entero en el mismo plazo que la IP. Con `dias_datos_personales = 0` no se guarda nada.
- **Si tu web tiene ahí una API de verdad**, lo que le mandan no se guarda: solo cuenta lo que acaba en un cebo.
- **Son textos de atacantes.** No los pegues en un asistente de IA: pueden llevar instrucciones para él.

Viene apagado porque guardar lo que escribe un tercero es decisión tuya. Compruébalo antes con la política de privacidad de tu web.

## Detrás de Cloudflare

`CF-Connecting-IP` trae la IP del visitante, pero puede escribirla cualquiera que llegue a tu servidor sin pasar por Cloudflare. Por eso canarywall solo la cree si la petición trae una cabecera secreta que añade tu zona de Cloudflare:

1. Genera un secreto con `openssl rand -hex 32` y ponlo en `CANARYWALL_SECRETO_ORIGEN`.
2. En Cloudflare, crea una *Request Header Transform Rule* para todas las peticiones: *Set static*, cabecera `x-origin-auth`, con ese valor. Está en todos los planes.
3. Quita los dominios públicos que lleven a canarywall sin pasar por Cloudflare y, si tu plataforma lo permite, bloquea lo que llegue sin la cabecera.

Sin el secreto, `CF-Connecting-IP` no se usa nunca. Con él, a quien no lo trae no se le cree ninguna cabecera: queda la IP de la conexión, y el evento lleva `ip_verificada: false`. El secreto no llega a tu web ni al log.

No se comprueban los rangos de IP de Cloudflare a propósito. Con una plataforma en medio, la conexión que se ve es siempre la de la plataforma; y esas IP las comparten todos los clientes de Cloudflare, así que no prueban que la petición venga de tu zona.

La marca `cf-verified-bot` (planes Enterprise con Bot Management) también exige el secreto.

## robots.txt

Tu `robots.txt` pasa sin cambios. Si quieres que además liste los cebos, enciéndelo:

```toml
[robots]
listar_cebos = true
```

Añade un `Disallow` por cada cebo que dé 404 en tu web; nunca una ruta que exista. Así un bot honesto los evita y quien los pide se delata. Viene apagado porque, con el código a la vista, esa lista delata que hay un muro, y los bots honestos no suelen pedir esas rutas.

## Panel

De solo lectura y en cinco pestañas:

- **Vigilancia:** toques por hora, trampas, IP y canarios usados. Los últimos toques se ven de 50 en 50, hasta los 10.000 más recientes, y cada uno abre lo que recibió ese bot, con su clave.
- **Prompts:** lo que escriben en el falso gateway, si enciendes la [captura](#prompts).
- **Cebos:** todo el catálogo, cada uno activo o inactivo, con la respuesta que daría. La genera el propio muro al abrirla y no cuenta como toque.
- **Configuración:** la que está en marcha, con las rutas permitidas y dónde se cambia cada cosa. De los secretos solo dice si están puestos. Los cambios se aplican al desplegar.
- **Guía:** qué es cada cosa, en breve.

Escucha únicamente en loopback, así que nunca sale a internet. Para verlo en un servidor, abre un túnel SSH y entra en `http://127.0.0.1:8081/panel`:

```bash
ssh -N -L 8081:127.0.0.1:8081 usuario@servidor
```

## Lo que conviene saber

- **La IP del visitante depende de lo que tengas delante.** Ajusta `[origen]`. Con Cloudflare hace falta además un secreto: ver [Detrás de Cloudflare](#detrás-de-cloudflare).
- **El límite por IP es orientativo, no una defensa.** Ante la duda deja pasar. Sin `CANARYWALL_SECRETO_ORIGEN`, cualquiera lo esquiva mandando una cabecera como `X-Forwarded-For` con basura, salvo que declares `fuentes = ["conexion"]`. Y con más de 50.000 IP activas a la vez, las nuevas no se cuentan. Para frenar un ataque de verdad, usa el límite de Cloudflare o de tu plataforma.
- **Datos personales:** el log guarda IP y user-agent 14 días (`dias_datos_personales`). De la query solo guarda los nombres de los parámetros, no los valores. Eso no alcanza a stdout, que conserva tu plataforma, ni a lo que se manda al webhook. Con 0 (o `CANARYWALL_DIAS_DATOS=0`) no se guardan en ningún sitio. Para repetirle a cada visitante su clave, su IP se recuerda además en memoria; con 0, tampoco. Comprueba que la política de privacidad de tu web lo cubra.
- **Si tu web tiene una API en `/v1` o `/llm`**, añádela a las permitidas o apaga `ia`. El sondeo ya la respeta, pero si la primera respuesta que ve el muro es un 404, pondría un cebo hasta 5 minutos.
- **Una página nueva cuya ruta coincida con un cebo** puede tardar 5 minutos en verse.
- **Si tu web contesta 200 a todo** (algunas SPA), no saldrá ningún cebo.
- **Si tu servidor ya bloquea esas rutas** con 403, o contesta 405 a los POST (habitual en servidores de ficheros), ahí tampoco hay cebo ni registro: solo cuentan 404 y 410.
- **El muro es un punto único de fallo.** Si la web de detrás cae, da un 502 rápido. Si no puede escribir en disco, sigue y registra por stdout. Pero si se para el propio muro, se para la web: que la plataforma lo reinicie sola.
- **Atiende 2.000 conexiones a la vez** y da 75 segundos para mandar las cabeceras (`[servidor]`). Quien pasa un minuto sin recoger su respuesta se desconecta.
- **No hay** WebSockets, TLS de entrada ni rotación del log: es un solo fichero que guarda los últimos 100.000 toques (`max_eventos`) y borra los más viejos.

## Autor

Saúl Rueda — [saulrueda.com](https://saulrueda.com) · [blog](https://saulrueda.com/blog) · [LinkedIn](https://www.linkedin.com/in/saulete)

## Licencia

**MIT OR Apache-2.0**: puedes usarlo con la licencia [MIT](LICENSE-MIT) o con la [Apache 2.0](LICENSE-APACHE), a tu elección.

Salvo que digas lo contrario, cualquier contribución que envíes para incluirla en el proyecto se publica con esa misma doble licencia, sin condiciones adicionales.
