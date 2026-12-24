// Todo lo que viene del muro entra con textContent: puede traer lo que haya escrito un bot.
(function () {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const crea = (etiqueta, clase, text) => {
    const e = document.createElement(etiqueta);
    if (clase) e.className = clase;
    if (text !== undefined) e.textContent = text;
    return e;
  };
  const dos = (n) => String(n).padStart(2, '0');
  const ES = {
    lang: 'es', decimal: ',', time: 'Hora', path: 'Ruta', hits: 'Toques', verificada: 'Verificada', connection: 'Conexión',
    method: 'Método', browser: 'Navegador', key: 'Clave presentada', mordio: 'Cebo que mordió', si: 'sí', no: 'no',
    directa: 'directa', ver: 'ver →', gotas: 'a gotas', activo: 'activo', inactive: 'inactive',
    cuantosActivos: (n, total) => `${n} activos de ${total}.`,
    started: (h, v) => `En marcha desde ${h} · versión ${v}`, defecto: 'por defecto', deSerie: 'de serie', propia: 'trap propia',
    nRutas: (n) => `${n} paths o patrones`,
    actualizado: (h, desde) => `Actualizado ${h} · ${desde ? `data desde ${desde} · ` : ''}recarga para ver eventos nuevos`,
    usadas: (n) => (n === 1 ? 'Una key falsa fue usada en las últimas 24 h' : `Las claves falsas se usaron ${n} veces en las últimas 24 h`),
    quien: (n, h, ip) => `${n === 1 ? 'Alguien usó un canary' : 'La última vez, alguien usó un canary'} (${h})${ip && ` desde ${ip}`}. No abre nada real; su único efecto es disparar esta alert.`,
    calma: 'Nadie ha usado una key falsa en las últimas 24 h',
    calma2: 'Los bots pueden tocar trampas y llevarse claves; el aviso salta cuando alguien intenta usar una.',
    ninguna: 'Todavía ninguna.', nadieUso: 'Nadie ha usado una key falsa.', nadieCayo: 'Todavía no ha caído nadie.',
    mostrando: (n, total) => `Mostrando ${n} de ${total}`, hay: (n) => ` (los más recientes de ${n})`,
    mas: 'Ver más', noHayMas: 'No hay más', usoClave: 'usó una key falsa', sinIp: 'IP borrada', sinEstado: '—',
    visita: (h, ip, con, ua) => `Toque de las ${h} · ${ip} (${con})${ua && ` · ${ua}`}`,
    head: '(sin body: el bot pidió solo las cabeceras, con HEAD)', 304: '(sin body: el bot ya tenía el file y el muro le dijo que no había cambiado)',
    vacio: '(sin body: la respuesta va vacía)', sinCuerpo: 'sin body',
    goteoVisto: ' No queda registrado si el bot esperó hasta el final.', otraVersion: ' El muro ha cambiado desde entonces: lo que recibió pudo ser algo distinto.',
    yaNo: 'Este hit ya no está en el log. Recarga la página.', quieto: 'movimiento reducido: se muestra entera',
    nToques: (n) => `${n} ${n === 1 ? 'hit' : 'hits'}`,
    pico: (n, h) => `Cada barra es una time. Pico de ${n} a las ${h} h.`,
    sinToques: 'Cada barra es una time. Sin hits en las últimas 24 horas.',
    cargando: 'Cargando respuesta…', fallo: 'No se ha podido pedir la respuesta. ¿Sigue abierto el túnel?',
    falloDatos: 'No se han podido cargar los data. ¿Sigue abierto el túnel? Recarga la página.',
    sinTipo: 'sin kind', apagada: ' Este decoy está inactive: el bot no recibe esto, sino lo que diga la web, y no cuenta como hit.',
    permitida: ' Este decoy está inactive: la path está permitida, pasa siempre a la web y no cuenta como hit.',
    goteo: (b, s, total) => ` Se entrega a gotas (tarpit): ${b} bytes cada ${s} s, para que el escáner pierda el tiempo. Este tarda unos ${total} s.`,
    capture: (n, where) => (n ? 'La capture está apagada; estos son de antes.' : 'La capture está apagada: no se guarda nada de lo que escriben.') + ` Se enciende en ${where}.`,
    capturando: 'La capture está encendida.', sinPrompts: 'Todavía nadie ha escrito nada.', sinModelo: 'sin model', loQueEnvio: 'Ver lo que escribió',
    claves: { canary: 'canary', ajena: 'ajena', ninguna: 'ninguna' }, conClave: { canary: 'con un canary nuestro', ajena: 'con una key ajena', ninguna: 'sin key' },
    nMensajes: (n) => `${n} ${n === 1 ? 'mensaje' : 'messages'}`, omitidos: (n) => `[… ${n} ${n === 1 ? 'mensaje' : 'messages'} sin guardar …]`,
    roles: { system: 'sistema', user: 'usuario', assistant: 'asistente', tool: 'herramienta', '': 'body sin interpretar' },
    herramientas: (h) => `Herramientas que ofrecía: ${h.join(', ')}.`, topeTokens: (n) => `máx. ${n} tokens`,
    cortado: ' El bot mandaba más, o dejó de mandar a medias.', recortado: ' Era demasiado largo: where pone […] falta un trozo.', comprimido: 'Venía comprimido, y el muro no lo descomprime.',
    sinTexto: '(vacío)', yaNoPrompt: 'Este prompt ya no está guardado.', noSePudo: 'No se ha podido pedir. ¿Sigue abierto el túnel?',
    renderizado: 'Ver renderizado', codigo: 'Ver código', reproducir: '▶ Reproducir a gotas', entera: 'Ver entera', completo: 'completo',
  };
  const EN = {
    lang: 'en', decimal: '.', time: 'Time', path: 'Route', hits: 'Hits', verificada: 'Verified', connection: 'Connection',
    method: 'Method', browser: 'User agent', key: 'Key presented', mordio: 'Decoy it bit', si: 'yes', no: 'no',
    directa: 'direct', ver: 'view →', gotas: 'dripped', activo: 'active', inactive: 'inactive',
    cuantosActivos: (n, total) => `${n} of ${total} active.`,
    started: (h, v) => `Running since ${h} · version ${v}`, defecto: 'default', deSerie: 'built in', propia: 'custom trap',
    nRutas: (n) => `${n} routes or patterns`,
    actualizado: (h, desde) => `Updated ${h} · ${desde ? `data since ${desde} · ` : ''}reload to see new events`,
    usadas: (n) => (n === 1 ? 'A fake key was used in the last 24 h' : `Fake keys were used ${n} times in the last 24 h`),
    quien: (n, h, ip) => `${n === 1 ? 'Someone used a canary' : 'Last time, someone used a canary'} (${h})${ip && ` from ${ip}`}. It opens nothing real; its only effect is to fire this alert.`,
    calma: 'Nobody has used a fake key in the last 24 h',
    calma2: 'Bots may touch traps and take keys; the warning fires when someone tries to use one.',
    ninguna: 'None yet.', nadieUso: 'Nobody has used a fake key.', nadieCayo: 'Nobody has fallen for it yet.',
    mostrando: (n, total) => `Showing ${n} of ${total}`, hay: (n) => ` (the most recent of ${n})`,
    mas: 'Show more', noHayMas: 'No more', usoClave: 'used a fake key', sinIp: 'IP deleted', sinEstado: '—',
    visita: (h, ip, con, ua) => `Hit at ${h} · ${ip} (${con})${ua && ` · ${ua}`}`,
    head: '(no body: the bot asked for the headers only, with HEAD)', 304: '(no body: the bot already had the file and the wall said it had not changed)',
    vacio: '(no body: the response is empty)', sinCuerpo: 'no body',
    goteoVisto: ' There is no record of whether the bot waited to the end.', otraVersion: ' The wall has changed since then: what the bot got may have been different.',
    yaNo: 'This hit is no longer in the log. Reload the page.', quieto: 'reduced motion: shown whole',
    nToques: (n) => `${n} ${n === 1 ? 'hit' : 'hits'}`,
    pico: (n, h) => `Each bar is one hour. Peak of ${n} at ${h}:00.`,
    sinToques: 'Each bar is one hour. No hits in the last 24 hours.',
    cargando: 'Loading response…', fallo: 'Could not fetch the response. Is the tunnel still open?',
    falloDatos: 'Could not load the data. Is the tunnel still open? Reload the page.',
    sinTipo: 'no type', apagada: ' This decoy is inactive: the bot doesn’t get this but whatever the site says, and it is not a hit.',
    permitida: ' This decoy is inactive: the route is allowed, always goes to the site and is not a hit.',
    goteo: (b, s, total) => ` Served as a drip (tarpit): ${b} bytes every ${s} s, to waste the scanner's time. This one takes about ${total} s.`,
    capture: (n, where) => (n ? 'Capture is off; these are from before.' : 'Capture is off: nothing they write is stored.') + ` Turn it on in ${where}.`,
    capturando: 'Capture is on.', sinPrompts: 'Nobody has written anything yet.', sinModelo: 'no model', loQueEnvio: 'See what it wrote',
    claves: { canary: 'canary', ajena: 'foreign', ninguna: 'none' }, conClave: { canary: 'with one of our canaries', ajena: "with someone else's key", ninguna: 'no key' },
    nMensajes: (n) => `${n} ${n === 1 ? 'message' : 'messages'}`, omitidos: (n) => `[… ${n} ${n === 1 ? 'message' : 'messages'} not stored …]`,
    roles: { '': 'unparsed body' },
    herramientas: (h) => `Tools it offered: ${h.join(', ')}.`, topeTokens: (n) => `max ${n} tokens`,
    cortado: ' The bot was sending more, or stopped halfway.', recortado: ' It was too long: a piece is missing where it says […].', comprimido: 'It came compressed, and the wall does not decompress it.',
    sinTexto: '(empty)', yaNoPrompt: 'This prompt is no longer stored.', noSePudo: 'Could not fetch it. Is the tunnel still open?',
    renderizado: 'Render', codigo: 'View code', reproducir: '▶ Replay drip', entera: 'View whole', completo: 'complete',
  };
  const T = document.documentElement.lang === 'en' ? EN : ES;
  const quieto = matchMedia('(prefers-reduced-motion: reduce)');
  const num = (n) => n.toLocaleString(T.lang, { useGrouping: 'always' });

  // --- Tamaño del text: se recuerda en este browser.
  function talla(grande) {
    document.body.classList.toggle('lg', grande);
    $('sz-a').setAttribute('aria-pressed', !grande);
    $('sz-ap').setAttribute('aria-pressed', grande);
    try { localStorage.setItem('talla', grande ? 'A+' : 'A'); } catch { /* sin almacenamiento, no se recuerda */ }
    dispatchEvent(new Event('resize'));
  }
  $('sz-a').addEventListener('click', () => talla(false));
  $('sz-ap').addEventListener('click', () => talla(true));
  try { if (localStorage.getItem('talla') === 'A+') talla(true); } catch { /* igual */ }

  const decimal = (n) => String(n).replace('.', T.decimal);

  function time(text, segundos) {
    const f = new Date(text);
    if (isNaN(f)) return '';
    const h = `${dos(f.getHours())}:${dos(f.getMinutes())}${segundos ? ':' + dos(f.getSeconds()) : ''}`;
    if (f.toDateString() === new Date().toDateString()) return h;
    return `${f.toLocaleDateString(T.lang, { day: 'numeric', month: 'short' })} ${h}`;
  }

  function tabla(id, columnas, rows, vacio) {
    if (!rows.length) return $(id).replaceChildren(crea('div', 'vacio', vacio));
    const t = crea('table');
    const cabecera = crea('tr');
    for (const c of columnas) {
      const th = crea('th', c === T.hits ? 'num' : '', c);
      th.scope = 'col';
      cabecera.append(th);
    }
    t.append(cabecera);
    for (const celdas of rows) {
      const tr = crea('tr');
      for (const [clase, value] of celdas) {
        const td = crea('td', clase);
        td.append(value);
        tr.append(td);
      }
      t.append(tr);
    }
    $(id).replaceChildren(t);
  }

  function pastilla(bien, si, no) {
    const p = crea('span', bien ? 'pill ok' : 'pill');
    p.append(crea('span', 'd'), bien ? si : no);
    return p;
  }

  function pinta(d) {
    $('actualizado').textContent = T.actualizado(time(new Date()), d.desde && time(d.desde));

    const [ico, ttl, sub] = [...$('aviso').querySelectorAll('.ico, .ttl, .sub')];
    const usado = d.usos_24h > 0;
    $('aviso').className = usado ? 'banner' : 'banner calm';
    $('aviso').hidden = false;
    ico.textContent = usado ? '⚠' : '✓';
    if (usado) {
      const u = d.usados[0];
      ttl.textContent = T.usadas(d.usos_24h);
      sub.textContent = T.quien(d.usos_24h, time(u.time), u.ip);
    } else {
      ttl.textContent = T.calma;
      sub.textContent = T.calma2;
    }

    $('hits').textContent = num(d.hits);
    $('entregados').textContent = num(d.entregados);
    $('uses').textContent = num(d.uses);
    $('uses').classList.toggle('alert', d.uses > 0);
    $('ips-distintas').textContent = num(d.ips_distintas);

    grafico(d.horas);

    tabla('trampas', [T.path, T.hits], d.trampas.map(([r, n]) => [['mono', r], ['num', num(n)]]), T.ninguna);
    tabla('ips', ['IP', T.hits, T.verificada],
      d.ips.map((i) => [['mono ip', i.ip], ['num', num(i.hits)], ['', pastilla(i.verificada, T.si, T.no)]]), T.ninguna);
    $('tarjeta-usados').classList.toggle('alert', d.uses > 0);
    tabla('usados', [T.time, 'IP', T.key, T.mordio],
      d.usados.map((u) => [['mono time', time(u.time, true)], ['mono ip', u.ip], ['mono used', u.key || ''], ['mono', u.path]]),
      T.nadieUso);
    lista(d.latest, d.hits);
  }

  // --- Últimos hits: páginas por número de línea, para que no se muevan si entran más.
  function lista(primera, enTotal) {
    const mas = $('mas');
    let siguiente = null, vistos = 0;
    const anade = (p) => {
      siguiente = p.siguiente;
      vistos += p.rows.length;
      $('latest').append(...p.rows.map(fila));
      const total = siguiente === null ? vistos : Math.max(vistos, primera.total);
      $('cuantos').textContent = T.mostrando(num(vistos), num(total)) + (enTotal > primera.total ? T.hay(num(enTotal)) : '');
      // No se desactiva de verdad: quien va con teclado perdería el sitio.
      mas.setAttribute('aria-disabled', siguiente === null);
      mas.textContent = siguiente === null ? T.noHayMas : T.mas;
    };
    if (!primera.total) return $('latest').replaceChildren(crea('div', 'vacio', T.nadieCayo));
    $('latest').replaceChildren();
    anade(primera);
    mas.hidden = primera.siguiente === null;
    let pidiendo = false;
    mas.addEventListener('click', async () => {
      if (siguiente === null || pidiendo) return;
      pidiendo = true;
      try { anade(await pide(`/panel/hits?antes=${siguiente}`)); } catch { $('cuantos').textContent = T.falloDatos; }
      pidiendo = false;
    });
  }

  const connection = (u) => (u.verificada ? 'Cloudflare' : T.directa);

  function fila(u) {
    const b = crea('button', 'row hit');
    b.setAttribute('aria-haspopup', 'dialog');
    const con = crea('span', 'conn'), path = crea('span', u.usado ? 'route used' : 'route', u.path), fin = crea('span', 'fin');
    con.append(pastilla(u.verificada, 'Cloudflare', T.directa));
    if (u.usado) path.append(' ', crea('span', 'marca', T.usoClave));
    fin.append(crea('span', claseEstado(u.status), u.status || T.sinEstado), ' ', crea('span', 'go', T.ver));
    const piezas = [crea('span', 'time', time(u.time, true)), crea('span', 'ip', u.ip || T.sinIp), con,
      crea('span', 'method', u.method), path, crea('span', 'ua', u.browser), fin];
    // Con espacios entre medias, para que un lector de pantalla no lo lea todo pegado.
    for (const p of piezas) b.append(p, ' ');
    const q = new URLSearchParams({ lang: T.lang, n: u.n, time: u.time });
    b.addEventListener('click', () => abre(`${u.method} ${u.path}`, `/panel/hit?${q}`, b, u));
    return b;
  }

  // --- Prompts. Llegan todos de una vez; se enseñan de 50 en 50.
  function prompts(d) {
    const n = d.rows.length, mas = $('mas-prompts');
    $('capture').textContent = d.active ? T.capturando : T.capture(n, d.where);
    if (!n) return $('prompts').replaceChildren(crea('div', 'vacio', T.sinPrompts));
    let vistos = 0;
    const anade = () => {
      $('prompts').append(...d.rows.slice(vistos, vistos + 50).map(filaPrompt));
      vistos = Math.min(n, vistos + 50);
      $('cuantos-prompts').textContent = T.mostrando(num(vistos), num(n));
      mas.setAttribute('aria-disabled', vistos === n);
      mas.textContent = vistos === n ? T.noHayMas : T.mas;
    };
    $('prompts').replaceChildren();
    anade();
    mas.hidden = vistos === n;
    mas.addEventListener('click', () => { if (vistos < n) anade(); });
  }

  function filaPrompt(p) {
    const b = crea('button', 'row prm');
    b.setAttribute('aria-haspopup', 'dialog');
    const key = crea('span', 'key');
    key.append(crea('span', p.key === 'canary' ? 'st warn' : 'st', T.claves[p.key]));
    const piezas = [crea('span', 'time', time(p.time, true)), crea('span', 'ip', p.ip), crea('span', 'model', p.model || '—'),
      crea('span', 'text', p.formato === 'comprimido' ? T.comprimido : p.text || T.sinTexto), crea('span', 'cuenta', p.messages), key];
    for (const x of piezas) b.append(x, ' ');
    b.addEventListener('click', () => abrePrompt(p.id, b));
    return b;
  }

  function mensaje(m) {
    const c = crea('div', 'msj');
    c.append(crea('div', 'role', Object.hasOwn(T.roles, m.role) ? T.roles[m.role] : m.role), crea('pre', '', m.text || T.sinTexto));
    return m.omitidos ? [crea('div', 'omitidos', T.omitidos(m.omitidos)), c] : [c];
  }

  async function abrePrompt(id, boton) {
    const mio = ++turno, chat = $('m-chat');
    monta('Prompt', boton);
    body.textContent = T.cargando;
    let p;
    try {
      p = await pide(`/panel/prompt?id=${encodeURIComponent(id)}`);
    } catch (e) {
      if (mio === turno) body.textContent = e.message === '404' ? T.yaNoPrompt : T.noSePudo;
      return;
    }
    if (mio !== turno) return;
    $('m-title').textContent = `POST ${p.path}`;
    $('m-visita').hidden = false;
    $('m-visita').textContent = T.visita(time(p.time, true), p.ip || T.sinIp, connection({ verificada: p.ip_verified }), p.user_agent);
    $('m-kind').textContent = p.model || T.sinModelo;
    $('m-ctx').textContent = [p.formato === 'messages' && T.nMensajes(p.n_mensajes), `${num(p.bytes)} bytes`, T.conClave[p.key],
      p.stream && 'stream', p.max_tokens && T.topeTokens(num(p.max_tokens))].filter(Boolean).join(' · ');
    $('m-explain').textContent = p.herramientas.length ? T.herramientas(p.herramientas) : '';
    $('m-note').textContent = ((p.cortado ? T.cortado : '') + (p.recortado ? T.recortado : '')).trim();
    if (p.formato === 'comprimido') { body.textContent = T.comprimido; return; }
    body.hidden = true;
    chat.hidden = false;
    chat.replaceChildren(...p.messages.flatMap(mensaje));
  }

  function grafico(horas) {
    const svg = $('chart'), tip = $('tip');
    const max = Math.max(1, ...horas.map((h) => h.hits));
    const locales = horas.map((h) => new Date(h.inicio * 1000).getHours());
    const el = (n, a) => {
      const e = document.createElementNS('http://www.w3.org/2000/svg', n);
      for (const k in a) e.setAttribute(k, a[k]);
      return e;
    };
    const dibuja = () => {
      // En pantallas estrechas se dibuja a su ancho, para que los números se lean.
      const W = Math.max(200, Math.min(720, svg.parentNode.clientWidth - 32)), H = 190;
      const izq = 32, der = 8, alto = H - 36, base = H - 24;
      svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
      svg.replaceChildren();
      for (const v of new Set([0, Math.round(max / 2), max])) {
        const y = base - (v / max) * alto;
        svg.append(el('line', { x1: izq, x2: W - der, y1: y, y2: y, class: v ? 'gl' : 'axis' }));
        const t = el('text', { x: izq - 6, y: y + 4, class: 'atick', 'text-anchor': 'end' });
        t.textContent = v;
        svg.append(t);
      }
      const hueco = (W - izq - der) / horas.length, ancho = Math.min(18, hueco - 2);
      horas.forEach(({ hits }, i) => {
        const x = izq + i * hueco, h = Math.max(1, (hits / max) * alto);
        const r = el('rect', { x: x + (hueco - ancho) / 2, y: base - h, width: ancho, height: h, rx: 3, class: 'bar' });
        r.style.opacity = hits ? '1' : '0.22';
        // La zona sensible es toda la columna: una barra de 1 px no se puede señalar.
        const zona = el('rect', { x, y: 0, width: hueco, height: base, fill: 'transparent' });
        zona.addEventListener('mousemove', (ev) => {
          tip.textContent = `${dos(locales[i])}:00 · ${T.nToques(hits)}`;
          const zoom = document.body.currentCSSZoom || 1;
          tip.style.left = ev.clientX / zoom + 'px';
          tip.style.top = ev.clientY / zoom + 'px';
          tip.style.opacity = '1';
        });
        zona.addEventListener('mouseleave', () => { tip.style.opacity = '0'; });
        svg.append(r, zona);
        if (locales[i] % 6 === 0) {
          const t = el('text', { x: x + hueco / 2, y: H - 7, class: 'atick', 'text-anchor': 'middle' });
          t.textContent = dos(locales[i]) + 'h';
          svg.append(t);
        }
      });
    };
    $('horas').replaceChildren(...horas.map(({ hits }, i) => {
      const tr = crea('tr');
      tr.append(crea('td', '', `${dos(locales[i])}:00`), crea('td', '', hits));
      return tr;
    }));
    dibuja();
    addEventListener('resize', dibuja);
    const pico = horas.reduce((a, b, i) => (b.hits > horas[a].hits ? i : a), 0);
    $('pico').textContent = horas[pico].hits
      ? T.pico(T.nToques(horas[pico].hits), locales[pico])
      : T.sinToques;
  }

  const claseEstado = (n) => (n === 200 ? 'st ok2' : n === 429 ? 'st warn' : 'st');

  function decoys(d) {
    $('activos').textContent = T.cuantosActivos(d.activos, d.total);
    const caja = $('decoys');
    caja.replaceChildren();
    for (const g of d.groups) {
      const h = crea('h3');
      h.append(crea('span', '', g.name), ' ', crea('span', 'where', g.where));
      caja.append(h);
      for (const c of g.decoys) {
        const b = crea('button', c.inactive ? 'row apagado' : 'row');
        b.setAttribute('aria-haspopup', 'dialog');
        const piezas = [crea('span', 'route', `${c.method} ${c.path}`), crea('span', 'what', c.que + (c.gotea ? ` · ${T.gotas}` : '')),
          activo(!c.inactive), crea('span', claseEstado(c.status), c.status), crea('span', 'go', T.ver)];
        for (const p of piezas) b.append(p, ' ');
        b.addEventListener('click', () => abre(`${c.method} ${c.path}`, `/panel/decoy?lang=${T.lang}&id=${encodeURIComponent(c.id)}`, b));
        caja.append(b);
      }
    }
  }

  function activo(si) {
    const p = pastilla(si, T.activo, T.inactive);
    if (!si) p.classList.add('off');
    return p;
  }

  // --- Configuración: el muro la manda ya redactada; aquí solo se coloca.
  function ajuste(name, value, nota, where, claseNombre) {
    const f = crea('div'), v = crea('dd', 'value');
    v.append(value);
    if (nota) v.append(' ', crea('small', '', `(${nota})`));
    f.append(crea('dt', claseNombre, name), v, crea('dd', 'where', where));
    return f;
  }

  function config(d) {
    $('started').textContent = T.started(time(d.started), d.version);
    $('c-families').replaceChildren(
      ...d.families.map((f) => ajuste(f.name, activo(f.active), T.nRutas(f.paths), f.where)),
      ...d.custom.map((t) => ajuste(t.path, activo(true), `${T.propia}: ${t.decoy}`, `${d.file} → [[trap]]`, 'mono')));
    $('c-allowed').replaceChildren(
      ...d.allowed.map((p) => ajuste(p.path, p.kind, p.builtin && T.deSerie, p.where, 'mono')));
    $('c-sections').replaceChildren(...d.sections.map((s) => {
      const c = crea('div', 'card'), l = crea('dl', 'ajustes');
      l.append(...s.ajustes.map((a) => ajuste(a.name, a.value, a.source === 'defecto' && T.defecto, a.where)));
      c.append(crea('h2', '', s.name), l);
      return c;
    }));
  }

  // --- Pestañas. La de la dirección (#decoys) se conserva al recargar y al cambiar de idioma.
  const pestanas = [...document.querySelectorAll('[role="tab"]')];
  const name = (t) => t.id.slice(2);
  // Lo que no es Vigilancia se pide la primera vez que se abre.
  const pendiente = { prompts: ['/panel/prompts', prompts, 'capture'], decoys: ['/panel/decoys', decoys, 'activos'], config: ['/panel/config', config, 'started'] };
  async function elige(t, enfoca) {
    const n = name(t), idioma = $('idioma');
    for (const p of pestanas) {
      const si = p === t;
      p.setAttribute('aria-selected', si);
      p.tabIndex = si ? 0 : -1;
      $('p-' + name(p)).hidden = !si;
    }
    if (enfoca) t.focus();
    history.replaceState(null, '', '#' + n);
    idioma.href = idioma.pathname + '#' + n;
    // El gráfico se dibuja al ancho que tenga: escondido no tiene ninguno.
    if (n === 'vigilancia') dispatchEvent(new Event('resize'));
    if (!pendiente[n]) return;
    const [url, pon, status] = pendiente[n];
    delete pendiente[n];
    try {
      pon(await pide(`${url}?lang=${T.lang}`));
    } catch {
      pendiente[n] = [url, pon, status];
      $(status).textContent = T.falloDatos;
    }
  }
  const deLaDireccion = () => pestanas.find((t) => '#' + name(t) === location.hash);
  pestanas.forEach((t, i) => {
    t.addEventListener('click', () => elige(t));
    t.addEventListener('keydown', (e) => {
      const a = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: -1 }[e.key];
      if (a === undefined || e.ctrlKey || e.metaKey || e.altKey) return;
      e.preventDefault();
      elige(pestanas.at(a % pestanas.length), true);
    });
  });
  addEventListener('hashchange', () => { const t = deLaDireccion(); if (t) elige(t); });

  // --- La respuesta de un decoy
  const modal = $('modal'), body = $('m-body'), marco = $('m-frame');
  let turno = 0, reloj = null, origin = null;
  const para = () => { clearInterval(reloj); reloj = null; };
  const espera = (ms) => new Promise((r) => setTimeout(r, ms));

  /** El zip del muro va sin comprimir: basta con recorrer sus cabeceras. */
  function abreZip(b) {
    const v = new DataView(b.buffer, b.byteOffset), d = new TextDecoder();
    let i = 0, text = '';
    while (i + 30 <= b.length && v.getUint32(i, true) === 0x04034b50) {
      const largo = v.getUint32(i + 18, true), name = v.getUint16(i + 26, true);
      const data = i + 30 + name + v.getUint16(i + 28, true);
      text += `── ${d.decode(b.subarray(i + 30, i + 30 + name))} (${largo} bytes) ──\n`
        + d.decode(b.subarray(data, data + largo)) + '\n';
      i = data + largo;
    }
    return text;
  }

  /** La ventana abierta y vacía. */
  function monta(titulo, boton) {
    para();
    origin = boton;
    $('m-title').textContent = titulo;
    for (const id of ['m-visita', 'm-kind', 'm-ctx', 'm-explain', 'm-note', 'm-tools', 'm-chat']) $(id).replaceChildren();
    for (const e of [$('m-visita'), $('m-chat'), marco]) e.hidden = true;
    body.hidden = false;
    modal.hidden = false;
    $('todo').inert = true;
    modal.querySelector('.x').focus();
  }

  /** `hit`: la fila de la que sale, si es la respuesta que recibió un bot concreto. */
  async function abre(titulo, url, boton, hit) {
    const mio = ++turno;
    monta(titulo, boton);
    body.textContent = T.cargando;
    if (hit) {
      $('m-visita').hidden = false;
      $('m-visita').textContent = T.visita(time(hit.time, true), hit.ip || T.sinIp, connection(hit), hit.browser);
    }
    let d;
    try {
      [d] = await Promise.all([pide(url), espera(quieto.matches ? 150 : 700)]);
    } catch (e) {
      if (mio === turno) body.textContent = hit && e.message === '404' ? T.yaNo : T.fallo;
      return;
    }
    if (mio !== turno) return;

    const bytes = Uint8Array.from(atob(d.body), (x) => x.charCodeAt(0));
    const zip = !d.sin_cuerpo && d.kind === 'application/zip', html = !d.sin_cuerpo && d.kind.startsWith('text/html');
    const text = d.sin_cuerpo ? T[d.sin_cuerpo] : zip ? abreZip(bytes) : new TextDecoder().decode(bytes);
    $('m-kind').textContent = d.kind.split(';')[0] || T.sinTipo;
    $('m-ctx').textContent = `${d.status} · ${d.que}` + (d.goteo ? ` · ${T.gotas} (tarpit)` : '')
      + (d.inactive ? ` · ${T.inactive}` : '') + (d.sin_cuerpo ? ` · ${T.sinCuerpo}` : '');
    $('m-note').textContent = d.nota + (d.inactive ? T[d.inactive] : '') + (hit && d.goteo ? T.goteoVisto : '')
      + (d.otra_version ? T.otraVersion : '');
    let explica = d.explica;
    if (d.goteo) {
      const g = d.goteo;
      const total = Math.min(Math.ceil(bytes.length / g.trozo) * g.pause_ms / 1000, g.max_seconds);
      explica += T.goteo(g.trozo, decimal(g.pause_ms / 1000), Math.round(total));
    }
    $('m-explain').textContent = explica;

    const codigo = () => { para(); marco.hidden = true; body.hidden = false; body.textContent = text; };
    if (html) {
      const b = crea('button', 'tool', T.renderizado);
      b.addEventListener('click', () => {
        const ver = marco.hidden;
        codigo();
        if (ver) { marco.srcdoc = text; marco.hidden = false; body.hidden = true; }
        b.textContent = ver ? T.codigo : T.renderizado;
      });
      $('m-tools').append(b);
    }
    if (hit && hit.prompt) {
      const b = crea('button', 'tool', T.loQueEnvio);
      b.addEventListener('click', () => abrePrompt(hit.prompt, boton));
      $('m-tools').append(b);
    }
    if (d.goteo) {
      const b = crea('button', 'tool', T.reproducir), entera = crea('button', 'tool', T.entera);
      const medidor = crea('span', 'meter');
      const gotea = () => {
        codigo();
        const render = $('m-tools').firstChild;
        if (html) render.textContent = T.renderizado;
        if (quieto.matches) {
          medidor.textContent = `${num(bytes.length)} bytes · ${T.quieto}`;
          return;
        }
        const t0 = performance.now(), { trozo, pause_ms, max_seconds } = d.goteo;
        body.textContent = '▋';
        reloj = setInterval(() => {
          const s = (performance.now() - t0) / 1000;
          // Como el muro: un trozo por pausa y, agotado el tiempo, el resto de golpe.
          const n = s >= max_seconds ? bytes.length : Math.min(bytes.length, Math.floor(s * 1000 / pause_ms) * trozo);
          const fin = n >= bytes.length;
          const visto = zip ? text.slice(0, Math.floor(text.length * n / bytes.length)) : new TextDecoder().decode(bytes.subarray(0, n));
          body.textContent = fin ? text : visto + '▋';
          medidor.textContent = `${n} / ${bytes.length} bytes · ${decimal(s.toFixed(1))} s${fin ? ` · ${T.completo}` : ''}`;
          if (fin) para();
        }, 100);
      };
      b.addEventListener('click', gotea);
      entera.addEventListener('click', () => { codigo(); medidor.textContent = `${bytes.length} bytes`; });
      $('m-tools').append(b, entera, medidor);
      if (!html) return gotea();
    }
    codigo();
  }

  function cierra() {
    turno++;
    para();
    modal.hidden = true;
    $('todo').inert = false;
    marco.srcdoc = '';
    if (origin) origin.focus();
  }
  modal.addEventListener('click', (e) => { if (e.target.hasAttribute('data-close')) cierra(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !modal.hidden) cierra(); });

  async function pide(url) {
    const r = await fetch(url);
    if (!r.ok) throw new Error(r.status);
    return r.json();
  }
  elige(deLaDireccion() || pestanas[0]);
  pide('/panel/data').then(pinta).catch(() => {
    $('actualizado').textContent = T.falloDatos;
  });
})();
