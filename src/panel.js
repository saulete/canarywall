// Todo lo que viene del muro entra con textContent: puede traer lo que haya escrito un bot.
(function () {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const crea = (etiqueta, clase, texto) => {
    const e = document.createElement(etiqueta);
    if (clase) e.className = clase;
    if (texto !== undefined) e.textContent = texto;
    return e;
  };
  const dos = (n) => String(n).padStart(2, '0');
  const ES = {
    lang: 'es', decimal: ',', hora: 'Hora', ruta: 'Ruta', toques: 'Toques', verificada: 'Verificada', conexion: 'Conexión',
    metodo: 'Método', navegador: 'Navegador', clave: 'Clave presentada', mordio: 'Cebo que mordió', si: 'sí', no: 'no',
    directa: 'directa', ver: 'ver →', gotas: 'a gotas', apagado: 'apagado en producción',
    actualizado: (h, desde) => `Actualizado ${h} · ${desde ? `datos desde ${desde} · ` : ''}recarga para ver eventos nuevos`,
    usadas: (n) => (n === 1 ? 'Una clave falsa fue usada en las últimas 24 h' : `Las claves falsas se usaron ${n} veces en las últimas 24 h`),
    quien: (n, h, ip) => `${n === 1 ? 'Alguien usó un canario' : 'La última vez, alguien usó un canario'} (${h})${ip && ` desde ${ip}`}. No abre nada real; su único efecto es disparar esta alerta.`,
    calma: 'Nadie ha usado una clave falsa en las últimas 24 h',
    calma2: 'Los bots pueden tocar trampas y llevarse claves; el aviso salta cuando alguien intenta usar una.',
    ninguna: 'Todavía ninguna.', nadieUso: 'Nadie ha usado una clave falsa.', nadieCayo: 'Todavía no ha caído nadie.',
    nToques: (n) => `${n} ${n === 1 ? 'toque' : 'toques'}`,
    pico: (n, h) => `Cada barra es una hora. Pico de ${n} a las ${h} h.`,
    sinToques: 'Cada barra es una hora. Sin toques en las últimas 24 horas.',
    cargando: 'Cargando respuesta…', fallo: 'No se ha podido pedir la respuesta. ¿Sigue abierto el túnel?',
    falloDatos: 'No se han podido cargar los datos. ¿Sigue abierto el túnel? Recarga la página.',
    sinTipo: 'sin tipo', notaApagado: ' Apagado en producción: allí esta ruta da el 404 de la web.',
    goteo: (b, s, total) => ` Se entrega a gotas (tarpit): ${b} bytes cada ${s} s, para que el escáner pierda el tiempo. Este tarda unos ${total} s.`,
    renderizado: 'Ver renderizado', codigo: 'Ver código', reproducir: '▶ Reproducir a gotas', entera: 'Ver entera', completo: 'completo',
  };
  const EN = {
    lang: 'en', decimal: '.', hora: 'Time', ruta: 'Route', toques: 'Hits', verificada: 'Verified', conexion: 'Connection',
    metodo: 'Method', navegador: 'User agent', clave: 'Key presented', mordio: 'Decoy it bit', si: 'yes', no: 'no',
    directa: 'direct', ver: 'view →', gotas: 'dripped', apagado: 'off in production',
    actualizado: (h, desde) => `Updated ${h} · ${desde ? `data since ${desde} · ` : ''}reload to see new events`,
    usadas: (n) => (n === 1 ? 'A fake key was used in the last 24 h' : `Fake keys were used ${n} times in the last 24 h`),
    quien: (n, h, ip) => `${n === 1 ? 'Someone used a canary' : 'Last time, someone used a canary'} (${h})${ip && ` from ${ip}`}. It opens nothing real; its only effect is to fire this alert.`,
    calma: 'Nobody has used a fake key in the last 24 h',
    calma2: 'Bots may touch traps and take keys; the warning fires when someone tries to use one.',
    ninguna: 'None yet.', nadieUso: 'Nobody has used a fake key.', nadieCayo: 'Nobody has fallen for it yet.',
    nToques: (n) => `${n} ${n === 1 ? 'hit' : 'hits'}`,
    pico: (n, h) => `Each bar is one hour. Peak of ${n} at ${h}:00.`,
    sinToques: 'Each bar is one hour. No hits in the last 24 hours.',
    cargando: 'Loading response…', fallo: 'Could not fetch the response. Is the tunnel still open?',
    falloDatos: 'Could not load the data. Is the tunnel still open? Reload the page.',
    sinTipo: 'no type', notaApagado: " Off in production: there, this route returns the site's 404.",
    goteo: (b, s, total) => ` Served as a drip (tarpit): ${b} bytes every ${s} s, to waste the scanner's time. This one takes about ${total} s.`,
    renderizado: 'Render', codigo: 'View code', reproducir: '▶ Replay drip', entera: 'View whole', completo: 'complete',
  };
  const T = document.documentElement.lang === 'en' ? EN : ES;

  const decimal = (n) => String(n).replace('.', T.decimal);

  function hora(texto, segundos) {
    const f = new Date(texto);
    if (isNaN(f)) return '';
    const h = `${dos(f.getHours())}:${dos(f.getMinutes())}${segundos ? ':' + dos(f.getSeconds()) : ''}`;
    if (f.toDateString() === new Date().toDateString()) return h;
    return `${f.toLocaleDateString(T.lang, { day: 'numeric', month: 'short' })} ${h}`;
  }

  function tabla(id, columnas, filas, vacio) {
    if (!filas.length) return $(id).replaceChildren(crea('div', 'vacio', vacio));
    const t = crea('table');
    const cabecera = crea('tr');
    for (const c of columnas) cabecera.append(crea('th', c === T.toques ? 'num' : '', c));
    t.append(cabecera);
    for (const celdas of filas) {
      const tr = crea('tr');
      for (const [clase, valor] of celdas) {
        const td = crea('td', clase);
        td.append(valor);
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
    $('actualizado').textContent = T.actualizado(hora(new Date()), d.desde && hora(d.desde));

    const [ico, ttl, sub] = [...$('aviso').querySelectorAll('.ico, .ttl, .sub')];
    const usado = d.usos_24h > 0;
    $('aviso').className = usado ? 'banner' : 'banner calm';
    $('aviso').hidden = false;
    ico.textContent = usado ? '⚠' : '✓';
    if (usado) {
      const u = d.usados[0];
      ttl.textContent = T.usadas(d.usos_24h);
      sub.textContent = T.quien(d.usos_24h, hora(u.hora), u.ip);
    } else {
      ttl.textContent = T.calma;
      sub.textContent = T.calma2;
    }

    $('toques').textContent = d.toques;
    $('entregados').textContent = d.entregados;
    $('usos').textContent = d.usos;
    $('usos').classList.toggle('alert', d.usos > 0);
    $('ips-distintas').textContent = d.ips_distintas;

    grafico(d.horas);
    cebos(d.cebos);

    tabla('trampas', [T.ruta, T.toques], d.trampas.map(([r, n]) => [['mono', r], ['num', n]]), T.ninguna);
    tabla('ips', ['IP', T.toques, T.verificada],
      d.ips.map((i) => [['mono ip', i.ip], ['num', i.toques], ['', pastilla(i.verificada, T.si, T.no)]]), T.ninguna);
    $('tarjeta-usados').classList.toggle('alert', d.usos > 0);
    tabla('usados', [T.hora, 'IP', T.clave, T.mordio],
      d.usados.map((u) => [['mono hora', hora(u.hora, true)], ['mono ip', u.ip], ['mono used', u.clave || ''], ['mono', u.ruta]]),
      T.nadieUso);
    tabla('ultimos', [T.hora, 'IP', T.conexion, T.metodo, T.ruta, T.navegador],
      d.ultimos.map((u) => [
        ['mono hora', hora(u.hora, true)], ['mono ip', u.ip], ['', pastilla(u.verificada, 'Cloudflare', T.directa)],
        ['mono', u.metodo], ['mono', crea('span', u.usado ? 'used' : '', u.ruta)], ['', u.navegador],
      ]), T.nadieCayo);
  }

  function grafico(horas) {
    const svg = $('chart'), tip = $('tip');
    const max = Math.max(1, ...horas.map((h) => h.toques));
    const locales = horas.map((h) => new Date(h.inicio * 1000).getHours());
    const el = (n, a) => {
      const e = document.createElementNS('http://www.w3.org/2000/svg', n);
      for (const k in a) e.setAttribute(k, a[k]);
      return e;
    };
    const dibuja = () => {
      // En pantallas estrechas se dibuja a su ancho, para que los números se lean.
      const W = Math.min(720, svg.parentNode.clientWidth - 30), H = 180;
      const izq = 30, der = 8, alto = H - 34, base = H - 22;
      svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
      svg.replaceChildren();
      for (const v of new Set([0, Math.round(max / 2), max])) {
        const y = base - (v / max) * alto;
        svg.append(el('line', { x1: izq, x2: W - der, y1: y, y2: y, class: v ? 'gl' : 'axis' }));
        const t = el('text', { x: izq - 6, y: y + 3, class: 'atick', 'text-anchor': 'end' });
        t.textContent = v;
        svg.append(t);
      }
      const hueco = (W - izq - der) / horas.length, ancho = Math.min(18, hueco - 2);
      horas.forEach(({ toques }, i) => {
        const x = izq + i * hueco, h = Math.max(1, (toques / max) * alto);
        const r = el('rect', { x: x + (hueco - ancho) / 2, y: base - h, width: ancho, height: h, rx: 3, class: 'bar' });
        r.style.opacity = toques ? '1' : '0.18';
        // La zona sensible es toda la columna: una barra de 1 px no se puede señalar.
        const zona = el('rect', { x, y: 0, width: hueco, height: base, fill: 'transparent' });
        zona.addEventListener('mousemove', (ev) => {
          tip.textContent = `${dos(locales[i])}:00 · ${T.nToques(toques)}`;
          tip.style.left = ev.clientX + 'px';
          tip.style.top = ev.clientY + 'px';
          tip.style.opacity = '1';
        });
        zona.addEventListener('mouseleave', () => { tip.style.opacity = '0'; });
        svg.append(r, zona);
        if (locales[i] % 6 === 0) {
          const t = el('text', { x: x + hueco / 2, y: H - 6, class: 'atick', 'text-anchor': 'middle' });
          t.textContent = dos(locales[i]) + 'h';
          svg.append(t);
        }
      });
    };
    dibuja();
    addEventListener('resize', dibuja);
    const pico = horas.reduce((a, b, i) => (b.toques > horas[a].toques ? i : a), 0);
    $('pico').textContent = horas[pico].toques
      ? T.pico(T.nToques(horas[pico].toques), locales[pico])
      : T.sinToques;
  }

  const claseEstado = (n) => (n === 200 ? 'st ok2' : n === 429 ? 'st warn' : 'st');

  function cebos(lista) {
    const caja = $('decoys');
    caja.replaceChildren();
    let grupo = '';
    for (const c of lista) {
      if (c.grupo !== grupo) caja.append(crea('h4', '', (grupo = c.grupo)));
      const b = crea('button', c.apagado ? 'decoy apagado' : 'decoy');
      const ruta = crea('span', 'route', `${c.metodo} ${c.ruta}`);
      if (c.apagado) ruta.append(crea('span', 'off', T.apagado));
      const que = c.que + (c.gotea ? ` · ${T.gotas}` : '');
      b.append(ruta, crea('span', 'what', que), crea('span', claseEstado(c.estado), c.estado), crea('span', 'go', T.ver));
      b.addEventListener('click', () => abre(c, b));
      caja.append(b);
    }
  }

  // --- La respuesta de un cebo
  const modal = $('modal'), cuerpo = $('m-body'), marco = $('m-frame');
  let turno = 0, reloj = null, origen = null;
  const para = () => { clearInterval(reloj); reloj = null; };
  const espera = (ms) => new Promise((r) => setTimeout(r, ms));

  /** El zip del muro va sin comprimir: basta con recorrer sus cabeceras. */
  function abreZip(b) {
    const v = new DataView(b.buffer, b.byteOffset), d = new TextDecoder();
    let i = 0, texto = '';
    while (i + 30 <= b.length && v.getUint32(i, true) === 0x04034b50) {
      const largo = v.getUint32(i + 18, true), nombre = v.getUint16(i + 26, true);
      const datos = i + 30 + nombre + v.getUint16(i + 28, true);
      texto += `── ${d.decode(b.subarray(i + 30, i + 30 + nombre))} (${largo} bytes) ──\n`
        + d.decode(b.subarray(datos, datos + largo)) + '\n';
      i = datos + largo;
    }
    return texto;
  }

  async function abre(c, boton) {
    const mio = ++turno;
    para();
    origen = boton;
    $('m-title').textContent = `${c.metodo} ${c.ruta}`;
    for (const id of ['m-kind', 'm-ctx', 'm-explain', 'm-note']) $(id).textContent = '';
    $('m-tools').replaceChildren();
    marco.hidden = true;
    cuerpo.hidden = false;
    cuerpo.textContent = T.cargando;
    modal.hidden = false;
    modal.querySelector('.modal-box').focus();
    let d;
    try {
      [d] = await Promise.all([pide(`/panel/cebo?lang=${T.lang}&id=` + encodeURIComponent(c.id)), espera(700)]);
    } catch {
      if (mio === turno) cuerpo.textContent = T.fallo;
      return;
    }
    if (mio !== turno) return;

    const bytes = Uint8Array.from(atob(d.cuerpo), (x) => x.charCodeAt(0));
    const zip = d.tipo === 'application/zip', html = d.tipo.startsWith('text/html');
    const texto = zip ? abreZip(bytes) : new TextDecoder().decode(bytes);
    $('m-kind').textContent = d.tipo.split(';')[0] || T.sinTipo;
    $('m-ctx').textContent = `${d.estado} · ${d.que}` + (d.goteo ? ` · ${T.gotas} (tarpit)` : '')
      + (d.apagado ? ` · ${T.apagado}` : '');
    $('m-note').textContent = d.nota + (d.apagado ? T.notaApagado : '');
    let explica = d.explica;
    if (d.goteo) {
      const g = d.goteo;
      const total = Math.min(Math.ceil(bytes.length / g.trozo) * g.pausa_ms / 1000, g.max_segundos);
      explica += T.goteo(g.trozo, decimal(g.pausa_ms / 1000), Math.round(total));
    }
    $('m-explain').textContent = explica;

    const codigo = () => { para(); marco.hidden = true; cuerpo.hidden = false; cuerpo.textContent = texto; };
    if (html) {
      const b = crea('button', 'tool', T.renderizado);
      b.addEventListener('click', () => {
        const ver = marco.hidden;
        codigo();
        if (ver) { marco.srcdoc = texto; marco.hidden = false; cuerpo.hidden = true; }
        b.textContent = ver ? T.codigo : T.renderizado;
      });
      $('m-tools').append(b);
    }
    if (d.goteo) {
      const b = crea('button', 'tool', T.reproducir), entera = crea('button', 'tool', T.entera);
      const medidor = crea('span', 'meter');
      const gotea = () => {
        codigo();
        const render = $('m-tools').firstChild;
        if (html) render.textContent = T.renderizado;
        const t0 = performance.now(), { trozo, pausa_ms, max_segundos } = d.goteo;
        cuerpo.textContent = '▋';
        reloj = setInterval(() => {
          const s = (performance.now() - t0) / 1000;
          // Como el muro: un trozo por pausa y, agotado el tiempo, el resto de golpe.
          const n = s >= max_segundos ? bytes.length : Math.min(bytes.length, Math.floor(s * 1000 / pausa_ms) * trozo);
          const fin = n >= bytes.length;
          const visto = zip ? texto.slice(0, Math.floor(texto.length * n / bytes.length)) : new TextDecoder().decode(bytes.subarray(0, n));
          cuerpo.textContent = fin ? texto : visto + '▋';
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
    marco.srcdoc = '';
    if (origen) origen.focus();
  }
  modal.addEventListener('click', (e) => { if (e.target.hasAttribute('data-close')) cierra(); });
  document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !modal.hidden) cierra(); });

  async function pide(url) {
    const r = await fetch(url);
    if (!r.ok) throw new Error(r.status);
    return r.json();
  }
  pide(`/panel/datos?lang=${T.lang}`).then(pinta).catch(() => {
    $('actualizado').textContent = T.falloDatos;
  });
})();
