(() => {
  'use strict';

  // ── i18n ───────────────────────────────────────────────────────────
  const I18N = {
    tr: {
      title: 'Gözlemlenebilirlik Demosu',
      'link.traces': 'İzler', 'link.logs': 'Loglar', 'link.metrics': 'Metrikler',
      'link.missing': 'Komuta servis bağlantısı ayarlı değil (⚙)',
      presenter: 'Sunum modu',
      security: 'Güvenlik Lab',
      'kpi.rps': 'İstek / sn', 'kpi.err': 'Hata oranı (5xx)', 'kpi.p95': 'p95 gecikme', 'kpi.chaos': 'Aktif kaos',
      'kpi.calm': 'Sakin', 'kpi.total': 'son 60 sn: {n} istek',
      'scen.title': 'Senaryolar', 'scen.hint': '1–0 tuşları ile çalıştır',
      'group.journey': 'Müşteri yolculuğu', 'group.failure': 'Hatalar', 'group.latency': 'Yavaşlık',
      'group.resilience': 'Dayanıklılık', 'group.logs': 'Loglar', 'group.security': 'Güvenlik',
      'scen.openTrace': 'İzi aç', 'scen.openKomuta': "Komuta'da aç ↗", 'scen.look': "Komuta'da göster:",
      'map.title': 'Servis haritası', 'map.hint': 'Seçili izin yolu ve hataları',
      'wf.empty': 'Bir senaryo çalıştırın ya da listeden bir iz seçin.',
      'trace.logs': 'Bu izin logları', 'trace.komuta': "Komuta'da aç ↗", 'trace.copied': 'İz kimliği kopyalandı',
      'trace.spans': '{n} span', 'trace.loading': 'İz yükleniyor…', 'trace.gone': 'Bu iz artık uygulama belleğinde değil.',
      'story.cause': 'Kök neden', 'story.time': 'En çok zaman', 'story.repeat': 'Tekrarlayan çağrı', 'story.retry': 'Yeniden deneme',
      'story.look': "Komuta'da", 'story.ok': 'Hata yok; tüm bileşenler başarılı.',
      'logs.title': 'Canlı loglar', 'logs.pause': 'Duraklat', 'logs.resume': 'Devam ({n})', 'logs.all': 'Tümü',
      'logs.onlyTrace': 'Yalnızca seçili iz', 'logs.empty': 'Henüz log yok.', 'logs.search': 'Ara… ( / )',
      'traces.title': 'Son izler', 'traces.scenarioOnly': 'Yalnızca senaryolar', 'traces.empty': 'Henüz iz yok.',
      'chaos.title': 'Kaos ve yük', 'chaos.hint': 'Panolar ve uyarılar için gerçek sinyal üretir',
      'traffic.title': 'Arka plan trafiği', 'traffic.desc': 'Gezinme, arama ve sipariş karışımı. Her istek ayrı bir iz.',
      'traffic.on': '{rps} rps ile çalışıyor · {sent} istek gönderildi', 'traffic.off': 'Kapalı',
      'faults.title': 'Arıza enjeksiyonu', 'faults.target': 'Hedef', 'faults.rate': 'Hata oranı',
      'faults.latency': 'Ek gecikme (ms)', 'faults.duration': 'Süre (sn)', 'faults.apply': 'Uygula', 'faults.clear': 'Temizle',
      'faults.applied': '{target} için arıza devrede', 'faults.cleared': 'Tüm arızalar temizlendi',
      'burst.title': 'Yük patlaması', 'burst.count': 'Sipariş sayısı', 'burst.concurrency': 'Eşzamanlılık',
      'burst.errors': 'Hata payı', 'burst.run': 'Başlat', 'burst.running': 'Çalışıyor…',
      'burst.summary': '{count} sipariş · {seconds} sn · {rps} rps · p50 {p50} · p95 {p95}',
      'burst.errorTraces': 'Hatalı izler:', 'burst.slowTraces': 'En yavaş:',
      'res.title': 'Kaynak baskısı', 'res.sec': 'sn', 'res.workers': 'iş parçacığı', 'res.start': 'Başlat', 'res.stop': 'Durdur',
      'res.memory': 'Bellek', 'res.hold': 'Tut', 'res.release': 'Bırak',
      'res.cpuOn': '{workers} iş parçacığı · bitiş {until}', 'res.memOn': '{mb} MB tutuluyor · bitiş {until} · limit {limit} MB',
      'res.memOff': 'Çalışma belleği {ws} MB · limit {limit} MB', 'res.cpuOff': 'Boşta',
      'crash.title': 'Süreç çökmesi',
      'crash.desc': 'fatal log yazar ve süreci 2 koduyla sonlandırır. Komuta yeniden başlatır; yeniden başlatma sayısı ve kesinti görünür.',
      'crash.run': 'Çökert', 'crash.sent': 'Süreç sonlandırılıyor. Komuta yeniden başlatacak.',
      'pill.agent.on': 'Komuta OTel ajanı aktif', 'pill.agent.off': 'Yerel mod (ajan yok)',
      'pill.custom.on': "Özel span'ler dışa aktarılıyor", 'pill.custom.missing': 'Özel span kaynağı eklenmemiş',
      'pill.custom.local': "Özel span'ler: yerel", 'pill.custom.exported': 'Ajanın dışa aktardığı kaynaklar',
      'pill.live': 'Canlı akış', 'pill.polling': 'Yoklama modu', 'pill.offline': 'Bağlantı yok',
      'linkcfg.title': 'Komuta bağlantısı',
      'linkcfg.desc': 'Servisin Komuta konsolundaki adresini yapıştırın. Bağlantılar bu tarayıcıda saklanır.',
      'linkcfg.clear': 'Sıfırla', 'linkcfg.save': 'Kaydet', 'linkcfg.bad': 'Adres …/services/<id> biçiminde olmalı',
      'span.duration': 'Süre', 'span.start': 'Başlangıç', 'span.status': 'Durum', 'span.attrs': 'Öznitelikler',
      'span.events': 'Olaylar', 'span.source': 'Kaynak', 'span.group': '{n} benzer span, toplam {total}',
      'error.request': 'İstek başarısız: {msg}',
    },
    en: {
      title: 'Observability Demo',
      'link.traces': 'Traces', 'link.logs': 'Logs', 'link.metrics': 'Metrics',
      'link.missing': 'Komuta service link is not set (⚙)',
      presenter: 'Presenter mode',
      security: 'Security Lab',
      'kpi.rps': 'Requests / s', 'kpi.err': 'Error rate (5xx)', 'kpi.p95': 'p95 latency', 'kpi.chaos': 'Active chaos',
      'kpi.calm': 'Calm', 'kpi.total': 'last 60 s: {n} requests',
      'scen.title': 'Scenarios', 'scen.hint': 'Press 1–0 to run',
      'group.journey': 'Customer journey', 'group.failure': 'Failures', 'group.latency': 'Latency',
      'group.resilience': 'Resilience', 'group.logs': 'Logs', 'group.security': 'Security',
      'scen.openTrace': 'Open trace', 'scen.openKomuta': 'Open in Komuta ↗', 'scen.look': 'Show in Komuta:',
      'map.title': 'Service map', 'map.hint': 'Path and errors of the selected trace',
      'wf.empty': 'Run a scenario or pick a trace from the list.',
      'trace.logs': 'Logs of this trace', 'trace.komuta': 'Open in Komuta ↗', 'trace.copied': 'Trace id copied',
      'trace.spans': '{n} spans', 'trace.loading': 'Loading trace…', 'trace.gone': 'This trace is no longer in the in-app buffer.',
      'story.cause': 'Root cause', 'story.time': 'Most time', 'story.repeat': 'Repeated call', 'story.retry': 'Retries',
      'story.look': 'In Komuta', 'story.ok': 'No errors; every component succeeded.',
      'logs.title': 'Live logs', 'logs.pause': 'Pause', 'logs.resume': 'Resume ({n})', 'logs.all': 'All',
      'logs.onlyTrace': 'Selected trace only', 'logs.empty': 'No logs yet.', 'logs.search': 'Search… ( / )',
      'traces.title': 'Recent traces', 'traces.scenarioOnly': 'Scenarios only', 'traces.empty': 'No traces yet.',
      'chaos.title': 'Chaos and load', 'chaos.hint': 'Produces real signal for dashboards and alerts',
      'traffic.title': 'Background traffic', 'traffic.desc': 'A mix of browsing, search and orders. Every request is its own trace.',
      'traffic.on': 'Running at {rps} rps · {sent} requests sent', 'traffic.off': 'Off',
      'faults.title': 'Fault injection', 'faults.target': 'Target', 'faults.rate': 'Error rate',
      'faults.latency': 'Added latency (ms)', 'faults.duration': 'Duration (s)', 'faults.apply': 'Apply', 'faults.clear': 'Clear',
      'faults.applied': 'Fault armed on {target}', 'faults.cleared': 'All faults cleared',
      'burst.title': 'Load burst', 'burst.count': 'Orders', 'burst.concurrency': 'Concurrency',
      'burst.errors': 'Error share', 'burst.run': 'Start', 'burst.running': 'Running…',
      'burst.summary': '{count} orders · {seconds} s · {rps} rps · p50 {p50} · p95 {p95}',
      'burst.errorTraces': 'Failed traces:', 'burst.slowTraces': 'Slowest:',
      'res.title': 'Resource pressure', 'res.sec': 's', 'res.workers': 'workers', 'res.start': 'Start', 'res.stop': 'Stop',
      'res.memory': 'Memory', 'res.hold': 'Hold', 'res.release': 'Release',
      'res.cpuOn': '{workers} workers · until {until}', 'res.memOn': 'Holding {mb} MB · until {until} · limit {limit} MB',
      'res.memOff': 'Working set {ws} MB · limit {limit} MB', 'res.cpuOff': 'Idle',
      'crash.title': 'Process crash',
      'crash.desc': 'Writes a fatal log and exits with code 2. Komuta restarts it; the restart count and the gap are visible.',
      'crash.run': 'Crash', 'crash.sent': 'The process is exiting. Komuta will restart it.',
      'pill.agent.on': 'Komuta OTel agent active', 'pill.agent.off': 'Local mode (no agent)',
      'pill.custom.on': 'Custom spans exported', 'pill.custom.missing': 'Custom span source not added',
      'pill.custom.local': 'Custom spans: local', 'pill.custom.exported': 'Sources the agent exports',
      'pill.live': 'Live stream', 'pill.polling': 'Polling', 'pill.offline': 'Disconnected',
      'linkcfg.title': 'Komuta link',
      'linkcfg.desc': "Paste the service's address in the Komuta console. Links are stored in this browser.",
      'linkcfg.clear': 'Reset', 'linkcfg.save': 'Save', 'linkcfg.bad': 'The address must look like …/services/<id>',
      'span.duration': 'Duration', 'span.start': 'Start', 'span.status': 'Status', 'span.attrs': 'Attributes',
      'span.events': 'Events', 'span.source': 'Source', 'span.group': '{n} similar spans, {total} in total',
      'error.request': 'Request failed: {msg}',
    },
  };

  let lang = localStorage.getItem('kd.lang') === 'en' ? 'en' : 'tr';
  const t = (key, vars) => {
    let s = I18N[lang][key] ?? I18N.tr[key] ?? key;
    if (vars) for (const [k, v] of Object.entries(vars)) s = s.replaceAll(`{${k}}`, v);
    return s;
  };

  // ── helpers ────────────────────────────────────────────────────────
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
  function h(tag, attrs, ...children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v == null || v === false) continue;
        if (k === 'class') node.className = v;
        else if (k === 'text') node.textContent = v;
        else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
        else if (k === 'style') node.style.cssText = v;
        else node.setAttribute(k, v === true ? '' : v);
      }
    }
    for (const c of children.flat()) {
      if (c == null || c === false) continue;
      node.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return node;
  }
  const SVG = 'http://www.w3.org/2000/svg';
  function s(tag, attrs, ...children) {
    const node = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(attrs || {})) if (v != null) node.setAttribute(k, v);
    for (const c of children) node.append(c instanceof Node ? c : document.createTextNode(String(c)));
    return node;
  }
  const fmtMs = (ms) => {
    if (ms == null || Number.isNaN(ms)) return '–';
    if (ms >= 1000) return `${(ms / 1000).toFixed(ms >= 10000 ? 1 : 2)} s`;
    if (ms >= 10) return `${Math.round(ms)} ms`;
    return `${ms.toFixed(1)} ms`;
  };
  const fmtTime = (iso) => {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return '';
    const base = d.toLocaleTimeString(lang === 'tr' ? 'tr-TR' : 'en-GB', { hour12: false });
    return `${base}.${String(d.getMilliseconds()).padStart(3, '0')}`;
  };
  const shortTime = (iso) => new Date(iso).toLocaleTimeString(lang === 'tr' ? 'tr-TR' : 'en-GB', { hour12: false });
  const statusClass = (code) => code >= 500 ? 'error' : code >= 400 ? 'warn' : 'ok';

  let toastTimer;
  function toast(message, isError = false) {
    const el = $('#toast');
    el.textContent = message;
    el.classList.toggle('error', isError);
    el.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove('show'), 3200);
  }

  async function api(method, path, body) {
    const res = await fetch(path, {
      method,
      headers: body ? { 'content-type': 'application/json' } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
    let data = null;
    try { data = await res.json(); } catch { /* empty body */ }
    if (!res.ok) {
      const err = new Error(data?.message || `HTTP ${res.status}`);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  // ── components ─────────────────────────────────────────────────────
  const COMP = {
    storefront: { color: '#94a3b8', role: { tr: 'kullanıcı / zamanlayıcı', en: 'user / scheduler' } },
    'catalog-api': { color: '#22d3ee', role: { tr: 'katalog', en: 'catalog' } },
    'order-api': { color: '#6e8bff', role: { tr: 'sipariş API', en: 'order API' } },
    'stock-sync': { color: '#facc15', role: { tr: 'gece işi', en: 'nightly job' } },
    inventory: { color: '#34d399', role: { tr: 'stok servisi', en: 'inventory service' } },
    payment: { color: '#f59e0b', role: { tr: 'ödeme servisi', en: 'payment service' } },
    queue: { color: '#a78bfa', role: { tr: 'orders.created', en: 'orders.created' } },
    redis: { color: '#e879f9', role: { tr: 'önbellek', en: 'cache' } },
    postgres: { color: '#60a5fa', role: { tr: 'veritabanı', en: 'database' } },
    'payment-provider': { color: '#fb7185', role: { tr: 'harici sağlayıcı', en: 'external provider' } },
    notification: { color: '#2dd4bf', role: { tr: 'e-posta', en: 'e-mail' } },
    platform: { color: '#64748b', role: { tr: 'platform', en: 'platform' } },
  };
  const compColor = (c) => COMP[c]?.color ?? '#64748b';

  const NODES = {
    storefront: [20, 126], 'catalog-api': [196, 30], 'order-api': [196, 126], 'stock-sync': [196, 222],
    inventory: [372, 70], payment: [372, 150], queue: [372, 230],
    redis: [548, 14], postgres: [548, 82], 'payment-provider': [548, 150], notification: [548, 230],
  };
  const NODE_W = 116, NODE_H = 40;
  const EDGES = [
    'storefront>catalog-api', 'storefront>order-api', 'storefront>stock-sync',
    'catalog-api>redis', 'catalog-api>postgres',
    'order-api>redis', 'order-api>postgres', 'order-api>inventory', 'order-api>payment', 'order-api>queue',
    'inventory>redis', 'inventory>postgres', 'payment>payment-provider', 'payment>postgres',
    'queue>notification', 'stock-sync>postgres',
  ];

  // ── state ──────────────────────────────────────────────────────────
  const state = {
    app: null, instrumentation: null, links: null,
    scenarios: [], results: {}, running: new Set(),
    traces: new Map(), selectedTrace: null, detail: null, selectedRow: null, scenarioForTrace: {},
    logs: [], lastSeq: 0, level: 'all', query: '', onlyTrace: false, paused: false, pending: 0,
    stats: null, traffic: null, faults: [], load: null,
    live: 'pending', expandedGroups: new Set(),
  };

  // ── Komuta links ───────────────────────────────────────────────────
  function komutaBase() {
    const own = localStorage.getItem('kd.komutaBase');
    if (own) return own;
    const svc = state.links?.service;
    return svc ? svc.replace(/\/dashboard$/, '') : null;
  }
  function komutaUrl(kind, traceId) {
    const base = komutaBase();
    if (!base) return null;
    if (kind === 'traces') return traceId ? `${base}/observability/telemetry/traces?traceId=${encodeURIComponent(traceId)}` : `${base}/observability/telemetry/traces`;
    if (kind === 'logs') return `${base}/logs`;
    if (kind === 'metrics') return `${base}/observability/telemetry/metrics`;
    return base;
  }
  function setLink(a, url) {
    if (url) { a.href = url; a.classList.remove('disabled'); a.removeAttribute('title'); a.removeAttribute('aria-disabled'); }
    else { a.removeAttribute('href'); a.classList.add('disabled'); a.title = t('link.missing'); a.setAttribute('aria-disabled', 'true'); }
  }
  function renderLinks() {
    for (const a of $$('#komuta-links a[data-link]')) setLink(a, komutaUrl(a.dataset.link));
    setLink($('#trace-komuta'), state.selectedTrace ? komutaUrl('traces', state.selectedTrace) : null);
    $('#komuta-links .icon').title = t('linkcfg.title');
  }

  // ── header & KPIs ──────────────────────────────────────────────────
  function setPill(id, st, text) {
    const pill = $(id);
    pill.dataset.state = st;
    pill.querySelector('span').textContent = text;
  }
  function renderPills() {
    const ins = state.instrumentation;
    if (ins) {
      setPill('#pill-agent', ins.agentActive ? 'ok' : 'warn', t(ins.agentActive ? 'pill.agent.on' : 'pill.agent.off'));
      if (ins.agentActive) setPill('#pill-custom', ins.customSpansExported ? 'ok' : 'warn', t(ins.customSpansExported ? 'pill.custom.on' : 'pill.custom.missing'));
      else setPill('#pill-custom', 'pending', t('pill.custom.local'));
      $('#pill-custom').title = `ActivitySource: ${ins.customSource}` +
        (ins.exportedSources?.length ? ` · ${t('pill.custom.exported')}: ${ins.exportedSources.join(', ')}` : '');
    }
    const live = state.live;
    setPill('#pill-live', live === 'live' ? 'live' : live === 'polling' ? 'warn' : live === 'pending' ? 'pending' : 'error',
      t(live === 'live' ? 'pill.live' : live === 'polling' ? 'pill.polling' : 'pill.offline'));
  }
  function renderIdentity() {
    const a = state.app;
    if (!a) return;
    $('#app-identity').textContent = `${a.name} · v${a.version} · ${a.instance}`;
  }

  function spark(svg, values) {
    const line = svg.querySelector('polyline');
    if (!values.length) { line.setAttribute('points', ''); return; }
    const max = Math.max(...values, 1e-9);
    const step = 120 / Math.max(values.length - 1, 1);
    line.setAttribute('points', values.map((v, i) => `${(i * step).toFixed(1)},${(31 - (v / max) * 29).toFixed(1)}`).join(' '));
  }
  function renderKpis() {
    const st = state.stats;
    if (st) {
      const series = st.series || [];
      $('#kpi-rps .kpi-value span').textContent = st.rps.toFixed(st.rps >= 10 ? 0 : 1);
      $('#kpi-err .kpi-value span').textContent = (st.errorRate * 100).toFixed(1);
      $('#kpi-p95 .kpi-value span').textContent = Math.round(st.p95);
      $('#kpi-err').classList.toggle('alert', st.errorRate >= 0.05 && st.requests >= 5);
      $('#kpi-p95').classList.toggle('hot', st.p95 >= 1000);
      spark($('#kpi-rps .spark'), series.map(p => p.ok + p.clientErrors + p.serverErrors));
      spark($('#kpi-err .spark'), series.map(p => { const n = p.ok + p.clientErrors + p.serverErrors; return n ? p.serverErrors / n : 0; }));
      spark($('#kpi-p95 .spark'), series.map(p => p.p95));
      $('#kpi-rps').title = t('kpi.total', { n: st.requests });
    }

    const parts = [];
    if (state.traffic?.running) parts.push(`traffic ${state.traffic.rps} rps`);
    for (const f of state.faults) parts.push(`${f.target} ${Math.round(f.errorRate * 100)}%${f.latencyMs ? ` +${f.latencyMs}ms` : ''}`);
    if (state.load?.cpu?.running) parts.push(`cpu ×${state.load.cpu.workers}`);
    if (state.load?.memory?.heldMb) parts.push(`mem ${state.load.memory.heldMb} MB`);
    $('#kpi-chaos .kpi-value span').textContent = parts.length ? String(parts.length) : t('kpi.calm');
    $('#kpi-chaos').classList.toggle('hot', parts.length > 0);
    $('#kpi-chaos-detail').textContent = parts.join(' · ');
  }

  // ── scenarios ──────────────────────────────────────────────────────
  const GROUPS = ['journey', 'failure', 'latency', 'resilience', 'logs', 'security'];
  function renderScenarios() {
    const list = $('#scenario-list');
    list.replaceChildren();
    let index = 0;
    for (const group of GROUPS) {
      const items = state.scenarios.filter(sc => sc.group === group);
      if (!items.length) continue;
      list.append(h('div', { class: 'group-title', text: t(`group.${group}`) }));
      for (const sc of items) {
        index++;
        const key = index <= 10 ? String(index % 10) : '';
        sc._key = key;
        list.append(scenarioCard(sc, key));
      }
    }
  }
  function scenarioCard(sc, key) {
    const result = state.results[sc.id];
    const card = h('div', {
      class: `scenario${state.running.has(sc.id) ? ' running' : ''}`, role: 'button', tabindex: '0', 'data-id': sc.id,
      onclick: (e) => { if (!e.target.closest('.result')) runScenario(sc); },
      onkeydown: (e) => { if ((e.key === 'Enter' || e.key === ' ') && e.target === card) { e.preventDefault(); runScenario(sc); } },
    },
    h('span', { class: 'key', text: key || '·' }),
    h('span', { class: 's-title', text: sc.title[lang] }),
    h('span', { class: `chip ${sc.tone} tone`, text: sc.expect }),
    h('span', { class: 's-sum', text: sc.summary[lang] }));

    if (result) {
      const komuta = komutaUrl('traces', result.traceId);
      card.append(h('div', { class: 'result' },
        h('div', { class: 'row' },
          h('span', { class: `chip ${statusClass(result.status)}`, text: `HTTP ${result.status}` }),
          h('span', { class: 'chip', text: fmtMs(result.durationMs) }),
          result.errorCode ? h('span', { class: 'chip error', text: result.errorCode }) : null,
          h('span', { class: 'spacer' }),
          h('button', { class: 'btn small', text: t('scen.openTrace'), onclick: () => selectTrace(result.traceId) }),
          komuta ? h('a', { class: 'btn small primary', href: komuta, target: '_blank', rel: 'noopener', text: t('scen.openKomuta') }) : null),
        h('div', { class: 'look' }, h('b', { text: t('scen.look') }), ' ', sc.komuta[lang])));
    }
    return card;
  }
  function refreshScenarioCard(id) {
    const sc = state.scenarios.find(x => x.id === id);
    const old = $(`.scenario[data-id="${CSS.escape(id)}"]`);
    if (sc && old) old.replaceWith(scenarioCard(sc, sc._key));
  }

  async function runScenario(sc) {
    if (state.running.has(sc.id)) return;
    state.running.add(sc.id);
    refreshScenarioCard(sc.id);
    try {
      const result = await api('POST', `/demo/scenarios/${encodeURIComponent(sc.id)}/run`);
      state.results[sc.id] = result;
      state.scenarioForTrace[result.traceId] = sc;
      await selectTrace(result.traceId);
      setTimeout(() => { if (state.selectedTrace === result.traceId) loadDetail(result.traceId); }, 900);
    } catch (err) {
      toast(t('error.request', { msg: err.message }), true);
    } finally {
      state.running.delete(sc.id);
      refreshScenarioCard(sc.id);
    }
  }

  // ── trace selection ────────────────────────────────────────────────
  async function selectTrace(traceId) {
    if (!traceId) return;
    if (state.selectedTrace !== traceId) {
      state.selectedTrace = traceId;
      state.detail = null;
      state.selectedRow = null;
      state.expandedGroups.clear();
      $('#waterfall').replaceChildren(h('div', { class: 'empty', text: t('trace.loading') }));
    }
    renderTraceList();
    renderLogFilterLine();
    await loadDetail(traceId);
  }
  async function loadDetail(traceId) {
    try {
      const detail = await api('GET', `/demo/telemetry/traces/${encodeURIComponent(traceId)}`);
      if (state.selectedTrace !== traceId) return;
      state.detail = detail;
    } catch (err) {
      if (state.selectedTrace !== traceId) return;
      state.detail = null;
      $('#trace-head').hidden = true;
      $('#trace-story').hidden = true;
      $('#waterfall').replaceChildren(h('div', { class: 'empty', text: err.status === 404 ? t('trace.gone') : err.message }));
      renderMap();
      return;
    }
    renderTrace();
    renderMap();
    if (state.onlyTrace) renderLogs();
  }

  function buildTree(spans) {
    const byId = new Map(spans.map(sp => [sp.spanId, sp]));
    const children = new Map();
    const roots = [];
    for (const sp of spans) {
      if (sp.parentSpanId && byId.has(sp.parentSpanId)) {
        if (!children.has(sp.parentSpanId)) children.set(sp.parentSpanId, []);
        children.get(sp.parentSpanId).push(sp);
      } else roots.push(sp);
    }
    const byStart = (a, b) => new Date(a.start) - new Date(b.start);
    roots.sort(byStart);
    for (const list of children.values()) list.sort(byStart);
    return { byId, children, roots };
  }

  function flatten(tree) {
    const rows = [];
    const walk = (list, depth) => {
      for (let i = 0; i < list.length; i++) {
        const sp = list[i];
        const kids = tree.children.get(sp.spanId) || [];
        // Collapse runs of identical leaf spans (N+1 queries) into one row.
        let j = i;
        while (j + 1 < list.length && list[j + 1].name === sp.name && list[j + 1].component === sp.component
          && !(tree.children.get(list[j + 1].spanId) || []).length) j++;
        const run = j - i + 1;
        if (!kids.length && run >= 4) {
          const groupId = `${sp.spanId}*`;
          const members = list.slice(i, j + 1);
          rows.push({ group: true, id: groupId, depth, spans: members, span: sp });
          if (state.expandedGroups.has(groupId)) for (const m of members) rows.push({ id: m.spanId, depth: depth + 1, span: m });
          i = j;
          continue;
        }
        rows.push({ id: sp.spanId, depth, span: sp });
        walk(kids, depth + 1);
      }
    };
    walk(tree.roots, 0);
    return rows;
  }

  function renderTrace() {
    const d = state.detail;
    if (!d) return;
    const sum = d.summary;
    const spans = d.spans;
    const sc = state.scenarioForTrace[sum.traceId] || state.scenarios.find(x => x.id === sum.scenario);

    $('#trace-head').hidden = false;
    $('#trace-status').className = `status-dot ${sum.status}`;
    $('#trace-name').textContent = sc ? sc.title[lang] : sum.rootName;
    const http = $('#trace-http');
    http.hidden = !sum.httpStatus;
    http.className = `chip ${statusClass(sum.httpStatus || 0)}`;
    http.textContent = sum.httpStatus ? `HTTP ${sum.httpStatus}` : '';
    $('#trace-meta').textContent = `${fmtMs(sum.durationMs)} · ${t('trace.spans', { n: sum.spanCount })} · ${shortTime(sum.start)}`;
    $('#trace-id').textContent = sum.traceId;
    renderLinks();

    renderStory(sc, spans);

    const tree = buildTree(spans);
    const rows = flatten(tree);
    const t0 = Math.min(...spans.map(sp => new Date(sp.start).getTime()));
    const t1 = Math.max(...spans.map(sp => new Date(sp.start).getTime() + sp.durationMs));
    const total = Math.max(t1 - t0, 1);

    const axis = h('div', { class: 'wf-axis' }, h('span'),
      h('div', { class: 'ticks' }, ...[0, 0.25, 0.5, 0.75, 1].map(f => h('span', { style: `left:${f * 100}%`, text: fmtMs(total * f) }))));

    const wf = $('#waterfall');
    wf.replaceChildren(axis, ...rows.map(row => waterfallRow(row, t0, total)));
  }

  function waterfallRow(row, t0, total) {
    const members = row.group ? row.spans : [row.span];
    const start = Math.min(...members.map(m => new Date(m.start).getTime()));
    const end = Math.max(...members.map(m => new Date(m.start).getTime() + m.durationMs));
    const left = ((start - t0) / total) * 100;
    const width = Math.max(((end - start) / total) * 100, 0.3);
    const isError = members.some(m => m.status === 'error');
    const hasException = members.some(m => m.events.some(e => e.name === 'exception'));
    const sp = row.span;
    const sum = members.reduce((a, m) => a + m.durationMs, 0);

    const durLabel = row.group ? `×${members.length} · ${fmtMs(sum)}` : fmtMs(sp.durationMs);
    const labelStyle = left + width > 78 ? `right:${100 - left}%;padding-right:6px;padding-left:0` : `left:${left + width}%`;

    const el = h('div', {
      class: `wf-row${isError ? ' err' : ''}${state.selectedRow === row.id ? ' sel' : ''}`, 'data-id': row.id,
      onclick: () => {
        if (row.group) {
          if (state.expandedGroups.has(row.id)) state.expandedGroups.delete(row.id); else state.expandedGroups.add(row.id);
          renderTrace();
          return;
        }
        openSpan(sp);
      },
    },
    h('div', { class: 'wf-name', style: `padding-left:${row.depth * 14}px` },
      h('span', { class: 'comp', style: `background:${compColor(sp.component)}`, title: sp.component }),
      h('span', { class: 'label', text: sp.name, title: `${sp.component} · ${sp.kind} · ${sp.name}` }),
      row.group ? h('span', { class: 'count', text: `×${members.length}${state.expandedGroups.has(row.id) ? ' ▾' : ' ▸'}` }) : null,
      hasException ? h('span', { class: 'exc', text: '⚠ exception' }) : null),
    h('div', { class: 'wf-track' },
      h('div', { class: `wf-bar${isError ? ' error' : ''}${row.group ? ' group' : ''}`, style: `left:${left}%;width:${width}%;background-color:${compColor(sp.component)}` }),
      h('span', { class: 'wf-dur', style: labelStyle, text: durLabel })));
    return el;
  }

  function renderStory(sc, spans) {
    const box = $('#trace-story');
    const lines = [];
    const tree = buildTree(spans);

    // Root cause: the deepest error span (no failing child).
    const errors = spans.filter(sp => sp.status === 'error');
    const leafErrors = errors.filter(sp => !(tree.children.get(sp.spanId) || []).some(c => c.status === 'error'));
    const cause = leafErrors.sort((a, b) => new Date(a.start) - new Date(b.start))[0];
    if (cause) {
      const exc = cause.events.find(e => e.name === 'exception');
      const why = exc ? `${exc.attributes['exception.type'] || 'exception'}: ${exc.attributes['exception.message'] || ''}`
        : cause.statusDescription || cause.attributes['error.type'] || '';
      lines.push(h('div', { class: 'find' }, h('span', { class: 'k', text: `${t('story.cause')}: ` }),
        h('b', { text: `${cause.component} · ${cause.name}` }), why ? ` — ${why}` : ''));
    }

    // Most self time: duration minus children.
    let slow = null, slowSelf = 0;
    for (const sp of spans) {
      const kids = tree.children.get(sp.spanId) || [];
      const self = sp.durationMs - kids.reduce((a, k) => a + k.durationMs, 0);
      if (self > slowSelf) { slow = sp; slowSelf = self; }
    }
    const rootDur = Math.max(...spans.map(sp => sp.durationMs), 1);
    const pct = (ms) => `${Math.round((ms / rootDur) * 100)}%`;

    // Repeated calls (N+1): the same span name many times in one trace.
    const counts = new Map();
    for (const sp of spans) {
      const c = counts.get(sp.name) || { n: 0, total: 0 };
      c.n++; c.total += sp.durationMs;
      counts.set(sp.name, c);
    }
    const [repName, rep] = [...counts.entries()].sort((a, b) => b[1].n - a[1].n)[0] || [];
    const repeated = rep && rep.n >= 10;
    if (repeated) {
      lines.push(h('div', { class: 'find' }, h('span', { class: 'k', text: `${t('story.repeat')}: ` }),
        h('b', { text: `${repName} ×${rep.n}` }), ` — ${fmtMs(rep.total)} (${pct(rep.total)})`));
    }
    if (slow && slowSelf > 50 && (!repeated || slowSelf > rep.total)) {
      lines.push(h('div', { class: 'find' }, h('span', { class: 'k', text: `${t('story.time')}: ` }),
        `${slow.component} · ${slow.name} — ${fmtMs(slowSelf)} (${pct(slowSelf)})`));
    }

    const retries = spans.flatMap(sp => sp.events.filter(e => e.name === 'retry'));
    if (retries.length) lines.push(h('div', { class: 'find' }, h('span', { class: 'k', text: `${t('story.retry')}: ` }), `×${retries.length}`));

    if (!cause && !lines.length) lines.push(h('div', { class: 'find', text: t('story.ok') }));
    if (sc) lines.push(h('div', {}, h('span', { class: 'k', text: `${t('story.look')}: ` }), sc.komuta[lang]));

    box.replaceChildren(...lines);
    box.hidden = lines.length === 0;
  }

  // ── span drawer ────────────────────────────────────────────────────
  function openSpan(sp) {
    state.selectedRow = sp.spanId;
    $$('.wf-row').forEach(r => r.classList.toggle('sel', r.dataset.id === sp.spanId));
    const t0 = state.detail ? Math.min(...state.detail.spans.map(x => new Date(x.start).getTime())) : new Date(sp.start).getTime();
    $('#span-kind').textContent = `${sp.component || '—'} · ${sp.kind}`;
    $('#span-name').textContent = sp.name;

    const facts = h('dl', { class: 'kv' },
      h('dt', { text: t('span.duration') }), h('dd', { text: fmtMs(sp.durationMs) }),
      h('dt', { text: t('span.start') }), h('dd', { text: `+${fmtMs(new Date(sp.start).getTime() - t0)}` }),
      h('dt', { text: t('span.status') }), h('dd', { text: sp.status + (sp.statusDescription ? ` — ${sp.statusDescription}` : '') }),
      h('dt', { text: t('span.source') }), h('dd', { text: sp.source }),
      h('dt', { text: 'span_id' }), h('dd', { text: sp.spanId }));

    const attrs = Object.entries(sp.attributes).sort(([a], [b]) => a.localeCompare(b));
    const attrList = h('dl', { class: 'kv' }, ...attrs.flatMap(([k, v]) => [h('dt', { text: k }), h('dd', { text: v ?? '' })]));

    const events = sp.events.map(ev => {
      const isExc = ev.name === 'exception';
      const rest = Object.entries(ev.attributes).filter(([k]) => k !== 'exception.stacktrace');
      return h('div', { class: `event${isExc ? ' exception' : ''}` },
        h('div', { class: 'en', text: `${ev.name}  +${fmtMs(new Date(ev.time).getTime() - new Date(sp.start).getTime())}` }),
        rest.length ? h('dl', { class: 'kv' }, ...rest.flatMap(([k, v]) => [h('dt', { text: k }), h('dd', { text: v ?? '' })])) : null,
        ev.attributes['exception.stacktrace'] ? h('pre', { class: 'stack', text: ev.attributes['exception.stacktrace'] }) : null);
    });

    $('#span-body').replaceChildren(
      h('section', {}, facts),
      events.length ? h('section', {}, h('h4', { text: t('span.events') }), ...events) : null,
      h('section', {}, h('h4', { text: t('span.attrs') }), attrList));
    $('#span-drawer').classList.add('open');
    $('#span-drawer').setAttribute('aria-hidden', 'false');
  }
  function closeSpan() {
    $('#span-drawer').classList.remove('open');
    $('#span-drawer').setAttribute('aria-hidden', 'true');
  }

  // ── service map ────────────────────────────────────────────────────
  function edgePath(a, b) {
    const [ax, ay] = NODES[a], [bx, by] = NODES[b];
    const x1 = ax + NODE_W, y1 = ay + NODE_H / 2, x2 = bx, y2 = by + NODE_H / 2;
    const mx = (x1 + x2) / 2;
    return `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2},${y2}`;
  }
  function buildMap() {
    const svg = $('#service-map');
    svg.replaceChildren();
    const edges = s('g', {});
    for (const e of EDGES) {
      const [a, b] = e.split('>');
      edges.append(s('path', { class: 'edge', d: edgePath(a, b), 'data-edge': e }));
    }
    svg.append(edges);
    for (const [name, [x, y]] of Object.entries(NODES)) {
      const g = s('g', { class: `node${name === 'payment-provider' ? ' external' : ''}`, 'data-node': name, transform: `translate(${x},${y})` });
      g.append(
        s('rect', { width: NODE_W, height: NODE_H, rx: 9 }),
        s('rect', { class: 'bar', x: 0, y: 8, width: 3, height: NODE_H - 16, rx: 1.5, fill: compColor(name) }),
        s('text', { x: 11, y: 17 }, name),
        s('text', { class: 'sub', x: 11, y: 31 }, ''));
      svg.append(g);
    }
    renderMap();
  }
  function renderMap() {
    const d = state.detail;
    const used = new Map();
    const activeEdges = new Map();
    if (d) {
      const byId = new Map(d.spans.map(sp => [sp.spanId, sp]));
      for (const sp of d.spans) {
        const u = used.get(sp.component) || { n: 0, max: 0, err: false };
        u.n++; u.max = Math.max(u.max, sp.durationMs); u.err ||= sp.status === 'error';
        used.set(sp.component, u);
        const parent = sp.parentSpanId && byId.get(sp.parentSpanId);
        if (parent && parent.component !== sp.component) {
          const key = `${parent.component}>${sp.component}`;
          activeEdges.set(key, (activeEdges.get(key) || false) || sp.status === 'error');
        }
      }
    }
    for (const g of $$('#service-map .node')) {
      const name = g.dataset.node;
      const u = used.get(name);
      g.classList.toggle('dim', !!d && !u);
      g.classList.toggle('on', !!u);
      g.classList.toggle('err', !!u?.err);
      g.querySelector('.sub').textContent = u ? `${u.n} span · ${fmtMs(u.max)}` : (COMP[name]?.role[lang] ?? '');
    }
    for (const p of $$('#service-map .edge')) {
      const on = activeEdges.has(p.dataset.edge);
      p.classList.toggle('on', on);
      p.classList.toggle('err', on && activeEdges.get(p.dataset.edge));
    }
  }
  function pulse(components) {
    for (const c of components || []) {
      const g = $(`#service-map .node[data-node="${CSS.escape(c)}"]`);
      if (!g) continue;
      g.classList.remove('pulse');
      void g.getBoundingClientRect();
      g.classList.add('pulse');
    }
  }

  // ── logs ───────────────────────────────────────────────────────────
  const RANK = { trace: 0, debug: 1, info: 2, warn: 3, error: 4, fatal: 5 };
  function logMatches(e) {
    if (state.level !== 'all' && (RANK[e.level] ?? 2) < RANK[state.level]) return false;
    if (state.onlyTrace && state.selectedTrace && e.traceId !== state.selectedTrace) return false;
    if (state.query) {
      const q = state.query.toLowerCase();
      const hay = `${e.message} ${e.category} ${e.traceId || ''} ${Object.values(e.fields || {}).join(' ')}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  }
  function logItem(e, fresh) {
    const f = e.fields || {};
    const src = e.category.replace(/^KomutaTestApp\./, '').replace(/^Telemetry\.ObservabilityMiddleware$/, 'http');
    const li = h('li', { class: `log ${e.level}${fresh ? ' fresh' : ''}` },
      h('span', { class: 't', text: fmtTime(e.time) }),
      h('span', { class: `lvl ${e.level}`, text: e.level }),
      h('span', { class: 'msg', text: e.message }),
      h('span', { class: 'meta' },
        h('span', { class: 'src', text: src }),
        f.error_code ? h('span', { class: `chip ${e.level === 'error' || e.level === 'fatal' ? 'error' : 'warn'}`, text: f.error_code }) : null,
        f.order_id ? h('span', { class: 'chip', text: f.order_id }) : null,
        e.traceId ? h('span', { class: 'tid', text: `trace ${e.traceId.slice(0, 8)}`, title: e.traceId,
          onclick: (ev) => { ev.stopPropagation(); selectTrace(e.traceId); } }) : null));
    li.addEventListener('click', () => {
      const open = li.querySelector('.detail');
      if (open) { open.remove(); return; }
      const entries = Object.entries(f).filter(([, v]) => v != null && v !== '');
      li.append(h('div', { class: 'detail' },
        h('dl', { class: 'kv' },
          h('dt', { text: 'logger' }), h('dd', { text: e.category }),
          e.traceId ? [h('dt', { text: 'trace_id' }), h('dd', { text: e.traceId })] : null,
          e.spanId ? [h('dt', { text: 'span_id' }), h('dd', { text: e.spanId })] : null,
          ...entries.flatMap(([k, v]) => [h('dt', { text: k }), h('dd', { text: v })])),
        e.exception ? h('pre', { class: 'stack', text: e.exception }) : null));
    });
    return li;
  }
  function renderLogs() {
    const list = $('#log-list');
    const items = [];
    for (let i = state.logs.length - 1; i >= 0 && items.length < 300; i--) {
      if (logMatches(state.logs[i])) items.push(logItem(state.logs[i], false));
    }
    list.replaceChildren(...(items.length ? items : [h('li', { class: 'empty', text: t('logs.empty') })]));
  }
  function addLogs(entries, fresh) {
    let added = 0;
    for (const e of entries) {
      if (e.seq <= state.lastSeq) continue;
      state.lastSeq = e.seq;
      state.logs.push(e);
      added++;
      if (state.paused) { state.pending++; continue; }
      if (fresh && logMatches(e)) {
        const list = $('#log-list');
        if (list.firstElementChild?.classList.contains('empty')) list.replaceChildren();
        list.prepend(logItem(e, true));
        while (list.children.length > 300) list.lastElementChild.remove();
      }
    }
    if (state.logs.length > 600) state.logs.splice(0, state.logs.length - 600);
    if (added && !fresh && !state.paused) renderLogs();
    if (state.paused) $('#btn-pause').textContent = t('logs.resume', { n: state.pending });
  }
  function renderLogFilterLine() {
    const line = $('#log-trace-filter');
    line.hidden = !state.selectedTrace;
    $('#log-trace-id').textContent = state.selectedTrace || '';
    $('#log-only-trace').checked = state.onlyTrace;
  }

  // ── recent traces ──────────────────────────────────────────────────
  function addTrace(summary) {
    state.traces.delete(summary.traceId);
    state.traces.set(summary.traceId, summary);
    if (state.traces.size > 150) state.traces.delete(state.traces.keys().next().value);
  }
  function renderTraceList() {
    const only = $('#traces-scenario-only').checked;
    const items = [...state.traces.values()].reverse().filter(x => !only || x.scenario).slice(0, 100);
    const list = $('#trace-list');
    list.replaceChildren(...(items.length ? items.map(tr => {
      const sc = state.scenarios.find(x => x.id === tr.scenario);
      return h('li', { class: `trace-item${tr.traceId === state.selectedTrace ? ' sel' : ''}`, onclick: () => selectTrace(tr.traceId) },
        h('span', { class: `status-dot ${tr.status}` }),
        h('span', { class: 'nm', text: sc ? sc.title[lang] : tr.rootName }),
        h('span', { class: 'dur', text: fmtMs(tr.durationMs) }),
        h('span', { class: 'sub', text: `${tr.httpStatus ? `HTTP ${tr.httpStatus} · ` : ''}${t('trace.spans', { n: tr.spanCount })} · ${shortTime(tr.start)} · ${tr.traceId.slice(0, 8)}` }));
    }) : [h('li', { class: 'empty', text: t('traces.empty') })]));
  }

  // ── chaos & load ───────────────────────────────────────────────────
  function renderChaos() {
    const tr = state.traffic;
    if (tr) {
      const on = $('#traffic-on');
      if (document.activeElement !== on) on.checked = tr.running;
      if (tr.running && document.activeElement !== $('#traffic-rps')) { $('#traffic-rps').value = tr.rps; $('#traffic-rps-out').value = tr.rps; }
      $('#traffic-status').textContent = tr.running ? t('traffic.on', { rps: tr.rps, sent: tr.sent }) : t('traffic.off');
      $('#tool-traffic').classList.toggle('active', tr.running);
    }

    const list = $('#fault-list');
    const now = Date.now();
    list.replaceChildren(...state.faults.map(f => {
      const left = Math.max(0, Math.round((new Date(f.expiresAt).getTime() - now) / 1000));
      return h('li', {}, h('span', { text: `${f.target} · ${Math.round(f.errorRate * 100)}%${f.latencyMs ? ` · +${f.latencyMs}ms` : ''}` }), h('span', { text: `${left}s` }));
    }));
    $('#tool-faults').classList.toggle('active', state.faults.length > 0);

    const load = state.load;
    if (load) {
      $('#cpu-status').textContent = load.cpu.running ? t('res.cpuOn', { workers: load.cpu.workers, until: shortTime(load.cpu.until) }) : t('res.cpuOff');
      const m = load.memory;
      $('#mem-status').textContent = m.heldMb
        ? t('res.memOn', { mb: m.heldMb, until: m.until ? shortTime(m.until) : '–', limit: m.limitMb })
        : t('res.memOff', { ws: m.workingSetMb, limit: m.limitMb });
      $('#tool-resources').classList.toggle('active', load.cpu.running || m.heldMb > 0);
    }
  }

  function bindChaos() {
    $('#traffic-rps').addEventListener('input', (e) => { $('#traffic-rps-out').value = e.target.value; });
    const pushTraffic = async () => {
      try {
        state.traffic = await api('POST', '/demo/chaos/traffic', { enabled: $('#traffic-on').checked, rps: Number($('#traffic-rps').value) });
        renderChaos(); renderKpis();
      } catch (err) { toast(t('error.request', { msg: err.message }), true); }
    };
    $('#traffic-on').addEventListener('change', pushTraffic);
    $('#traffic-rps').addEventListener('change', () => { if ($('#traffic-on').checked) pushTraffic(); });

    $('#fault-rate').addEventListener('input', (e) => { $('#fault-rate-out').value = `${e.target.value}%`; });
    $('#fault-apply').addEventListener('click', async () => {
      try {
        const rule = await api('POST', '/demo/chaos/faults', {
          target: $('#fault-target').value,
          errorRate: Number($('#fault-rate').value) / 100,
          latencyMs: Number($('#fault-latency').value) || 0,
          durationSec: Number($('#fault-duration').value) || 120,
        });
        toast(t('faults.applied', { target: rule.target }));
        await refreshState();
      } catch (err) { toast(t('error.request', { msg: err.message }), true); }
    });
    $('#fault-clear').addEventListener('click', async () => {
      try { await api('DELETE', '/demo/chaos/faults'); toast(t('faults.cleared')); await refreshState(); }
      catch (err) { toast(t('error.request', { msg: err.message }), true); }
    });

    $('#burst-err').addEventListener('input', (e) => { $('#burst-err-out').value = `${e.target.value}%`; });
    $('#burst-run').addEventListener('click', async () => {
      const btn = $('#burst-run');
      btn.disabled = true;
      btn.textContent = t('burst.running');
      const out = $('#burst-result');
      out.replaceChildren();
      try {
        const r = await api('POST', '/demo/load/burst', {
          count: Number($('#burst-count').value), concurrency: Number($('#burst-conc').value),
          errorRate: Number($('#burst-err').value) / 100, slowRate: 0.1,
        });
        const traceLinks = (list, label) => list.length ? h('div', { class: 'links' }, h('span', { class: 'muted', text: label }),
          ...list.map(x => h('a', { text: x.traceId.slice(0, 8), title: x.scenario, onclick: () => selectTrace(x.traceId) }))) : null;
        out.append(
          h('div', { text: t('burst.summary', { count: r.count, seconds: r.seconds, rps: r.rps, p50: fmtMs(r.p50), p95: fmtMs(r.p95) }) }),
          h('div', { class: 'row' }, ...Object.entries(r.byStatus).map(([code, n]) => h('span', { class: `chip ${statusClass(Number(code))}`, text: `${code} ×${n}` }))),
          traceLinks(r.errorTraces, t('burst.errorTraces')),
          traceLinks(r.slowTraces, t('burst.slowTraces')));
      } catch (err) { toast(t('error.request', { msg: err.message }), true); }
      finally { btn.disabled = false; btn.textContent = t('burst.run'); }
    });

    const simple = (sel, method, path, body) => $(sel).addEventListener('click', async () => {
      try { await api(method, path, body?.()); await refreshState(); }
      catch (err) { toast(t('error.request', { msg: err.message }), true); }
    });
    simple('#cpu-start', 'POST', '/demo/load/cpu', () => ({ seconds: Number($('#cpu-sec').value), workers: Number($('#cpu-workers').value) }));
    simple('#cpu-stop', 'DELETE', '/demo/load/cpu');
    simple('#mem-start', 'POST', '/demo/load/memory', () => ({ mb: Number($('#mem-mb').value), holdSec: Number($('#mem-sec').value) }));
    simple('#mem-stop', 'DELETE', '/demo/load/memory');

    $('#crash-confirm').addEventListener('input', (e) => { $('#crash-run').disabled = e.target.value !== 'CRASH'; });
    $('#crash-run').addEventListener('click', async () => {
      try {
        await api('POST', '/demo/crash', { confirm: $('#crash-confirm').value });
        $('#crash-confirm').value = '';
        $('#crash-run').disabled = true;
        toast(t('crash.sent'));
      } catch (err) { toast(t('error.request', { msg: err.message }), true); }
    });
  }

  // ── data loading & live stream ─────────────────────────────────────
  async function refreshState() {
    try {
      const st = await api('GET', '/demo/telemetry/state');
      state.app = st.app;
      state.instrumentation = st.instrumentation;
      state.links = st.links;
      state.stats = st.stats;
      state.traffic = st.traffic;
      state.faults = st.faults;
      state.load = st.load;
      renderIdentity(); renderPills(); renderKpis(); renderChaos(); renderLinks();
    } catch { /* the next tick retries */ }
  }

  let pollTimer = null;
  function startPolling() {
    if (pollTimer) return;
    state.live = 'polling';
    renderPills();
    const tick = async () => {
      try {
        const [logs, traces] = await Promise.all([
          api('GET', `/demo/telemetry/logs?since=${state.lastSeq}&limit=200`),
          api('GET', '/demo/telemetry/traces?limit=30'),
        ]);
        addLogs(logs.entries, true);
        let changed = false;
        for (const tr of traces.reverse()) if (!state.traces.has(tr.traceId)) { addTrace(tr); changed = true; }
        if (changed) renderTraceList();
        if (state.live === 'error') { state.live = 'polling'; renderPills(); }
      } catch {
        state.live = 'error';
        renderPills();
      }
    };
    tick();
    pollTimer = setInterval(tick, 2000);
  }
  function stopPolling() {
    clearInterval(pollTimer);
    pollTimer = null;
  }

  function connectLive() {
    if (!('EventSource' in window)) { startPolling(); return; }
    const es = new EventSource('/demo/telemetry/stream');
    let fallback = null;
    es.onopen = async () => {
      clearTimeout(fallback);
      stopPolling();
      state.live = 'live';
      renderPills();
      // Fill whatever was missed while disconnected.
      try { addLogs((await api('GET', `/demo/telemetry/logs?since=${state.lastSeq}&limit=200`)).entries, true); } catch { /* ignore */ }
    };
    es.onerror = () => {
      if (state.live === 'live') { state.live = 'error'; renderPills(); }
      clearTimeout(fallback);
      fallback = setTimeout(() => { if (state.live !== 'live') startPolling(); }, 5000);
    };
    es.addEventListener('log', (e) => addLogs([JSON.parse(e.data)], true));
    es.addEventListener('trace', (e) => {
      const tr = JSON.parse(e.data);
      addTrace(tr);
      pulse(tr.components);
      if ($('[data-body="traces"]').hidden === false) renderTraceList();
      if (tr.traceId === state.selectedTrace) loadDetail(tr.traceId);
    });
    es.addEventListener('stats', (e) => { state.stats = JSON.parse(e.data); renderKpis(); });
  }

  async function loadInitial() {
    const [scenarios, traces, logs] = await Promise.all([
      api('GET', '/demo/scenarios').catch(() => []),
      api('GET', '/demo/telemetry/traces?limit=50').catch(() => []),
      api('GET', '/demo/telemetry/logs?limit=300').catch(() => ({ entries: [] })),
    ]);
    state.scenarios = scenarios;
    renderScenarios();
    for (const tr of traces.reverse()) addTrace(tr);
    renderTraceList();
    addLogs(logs.entries, false);
    renderLogs();
  }

  // ── chrome: tabs, language, presenter, link settings, keys ────────
  function applyI18n() {
    document.documentElement.lang = lang;
    for (const el of $$('[data-i18n]')) el.textContent = t(el.dataset.i18n);
    $('#log-search').placeholder = t('logs.search');
    $('#btn-lang').textContent = lang === 'tr' ? 'EN' : 'TR';
    document.title = `Komuta · ${t('title')}`;
    $('#btn-pause').textContent = state.paused ? t('logs.resume', { n: state.pending }) : t('logs.pause');
    renderPills(); renderScenarios(); renderKpis(); renderChaos(); renderLinks(); renderMap(); renderLogs(); renderTraceList();
    if (state.detail) renderTrace();
  }

  function bindChrome() {
    for (const tab of $$('.tab')) {
      tab.addEventListener('click', () => {
        for (const x of $$('.tab')) x.classList.toggle('active', x === tab);
        for (const body of $$('.tab-body')) body.hidden = body.dataset.body !== tab.dataset.tab;
        $('#btn-pause').hidden = tab.dataset.tab !== 'logs';
        if (tab.dataset.tab === 'traces') renderTraceList();
      });
    }
    $('#traces-scenario-only').addEventListener('change', renderTraceList);

    for (const b of $$('#log-levels button')) {
      b.addEventListener('click', () => {
        state.level = b.dataset.level;
        for (const x of $$('#log-levels button')) x.classList.toggle('active', x === b);
        renderLogs();
      });
    }
    let searchTimer;
    $('#log-search').addEventListener('input', (e) => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => { state.query = e.target.value.trim(); renderLogs(); }, 120);
    });
    $('#log-only-trace').addEventListener('change', (e) => { state.onlyTrace = e.target.checked; renderLogs(); });
    $('#btn-pause').addEventListener('click', () => {
      state.paused = !state.paused;
      state.pending = 0;
      $('#btn-pause').textContent = t(state.paused ? 'logs.resume' : 'logs.pause', { n: 0 });
      if (!state.paused) renderLogs();
    });

    $('#trace-logs').addEventListener('click', () => {
      state.onlyTrace = true;
      $('.tab[data-tab="logs"]').click();
      renderLogFilterLine();
      renderLogs();
    });
    $('#trace-id').addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(state.selectedTrace); toast(t('trace.copied')); } catch { /* clipboard blocked */ }
    });
    $('#span-close').addEventListener('click', closeSpan);

    $('#btn-lang').addEventListener('click', () => {
      lang = lang === 'tr' ? 'en' : 'tr';
      localStorage.setItem('kd.lang', lang);
      applyI18n();
    });
    const setPresenter = (on) => {
      document.body.classList.toggle('presenter', on);
      localStorage.setItem('kd.presenter', on ? '1' : '0');
      $('#btn-presenter').classList.toggle('primary', on);
    };
    $('#btn-presenter').addEventListener('click', () => setPresenter(!document.body.classList.contains('presenter')));
    setPresenter(localStorage.getItem('kd.presenter') === '1');

    const dialog = $('#link-dialog');
    $('#btn-link-settings').addEventListener('click', () => {
      $('#link-input').value = localStorage.getItem('kd.komutaBase') || komutaBase() || '';
      dialog.showModal();
    });
    dialog.addEventListener('close', () => {
      if (dialog.returnValue === 'clear') localStorage.removeItem('kd.komutaBase');
      if (dialog.returnValue === 'save') {
        const m = $('#link-input').value.trim().match(/^(https?:\/\/[^/]+)\/services\/([^/?#]+)/);
        if (m) localStorage.setItem('kd.komutaBase', `${m[1]}/services/${m[2]}`);
        else toast(t('linkcfg.bad'), true);
      }
      renderLinks();
      renderScenarios();
    });

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') { closeSpan(); return; }
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.target.closest('input, select, textarea, dialog')) return;
      if (/^[0-9]$/.test(e.key)) {
        const sc = state.scenarios.find(x => x._key === e.key);
        if (sc) { e.preventDefault(); runScenario(sc); }
      } else if (e.key === 'p') {
        $('#btn-presenter').click();
      } else if (e.key === 't') {
        $('#traffic-on').click();
      } else if (e.key === '/') {
        e.preventDefault();
        $('.tab[data-tab="logs"]').click();
        $('#log-search').focus();
      }
    });
  }

  // ── boot ───────────────────────────────────────────────────────────
  async function boot() {
    buildMap();
    bindChrome();
    bindChaos();
    applyI18n();
    await refreshState();
    await loadInitial();
    connectLive();
    setInterval(refreshState, 3000);
    setInterval(renderChaos, 1000);
  }
  boot();
})();
