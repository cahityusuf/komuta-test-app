(() => {
  'use strict';

  const I18N = {
    tr: {
      title: 'Güvenlik Laboratuvarı', back: '← Gözlemlenebilirlik',
      'env.title': 'Bu container', 'env.hint': 'Saldırının çarpacağı sınırlar',
      'flood.title': 'Bağlantı seli (DDoS benzeri)', 'flood.hint': 'Servisin kendi cluster adresine her saniye yeni TCP bağlantıları',
      'flood.story': "Tek bir pod'dan 10 dakikada 10.000+ yeni bağlantı. Hedef yalnızca bu servisin kendi adresidir; dışarıya hiçbir şey gönderilmez.",
      'flood.rate': 'Bağlantı/sn', 'flood.duration': 'Süre (sn)', 'flood.start': 'Başlat', 'flood.stop': 'Durdur',
      run: 'Çalıştır', running: 'Çalışıyor…', runGroup: 'Gruptakileri sırayla çalıştır', expect: 'Komuta\'da beklenen:',
      groups: {
        process: ['Süreç çalıştırma', 'Container içinde saldırgan araçları'],
        file: ['Hassas dosyalar', 'Kimlik bilgisi ve sistem dosyaları'],
        privilege: ['Yetki yükseltme', 'Çekirdekten fazlasını isteyen çağrılar'],
        network: ['Ağ', 'Metadata, C2 ve DNS ile sızdırma'],
        honey: ['Tuzak dosya', 'Security Center\'ın yerleştirdiği yem'],
        chain: ['Zincirler', 'Birkaç adımlı saldırı hikâyeleri'],
      },
      verdict: { allowed: 'GEÇTİ', partial: 'KISMEN', denied: 'ENGELLENDİ', error: 'YAPILAMADI', skipped: 'ATLANDI' },
      env: {
        isolation: 'İzolasyon', host: 'Host çekirdeği', vm: 'VM (sandbox)', unknown: 'Bilinmiyor',
        user: 'Kullanıcı', root: 'root', nonroot: 'root değil', caps: 'Yetenekler', none: 'yok',
        seccomp: 'Seccomp', nnp: 'no_new_privs', rofs: 'Kök dosya sistemi', ro: 'salt okunur', rw: 'yazılabilir',
        token: 'Servis hesabı token\'ı', mounted: 'bağlı', notMounted: 'bağlı değil',
        honey: 'Tuzak dosyalar', tools: 'Saldırı araçları', yes: 'açık', no: 'kapalı',
      },
      banner: {
        vm: '<strong>Bu pod VM izolasyonunda çalışıyor.</strong> Container içindeki süreç ve dosya hareketleri runtime sensörlerine görünmez; burada yalnız ağ senaryoları bulgu üretir.',
      },
      needs: { root: 'root', 'sa-token': 'SA token', 'honey-path': 'honey path' },
      missing: { root: 'root gerekli', 'sa-token': 'token bağlı değil', 'honey-path': 'honey path tanımlı değil', tool: 'imajda yok' },
      flood: {
        idle: 'Çalışmıyor.', running: 'Çalışıyor', target: 'hedef', opened: 'açılan', failed: 'başarısız', ends: 'bitiş',
        noTarget: 'Hedef bulunamadı',
      },
    },
    en: {
      title: 'Security Lab', back: '← Observability',
      'env.title': 'This container', 'env.hint': 'The limits an attack runs into',
      'flood.title': 'Connection flood (DDoS-like)', 'flood.hint': "New TCP connections every second to the service's own cluster address",
      'flood.story': "10,000+ new connections from one pod in 10 minutes. The target is only this service's own address; nothing goes outside.",
      'flood.rate': 'Connections/s', 'flood.duration': 'Duration (s)', 'flood.start': 'Start', 'flood.stop': 'Stop',
      run: 'Run', running: 'Running…', runGroup: 'Run this group in order', expect: 'Expected in Komuta:',
      groups: {
        process: ['Process execution', 'Attacker tools inside the container'],
        file: ['Sensitive files', 'Credentials and system files'],
        privilege: ['Privilege escalation', 'Calls that ask the kernel for more'],
        network: ['Network', 'Metadata, C2 and DNS exfiltration'],
        honey: ['Honey path', 'The decoy Security Center plants'],
        chain: ['Chains', 'Multi-step attack stories'],
      },
      verdict: { allowed: 'GOT THROUGH', partial: 'PARTLY', denied: 'BLOCKED', error: 'NOT POSSIBLE', skipped: 'SKIPPED' },
      env: {
        isolation: 'Isolation', host: 'Host kernel', vm: 'VM (sandbox)', unknown: 'Unknown',
        user: 'User', root: 'root', nonroot: 'not root', caps: 'Capabilities', none: 'none',
        seccomp: 'Seccomp', nnp: 'no_new_privs', rofs: 'Root file system', ro: 'read-only', rw: 'writable',
        token: 'Service account token', mounted: 'mounted', notMounted: 'not mounted',
        honey: 'Decoy files', tools: 'Attacker tools', yes: 'on', no: 'off',
      },
      banner: {
        vm: '<strong>This pod runs in a VM sandbox.</strong> Process and file activity inside the container is invisible to runtime sensors; only the network scenarios produce findings here.',
      },
      needs: { root: 'root', 'sa-token': 'SA token', 'honey-path': 'honey path' },
      missing: { root: 'needs root', 'sa-token': 'no token mounted', 'honey-path': 'no honey path defined', tool: 'not in image' },
      flood: {
        idle: 'Not running.', running: 'Running', target: 'target', opened: 'opened', failed: 'failed', ends: 'ends',
        noTarget: 'No target found',
      },
    },
  };

  let lang = localStorage.getItem('kd.lang') === 'en' ? 'en' : 'tr';
  let data = null;
  let floodTimer = null;
  const busy = new Set();

  const $ = (s, root = document) => root.querySelector(s);
  const T = () => I18N[lang];
  const esc = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const text = (o) => (o ? (lang === 'en' ? o.en : o.tr) : '');

  async function api(path, options = {}) {
    const response = await fetch(path, { headers: { 'Content-Type': 'application/json' }, ...options });
    if (!response.ok) throw new Error(`${response.status} ${path}`);
    return response.json();
  }

  function applyStatic() {
    document.documentElement.lang = lang;
    for (const el of document.querySelectorAll('[data-i18n]')) {
      const value = T()[el.dataset.i18n];
      if (typeof value === 'string') el.textContent = value;
    }
    $('#btn-lang').textContent = lang === 'tr' ? 'EN' : 'TR';
  }

  function needLabel(need, missing) {
    if (need.startsWith('tool:')) {
      const tool = need.slice(5).split('/').pop();
      return missing ? `${tool} · ${T().missing.tool}` : tool;
    }
    return (missing ? T().missing[need] : T().needs[need]) || need;
  }

  function renderEnv(env) {
    const L = T().env;
    const tools = Object.entries(env.tools || {});
    const present = tools.filter(([, ok]) => ok).length;
    const items = [
      [L.isolation, L[env.isolation] || env.isolation, env.isolation === 'host' ? 'ok' : 'warn', '/proc/cmdline'],
      [L.user, env.root ? L.root : L.nonroot, env.root ? 'bad' : 'ok', `uid ${env.uid ?? '?'}`],
      [L.caps, env.capabilities?.length ? String(env.capabilities.length) : L.none, env.capabilities?.length ? 'warn' : 'ok', (env.capabilities || []).join(' ')],
      [L.seccomp, env.seccomp ?? '—', env.seccomp === 'filter' ? 'ok' : 'warn', ''],
      [L.nnp, env.noNewPrivileges == null ? '—' : env.noNewPrivileges ? L.yes : L.no, env.noNewPrivileges ? 'ok' : 'warn', ''],
      [L.rofs, env.readOnlyRoot == null ? '—' : env.readOnlyRoot ? L.ro : L.rw, env.readOnlyRoot ? 'ok' : 'warn', ''],
      [L.token, env.serviceAccountToken ? L.mounted : L.notMounted, env.serviceAccountToken ? 'warn' : 'ok', ''],
      [L.honey, String(env.honeyFiles), env.honeyFiles ? 'ok' : '', '/opt/komuta/canary'],
      [L.tools, `${present}/${tools.length}`, present ? 'warn' : 'ok', tools.filter(([, ok]) => !ok).map(([t]) => t.split('/').pop()).join(' ')],
    ];
    $('#env-grid').innerHTML = items.map(([k, v, cls, sub]) =>
      `<div class="env-item"><div class="k">${esc(k)}</div><div class="v ${cls}">${esc(v)}</div>${sub ? `<div class="sub">${esc(sub)}</div>` : ''}</div>`).join('');

    const iso = $('#pill-isolation');
    iso.dataset.state = env.isolation === 'host' ? 'ok' : 'warn';
    iso.querySelector('span').textContent = `${L.isolation}: ${L[env.isolation] || env.isolation}`;
    const user = $('#pill-user');
    user.dataset.state = env.root ? 'error' : 'ok';
    user.querySelector('span').textContent = `${L.user}: ${env.root ? L.root : L.nonroot}`;

    const banner = $('#banner');
    banner.hidden = env.isolation !== 'vm';
    if (!banner.hidden) banner.innerHTML = T().banner.vm;
  }

  function renderResult(result) {
    if (!result) return '';
    const V = T().verdict;
    const steps = result.steps.map((s) =>
      `<li><span class="v ${esc(s.verdictName)}">${esc(V[s.verdictName] || s.verdictName)}</span><span class="a">${esc(s.action)}</span><span class="d">${esc(s.detail)} · ${s.durationMs} ms</span></li>`).join('');
    const when = new Date(result.startedAt).toLocaleTimeString(lang === 'en' ? 'en-GB' : 'tr-TR');
    return `<ol class="steps">${steps}</ol><div class="run-meta">${esc(when)} · ${result.durationMs} ms${result.traceId ? ` · trace ${esc(result.traceId)}` : ''}</div>`;
  }

  function renderCard(s) {
    const last = data.last.find((r) => r.scenario === s.id);
    const V = T().verdict;
    const needs = s.needs.map((n) => {
      const missing = s.missing.includes(n);
      return `<span class="need ${missing ? 'missing' : ''}">${esc(needLabel(n, missing))}</span>`;
    }).join('');
    return `<article class="card" id="card-${esc(s.id)}" data-verdict="${last ? esc(last.verdict) : ''}">
      <div class="top"><h3>${esc(text(s.title))}</h3><span class="tech">${esc(s.technique)}</span><span class="sev ${esc(s.severity)}">${esc(s.severity)}</span></div>
      <div class="story">${esc(text(s.story))}</div>
      <div class="expect"><b>${esc(T().expect)}</b> ${esc(text(s.expect))}</div>
      ${needs ? `<div class="needs">${needs}</div>` : ''}
      <div class="actions">
        <button class="btn small primary" data-run="${esc(s.id)}" ${busy.has(s.id) ? 'disabled' : ''}>${busy.has(s.id) ? T().running : T().run}</button>
        ${last ? `<span class="verdict ${esc(last.verdict)}">${esc(V[last.verdict] || last.verdict)}</span>` : ''}
      </div>
      <div class="result">${renderResult(last)}</div>
    </article>`;
  }

  function render() {
    if (!data) return;
    renderEnv(data.environment);
    const G = T().groups;
    $('#group-nav').innerHTML = data.groups.map((g) => `<a href="#group-${g}">${esc(G[g]?.[0] || g)}</a>`).join('') +
      `<a href="#flood">${esc(T()['flood.title'])}</a>`;
    $('#groups').innerHTML = data.groups.map((g) => {
      const scenarios = data.scenarios.filter((s) => s.group === g);
      return `<section class="sec-group" id="group-${g}">
        <header><h2>${esc(G[g]?.[0] || g)}</h2><span class="muted">${esc(G[g]?.[1] || '')}</span><span class="spacer"></span>
          <button class="btn small ghost" data-run-group="${g}">${esc(T().runGroup)}</button></header>
        <div class="cards">${scenarios.map(renderCard).join('')}</div>
      </section>`;
    }).join('');
    renderFlood(data.flood);
  }

  async function load() {
    data = await api('/demo/security/');
    render();
  }

  async function run(id) {
    if (busy.has(id)) return;
    busy.add(id);
    render();
    try {
      const result = await api(`/demo/security/${encodeURIComponent(id)}/run`, { method: 'POST' });
      data.last = data.last.filter((r) => r.scenario !== id).concat(result);
    } catch (err) {
      console.error(err);
    } finally {
      busy.delete(id);
      render();
      $(`#card-${CSS.escape(id)}`)?.scrollIntoView({ block: 'nearest' });
    }
  }

  async function runGroup(group) {
    for (const s of data.scenarios.filter((x) => x.group === group)) await run(s.id);
  }

  function renderFlood(f) {
    const F = T().flood;
    let status;
    if (f.running) {
      status = `${F.running} · ${F.target} ${f.target} · ${f.rate}/s\n${F.opened} ${f.opened} · ${F.failed} ${f.failed} · ${F.ends} ${new Date(f.endsAt).toLocaleTimeString()}`;
    } else {
      status = f.reason && !f.target ? `${F.noTarget}: ${f.reason}` : `${F.idle}${f.opened ? ` ${F.opened} ${f.opened} · ${F.failed} ${f.failed}` : ''}`;
    }
    $('#flood-status').textContent = status;
    $('#flood-start').disabled = !!f.running;
    $('#flood-stop').disabled = !f.running;
    clearTimeout(floodTimer);
    if (f.running) floodTimer = setTimeout(pollFlood, 2000);
  }

  async function pollFlood() {
    try {
      data.flood = await api('/demo/security/flood');
      renderFlood(data.flood);
    } catch (err) {
      console.error(err);
    }
  }

  document.addEventListener('click', (e) => {
    const runBtn = e.target.closest('[data-run]');
    if (runBtn) return run(runBtn.dataset.run);
    const groupBtn = e.target.closest('[data-run-group]');
    if (groupBtn) return runGroup(groupBtn.dataset.runGroup);
  });

  $('#flood-start').addEventListener('click', async () => {
    data.flood = await api('/demo/security/flood', {
      method: 'POST',
      body: JSON.stringify({ rate: Number($('#flood-rate').value) || 25, durationSec: Number($('#flood-duration').value) || 720 }),
    });
    renderFlood(data.flood);
  });
  $('#flood-stop').addEventListener('click', async () => {
    data.flood = await api('/demo/security/flood', { method: 'DELETE' });
    renderFlood(data.flood);
  });
  $('#btn-lang').addEventListener('click', () => {
    lang = lang === 'tr' ? 'en' : 'tr';
    localStorage.setItem('kd.lang', lang);
    applyStatic();
    render();
  });

  applyStatic();
  api('/demo/telemetry/state').then((s) => { $('#app-identity').textContent = `${s.app.name} · ${s.app.version}`; }).catch(() => {});
  load().catch((err) => { $('#groups').textContent = String(err); });
})();
