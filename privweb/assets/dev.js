// 开发用的控制台（R3a，/dev.html）：只调用本机的 /api/，不加载任何外部资源。会话在 HttpOnly 的 Cookie 里，这里读不到。
'use strict';

const ROUTES = [
  'logout', 'lock', 'rekey', 'wipe', 'lockdown', 'recover', 'switch_line', 'import', 'update_subscription',
  'set_uplink', 'wifi_set', 'node_rename', 'node_delete', 'group_rename', 'group_delete', 'group_select',
  'chain_put', 'chain_delete', 'init', 'login', 'unlock',
];

const $ = (id) => document.getElementById(id);

function show(id, value) {
  $(id).textContent = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
}

async function api(method, route, body) {
  const opts = { method, credentials: 'same-origin', headers: {} };
  if (method === 'POST') {
    opts.headers['Content-Type'] = 'application/json';
    opts.headers['X-CSRF'] = '1';
    opts.body = JSON.stringify(body || {});
  }
  const r = await fetch('/api/' + route, opts);
  let data;
  try {
    data = await r.json();
  } catch (e) {
    data = { ok: false, error: 'http_' + r.status };
  }
  return { http: r.status, ...data };
}

async function refresh() {
  show('status', await api('GET', 'status'));
}

async function post(route, body) {
  const r = await api('POST', route, body);
  show('out', r);
  await refresh();
  return r;
}

function init() {
  const sel = $('call-route');
  for (const name of ROUTES) {
    const o = document.createElement('option');
    o.value = name;
    o.textContent = name;
    sel.appendChild(o);
  }
  $('refresh').addEventListener('click', refresh);
  $('init-form').addEventListener('submit', (e) => {
    e.preventDefault();
    post('init', { method: $('init-method').value, password: $('init-password').value });
  });
  $('login-form').addEventListener('submit', (e) => {
    e.preventDefault();
    post('login', { password: $('login-password').value });
  });
  $('unlock').addEventListener('click', () => post('unlock', { password: $('login-password').value }));
  $('logout').addEventListener('click', () => post('logout', {}));
  $('view').addEventListener('click', async () => show('view-out', await api('GET', 'view')));
  $('call-form').addEventListener('submit', (e) => {
    e.preventDefault();
    let body;
    try {
      body = JSON.parse($('call-body').value || '{}');
    } catch (err) {
      show('out', '请求体的 JSON 格式错误');
      return;
    }
    post(sel.value, body);
  });
  api('GET', 'certificate').then((r) => show('fingerprint', r.sha256 || r));
  refresh();
}

document.addEventListener('DOMContentLoaded', init);
