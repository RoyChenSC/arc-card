// 刷卡紀錄（PWA）
// 資料由電腦端 sync.py 加密後上傳為 data.enc：PBKDF2-SHA256 → AES-256-GCM。
// 密碼只在解鎖時使用；導出的金鑰以「不可匯出」的 CryptoKey 存在 IndexedDB，不存明文密碼。
'use strict';

const VERSION = '1.1';
const LS_BLOB = 'arc-card-blob';      // 最後一次成功下載的加密資料（離線時使用）
const LS_MONTH = 'arc-card-month';
const WEEK = ['日', '一', '二', '三', '四', '五', '六'];
const STALE_HOURS = 24 * 3;           // 超過 3 天沒同步，同步時間顯示紅字

const $ = (id) => document.getElementById(id);
let data = null;       // { synced, days: { 'YYYY-MM-DD': {in, out, h, st} } }
let months = [];       // 有資料的月份 'YYYY-MM'，由舊到新
let current = null;

// ---------- 金鑰保存（IndexedDB） ----------
function idb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open('arc-card', 1);
    req.onupgradeneeded = () => req.result.createObjectStore('kv');
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}
async function kv(mode, fn) {
  const db = await idb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction('kv', mode);
    const req = fn(tx.objectStore('kv'));
    tx.oncomplete = () => resolve(req && req.result);
    tx.onerror = () => reject(tx.error);
  });
}
const getKey = () => kv('readonly', (s) => s.get('key')).catch(() => null);
const putKey = (v) => kv('readwrite', (s) => s.put(v, 'key'));
const clearKey = () => kv('readwrite', (s) => s.delete('key'));

// ---------- 加解密 ----------
const b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

async function deriveKey(password, saltB64, iter) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt: b64(saltB64), iterations: iter },
    base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}

async function decrypt(blob, key) {
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(blob.iv) }, key, b64(blob.ct));
  return JSON.parse(new TextDecoder().decode(plain));
}

// ---------- 讀取資料 ----------
let fetchedOk = false;  // 這次是否真的從網路拿到資料（離線時用的是上次的副本）

async function loadBlob() {
  fetchedOk = false;
  try {
    const res = await fetch('data.enc?t=' + Date.now(), { cache: 'no-store' });
    if (res.ok) {
      fetchedOk = true;
      const text = await res.text();
      try { localStorage.setItem(LS_BLOB, text); } catch (e) { /* 空間不足時仍可顯示 */ }
      return JSON.parse(text);
    }
  } catch (e) { /* 離線：用上次的資料 */ }
  try {
    const saved = localStorage.getItem(LS_BLOB);
    if (saved) return JSON.parse(saved);
  } catch (e) { /* 無法讀取 */ }
  return null;
}

async function start() {
  $('ver').textContent = 'v' + VERSION;
  const blob = await loadBlob();
  if (!blob) return showLock('還沒有資料，請先在電腦上執行「同步到手機」', true);
  const saved = await getKey();
  if (saved && saved.salt === blob.salt) {
    try {
      return showMain(await decrypt(blob, saved.key));
    } catch (e) { /* 金鑰不符，改要求輸入密碼 */ }
  }
  showLock(saved ? '電腦端已變更密碼，請輸入新密碼' : '');
}

// ---------- 解鎖畫面 ----------
function showLock(msg, disabled) {
  $('main').hidden = true;
  $('lock').hidden = false;
  $('lock-msg').textContent = msg || '';
  $('pw').disabled = $('unlock-btn').disabled = !!disabled;
  if (!disabled) $('pw').focus();
}

$('lock-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const pw = $('pw').value;
  if (!pw) return;
  const btn = $('unlock-btn');
  btn.disabled = true;
  btn.textContent = '解鎖中…';
  $('lock-msg').textContent = '';
  try {
    const blob = await loadBlob();
    const key = await deriveKey(pw, blob.salt, blob.iter);
    const result = await decrypt(blob, key);
    await putKey({ key, salt: blob.salt }).catch(() => {});
    $('pw').value = '';
    showMain(result);
  } catch (err) {
    $('lock-msg').textContent = '密碼不對，請再試一次';
  } finally {
    btn.disabled = false;
    btn.textContent = '解鎖';
  }
});

$('logout').addEventListener('click', async () => {
  if (!confirm('清除這支手機記住的密碼？下次開啟需要重新輸入。')) return;
  await clearKey().catch(() => {});
  data = null;
  showLock('');
});

// ---------- 主畫面 ----------
function showMain(d) {
  data = d;
  months = [...new Set(Object.keys(d.days).map((k) => k.slice(0, 7)))].sort();
  const now = ymd(new Date()).slice(0, 7);
  if (!months.includes(now)) months.push(now);
  months.sort();
  let m = null;
  try { m = sessionStorage.getItem(LS_MONTH); } catch (e) { /* ignore */ }
  current = months.includes(m) ? m : now;
  $('lock').hidden = true;
  $('main').hidden = false;
  render();
}

function ymd(dt) {
  const p = (n) => String(n).padStart(2, '0');
  return `${dt.getFullYear()}-${p(dt.getMonth() + 1)}-${p(dt.getDate())}`;
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

function render() {
  try { sessionStorage.setItem(LS_MONTH, current); } catch (e) { /* ignore */ }
  const [y, m] = current.split('-');
  $('month').textContent = `${y} 年 ${Number(m)} 月`;
  const i = months.indexOf(current);
  $('prev').disabled = i <= 0;
  $('next').disabled = i >= months.length - 1;

  const synced = new Date(data.synced);
  const age = (Date.now() - synced) / 3600000;
  $('synced').textContent = `最後同步 ${synced.getMonth() + 1}/${synced.getDate()} `
    + synced.toTimeString().slice(0, 5) + (age > STALE_HOURS ? '（已超過 3 天）' : '');
  $('synced').classList.toggle('old', age > STALE_HOURS);

  const today = ymd(new Date());
  const keys = Object.keys(data.days).filter((k) => k.startsWith(current)).sort().reverse();
  let total = 0, worked = 0, bad = 0;
  const list = $('list');
  list.replaceChildren();
  for (const k of keys) {
    const v = data.days[k];
    const dt = new Date(k + 'T00:00:00');
    const wd = dt.getDay();
    if (v.h != null) { total += v.h; worked++; }
    if (v.st) bad++;

    const li = el('li', 'row');
    if (v.st) li.classList.add('bad');
    if (k === today) li.classList.add('today');
    if (wd === 0 || wd === 6) li.classList.add('weekend');

    const date = el('div', 'date');
    date.append(el('b', null, `${dt.getMonth() + 1}/${dt.getDate()}`), el('span', null, k === today ? '今天' : '週' + WEEK[wd]));

    const mid = el('div');
    const times = el('div', 'times');
    times.append(el('span', v.in ? '' : 'miss', v.in || '未刷'), el('span', 'arrow', '→'),
      el('span', v.out || k === today ? '' : 'miss', v.out || (k === today ? '—' : '未刷')));
    mid.append(times);
    if (v.st) mid.append(el('span', 'note bad', '⚠ ' + v.st));
    else if (v.in && v.in >= '12:00') mid.append(el('span', 'note pm', '☀ 午後上班，不扣午休'));

    const h = el('div', v.h != null ? 'hours' : 'hours none', v.h != null ? v.h.toFixed(2) : '—');
    li.append(date, mid, h);
    list.append(li);
  }
  $('empty').hidden = keys.length > 0;
  list.hidden = keys.length === 0;

  const setStat = (id, val, unit) => {
    const e = $(id);
    e.replaceChildren(document.createTextNode(val));
    if (unit) e.append(el('small', null, unit));
  };
  setStat('s-hours', total.toFixed(1), 'h');
  setStat('s-days', String(worked), '天');
  setStat('s-avg', worked ? (total / worked).toFixed(2) : '—', worked ? 'h' : '');
  setStat('s-bad', String(bad), '');
  $('s-bad').parentElement.classList.toggle('has', bad > 0);
}

$('prev').addEventListener('click', () => { current = months[months.indexOf(current) - 1]; render(); });
$('next').addEventListener('click', () => { current = months[months.indexOf(current) + 1]; render(); });

// 手動重新整理：重新下載 GitHub 上最新的 data.enc（不會讓電腦去抓 eHR）
$('refresh').addEventListener('click', async () => {
  const btn = $('refresh');
  const before = data && data.synced;
  btn.disabled = true;
  btn.classList.add('spin');
  const t0 = Date.now();
  await start();
  await new Promise((r) => setTimeout(r, Math.max(0, 600 - (Date.now() - t0))));  // 至少轉一下，讓人看得出有動作
  btn.classList.remove('spin');
  btn.disabled = false;
  if (!data) return;  // 換了密碼，已回到解鎖畫面
  const note = !fetchedOk ? '（沒有網路，顯示上次的資料）' : data.synced === before ? '（已是最新）' : '（已更新）';
  $('synced').append(document.createTextNode(note));
});

// 從背景回到前景時重新抓資料（電腦端可能剛同步）
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && data) start();
});

if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
start();
