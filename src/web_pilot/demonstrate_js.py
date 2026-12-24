"""The script that watches the page during a recording (see demonstrate.py)."""

# ruff: noqa: E501

WATCH_JS = r"""
// Runs in every page of a recording window. Sends what the person did; never the value of a
// password box. The bar in the corner is the only thing it adds to the page.
(() => {
  if (window.__wpInstalled) return;
  window.__wpInstalled = true;
  const top_ = window === window.top;
  let mode = 'walk';
  let written = [];
  let host = null;
  const sent = new WeakMap(); // field -> value already sent

  const send = async event => {
    const now = await window.__wpEvent(event);
    ({ mode, written } = now);
    draw(now.note);
  };
  const clean = s => (s || '').replace(/\s+/g, ' ').trim();
  const shown = el => {
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && getComputedStyle(el).visibility !== 'hidden';
  };
  const one = sel => { try { return document.querySelectorAll(sel).length === 1; } catch { return false; } };
  const quote = v => '"' + CSS.escape(v) + '"';

  // ---- how to find an element again --------------------------------------------------------

  const stable = v => v && !/\d{2,}/.test(v); // numbered ids are made up anew on every load

  function path(el) {
    const parts = [];
    for (let e = el; e && e !== document.body && e.parentElement; e = e.parentElement) {
      if (stable(e.id) && one('#' + CSS.escape(e.id))) { parts.unshift('#' + CSS.escape(e.id)); return parts.join(' > '); }
      parts.unshift(`${e.tagName.toLowerCase()}:nth-child(${[...e.parentElement.children].indexOf(e) + 1})`);
    }
    return 'body > ' + parts.join(' > ');
  }

  function attributes(el) {
    const tag = el.tagName.toLowerCase(), out = [];
    if (stable(el.id)) out.push('#' + CSS.escape(el.id));
    for (const a of ['name', 'placeholder', 'aria-label', 'title'])
      if (el.getAttribute(a)) out.push(`${tag}[${a}=${quote(el.getAttribute(a))}]`);
    return out.filter(one).map(value => ({ strategy: 'css', value }));
  }

  function roleOf(el) {
    const tag = el.tagName.toLowerCase(), given = el.getAttribute('role');
    if (given) return given;
    if (tag === 'button' || (tag === 'input' && /^(submit|button|reset)$/.test(el.type))) return 'button';
    if (tag === 'a' && el.hasAttribute('href')) return 'link';
    if (tag === 'input' && /^(checkbox|radio)$/.test(el.type)) return el.type;
    return '';
  }

  function fieldLabel(el) {
    const label = el.labels && el.labels[0];
    if (!label) return '';
    const copy = label.cloneNode(true); // without the options and values of the field inside it
    copy.querySelectorAll('select, input, textarea').forEach(e => e.remove());
    return clean(copy.textContent);
  }

  // Elements that are called the same, as a person sees them.
  const named = (within, label) => [...within.querySelectorAll(ACTS)].filter(e =>
    clean(e.getAttribute('aria-label') || (e.tagName === 'INPUT' ? e.value : e.innerText)) === label);

  // One of several cards with the same button: the place of the card says nothing.
  function inCard(el, label) {
    for (let e = el.parentElement; e && e !== document.body; e = e.parentElement)
      for (const other of e.parentElement?.children || [])
        if (other !== e && other.tagName === e.tagName && other.className === e.className
          && named(other, label).length) return true;
    return false;
  }

  function describe(el) {
    const row = el.closest('tr, li, [role=row]');
    const target = [], tag = el.tagName.toLowerCase();
    const testId = el.getAttribute('data-testid');
    if (testId) target.push({ strategy: 'test_id', value: testId });
    let label;
    if (/^(input|select|textarea)$/.test(tag) && !/^(submit|button|reset)$/.test(el.type)) {
      label = fieldLabel(el) || el.getAttribute('aria-label') || el.getAttribute('placeholder') || el.name;
      if (fieldLabel(el) && tag !== 'select') target.push({ strategy: 'label', value: fieldLabel(el), exact: true });
    } else {
      label = clean(el.getAttribute('aria-label') || (tag === 'input' ? el.value : el.innerText));
      const role = roleOf(el);
      if (label && label.length <= 80) {
        if (role) target.push({ strategy: 'role', role, name: label, exact: true });
        if (tag !== 'input' && !el.getAttribute('aria-label')) target.push({ strategy: 'text', value: label, exact: true });
      }
    }
    target.push(...attributes(el));
    // Inside a list the place says nothing: other rows will be there next time. And what has a
    // name of its own is found by it, or not at all: its place may be another one's by then.
    const name = clean(label), byName = target.some(t => t.strategy === 'role' || t.strategy === 'text');
    if (!row && !(byName && (named(document, name).length <= 1 || inCard(el, name))))
      target.push({ strategy: 'css', value: path(el) });
    return { target, label: name, row: row ? clean(row.innerText).slice(0, 2000) : '' };
  }

  // ---- what the person does ----------------------------------------------------------------

  // A secret is not always typed into a password box: the box may show its text on demand, be a
  // text field drawn as dots, or be known by its purpose or name only.
  const secretBoxes = new WeakSet(), secretPlaces = new Set();
  const SECRET = /密码|口令|验证码|校验码|动态码|passw|passcode|pwd|captcha|token|secret|\b(pin|otp)\b/i;

  function lookForSecrets(e) { // before the page reacts to the event, e.g. to "show password"
    const root = e.composedPath()[0].getRootNode?.() || document;
    for (const el of root.querySelectorAll('input[type=password]')) { secretBoxes.add(el); secretPlaces.add(path(el)); }
  }

  function secret(el) {
    if (!el.matches('input, textarea') || /^(checkbox|radio|submit|button|reset|image|file)$/.test(el.type)) return false;
    return el.type === 'password' || secretBoxes.has(el) || secretPlaces.has(path(el))
      || /password|one-time-code|cc-/.test(el.autocomplete)
      || (getComputedStyle(el).webkitTextSecurity || 'none') !== 'none'
      || /security|disc|dots|password/i.test(getComputedStyle(el).fontFamily)
      || [el.name, el.id, el.placeholder, el.title, el.getAttribute('aria-label'), fieldLabel(el)].some(t => SECRET.test(t || ''));
  }

  const ACTS = 'button, a, input, select, textarea, summary, li, [role], [onclick]';

  function flush(el) {
    if (!el || !el.matches || !el.matches('input, textarea') || sent.get(el) === el.value) return;
    if (/^(checkbox|radio|submit|button|reset|image|file|hidden|password)$/.test(el.type) || el.readOnly) return;
    if (!sent.has(el) && el.value === el.defaultValue) return;
    if (secret(el)) return send({ kind: 'password' });
    sent.set(el, el.value);
    send({ kind: 'fill', value: el.value, ...describe(el) });
  }

  const ours = e => host && e.composedPath().includes(host);

  function guard(e) { // a page that cannot be recorded
    const el = e.composedPath()[0];
    if (!(el instanceof Element)) return true;
    if (secret(el)) { send({ kind: 'password' }); return true; }
    if (!top_) { send({ kind: 'iframe' }); return true; }
    if (el.matches('input[type=file]')) { send({ kind: 'file' }); return true; }
    if (el.isContentEditable) { send({ kind: 'editor' }); return true; }
    return false;
  }

  function grid(from) {
    for (let e = from; e && e !== document.body; e = e.parentElement) {
      const headers = [...e.querySelectorAll('thead th:not(.gutter)')];
      const rows = [...e.querySelectorAll('tbody tr')];
      if (!headers.length || !rows.length) continue;
      const names = headers.map(h => h.innerText.trim());
      const cells = rows.map(r => [...r.querySelectorAll('td')].map(c => c.innerText.trim()));
      if (cells.some(c => c.length !== names.length)) return null;
      const target = attributes(e);
      target.push({ strategy: 'css', value: path(e) });
      return { headers: names, target, rows: cells.map(c => Object.fromEntries(names.map((n, i) => [n, c[i]]))) };
    }
    return null;
  }

  function pick(e) {
    if (ours(e) || !top_ || (mode !== 'table' && mode !== 'next')) return false;
    e.preventDefault();
    e.stopImmediatePropagation();
    if (e.type !== 'click') return true;
    const el = e.composedPath()[0];
    if (mode === 'table') {
      const found = grid(el);
      if (found) send({ kind: 'table', ...found });
      else draw('这里不是能读的表格（要有表头，每行列数和表头一致），请点表格里的一行');
    } else {
      const button = el.closest('button, a, [role=button], li') || el;
      send({ kind: 'next', target: describe(button).target });
    }
    return true;
  }

  for (const type of ['pointerdown', 'keydown', 'focusin', 'input'])
    window.addEventListener(type, lookForSecrets, true);

  for (const type of ['pointerdown', 'mousedown', 'pointerup', 'mouseup'])
    window.addEventListener(type, pick, true);

  window.addEventListener('click', e => {
    if (!e.isTrusted || ours(e) || pick(e) || mode !== 'walk' || guard(e)) return;
    const from = e.composedPath()[0];
    let el = from.closest(ACTS) || from;
    const label = from.closest('label');
    if (label && label.control && label.control !== from) {
      if (shown(label.control)) return; // the browser clicks the field itself right after this
      el = label;
    }
    if (from.matches('input') && !shown(from)) return; // that click, for a field drawn by its label
    if (el.matches('select')) return;
    if (el.matches('input, textarea') && !el.readOnly && !/^(checkbox|radio|submit|button|reset|image)$/.test(el.type)) return;
    flush(document.activeElement);
    send({ kind: 'click', ...describe(el) });
  }, true);

  window.addEventListener('input', e => { if (e.isTrusted && !ours(e) && mode === 'walk') guard(e); }, true);

  window.addEventListener('change', e => {
    if (ours(e) || mode !== 'walk' || !e.isTrusted || guard(e)) return;
    const el = e.composedPath()[0];
    if (el.matches('select')) {
      if (el.multiple) return send({ kind: 'editor' });
      send({ kind: 'select', value: el.value, choice: clean(el.selectedOptions[0]?.text), ...describe(el) });
    } else flush(el);
  }, true);

  window.addEventListener('keydown', e => {
    if (!e.isTrusted || e.key !== 'Enter' || ours(e) || mode !== 'walk' || guard(e)) return;
    const el = e.composedPath()[0];
    if (!el.matches('input') || e.isComposing) return; // Enter on a button arrives as a click
    flush(el);
    send({ kind: 'press', value: 'Enter', ...describe(el) });
  }, true);

  // ---- the bar -----------------------------------------------------------------------------

  const BAR = {
    signin: ['请在这个窗口里登录，登录好以后点右边', ['登录好了', 'done']],
    walk: ['正在录制：照平时那样走到要读的列表', ['到了，选表格', 'table']],
    table: ['请点一下表格里的任意一行', ['还没到，继续走', 'walk']],
    next: ['请点一下“下一页”按钮', ['只有一页', 'check']],
    check: ['下面这些会写进流程，别人也能看到。里面有没有密码、口令？', ['没有，保存', 'done'], ['有，作废', 'secret']],
    done: ['好了，窗口会自动关闭'],
  };

  function draw(note) {
    if (!top_ || !document.body) return;
    if (!host || !host.isConnected) {
      host = document.createElement('div');
      host.attachShadow({ mode: 'open' });
      host.style.cssText = 'all:initial;position:fixed;left:12px;bottom:12px;z-index:2147483647';
      document.documentElement.appendChild(host);
    }
    const bar = document.createElement('div');
    bar.style.cssText = 'display:flex;gap:12px;align-items:center;padding:10px 16px;border-radius:10px;'
      + 'background:#12325b;color:#fff;font:15px/1.4 "Microsoft YaHei",sans-serif;box-shadow:0 2px 12px #0006';
    const [text, ...buttons] = BAR[mode] || BAR.done;
    const span = document.createElement('span');
    span.style.cssText = 'white-space:pre-line;max-width:60vw;max-height:50vh;overflow:auto;overflow-wrap:anywhere';
    span.textContent = [note || text, ...written].join('\n');
    bar.append(span);
    for (const [title, next] of buttons) {
      const b = document.createElement('button');
      b.textContent = title;
      b.style.cssText = 'padding:6px 14px;border:0;border-radius:6px;background:#ffd166;color:#12325b;font:inherit;cursor:pointer';
      b.onclick = () => send(next === 'secret' ? { kind: 'secret' } : { kind: 'mode', mode: next });
      bar.append(b);
    }
    const move = document.createElement('button'); // it may cover what the person needs
    move.textContent = '挪开';
    move.style.cssText = 'border:0;background:none;color:#c9d8ec;font:inherit;cursor:pointer';
    move.onclick = () => {
      const low = host.style.bottom !== 'auto';
      host.style.bottom = low ? 'auto' : '12px';
      host.style.top = low ? '12px' : 'auto';
    };
    bar.append(move);
    host.shadowRoot.replaceChildren(bar);
  }

  const start = () => send({ kind: 'hello' });
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
"""
