"""The script that watches the page during a recording (see demonstrate.py)."""

# ruff: noqa: E501

from __future__ import annotations

import json
from collections.abc import Iterable

from web_pilot.load_proof import SECRET_FIELD
from web_pilot.shown_version import LINES_JS


def watch_js(versions: Iterable[str] = ()) -> str:
    """The script for a recording in which the page has to name one of these versions."""
    script = _WATCH_JS.replace("__VERSIONS__", json.dumps(list(versions)))
    return script.replace("__SECRET__", SECRET_FIELD).replace("__LINES__", LINES_JS)


_WATCH_JS = r"""
// Runs in every page of a recording window. Sends what the person did; never the value of a
// password box. The bar in the corner is the only thing it adds to the page.
(() => {
  if (window.__wpInstalled) return;
  window.__wpInstalled = true;
  const top_ = window === window.top;
  const VERSIONS = __VERSIONS__;
  const linesExcept = __LINES__;
  let mode = 'walk';
  let written = [], posts = [];
  let host = null;
  const sent = new WeakMap(); // field -> value already sent

  const send = async event => {
    const now = await window.__wpEvent(event);
    ({ mode, written, posts = [] } = now);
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

  const ROW = 'tr, li, [role=row]';

  function describe(el) {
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
    // Inside a list the place says nothing: other rows will be there next time. Elsewhere it may
    // be another one's by then as well, which the check of the version notices.
    if (!el.closest(ROW)) target.push({ strategy: 'css', value: path(el) });
    return { target, label: clean(label) };
  }

  // ---- what the person does ----------------------------------------------------------------

  // A secret is not always typed into a password box: the box may show its text on demand, be a
  // text field drawn as dots, or be known by its purpose or name only.
  const secretBoxes = new WeakSet(), secretPlaces = new Set();
  const SECRET = /__SECRET__/i;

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

  // A table or title without an id of its own: by its kind, while it is the only one. A notice
  // above it would change its place. Any table at all is not enough: it may be another one.
  function kind(el) {
    const tag = el.tagName.toLowerCase(), name = [...el.classList].find(stable);
    return [name && `${tag}.${CSS.escape(name)}`, /^h[1-3]$/.test(tag) && tag]
      .filter(v => v && one(v)).map(value => ({ strategy: 'css', value }));
  }

  function grid(from) {
    for (let e = from; e && e !== document.body; e = e.parentElement) {
      const headers = [...e.querySelectorAll('thead th:not(.gutter)')];
      const rows = [...e.querySelectorAll('tbody tr')];
      if (!headers.length || !rows.length) continue;
      const names = headers.map(h => h.innerText.trim());
      const cells = rows.map(r => [...r.querySelectorAll('td')].map(c => c.innerText.trim()));
      if (cells.some(c => c.length !== names.length)) return null;
      const target = [...attributes(e), ...kind(e)];
      target.push({ strategy: 'css', value: path(e) });
      return { table: e, headers: names, target, rows: cells.map(c => Object.fromEntries(names.map((n, i) => [n, c[i]]))) };
    }
    return null;
  }

  // ---- where the page names the version ----------------------------------------------------

  const holds = el => VERSIONS.some(v => el.textContent.includes(v));

  // The smallest elements that show a version.
  function places(el, skip) {
    if (skip && el.matches(skip)) return [];
    const inside = [...el.children].filter(c => !c.matches('script, style, noscript, template') && holds(c));
    if (inside.length) return inside.flatMap(c => places(c, skip));
    return shown(el) && VERSIONS.some(v => clean(el.innerText).includes(v)) ? [el] : [];
  }

  // Since when each of them has been there, to tell what the website answered from an echo of what
  // the person typed or clicked: an echo is there before any answer.
  const since = new Map(), acts = [], answers = [];
  const place = el => path(el) + '\n' + clean(el.innerText);

  function look() {
    const seen = new Set();
    if (document.body && holds(document.body))
      for (const el of places(document.body, ROW)) {
        const key = place(el);
        seen.add(key);
        if (!since.has(key)) since.set(key, performance.now());
      }
    for (const key of [...since.keys()]) if (!seen.has(key)) since.delete(key);
  }

  function echo(el) {
    look();
    const from = since.get(place(el)), act = acts.filter(t => t <= from).pop();
    return act !== undefined && !answers.some(t => t >= act && t <= from);
  }

  if (top_ && VERSIONS.length) {
    new MutationObserver(look).observe(document, { subtree: true, childList: true, characterData: true,
      attributes: true, attributeFilter: ['style', 'class', 'hidden'] });
    new PerformanceObserver(list => {
      for (const e of list.getEntries())
        if (/^(fetch|xmlhttprequest|script|iframe)$/.test(e.initiatorType)) answers.push(e.responseEnd);
    }).observe({ type: 'resource', buffered: true });
    for (const type of ['pointerdown', 'keydown'])
      window.addEventListener(type, e => { if (e.isTrusted && !ours(e)) acts.push(performance.now()); }, true);
  }

  let picked = null; // the table to read
  const again = '这里没有单独写着这张单的版本号，请点只写着版本号的地方';

  function pickVersion(el) {
    const about = linesExcept([picked, host]);
    if (picked.contains(el)) {
      const cell = el.closest('td'), row = cell && cell.closest('tr');
      if (!row) return draw('请点表格里写着版本号的那一格，不要点表头');
      const names = [...picked.querySelectorAll('thead th:not(.gutter)')].map(h => h.innerText.trim());
      return send({ kind: 'shows', column: names[[...row.querySelectorAll('td')].indexOf(cell)] || '', ...about });
    }
    let e = el;
    while (!holds(e) && getComputedStyle(e).display === 'inline' && e.parentElement) e = e.parentElement;
    const found = holds(e) ? places(e) : [];
    if (found.length !== 1 || !document.contains(found[0])) return draw(again);
    const spot = found[0];
    if (spot.matches('select, option, textarea') || spot.querySelector('select, input, textarea') || spot.isContentEditable)
      return draw('输入框和下拉选项里的不算，请点网页查出来的版本号');
    if (spot.closest(ROW)) return draw('别的列表里的不算，请点标题，或要读的表格里的版本号');
    if (echo(spot)) return draw('这一处在网站回答之前就写着版本号，只是照抄你填的内容，不能用来核对，请换一处');
    send({ kind: 'shows', at: stable(spot.id) ? path(spot) : kind(spot)[0]?.value || path(spot), text: clean(spot.innerText), ...about });
  }

  function pick(e) {
    if (ours(e) || !top_ || !['table', 'next', 'shows'].includes(mode)) return false;
    e.preventDefault();
    e.stopImmediatePropagation();
    if (e.type !== 'click') return true;
    const el = e.composedPath()[0];
    if (mode === 'table') {
      const found = grid(el);
      if (found) {
        const { table, ...what } = found;
        picked = table;
        send({ kind: 'table', ...what });
      } else draw('这里不是能读的表格（要有表头，每行列数和表头一致），请点表格里的一行');
    } else if (mode === 'shows') {
      pickVersion(el);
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

  // The dark strip of ReleasePilot (its docs/design-system.md). Everything is set on the elements:
  // the page may forbid style sheets. White is what is usually pressed;
  // when the person is to press something on the page instead, no button is white.
  const LOOK = { main: ['#fff', '#0d1b3e', '#dfe6f7'], other: ['#2f3b5b', '#fff', '#435074'], quiet: ['transparent', '#b9c6e6', '#2f3b5b'] };
  function pill(title, look, action) {
    const b = document.createElement('button'), [back, words, over] = LOOK[look];
    b.type = 'button';
    b.textContent = title;
    b.style.cssText = 'height:40px;padding:0 18px;border:0;border-radius:999px;font:inherit;font-weight:600;'
      + `white-space:nowrap;cursor:pointer;flex:none;background:${back};color:${words}`;
    b.onpointerenter = () => { b.style.background = over; };
    b.onpointerleave = () => { b.style.background = back; };
    b.onfocus = () => { if (b.matches(':focus-visible')) b.style.outline = '3px solid #9ecbff'; };
    b.onblur = () => { b.style.outline = ''; };
    b.onclick = action;
    return b;
  }

  const BAR = {
    signin: ['请在这个窗口里登录，登录好以后点右边', ['登录好了', 'done']],
    walk: ['正在录制：照平时那样走到要读的列表', ['到了，选表格', 'table']],
    table: ['请点一下表格里的任意一行', ['还没到，继续走', 'walk']],
    next: ['请点一下“下一页”按钮', ['只有一页', 'check']],
    shows: ['请点一下网页上写着这张单版本号的地方：标题，或表格里写着版本号的那一格。回放时靠它核对没有读错单', ['网页上没有写', 'missing']],
    posts: ['这个网页用下面这些 POST 请求取数据。请逐个看，只是查询、不会改动任何东西的才勾选；分不清就别勾', ['有改动操作，作废', 'changes']],
    check: ['下面这些会写进流程，别人也能看到。里面有没有密码、口令？', ['没有，保存', 'done'], ['有，作废', 'secret']],
    done: ['好了，窗口会自动关闭'],
  };

  // Every POST with all that it says. The person ticks those that only ask, and says which of the
  // values differ every time.
  function postList(list) {
    const tick = (where, text, name) => {
      const label = document.createElement('label'), box = document.createElement('input');
      const place = document.createElement('span'), mark = document.createElement('span');
      label.style.cssText = 'display:flex;gap:10px;align-items:flex-start;padding:4px 0;cursor:pointer';
      place.style.cssText = 'position:relative;flex:none;width:22px;height:22px';
      box.type = 'checkbox';
      box.setAttribute('aria-label', name);
      box.style.cssText = 'appearance:none;width:22px;height:22px;margin:0;border:0;border-radius:7px;cursor:pointer;'
        + 'box-shadow:inset 0 0 0 1.5px #b9c6e6';
      mark.style.cssText = 'position:absolute;left:8px;top:4px;width:5px;height:10px;border:solid #0d1b3e;'
        + 'border-width:0 2.5px 2.5px 0;transform:rotate(45deg);pointer-events:none;display:none';
      box.onchange = () => {
        box.style.background = box.checked ? '#fff' : 'transparent';
        mark.style.display = box.checked ? 'block' : 'none';
      };
      const words = document.createElement('span');
      words.style.minWidth = '0';
      words.append(text);
      place.append(box, mark);
      label.append(place, words);
      where.append(label);
      return box;
    };
    const boxes = posts.map(post => {
      const part = document.createElement('div');
      part.style.cssText = 'margin-top:12px;padding-top:12px;border-top:1px solid #35425f';
      list.append(part);
      if (post.reason) {
        part.append(`${post.address}\n不能放行：${post.reason}`);
        return null;
      }
      const only = tick(part, `只是查询：${post.address}`, `只是查询 ${post.no + 1}`);
      if (post.word) part.append(`\n注意：里面有“${post.word}”，请确认它不会改动`);
      const differ = [];
      for (const value of post.values) {
        const line = document.createElement('div');
        line.style.cssText = 'padding-left:32px;color:#b9c6e6;font-size:13px';
        line.append(value.text);
        if (value.may) differ.push([value.no, tick(line, '每次都不同，不核对', `每次都不同 ${value.text}`)]);
        part.append(line);
      }
      return { no: post.no, only, differ };
    });
    return pill('勾好了', 'main', () => send({
      kind: 'posts',
      picks: boxes.filter(b => b && b.only.checked)
        .map(b => ({ no: b.no, differ: b.differ.filter(([, box]) => box.checked).map(([no]) => no) })),
    }));
  }

  function draw(note) {
    if (!top_ || !document.body) return;
    if (!host || !host.isConnected) {
      host = document.createElement('div');
      host.attachShadow({ mode: 'open' });
      host.style.cssText = 'all:initial;position:fixed;left:16px;bottom:16px;z-index:2147483647';
      document.documentElement.appendChild(host);
    }
    const bar = document.createElement('div');
    // Much to read: the buttons go below it.
    const long = mode === 'posts' || written.length > 0;
    bar.style.cssText = `display:flex;flex-direction:${long ? 'column' : 'row'};gap:${long ? 16 : 14}px;align-items:${long ? 'stretch' : 'center'};`
      + `box-sizing:border-box;max-width:min(${long ? 720 : 960}px,calc(100vw - 32px));padding:${long ? '22px 24px 18px' : '12px 14px 12px 20px'};border-radius:24px;`
      + 'background:#0d1b3e;color:#fff;font:15px/1.55 "Microsoft YaHei UI","Microsoft YaHei","PingFang SC","Noto Sans SC",sans-serif;box-shadow:0 12px 32px rgba(13,27,62,.36)';
    const [text, ...buttons] = BAR[mode] || BAR.done;
    const span = document.createElement('span');
    span.style.cssText = 'flex:1 1 auto;min-width:0;white-space:pre-line;max-height:50vh;overflow:auto;overflow-wrap:anywhere';
    span.textContent = [note || text, ...written].join('\n');
    const acts = document.createElement('span');
    acts.style.cssText = 'display:flex;gap:10px;align-items:center;flex:none;justify-content:flex-end';
    const press = [];
    if (mode === 'posts') press.push(postList(span));
    for (const [title, next] of buttons)
      press.push(pill(title, ['done', 'table'].includes(next) ? 'main' : 'other',
        () => send(next === 'secret' ? { kind: 'secret' } : { kind: 'mode', mode: next })));
    const move = pill('挪开', 'quiet', () => { // it may cover what the person needs
      const low = host.style.bottom !== 'auto';
      host.style.bottom = low ? 'auto' : '16px';
      host.style.top = low ? '16px' : 'auto';
    });
    // The usual button stands at the end of the line, as in every dialog of ReleasePilot.
    acts.append(move, ...press.reverse());
    if (mode === 'walk') {
      const dot = document.createElement('span'); // recording
      dot.style.cssText = 'width:10px;height:10px;border-radius:50%;background:#ff453a;flex:none';
      if (!matchMedia('(prefers-reduced-motion: reduce)').matches)
        dot.animate([{ opacity: 1 }, { opacity: 0.35 }, { opacity: 1 }], { duration: 1600, iterations: Infinity });
      bar.append(dot);
    }
    bar.append(span, acts);
    host.shadowRoot.replaceChildren(bar);
  }

  const start = () => send({ kind: 'hello' });
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
"""
