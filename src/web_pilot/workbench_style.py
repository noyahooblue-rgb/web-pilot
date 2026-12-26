"""The look of the workbench: the same tokens and parts as VersionRelay and ReleasePilot.

A Python module and not a .css file, because only Python files get into the package. TOKENS is
VersionRelay's tokens.css without its comments; PARTS are the parts of ReleasePilot's app.css used here.
Change them there first. The rules are in ReleasePilot's docs/design-system.md.
"""

# ruff: noqa: E501

TOKENS = r"""
:root,
[data-theme="light"] {
  color-scheme: light;
  --c-primary: #1A6DF0;
  --c-sealed: #34C759;
  --c-pending: #FF9500;
  --c-progress: #32ADE6;
  --c-uploaded: #5856D6;
  --c-danger: #FF3B30;
  --c-kind-formal: #1A6DF0;
  --c-kind-feature: #00C7BE;
  --c-extra: #FFCC00;
  --c-legacy: #8E8AB8;
  --c-idle: #7F8DAE;
  --ink-primary: #0A55CC;
  --ink-sealed: #1A7535;
  --ink-pending: #9A4D00;
  --ink-progress: #006A94;
  --ink-uploaded: #4A48C4;
  --ink-danger: #B92318;
  --ink-kind-formal: #0A55CC;
  --ink-kind-feature: #00756F;
  --ink-extra: #7A5A00;
  --ink-legacy: #5B5788;
  --ink-idle: #4B597A;
  --btn-primary-bg: #0A5FE0;
  --btn-primary-bg-hover: #0952C4;
  --btn-primary-bg-active: #0747AB;
  --btn-danger-bg: #C9281D;
  --btn-danger-bg-hover: #AE2118;
  --on-accent: #FFFFFF;
  --bg-page: #FFFFFF;
  --bg-card: #F3F6FD; --bg-tint: #F3F6FD;
  --bg-card-sub: #FFFFFF;
  --bg-elevated: #FFFFFF;
  --bg-input: #FFFFFF;
  --bg-hover: rgba(10, 95, 224, .07);
  --bg-pressed: rgba(10, 95, 224, .13);
  --bg-selected: rgba(10, 95, 224, .10);
  --line: rgba(20, 45, 110, .10);
  --line-strong: rgba(20, 45, 110, .24);
  --text-1: #0D1B3E;
  --text-2: #55627F;
  --text-3: #64708C;
  --scrim: rgba(8, 18, 48, .50);
  --log-bg: rgba(16, 20, 32, .88);
  --log-text: #D7DDEC;
  --log-dim: #9AA3B8;
  --file-zip: #AF52DE;
  --file-doc: #007AFF;
  --file-xls: #1F8A3D;
  --file-pdf: #DE2E24;
  --file-other: #1278AC;
  --file-folder: #A37410;
  --shadow-float: 0 12px 32px rgba(10, 25, 70, .16), 0 0 0 1px rgba(20, 45, 110, .08);
  --shadow-dialog: 0 30px 80px rgba(8, 18, 48, .34);
  --tint-1: #E4EEFF;
  --tint-2: #E0F4F2;
  --tint-3: #EEEAFF;
  --bg-strip: #0D1B3E;
  --on-strip: #FFFFFF;
  --on-strip-2: #B9C6E6;
  --focus-ring: 0 0 0 3px rgba(0, 122, 255, .38);
  --avatar-1: #4A48C4;
  --avatar-2: #005FC7;
  --step-done-bg: #1A7535;
  --step-done-fg: #FFFFFF;
  --step-cur-bg: #0066D6;
  --step-part-bg: #9A4D00;
  --step-part-fg: #FFFFFF;
  --step-todo-ring: #4F5B70;
}
[data-theme="dark"] {
  color-scheme: dark;
  --c-primary: #4C93FF;
  --c-sealed: #30D158;
  --c-pending: #FF9F0A;
  --c-progress: #64D2FF;
  --c-uploaded: #5E5CE6;
  --c-danger: #FF453A;
  --c-kind-formal: #4C93FF;
  --c-kind-feature: #63E6E2;
  --c-extra: #FFD60A;
  --c-legacy: #A19DCC;
  --c-idle: #8C9ABD;
  --ink-primary: #7DB2FF;
  --ink-sealed: #30D158;
  --ink-pending: #FF9F0A;
  --ink-progress: #64D2FF;
  --ink-uploaded: #A09EFF;
  --ink-danger: #FF6961;
  --ink-kind-formal: #7DB2FF;
  --ink-kind-feature: #63E6E2;
  --ink-extra: #FFD60A;
  --ink-legacy: #BDB9E6;
  --ink-idle: #AEBAD6;
  --btn-primary-bg: #1F69E6;
  --btn-primary-bg-hover: #2A70E4;
  --btn-primary-bg-active: #1A5CCB;
  --btn-danger-bg: #D9352B;
  --btn-danger-bg-hover: #DA372C;
  --on-accent: #FFFFFF;
  --bg-page: #0A1022;
  --bg-card: #141C33; --bg-tint: #141C33;
  --bg-card-sub: #0E152A;
  --bg-elevated: #18213B;
  --bg-input: #0C1326;
  --bg-hover: rgba(125, 178, 255, .09);
  --bg-pressed: rgba(125, 178, 255, .16);
  --bg-selected: rgba(125, 178, 255, .15);
  --line: rgba(150, 180, 255, .13);
  --line-strong: rgba(150, 180, 255, .28);
  --text-1: #EEF3FF;
  --text-2: #A9B5D3;
  --text-3: #93A0C0;
  --scrim: rgba(2, 5, 16, .68);
  --log-bg: rgba(10, 12, 20, .78);
  --log-text: #D7DDEC;
  --log-dim: #9AA3B8;
  --file-zip: #BF5AF2;
  --file-doc: #0A84FF;
  --file-xls: #30D158;
  --file-pdf: #FF453A;
  --file-other: #64D2FF;
  --file-folder: #FFC24D;
  --shadow-float: 0 12px 32px rgba(0, 0, 0, .5), 0 0 0 1px rgba(150, 180, 255, .16);
  --shadow-dialog: 0 30px 80px rgba(0, 0, 0, .6), 0 0 0 1px rgba(150, 180, 255, .14);
  --tint-1: #152649;
  --tint-2: #11303A;
  --tint-3: #231F4A;
  --bg-strip: #1B2B57;
  --on-strip: #FFFFFF;
  --on-strip-2: #BFCBEA;
  --focus-ring: 0 0 0 3px rgba(77, 163, 255, .50);
  --avatar-1: #4A48C4;
  --avatar-2: #0060C9;
  --step-done-bg: #30D158;
  --step-done-fg: #0C2B14;
  --step-cur-bg: #0A6FE0;
  --step-part-bg: #FF9F0A;
  --step-part-fg: #3D2700;
  --step-todo-ring: #A9B3C7;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme]) {
    color-scheme: dark;
    --c-primary: #4C93FF;
    --c-sealed: #30D158;
    --c-pending: #FF9F0A;
    --c-progress: #64D2FF;
    --c-uploaded: #5E5CE6;
    --c-danger: #FF453A;
    --c-kind-formal: #4C93FF;
    --c-kind-feature: #63E6E2;
    --c-extra: #FFD60A;
    --c-legacy: #A19DCC;
    --c-idle: #8C9ABD;
    --ink-primary: #7DB2FF;
    --ink-sealed: #30D158;
    --ink-pending: #FF9F0A;
    --ink-progress: #64D2FF;
    --ink-uploaded: #A09EFF;
    --ink-danger: #FF6961;
    --ink-kind-formal: #7DB2FF;
    --ink-kind-feature: #63E6E2;
    --ink-extra: #FFD60A;
    --ink-legacy: #BDB9E6;
    --ink-idle: #AEBAD6;
    --btn-primary-bg: #1F69E6;
    --btn-primary-bg-hover: #2A70E4;
    --btn-primary-bg-active: #1A5CCB;
    --btn-danger-bg: #D9352B;
    --btn-danger-bg-hover: #DA372C;
    --on-accent: #FFFFFF;
    --bg-page: #0A1022;
    --bg-card: #141C33; --bg-tint: #141C33;
    --bg-card-sub: #0E152A;
    --bg-elevated: #18213B;
    --bg-input: #0C1326;
    --bg-hover: rgba(125, 178, 255, .09);
    --bg-pressed: rgba(125, 178, 255, .16);
    --bg-selected: rgba(125, 178, 255, .15);
    --line: rgba(150, 180, 255, .13);
    --line-strong: rgba(150, 180, 255, .28);
    --text-1: #EEF3FF;
    --text-2: #A9B5D3;
    --text-3: #93A0C0;
    --scrim: rgba(2, 5, 16, .68);
    --log-bg: rgba(10, 12, 20, .78);
    --log-text: #D7DDEC;
    --log-dim: #9AA3B8;
    --file-zip: #BF5AF2;
    --file-doc: #0A84FF;
    --file-xls: #30D158;
    --file-pdf: #FF453A;
    --file-other: #64D2FF;
    --file-folder: #FFC24D;
    --shadow-float: 0 12px 32px rgba(0, 0, 0, .5), 0 0 0 1px rgba(150, 180, 255, .16);
    --shadow-dialog: 0 30px 80px rgba(0, 0, 0, .6), 0 0 0 1px rgba(150, 180, 255, .14);
    --tint-1: #152649;
    --tint-2: #11303A;
    --tint-3: #231F4A;
    --bg-strip: #1B2B57;
    --on-strip: #FFFFFF;
    --on-strip-2: #BFCBEA;
    --focus-ring: 0 0 0 3px rgba(77, 163, 255, .50);
  --avatar-1: #4A48C4;
  --avatar-2: #0060C9;
  --step-done-bg: #30D158;
  --step-done-fg: #0C2B14;
  --step-cur-bg: #0A6FE0;
  --step-part-bg: #FF9F0A;
  --step-part-fg: #3D2700;
  --step-todo-ring: #A9B3C7;
  }
}
:root {
  --font-sans: "PingFang SC", "Microsoft YaHei UI", "Segoe UI Variable", "Segoe UI",
               "Noto Sans CJK SC", "Noto Sans SC", sans-serif;
  --font-mono: "Cascadia Mono", "Cascadia Code", Consolas, "Noto Sans Mono",
               "DejaVu Sans Mono", "Microsoft YaHei UI", monospace;
  --fs-12: 12px;
  --fs-13: 13px;
  --fs-15: 15px;
  --fs-17: 17px;
  --fs-22: 22px;
  --fs-28: 28px;
  --fs-h1: clamp(30px, 4.2vw, 44px);
  --fs-num: clamp(56px, 6vw, 72px);
  --lh-tight: 1.3;
  --lh: 1.5;
  --fw-regular: 400;
  --fw-medium: 600;
  --fw-semibold: 600;
  --r-card: 24px;
  --r-ctl: 14px;
  --r-pill: 999px;
  --r-sheet: 28px;
  --r-sm: 6px;
  --r-tile: 14px;
  --sp-1: 4px;
  --sp-2: 8px;
  --sp-3: 12px;
  --sp-4: 16px;
  --sp-5: 20px;
  --sp-6: 24px;
  --sp-8: 32px;
  --sp-10: 40px;
  --sp-12: 48px;
  --ctl-h: 40px;
  --ctl-h-sm: 34px;
  --topbar-h: 60px;
  --content-max: 1080px;
  --dur-micro: 120ms;
  --dur-micro-out: 90ms;
  --dur-s: 200ms;
  --dur-s-out: 140ms;
  --dur-m: 280ms;
  --dur-m-out: 200ms;
  --dur-l: 360ms;
  --dur-l-out: 250ms;
  --dur-progress: 250ms;
  --dur-draw: 260ms;
  --ease-enter: cubic-bezier(.2, .8, .2, 1);
  --ease-exit: cubic-bezier(.4, 0, 1, 1);
  --ease-move: cubic-bezier(.3, 0, .2, 1);
  --ease-spring: var(--ease-enter);
  --ease-linear: linear;
  --delay-tip: 350ms;
  --delay-loading: 300ms;
    --press: .98;
  --press-btn: .97;
  --enter-scale: .98;
}
@supports (transition-timing-function: linear(0, 1)) {
  :root {
    --ease-spring: linear(0, .06 2.5%, .23 6%, .5 12%, .74 19%, .9 27%, .98 35%, 1.022 44%, 1.032 52%, 1.024 62%, 1.008 76%, 1);
  }
}
@media (prefers-reduced-motion: reduce) {
  :root {
    --press: 1; --press-btn: 1; --enter-scale: 1;
    --ease-spring: var(--ease-enter);
    --dur-micro: 0ms; --dur-micro-out: 0ms;
    --dur-s: 0ms; --dur-s-out: 0ms;
    --dur-m: 0ms; --dur-m-out: 0ms;
    --dur-progress: 0ms; --dur-draw: 0ms;
  }
}
"""

PARTS = r"""
*, *::before, *::after { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; scrollbar-gutter: stable; scroll-padding-top: calc(var(--topbar-h) + 20px); }
body { margin: 0; min-height: 100vh; font-family: var(--font-sans); font-size: var(--fs-15); line-height: var(--lh); color: var(--text-1);
  background: var(--bg-page); -webkit-font-smoothing: antialiased; font-variant-numeric: tabular-nums; overflow-wrap: break-word; }
h1, h2, h3, h4, p { margin: 0; }
a { color: var(--ink-primary); text-decoration: none; }
a:hover { text-decoration: underline; }
button, input, select, textarea { font: inherit; color: inherit; }
b, strong { font-weight: var(--fw-semibold); }
svg.i { width: 20px; height: 20px; flex: none; fill: none; stroke: currentColor; stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; }
svg.i-sm { width: 16px; height: 16px; }
[hidden] { display: none !important; }
.mono, code { font-family: var(--font-mono); font-size: 13px; }
.muted { color: var(--text-2); }
.t13 { font-size: var(--fs-13); }
.grow { flex: 1 1 auto; min-width: 0; }
.fname { min-width: 0; overflow-wrap: anywhere; }
.pre { white-space: pre-line; }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
:focus { outline: none; }
:focus-visible { outline: none; box-shadow: var(--focus-ring); border-radius: var(--r-ctl); }

/* 换页：整页短淡变，顶栏不动 */
@view-transition { navigation: auto; }
::view-transition-old(root) { animation-duration: var(--dur-s-out); }
::view-transition-new(root) { animation-duration: var(--dur-s); }

/* ---------- 布局 ---------- */
.container { width: 100%; max-width: calc(var(--content-max) + 2 * var(--sp-8)); margin: 0 auto; padding: 0 var(--sp-8); }
main.container { padding-top: var(--sp-12); padding-bottom: 96px; }
.section { margin-top: var(--sp-10); }
.section-head { display: flex; align-items: center; gap: var(--sp-3); margin-bottom: var(--sp-3); flex-wrap: wrap; }
.section-head h2 { font-size: var(--fs-22); font-weight: var(--fw-semibold); line-height: var(--lh-tight); }
.section-head > .btn:last-child, .section-head > .push { margin-left: auto; }
.section > .lead { margin-bottom: var(--sp-4); color: var(--text-2); }
.count { display: inline-grid; place-items: center; min-width: 22px; height: 20px; padding: 0 7px; border-radius: var(--r-pill); font-size: var(--fs-12); font-weight: var(--fw-semibold); color: var(--ink-idle);
  background: color-mix(in srgb, var(--c-idle) 14%, transparent); }

/* ---------- 顶栏 ---------- */
.topbar { position: sticky; top: 0; z-index: 40; height: var(--topbar-h); background: var(--bg-page); box-shadow: 0 1px 0 var(--line); view-transition-name: topbar; }
.topbar .container { max-width: calc(1280px + 2 * var(--sp-8)); height: 100%; display: flex; align-items: center; gap: var(--sp-4); }
.brand { display: flex; align-items: center; gap: var(--sp-2); font-weight: var(--fw-semibold); color: var(--text-1); white-space: nowrap; }
.brand:hover { text-decoration: none; }
.brand-mark { width: 28px; height: 28px; border-radius: 8px; display: grid; place-items: center; color: var(--on-accent); background: var(--btn-primary-bg); }
.brand-mark svg.i { width: 18px; height: 18px; stroke-width: 2; }
.nav { display: flex; gap: 2px; margin-right: auto; }
.nav a { padding: 6px 12px; border-radius: var(--r-pill); font-size: var(--fs-13); color: var(--text-2); white-space: nowrap; }
.nav a:hover { background: var(--bg-hover); color: var(--text-1); text-decoration: none; }
.nav a[aria-current] { color: var(--ink-primary); font-weight: var(--fw-semibold); background: var(--bg-selected); }

/* ---------- 按钮 ---------- */
.btn { --_bg: color-mix(in srgb, var(--c-primary) 10%, transparent); --_fg: var(--ink-primary);
  position: relative; isolation: isolate; display: inline-flex; align-items: center; justify-content: center; gap: 6px; flex: none;
  height: var(--ctl-h); padding: 0 18px; border-radius: var(--r-pill); border: 0; background: var(--_bg); color: var(--_fg);
  font-size: var(--fs-15); font-weight: var(--fw-semibold); white-space: nowrap; cursor: pointer; user-select: none; transition: transform var(--dur-micro) var(--ease-enter); }
.btn::before { content: ""; position: absolute; inset: 0; border-radius: inherit; background: var(--_ov, currentColor); opacity: 0; z-index: -1; pointer-events: none; transition: opacity var(--dur-micro-out) var(--ease-exit); }
.btn:hover { text-decoration: none; }
.btn:hover::before { opacity: .07; transition: opacity var(--dur-micro) var(--ease-enter); }
.btn:active { transform: scale(var(--press-btn)); transition-duration: 60ms; }
.btn:active::before { opacity: .13; transition-duration: 0ms; }
.btn:focus-visible, .btn:focus-within { box-shadow: var(--focus-ring); border-radius: var(--r-pill); }
.btn svg.i { width: 18px; height: 18px; }
.btn-sm { height: var(--ctl-h-sm); padding: 0 14px; font-size: var(--fs-13); }
.btn-sm svg.i { width: 16px; height: 16px; }
.btn-lg { height: 46px; padding: 0 24px; }
.btn-primary { --_bg: var(--btn-primary-bg); --_fg: var(--on-accent); --_ov: #fff; }
.btn-primary:hover::before { opacity: .12; }
.btn-ghost { --_bg: transparent; }
.btn-icon { width: var(--ctl-h); padding: 0; }
.btn-sm.btn-icon { width: var(--ctl-h-sm); }
.btn-del { --_bg: transparent; --_fg: var(--text-2); --_ov: var(--c-danger); }
.btn-del:hover { color: var(--ink-danger); }
.btn-del:hover::before { opacity: .1; }
.btn[disabled] { cursor: not-allowed; transform: none; --_bg: color-mix(in srgb, var(--c-idle) 14%, transparent); --_fg: var(--text-3); }
.btn[disabled]::before { display: none; }

/* ---------- 状态 ---------- */
[data-tone="idle"], .badge { --_c: var(--c-idle); --_ink: var(--ink-idle); }
[data-tone="primary"] { --_c: var(--c-primary); --_ink: var(--ink-primary); }
[data-tone="progress"] { --_c: var(--c-progress); --_ink: var(--ink-progress); }
[data-tone="sealed"], .badge-ok { --_c: var(--c-sealed); --_ink: var(--ink-sealed); }
[data-tone="pending"], .badge-warn { --_c: var(--c-pending); --_ink: var(--ink-pending); }
[data-tone="danger"], .badge-danger { --_c: var(--c-danger); --_ink: var(--ink-danger); }
.cap { display: inline-flex; align-items: center; gap: 5px; min-height: 24px; padding: 0 10px; border-radius: var(--r-pill); font-size: var(--fs-13); font-weight: var(--fw-semibold); white-space: nowrap;
  color: var(--_ink); background: color-mix(in srgb, var(--_c) 13%, transparent); }
.cap svg.i { width: 15px; height: 15px; stroke-width: 2.1; margin-left: -3px; }

.banner { display: flex; align-items: flex-start; gap: var(--sp-3); padding: 14px 18px; border-radius: 18px; line-height: 1.55; background: color-mix(in srgb, var(--_c) 11%, var(--bg-page)); overflow-wrap: anywhere; }
.banner + .banner { margin-top: var(--sp-3); }
.form > .banner + .banner { margin-top: calc(var(--sp-3) - var(--sp-5)); }
.banner svg.i { color: var(--_ink); margin-top: 1px; }
.banner > div { flex: 1 1 auto; min-width: 0; }
.banner > .btn { margin: -4px -6px -4px 0; }
.banner b, .banner strong { color: var(--_ink); }


/* ---------- 页头 ---------- */
.page-head { display: flex; flex-direction: column; align-items: center; gap: var(--sp-5); margin-bottom: var(--sp-8); text-align: center; }
.page-head h1 { font-size: var(--fs-h1); line-height: 1.18; font-weight: var(--fw-semibold); letter-spacing: -.02em; overflow-wrap: anywhere; text-wrap: balance; }
.page-head h1.is-long { font-size: 34px; line-height: 1.53; }
.page-head .meta { display: flex; flex-wrap: wrap; justify-content: center; align-items: center; gap: 6px 18px; margin-top: 10px; color: var(--text-2); }
.page-head .meta b { color: var(--text-1); }
.page-head .actions { display: flex; gap: 10px; flex-wrap: wrap; justify-content: center; }

/* ---------- 淡彩大卡 ---------- */
.cards { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: var(--sp-5); }
.big { display: flex; flex-direction: column; gap: 4px; min-width: 0; padding: 26px; border-radius: 28px; color: var(--text-1); background: var(--tint-1); }
.big:nth-child(3n + 2) { background: var(--tint-2); }
.big:nth-child(3n) { background: var(--tint-3); }
.big > header { display: flex; align-items: center; justify-content: space-between; gap: 10px; min-height: 28px; font-size: var(--fs-17); font-weight: var(--fw-semibold); }
.big .cap { background: color-mix(in srgb, var(--_c) 12%, var(--bg-elevated)); }
.big .n { margin: 14px 0 6px; font-size: var(--fs-num); font-weight: var(--fw-semibold); line-height: 1; letter-spacing: -.03em; white-space: nowrap; }
.big .n small { font-size: 28px; color: var(--text-2); letter-spacing: 0; margin-right: 3px; }
.big .n small.unit { margin: 0 0 0 6px; font-size: var(--fs-17); font-weight: var(--fw-regular); }
.big .n.is-text { font-size: var(--fs-28); line-height: 1.25; white-space: normal; overflow-wrap: anywhere; letter-spacing: -.01em; }
.big .full { font-size: var(--fs-13); overflow-wrap: anywhere; }
.big .sub { font-size: var(--fs-13); color: var(--text-2); overflow-wrap: anywhere; }
.big .why { margin-top: 10px; font-size: var(--fs-13); display: -webkit-box; -webkit-line-clamp: 3; -webkit-box-orient: vertical; overflow: hidden; overflow-wrap: anywhere; }
.big .foot { margin-top: auto; padding-top: 18px; display: flex; flex-wrap: wrap; gap: 8px; }
.big .foot .btn-lg { flex: 1 1 auto; }
.big dl { margin: 10px 0 0; display: grid; gap: 8px; }

/* ---------- 列表行 ---------- */
.rows { border-top: 1px solid var(--line); }
.lrow { position: relative; isolation: isolate; display: grid; grid-template-columns: 112px minmax(0, 1fr) auto auto; align-items: center; gap: var(--sp-5); min-height: 66px; padding: 10px 0; border-bottom: 1px solid var(--line); color: inherit; }
.lrow::before, .set::before { content: ""; position: absolute; inset: 0 -12px; border-radius: 12px; background: var(--c-primary); opacity: 0; z-index: -1; pointer-events: none; transition: opacity var(--dur-micro-out) var(--ease-exit); }
.lrow:hover::before { opacity: .05; transition: opacity var(--dur-micro) var(--ease-enter); }
.lrow:hover { text-decoration: none; }
.lrow .no { font-size: var(--fs-22); font-weight: var(--fw-semibold); white-space: nowrap; }
.lrow a.fname { color: var(--text-1); }
.lrow .sub { font-size: var(--fs-13); color: var(--text-2); overflow-wrap: anywhere; }

/* ---------- 深色操作条：这张单现在该做什么 ---------- */
.pub-strip { --text-1: var(--on-strip); --text-2: var(--on-strip-2); --text-3: var(--on-strip-2); --ink-primary: var(--on-strip); --ink-danger: var(--on-strip); --ink-sealed: var(--on-strip);
  --line: color-mix(in srgb, var(--on-strip) 16%, transparent); --line-strong: color-mix(in srgb, var(--on-strip) 45%, transparent); --bg-input: transparent;
  padding: 26px 30px; border-radius: var(--r-card); color: var(--on-strip); background: var(--bg-strip); display: flex; flex-direction: column; gap: 22px; }
.strip-main { display: flex; align-items: center; gap: 20px; }
.strip-main h2 { font-size: var(--fs-22); font-weight: var(--fw-semibold); line-height: 1.3; }
.strip-main p { margin-top: 4px; color: var(--text-2); overflow-wrap: anywhere; }
.strip-acts { display: flex; align-items: center; gap: 12px; flex: none; }
.strip-mark { display: grid; place-items: center; width: 48px; height: 48px; flex: none; border-radius: 50%; background: color-mix(in srgb, var(--on-strip) 14%, transparent); }
.strip-mark svg.i, .strip-mark .busy-ring { width: 24px; height: 24px; }
.pub-strip[data-phase="done"] .strip-mark { color: var(--bg-strip); background: var(--c-sealed); }
.pub-strip[data-phase="fault"] .strip-mark { color: var(--bg-strip); background: var(--c-pending); }
.pub-strip:is([data-phase="done"], [data-phase="fault"]) .strip-mark svg.i { width: 28px; height: 28px; stroke-width: 2.6; }
.pub-strip .btn { --_bg: color-mix(in srgb, var(--on-strip) 14%, transparent); --_fg: var(--on-strip); --_ov: var(--on-strip); }
.pub-strip .btn-primary { --_bg: var(--on-strip); --_fg: var(--bg-strip); --_ov: var(--bg-strip); }
.pub-strip .btn[disabled] { --_bg: color-mix(in srgb, var(--on-strip) 10%, transparent); --_fg: var(--on-strip-2); }
.pub-strip .btn-quiet { --_bg: transparent; --_fg: var(--on-strip-2); }
.pub-strip .msg.err { padding: 10px 14px; border-radius: 14px; background: color-mix(in srgb, var(--c-danger) 38%, var(--bg-strip)); }


/* ---------- 可展开 ---------- */
details > summary { cursor: pointer; list-style: none; }
details > summary::-webkit-details-marker { display: none; }
summary .chev { transition: transform var(--dur-s) var(--ease-move); color: var(--text-3); }
details[open] > summary .chev { transform: rotate(90deg); }
.more > summary { display: inline-flex; align-items: center; gap: 4px; min-height: 24px; font-size: var(--fs-12); color: var(--ink-primary); }
.more > summary .chev { color: inherit; width: 12px; height: 12px; }
.fold { border-radius: var(--r-card); background: var(--bg-tint); --bg-input: var(--bg-elevated); }
.fold > summary { display: flex; align-items: center; gap: 10px; min-height: 60px; padding: 0 22px; border-radius: inherit; font-size: var(--fs-17); font-weight: var(--fw-semibold); }
.fold > summary .chev { margin-left: auto; }
.fold > summary .muted { font-size: var(--fs-13); font-weight: var(--fw-regular); }
.fold > .in { padding: 2px 22px 22px; }
.fold + .fold { margin-top: var(--sp-3); }
/* 展开时从 0 高度长出来（Chrome 131 起；更早的浏览器直接展开） */
@supports selector(::details-content) {
  :root { interpolate-size: allow-keywords; }
  details::details-content { height: 0; opacity: 0; overflow: clip; transition: height var(--dur-m-out) var(--ease-move), opacity var(--dur-s-out) var(--ease-exit), content-visibility var(--dur-m-out) allow-discrete; }
  details[open]::details-content { height: auto; opacity: 1; transition: height var(--dur-m) var(--ease-move), opacity var(--dur-m) var(--ease-enter), content-visibility var(--dur-m) allow-discrete; }
  details[open]:has(:focus-visible)::details-content { overflow: visible; }
}

/* ---------- 表格 ---------- */
.table-wrap { overflow-x: auto; }
p + .table-wrap { margin-top: var(--sp-3); }
table.data-table { width: 100%; border-collapse: collapse; font-size: var(--fs-13); }
.data-table :is(th, td) { padding: 11px 16px 11px 0; text-align: left; vertical-align: top; border-bottom: 1px solid var(--line); overflow-wrap: anywhere; }
.data-table :is(th, td):last-child { padding-right: 0; }
.data-table th { padding-top: 6px; font-size: var(--fs-12); font-weight: var(--fw-regular); color: var(--text-2); white-space: nowrap; }
.data-table .nowrap { white-space: nowrap; }
.data-table tr:last-child td { border-bottom: 0; }
pre { margin: 0; padding: 14px 16px; border-radius: var(--r-ctl); background: var(--bg-tint); font-family: var(--font-mono); font-size: 13px; line-height: 1.6; white-space: pre-wrap; overflow-wrap: anywhere; }

/* 每个任务谁核对的 */

/* ---------- 空状态、登录、错误页 ---------- */
.empty { padding: var(--sp-10) var(--sp-6); text-align: center; display: flex; flex-direction: column; align-items: center; gap: var(--sp-3); color: var(--text-2); }
.empty .art { width: 72px; height: 72px; border-radius: 22px; display: grid; place-items: center; color: var(--ink-primary); background: color-mix(in srgb, var(--c-primary) 14%, transparent); }
.empty .art svg.i { width: 36px; height: 36px; stroke-width: 1.6; }
.empty h3 { font-size: var(--fs-17); font-weight: var(--fw-semibold); color: var(--text-1); }

/* ---------- 运行记录和提案 ---------- */
.stack { display: grid; gap: var(--sp-6); }
.step-item { padding-top: var(--sp-5); border-top: 1px solid var(--line); display: grid; gap: var(--sp-3); }
.step-item > header { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.step-item h3 { font-size: var(--fs-17); font-weight: var(--fw-semibold); overflow-wrap: anywhere; }
.err { color: var(--ink-danger); overflow-wrap: anywhere; }
.shots { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--sp-5); }
.shots figure { margin: 0; }
.shots figcaption { margin-bottom: 8px; font-size: var(--fs-13); color: var(--text-2); }
.shots img { display: block; width: 100%; height: auto; border-radius: var(--r-ctl); box-shadow: 0 0 0 1px var(--line); }
.facts { display: grid; grid-template-columns: 112px minmax(0, 1fr); gap: 10px 20px; margin: 0; }
.facts dt { color: var(--text-2); }
.facts dd { margin: 0; overflow-wrap: anywhere; }
.back { display: inline-flex; align-items: center; min-height: 32px; font-size: var(--fs-13); }
.pub-strip form { display: contents; }
.problem { padding-top: 96px; }
.problem h1 { font-size: var(--fs-28); color: var(--text-1); }
.problem .btn { margin-top: 12px; }
"""

#: Icons by name: what is drawn inside a 24 x 24 square.
ICONS = {
    "sun": '<circle cx="12" cy="12" r="4"/><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4"/>',
    "moon": '<path d="M19.5 14.5A7.5 7.5 0 0 1 9.5 4.5a7.5 7.5 0 1 0 10 10z"/>',
    "ship": '<path d="M12 3v12m0-12l-4.5 4.5M12 3l4.5 4.5M4.5 20.5h15"/>',
    "check": '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
    "alert-triangle": '<path d="M12 4L2.8 20h18.4zM12 10v4.5m0 3v.01"/>',
    "alert-circle": '<circle cx="12" cy="12" r="9"/><path d="M12 8v5m0 3.5v.01"/>',
    "monitor": '<rect x="3.5" y="4.5" width="17" height="11.5" rx="2.5"/><path d="M9 20h6M12 16v4"/>',
    "pen": '<path d="M5 19l1-4L16.5 4.5a1.8 1.8 0 0 1 2.5 0l.5.5a1.8 1.8 0 0 1 0 2.5L9 18z"/><path d="M14.5 6.5l3 3"/>',
    "ban": '<circle cx="12" cy="12" r="9"/><path d="M8.5 8.5l7 7"/>',
    "file": '<path d="M6 3.5h8L19 8.5V20a1.5 1.5 0 0 1-1.5 1.5h-11A1.5 1.5 0 0 1 5 20V5A1.5 1.5 0 0 1 6 3.5zM13.5 3.5v5.5H19"/>',
}
