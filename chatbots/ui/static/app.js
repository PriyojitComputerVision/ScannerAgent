// ScopeGuard MCP chatbot UI. No inline code, no HTML sinks: every node is built with
// createElement/textContent, because answers quote text from scanned sites.
'use strict';

const log = document.getElementById('log');
const input = document.getElementById('input');
const sendBtn = document.getElementById('send');
const conn = document.getElementById('conn');

let threadId = crypto.randomUUID();
let cursor = 0;        // next event index for this thread
let polling = false;
let streamBubble = null;

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined) node.textContent = text;
  return node;
}

// ---------------------------------------------------------------- auto scroll
// <main> is the only scrolling area. New content keeps it at the bottom while you are
// there; if you scroll up to read, it stays put and offers "Jump to latest".
const scroller = document.querySelector('main');
const jump = document.getElementById('jump-latest');
let stickToBottom = true;

function nearBottom() {
  return scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight < 80;
}

function follow(force) {
  if (force) stickToBottom = true;
  if (!stickToBottom) {
    jump.hidden = false;
    return;
  }
  // Reading scrollHeight forces layout, so this is exact without waiting for a frame
  // (frame callbacks pause in background tabs).
  scroller.scrollTop = scroller.scrollHeight;
  jump.hidden = true;
}

scroller.addEventListener('scroll', () => {
  stickToBottom = nearBottom();
  if (stickToBottom) jump.hidden = true;
});
jump.addEventListener('click', () => follow(true));
// Anything that grows the chat (new cards, streamed tokens, cards filling in) is followed.
new MutationObserver(() => follow()).observe(log, { childList: true, subtree: true, characterData: true });

function add(node) {
  log.appendChild(node);
  follow();
  return node;
}

async function api(method, name, body, query) {
  const url = '/api/' + name + (query ? '?' + new URLSearchParams(query) : '');
  const opts = { method, headers: {}, credentials: 'same-origin' };
  if (body) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(url, opts);
  let data = {};
  try { data = await res.json(); } catch (e) { data = {}; }
  // an account session that ended (signed out, disabled, deleted): back to the sign-in form
  if (res.status === 401 && data.signed_out && name !== 'me') { setTimeout(() => location.reload(), 1500); }
  return { ok: res.ok, status: res.status, data };
}

// ---------------------------------------------------------------- tiny safe Markdown
// Only scan report files are links: /reports/<session id>/report.<ext>, opened through this
// page's own origin (serve_ui.py fetches them with the chatbot's token). Any other URL stays text.
const REPORT_PATH = /^\/reports\/([A-Za-z0-9][A-Za-z0-9._-]{0,127})\/(report\.(?:html|md|json|docx|pdf|xlsx|csv))$/;

function reportHref(url) {
  let path;
  try { path = new URL(url, window.location.origin).pathname; } catch (e) { return null; }
  const m = REPORT_PATH.exec(path);
  if (!m || m[1].includes('..')) return null;
  return '/reports/' + encodeURIComponent(m[1]) + '/' + m[2];
}

function reportLink(label, href) {
  const a = el('a', 'report-link', label);
  a.href = href;
  a.rel = 'noopener noreferrer';
  if (href.endsWith('.html')) {
    a.target = '_blank';
  } else {
    a.setAttribute('download', '');
  }
  return a;
}

function inline(parent, text) {
  // **bold**, `code` and [label](report link); everything else is plain text
  const re = /(\*\*[^*]+\*\*|`[^`]+`|\[[^\]\n]{1,120}\]\([^)\s]{1,600}\))/g;
  let last = 0;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) parent.appendChild(document.createTextNode(text.slice(last, m.index)));
    const tok = m[0];
    if (tok.startsWith('**')) {
      parent.appendChild(el('strong', null, tok.slice(2, -2)));
    } else if (tok.startsWith('`')) {
      parent.appendChild(el('code', null, tok.slice(1, -1)));
    } else {
      const split = tok.indexOf('](');
      const label = tok.slice(1, split);
      const href = reportHref(tok.slice(split + 2, -1));
      parent.appendChild(href ? reportLink(label, href) : document.createTextNode(tok));
    }
    last = m.index + tok.length;
  }
  if (last < text.length) parent.appendChild(document.createTextNode(text.slice(last)));
}

function cells(row) {
  return row.trim().replace(/^\||\|$/g, '').split('|').map((c) => c.trim());
}

function renderMarkdown(text) {
  const root = el('div');
  const lines = text.replace(/\r/g, '').split('\n');
  let list = null;
  let para = null;
  const flush = () => { list = null; para = null; };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim()) { flush(); continue; }
    const h = /^(#{1,6})\s+(.*)$/.exec(line);
    if (h) {
      flush();
      const node = el(h[1].length <= 2 ? 'h3' : 'h4');
      inline(node, h[2]);
      root.appendChild(node);
      continue;
    }
    if (/^\s*\|.*\|\s*$/.test(line) && i + 1 < lines.length && /^\s*\|?\s*:?-{3,}/.test(lines[i + 1])) {
      flush();
      const table = el('table');
      const head = el('tr');
      cells(line).forEach((c) => { const th = el('th'); inline(th, c); head.appendChild(th); });
      table.appendChild(head);
      i += 1;
      while (i + 1 < lines.length && /^\s*\|.*\|\s*$/.test(lines[i + 1])) {
        i += 1;
        const tr = el('tr');
        cells(lines[i]).forEach((c) => { const td = el('td'); inline(td, c); tr.appendChild(td); });
        table.appendChild(tr);
      }
      root.appendChild(table);
      continue;
    }
    const li = /^\s*(?:[-*]|\d+\.)\s+(.*)$/.exec(line);
    if (li) {
      para = null;
      const ordered = /^\s*\d+\./.test(line);
      if (!list || list.tagName !== (ordered ? 'OL' : 'UL')) {
        list = el(ordered ? 'ol' : 'ul');
        root.appendChild(list);
      }
      const item = el('li');
      inline(item, li[1]);
      list.appendChild(item);
      continue;
    }
    list = null;
    if (!para) { para = el('p'); root.appendChild(para); } else { para.appendChild(document.createTextNode(' ')); }
    inline(para, line.trim());
  }
  return root;
}

// ---------------------------------------------------------------- events
function short(obj) {
  const s = JSON.stringify(obj);
  return s.length > 300 ? s.slice(0, 300) + '…' : s;
}

// ---------------------------------------------------------------- approval cards (option based)
// Only the pentest-agent's four scan profiles (the console offers the same). Whether each
// is allowed for this chatbot's role, and its description, come from the scanner's
// scan_policy; anything else a server might list is ignored.
const PROFILE_NAMES = { quick: 'Quick', standard: 'Standard', aggressive: 'Aggressive', auth_deep: 'Auth deep' };
let scannerProfiles = Object.keys(PROFILE_NAMES).map((p) => ({ profile: p, allowed: true, description: '' }));
let allowedHosts = []; // filled by the Allowed targets bar
let chatRoles = [];    // the chatbot's token roles (from /api/info): admin unlocks sign-in and code uploads
// Admin features need the chatbot's token to be admin AND the signed-in page user to be an admin
// (the operator link or an admin account); an mcp_user account chats and approves its own scans.
let pageUser = null; // {kind, user, roles, admin} from /api/me
const isAdmin = () => chatRoles.includes('admin') && !!(pageUser && pageUser.admin);
const ADMIN_HINT = 'needs the chatbot to run as admin: set CHATBOT_ROLES=admin in chatbots/mcp_chatbot/.env and restart';

async function loadProfiles() {
  for (let i = 0; i < 60; i++) {
    const r = await api('GET', 'policy');
    if (r.ok && Array.isArray(r.data.profiles)) {
      const known = r.data.profiles.filter((p) => Object.prototype.hasOwnProperty.call(PROFILE_NAMES, p.profile));
      if (known.length) scannerProfiles = known;
      return;
    }
    await new Promise((res) => setTimeout(res, 2000));
  }
}
let formSeq = 0;

function button(label, cls) {
  const b = el('button', cls || null, label);
  b.type = 'button';
  return b;
}

function field(labelText, control) {
  const wrap = el('label', 'field');
  wrap.appendChild(el('span', 'field-label', labelText));
  wrap.appendChild(control);
  return wrap;
}

function profileSelect(current) {
  const sel = el('select');
  const wanted = current || 'standard';
  scannerProfiles.forEach((p) => {
    // Short labels keep the dropdown inside the card; the description shows below it.
    const opt = el('option', null, PROFILE_NAMES[p.profile] + (p.allowed ? '' : ' (needs admin)'));
    opt.value = p.profile;
    opt.disabled = !p.allowed;
    sel.appendChild(opt);
  });
  const usable = scannerProfiles.filter((p) => p.allowed).map((p) => p.profile);
  sel.value = usable.indexOf(wanted) >= 0 ? wanted : (usable.indexOf('standard') >= 0 ? 'standard' : usable[0] || '');
  return sel;
}

// Profile dropdown plus a one-line description of the selected profile under it.
function profileField(sel) {
  const wrap = field('Profile', sel);
  const desc = el('div', 'desc');
  const show = () => {
    const p = scannerProfiles.find((x) => x.profile === sel.value);
    desc.textContent = p && p.description ? p.description : '';
  };
  sel.addEventListener('change', show);
  show();
  wrap.appendChild(desc);
  return wrap;
}

// What the scan tests (human in the loop: you decide in the approval card). Code scopes need
// source code in the request (an attached .zip or a git link) and the admin role.
const SCOPES = [
  { value: 'website_and_code', label: 'Website + source code', desc: 'The site, then your code (sandbox). One report.' },
  { value: 'website', label: 'Website only', desc: 'The site only; any attached code is left out.' },
  { value: 'code', label: 'Source code only', desc: 'Only your code (sandbox). No request is sent to the site; its URL only labels the report.' },
];

// The request's own scope is kept: code named in it (a git link or an upload) means a code scope,
// never a silent fall back to "Website only", which would drop the code. Whether the chatbot may use
// code scopes (admin) is checked when you press Run, not when the card is drawn (the role may still
// be loading then).
function scopeSelect(args) {
  const sel = el('select');
  const hasCode = !!(args.upload_id || args.git_url);
  SCOPES.forEach((s) => {
    const codeScope = s.value !== 'website';
    const opt = el('option', null, s.label + (codeScope && !hasCode ? ' (attach code first)' : ''));
    opt.value = s.value;
    opt.disabled = codeScope && !hasCode;
    sel.appendChild(opt);
  });
  const wanted = SCOPES.some((s) => s.value === args.scan_scope) ? args.scan_scope : (hasCode ? 'website_and_code' : 'website');
  sel.value = hasCode || wanted === 'website' ? wanted : 'website';
  return sel;
}

// The code a request names, shown in the card so the reviewer sees what will be analysed.
function codeSourceText(args) {
  if (args.git_url) return args.git_url + (args.git_ref ? '  ·  branch/tag ' + args.git_ref : '  ·  default branch');
  if (args.upload_id) return 'attached .zip (upload ' + args.upload_id + ')';
  return '';
}

function scopeField(sel, args) {
  const wrap = field('What to test', sel);
  const desc = el('div', 'desc');
  const show = () => {
    const s = SCOPES.find((x) => x.value === sel.value);
    desc.textContent = s ? s.desc : '';
    if (!(args.upload_id || args.git_url)) desc.textContent += ' To include code: attach a .zip (+ Code) or give a public .git link.';
    else if (!isAdmin()) desc.textContent += ' Code scopes ' + ADMIN_HINT + '.';
  };
  sel.addEventListener('change', show);
  show();
  wrap.appendChild(desc);
  return wrap;
}

function profileOk(sel) {
  return scannerProfiles.some((p) => p.profile === sel.value && p.allowed);
}

function checkbox(text, checked) {
  const wrap = el('label', 'check');
  const box = el('input');
  box.type = 'checkbox';
  box.checked = !!checked;
  wrap.appendChild(box);
  wrap.appendChild(el('span', null, text));
  return { wrap, box };
}

function hostOf(url) {
  try { return new URL(url).host; } catch (e) { return ''; }
}

// Builds the form for one request; returns {node, collect()} where collect() gives the
// args to run with, or null when the form is not complete.
function approvalForm(req) {
  const args = req.args || {};
  const node = el('div', 'form');
  if (req.name === 'start_scan') {
    const target = el('input');
    target.value = args.target_url || '';
    target.placeholder = 'https://your-site.example/';
    const listId = 'targets-' + (++formSeq);
    const list = el('datalist');
    list.id = listId;
    allowedHosts.forEach((h) => { const o = el('option'); o.value = 'https://' + h + '/'; list.appendChild(o); });
    target.setAttribute('list', listId);
    const profile = profileSelect(args.profile);
    const scope = scopeSelect(args);
    const auth = checkbox('I own this site (and the code, if any) or am authorized to test it', false);
    const hint = el('div', 'hint');
    const codeText = codeSourceText(args);
    const check = () => {
      const host = hostOf(target.value.trim());
      const allowed = host && allowedHosts.some((h) => h === host || h === host.split(':')[0]);
      const codeOnly = scope.value === 'code';
      target.placeholder = codeOnly ? 'optional for code only (labels the report)' : 'https://your-site.example/';
      const notes = [];
      if (!host && !(codeOnly && !target.value.trim())) notes.push('Enter a full URL (https://...).');
      if (host && !codeOnly && allowedHosts.length && !allowed) {
        notes.push(host + ' is not in Allowed targets: add it there first, or the scanner will refuse it.');
      }
      if (codeText && scope.value === 'website') notes.push('Website only leaves the source code out of this scan.');
      if (scope.value !== 'website' && !isAdmin()) notes.push('Code scopes ' + ADMIN_HINT + '.');
      hint.textContent = notes.join(' ');
    };
    target.addEventListener('input', check);
    scope.addEventListener('change', check);
    check();
    node.append(field('Target', target), list);
    if (codeText) node.append(field('Source code', el('div', 'code-source', codeText)));
    node.append(scopeField(scope, args), profileField(profile), auth.wrap, hint);
    return {
      node,
      run: 'Run scan',
      ready: () => auth.box.checked && (scope.value === 'code' || !!hostOf(target.value.trim())) && profileOk(profile)
        && !scope.options[scope.selectedIndex].disabled && (scope.value === 'website' || isAdmin()),
      watch: [auth.box, target, profile, scope],
      collect: () => {
        const out = { ...args, target_url: target.value.trim(), profile: profile.value, scan_scope: scope.value };
        // Website only: the code is not part of this scan (the scanner refuses the mix).
        if (scope.value === 'website') { delete out.upload_id; delete out.git_url; delete out.git_ref; }
        // Code only: no website needed; an empty target is left out.
        if (scope.value === 'code' && !out.target_url) delete out.target_url;
        return out;
      },
    };
  }
  if (req.name === 'start_demo_scan') {
    const profile = profileSelect(args.profile || 'quick');
    // Signing in is an authenticated scan (scan:authenticated): only offered when the chatbot is admin.
    const signIn = checkbox(isAdmin() ? 'Also sign in with the demo app\'s public, fake account (authenticated scan)'
      : 'Sign in with the demo app\'s fake account: ' + ADMIN_HINT, isAdmin() && !!args.sign_in);
    signIn.box.disabled = !isAdmin();
    if (!isAdmin()) signIn.wrap.classList.add('disabled');
    node.append(el('p', 'hint', 'The built-in, deliberately vulnerable demo app on this machine.'),
      profileField(profile), signIn.wrap);
    return { node, run: 'Run demo scan', ready: () => profileOk(profile), watch: [profile],
      collect: () => ({ ...args, profile: profile.value, sign_in: isAdmin() && signIn.box.checked }) };
  }
  if (req.name === 'cancel_scan') {
    node.append(el('p', null, 'Stop scan ' + (args.scan_id || '') + ' after its current step?'));
    return { node, run: 'Yes, stop it', ready: () => true, watch: [], collect: () => args };
  }
  node.append(el('p', null, req.description || ''));
  return { node, run: 'Approve', ready: () => true, watch: [], collect: () => args };
}

function showApproval(requests) {
  const answers = new Array(requests.length).fill(null);
  const box = add(el('div', 'approval'));
  const titles = { start_scan: 'Scan a website and/or source code', start_demo_scan: 'Scan the demo app', cancel_scan: 'Cancel a scan' };
  requests.forEach((req, idx) => {
    const part = el('div', 'approval-part');
    part.appendChild(el('h3', null, titles[req.name] || ('Approve ' + req.name)));
    const form = approvalForm(req);
    part.appendChild(form.node);

    const details = el('details', 'line');
    details.appendChild(el('summary', null, 'details (what the assistant asked for)'));
    details.appendChild(el('pre', null, JSON.stringify(req.args, null, 2)));
    part.appendChild(details);

    const actions = el('div', 'actions');
    const run = button(form.run);
    const cancel = button(req.name === 'cancel_scan' ? 'No' : 'Cancel', 'danger');
    actions.append(run, cancel);
    part.appendChild(actions);
    const refresh = () => { run.disabled = !form.ready(); };
    form.watch.forEach((c) => { c.addEventListener('input', refresh); c.addEventListener('change', refresh); });
    refresh();

    const settle = (answer, label) => {
      answers[idx] = answer;
      part.querySelectorAll('input, select, button').forEach((c) => { c.disabled = true; });
      actions.replaceChildren(el('span', 'done', label));
      if (answers.every((a) => a !== null)) submitDecisions(answers);
    };
    run.addEventListener('click', () => {
      if (!form.ready()) return;
      // Sent as an edit: the chosen options are what runs. For start_scan the
      // backend also sets authorization_confirmed=true, because you ticked the box.
      settle({ type: 'edit', args: form.collect() }, form.run + ': started');
    });
    cancel.addEventListener('click', () => settle({ type: 'reject', message: 'The user cancelled this in the UI.' },
      'Cancelled'));
    box.appendChild(part);
  });
}

// ---------------------------------------------------------------- sign-in pause (SSO / MFA)
// A scan waits for the user (human in the loop). The answer goes from this page to the
// scanner's MCP submit_sign_in / skip_sign_in directly: codes never pass through the model.
const SVG_NS = 'http://www.w3.org/2000/svg';
function eyeIcon(open) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  const shape = (tag, attrs) => {
    const n = document.createElementNS(SVG_NS, tag);
    Object.entries(attrs).forEach(([k, v]) => n.setAttribute(k, v));
    n.setAttribute('fill', 'none');
    n.setAttribute('stroke', 'currentColor');
    n.setAttribute('stroke-width', '1.8');
    svg.appendChild(n);
  };
  shape('path', { d: 'M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z' });
  shape('circle', { cx: '12', cy: '12', r: '3' });
  if (!open) shape('path', { d: 'M3 3l18 18' });
  return svg;
}

// A secret input with an eye button: crossed eye = hidden, open eye = shown.
function secretInput(placeholder, maxLength, visibleByDefault) {
  const wrap = el('span', 'secret-field');
  const input = el('input');
  input.maxLength = maxLength;
  input.placeholder = placeholder;
  input.autocomplete = 'off';
  input.spellcheck = false;
  const eye = button('', 'reveal');
  const show = (on) => {
    input.type = on ? 'text' : 'password';
    eye.setAttribute('aria-pressed', on ? 'true' : 'false');
    eye.setAttribute('aria-label', on ? 'Hide' : 'Show');
    eye.title = on ? 'Hide' : 'Show';
    eye.replaceChildren(eyeIcon(!on));
  };
  eye.addEventListener('click', () => { show(input.type === 'password'); input.focus(); });
  show(Boolean(visibleByDefault));
  wrap.append(input, eye);
  return { wrap, input, hide: () => show(Boolean(visibleByDefault)) };
}

let activeSignIn = null; // the card waiting for an answer (Esc skips it)

function safeHttpUrl(raw) {
  try {
    const u = new URL(raw);
    return (u.protocol === 'https:' || u.protocol === 'http:') ? u.href : null;
  } catch (e) { return null; }
}

function showSignIn(req) {
  streamBubble = null;
  const kind = req.kind === 'mfa' ? 'mfa' : (req.kind === 'sso' ? 'sso' : 'session');
  const box = add(el('div', 'approval signin'));
  box.appendChild(el('h3', null, kind === 'mfa' ? 'Enter your one-time code'
    : (kind === 'sso' ? 'SSO sign-in needed' : 'Sign-in needed')));
  box.appendChild(el('p', null, 'Scan ' + (req.scan_id || '') + ' is waiting for you (human in the loop). '
    + (req.evidence ? 'Why: ' + req.evidence + '. ' : '')
    + 'No answer within ' + (req.timeout_seconds || 300) + ' s = skipped.'));
  if (req.methods && req.methods.length) {
    box.appendChild(el('p', 'line', 'The site signs in with: ' + req.methods.join(' and ')));
  }
  if (req.idp_host) box.appendChild(el('p', 'line', 'Identity provider: ' + req.idp_host));
  const href = safeHttpUrl(req.login_url);
  if (href && kind !== 'mfa') {
    // A page cannot open a tab without a click, so this is a link the user opens.
    const a = el('a', 'btn-link', 'Open the sign-in page in a new tab');
    a.href = href;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    box.appendChild(a);
  }
  let secret;
  if (kind === 'mfa') {
    secret = secretInput('123456', 12, false);
    box.appendChild(field('One-time code', secret.wrap));
  } else {
    box.appendChild(el('p', 'line', 'Sign in in that tab (SSO, MFA and all). The operator then stores the session '
      + 'once: uv run scopeguard-mcp credentials add NAME --target HOST --session. Enter that profile name below. '
      + 'Never paste passwords here.'));
    secret = secretInput('session profile name', 64, true);
    box.appendChild(field('Session credential profile', secret.wrap));
  }
  const status = el('p', 'line', '');
  const actions = el('div', 'actions');
  const go = button(kind === 'mfa' ? 'Send code' : 'Continue signed in');
  const skip = button('Skip: scan unauthenticated (Esc)', 'danger');
  actions.append(go, skip);
  box.append(actions, status);

  const send = async (body, label) => {
    go.disabled = true;
    skip.disabled = true;
    const r = await api('POST', 'sign_in', { thread_id: threadId, scan_id: req.scan_id, ...body });
    secret.input.value = '';
    secret.hide();
    if (r.ok) {
      activeSignIn = null;
      box.querySelectorAll('input, button').forEach((c) => { c.disabled = true; });
      actions.replaceChildren(el('span', 'done', label));
      status.textContent = '';
    } else {
      go.disabled = false;
      skip.disabled = false;
      status.textContent = (r.data && r.data.error) || 'The answer was not accepted.';
    }
  };
  const submit = () => {
    const value = secret.input.value.trim();
    if (!value) {
      status.textContent = kind === 'mfa' ? 'Enter the code first.' : 'Enter the profile name first.';
      return;
    }
    send(kind === 'mfa' ? { action: 'mfa_code', code: value } : { action: 'session', credentials: value },
      kind === 'mfa' ? 'Code sent' : 'Session sent');
  };
  go.addEventListener('click', submit);
  secret.input.addEventListener('keydown', (e) => { if (e.key === 'Enter') { e.preventDefault(); submit(); } });
  const doSkip = () => send({ action: 'skip' }, 'Skipped: the scan continues unauthenticated');
  skip.addEventListener('click', doSkip);
  activeSignIn = doSkip;
  secret.input.focus();
}

document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && activeSignIn) { e.preventDefault(); activeSignIn(); }
});

function handle(ev) {
  switch (ev.type) {
    case 'token':
      if (!streamBubble) streamBubble = add(el('div', 'msg bot streaming', ''));
      streamBubble.textContent += ev.text;
      follow();
      break;
    case 'answer': {
      const bubble = streamBubble || add(el('div', 'msg bot'));
      bubble.className = 'msg bot';
      bubble.replaceChildren(renderMarkdown(ev.text));
      streamBubble = null;
      follow(); // the formatted answer is taller than the streamed text
      break;
    }
    case 'tool_call':
      streamBubble = null;
      add(el('div', 'line call', '→ ' + ev.name + ' ' + short(ev.args)));
      break;
    case 'progress':
      add(el('div', 'line progress', ev.text));
      break;
    case 'scan_result': {
      // Verified block from the scanner itself (not written by the model).
      const card = add(el('div', 'msg result'));
      card.appendChild(renderMarkdown(ev.markdown));
      break;
    }
    case 'tool_result': {
      const d = add(el('details', 'line' + (ev.status === 'error' ? ' err' : '')));
      d.appendChild(el('summary', null, (ev.status === 'error' ? '✕ ' : '← ') + ev.name + ' result'));
      d.appendChild(el('pre', null, ev.preview));
      break;
    }
    case 'approval':
      streamBubble = null;
      showApproval(ev.requests);
      break;
    case 'sign_in':
      showSignIn(ev.request || {});
      break;
    case 'error':
      if (ev.kind === 'rate_limit') {
        showLimitNotice(ev);
      } else {
        add(el('div', 'line err', ev.text));
      }
      break;
    default:
      break;
  }
}

async function poll() {
  if (polling) return;
  polling = true;
  if (llmState) renderLlm(llmState); // no provider switch during a reply or scan
  try {
    for (;;) {
      const r = await api('GET', 'events', null, { thread_id: threadId, after: String(cursor) });
      if (!r.ok) {
        add(el('div', 'line err', r.data.error || ('error ' + r.status)));
        break;
      }
      r.data.events.forEach(handle);
      cursor = r.data.next;
      if (!r.data.busy) break;
      await new Promise((res) => setTimeout(res, 600));
    }
  } finally {
    polling = false;
    sendBtn.disabled = sendLocked(); // stays off while a Groq limit counts down
    loadLlm(); // calls left today after this turn; the switch is usable again
  }
}

async function submitDecisions(answers) {
  const r = await api('POST', 'decide', { thread_id: threadId, answers });
  if (!r.ok) { add(el('div', 'line err', r.data.error || ('error ' + r.status))); return; }
  poll();
}

// ---------------------------------------------------------------- Groq limits
let blockedUntil = 0; // while a rate limit runs, Send stays disabled
let limitTimer = null;

function sendLocked() {
  return notReady !== null || Date.now() < blockedUntil;
}

// ---------------------------------------------------------------- not ready: starting / restarting
// Until the chatbot answers (start-up) and while the scanner restarts with a new allowlist, the page
// is locked: composer, + Code, LLM switches, New chat and the allowlist are inert (no clicks, no
// typing); the log stays readable and its approval buttons are greyed out (body.locked). The server
// refuses the same calls (503) while it restarts, so another tab cannot slip a message in; every tab
// polls /api/allowlist and locks itself too.
let notReady = 'starting'; // 'starting' | 'restarting' | null (ready)
let restartingHere = false; // this tab started the restart (it unlocks after the restart answers)
const LOCK_TEXT = {
  starting: 'The chatbot is starting… the page unlocks when it answers.',
  restarting: 'Restarting the scanner with the new allowlist… the page unlocks when it is ready.',
};
const lockNote = document.getElementById('lock-note');
const lockTargets = ['llm', 'new-chat', 'allow-list', 'allow-form', 'attachment', 'composer']
  .map((id) => document.getElementById(id));

function setReady(reason) {
  notReady = reason;
  const locked = reason !== null;
  for (const node of lockTargets) node.inert = locked;
  document.body.classList.toggle('locked', locked);
  lockNote.hidden = !locked;
  lockNote.textContent = locked ? LOCK_TEXT[reason] : '';
  input.placeholder = locked ? LOCK_TEXT[reason]
    : 'Message the scanner agent (Enter to send, Shift+Enter for a new line)';
  sendBtn.disabled = polling || sendLocked();
}

function clock(seconds) {
  const s = Math.max(0, Math.ceil(seconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const pad = (n) => String(n).padStart(2, '0');
  return h ? h + ':' + pad(m) + ':' + pad(s % 60) : m + ':' + pad(s % 60);
}

function showLimitNotice(ev) {
  const who = ev.provider || 'The LLM provider';
  const cap = ev.limit === 'daily_cap';
  const daily = cap || ev.limit === 'TPD' || ev.limit === 'RPD';
  const box = add(el('div', 'notice'));
  box.appendChild(el('h3', null, cap ? who + ' daily call cap reached'
    : daily ? who + ' daily limit reached' : who + ' rate limit reached'));
  box.appendChild(el('p', null, ev.text));
  const count = el('p', 'countdown');
  box.appendChild(count);
  box.appendChild(el('p', 'muted', cap
    ? 'Your scans and reports are not affected; only the chat model has to wait. The cap resets at 00:00 UTC (an admin can switch the provider meanwhile).'
    : daily
      ? 'Your scans and reports are not affected; only the chat model has to wait. Daily limits reset over the day.'
      : 'This usually clears within a minute.'));
  const wait = Number(ev.retry_after_seconds) || 0;
  if (!wait) { count.textContent = daily ? 'Try again after the reset.' : 'Try again a little later.'; return; }
  blockedUntil = Math.max(blockedUntil, Date.now() + wait * 1000);
  sendBtn.disabled = true;
  sendBtn.title = 'Waiting for the ' + who + ' limit to reset';
  if (limitTimer) clearInterval(limitTimer);
  const tick = () => {
    const left = (blockedUntil - Date.now()) / 1000;
    if (left <= 0) {
      clearInterval(limitTimer);
      limitTimer = null;
      count.textContent = 'You can send again now.';
      box.classList.add('cleared');
      sendBtn.title = '';
      if (!polling) sendBtn.disabled = sendLocked();
      return;
    }
    count.textContent = 'You can send again in ' + clock(left);
  };
  tick();
  limitTimer = setInterval(tick, 1000);
}

// ---------------------------------------------------------------- code attachment
const MAX_ZIP = 10 * 1024 * 1024;
const fileInput = document.getElementById('file');
const attachBtn = document.getElementById('attach');
const attBox = document.getElementById('attachment');
let attached = null; // {upload_id, filename}: sent with the next message

function showAttachment(att) {
  attached = att;
  attBox.hidden = !att;
  document.getElementById('att-name').textContent = att ? att.filename : '';
}

async function zipProblem(file) {
  if (!file) return 'Choose a .zip file.';
  if (!/\.zip$/i.test(file.name)) return 'Only .zip archives are accepted.';
  if (file.size === 0) return 'The archive is empty.';
  if (file.size > MAX_ZIP) {
    return 'The archive is ' + (file.size / 1048576).toFixed(1) + ' MB; at most ' + (MAX_ZIP / 1048576)
      + ' MB can be attached. Leave out node_modules, build output and data, then zip again.';
  }
  const head = new Uint8Array(await file.slice(0, 4).arrayBuffer());
  if (!(head[0] === 0x50 && head[1] === 0x4b && head[2] === 0x03 && head[3] === 0x04)) return 'This is not a zip archive.';
  return '';
}

async function uploadZip(file) {
  const problem = await zipProblem(file);
  if (problem) { add(el('div', 'line err', problem)); return; }
  attachBtn.disabled = true;
  const note = add(el('div', 'line', 'Uploading ' + file.name + ' (' + Math.ceil(file.size / 1024) + ' KB)...'));
  try {
    const ctype = ['application/zip', 'application/x-zip-compressed'].includes(file.type) ? file.type : 'application/zip';
    const res = await fetch('/api/upload?' + new URLSearchParams({ thread_id: threadId, filename: file.name }),
      { method: 'POST', headers: { 'Content-Type': ctype }, body: file, credentials: 'same-origin' });
    let data = {};
    try { data = await res.json(); } catch (e) { data = {}; }
    if (!res.ok) throw new Error(data.error || ('error ' + res.status));
    note.textContent = 'Attached ' + data.filename + ' (sha256 ' + String(data.sha256 || '').slice(0, 12) + '). It goes with your next message.';
    showAttachment(data);
    input.focus();
  } catch (e) {
    note.className = 'line err';
    note.textContent = 'Upload failed: ' + e.message;
  } finally {
    attachBtn.disabled = !isAdmin();
    fileInput.value = '';
  }
}

attachBtn.addEventListener('click', () => fileInput.click());
fileInput.addEventListener('change', () => { if (fileInput.files.length) uploadZip(fileInput.files[0]); });
document.getElementById('att-remove').addEventListener('click', async () => {
  await api('POST', 'detach', { thread_id: threadId });
  showAttachment(null);
  add(el('div', 'line', 'Attachment removed.'));
});

async function send(text) {
  stickToBottom = true; // sending always brings you back to the latest
  add(el('div', 'msg user', attached ? text + '\n[attached: ' + attached.filename + ']' : text));
  sendBtn.disabled = true;
  const r = await api('POST', 'send', { thread_id: threadId, message: text });
  if (!r.ok) {
    add(el('div', 'line err', r.data.error || ('error ' + r.status)));
    sendBtn.disabled = sendLocked();
    return;
  }
  showAttachment(null); // the server attached it to this message
  poll();
}

document.getElementById('composer').addEventListener('submit', (e) => {
  e.preventDefault();
  const text = input.value.trim();
  if (!text || sendBtn.disabled) return;
  input.value = '';
  send(text);
});
input.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault();
    document.getElementById('composer').requestSubmit();
  }
});
// ---------------------------------------------------------------- live follow
// A conversation of this same account that runs elsewhere (another tab, a script) opens here on its
// own while this page is idle, so a scan started there shows its progress on this screen. The page
// server lists only this account's own conversations (never another account's).
const followed = new Set();
async function followOthers() {
  if (polling || notReady !== null || document.hidden || input.value.trim()) return;
  const r = await api('GET', 'threads');
  if (!r.ok || polling) return;
  const next = (r.data.threads || []).find((t) => t.thread_id !== threadId && !followed.has(t.thread_id));
  if (!next) return;
  followed.add(next.thread_id);
  threadId = next.thread_id;
  cursor = 0;
  streamBubble = null;
  while (log.children.length > 1) log.removeChild(log.lastChild);
  add(el('div', 'line', 'Showing a conversation of your account that is running in another tab or script.'));
  poll();
}

document.getElementById('new-chat').addEventListener('click', () => {
  threadId = crypto.randomUUID();
  cursor = 0;
  streamBubble = null;
  while (log.children.length > 1) log.removeChild(log.lastChild);
  add(el('div', 'line', 'New conversation.'));
});

// ---------------------------------------------------------------- allowed targets
const allowList = document.getElementById('allow-list');
const allowForm = document.getElementById('allow-form');
const allowInput = document.getElementById('allow-input');
const allowStatus = document.getElementById('allow-status');

function setAllowStatus(text, isError) {
  allowStatus.textContent = text;
  allowStatus.className = 'allow-status' + (isError ? ' err' : '');
}

let scannerState = 'up'; // starting | up | failed | stopped (GET /api/allowlist "scanner")

function renderAllowlist(data) {
  allowedHosts = data.hosts || [];
  scannerState = data.scanner || 'up';
  const chips = [];
  (data.hosts || []).forEach((host) => {
    const chip = el('span', 'chip', host);
    if (data.editable) {
      const rm = el('button', null, '✕');
      rm.type = 'button';
      rm.title = 'Remove ' + host;
      rm.addEventListener('click', () => changeAllowlist({ remove: host }));
      chip.appendChild(rm);
    }
    chips.push(chip);
  });
  if (!chips.length) chips.push(el('span', 'chip none', 'none yet: only the demo app can be scanned'));
  allowList.replaceChildren(...chips);
  allowForm.hidden = !data.editable;
  if (!data.editable && data.note) setAllowStatus(data.note, false);
}

async function changeAllowlist(body) {
  const buttons = allowForm.querySelectorAll('button, input');
  if (scannerState === 'starting') {
    // nothing restarts yet: the server keeps the list and the scanner starts once with it, so the page
    // (and the message box) stays usable
    const r = await api('POST', 'allowlist', body);
    if (!r.ok) { setAllowStatus(r.data.error || ('error ' + r.status), true); return; }
    renderAllowlist(r.data);
    setAllowStatus(r.data.note || 'saved', false);
    allowInput.value = '';
    return;
  }
  buttons.forEach((b) => { b.disabled = true; });
  setAllowStatus('restarting the scanner with the new allowlist…', false);
  restartingHere = true;
  setReady('restarting');
  try {
    const r = await api('POST', 'allowlist', body);
    if (!r.ok) { setAllowStatus(r.data.error || ('error ' + r.status), true); return; }
    renderAllowlist(r.data);
    setAllowStatus(r.data.pending ? (r.data.note || 'saved') : 'scanner ready', false);
    allowInput.value = '';
  } finally {
    buttons.forEach((b) => { b.disabled = false; });
    restartingHere = false;
    await info(); // unlocks once the chatbot answers again
  }
}

// Another tab may restart the scanner: lock this one while the server says so.
async function watchRestart() {
  if (document.hidden || restartingHere || notReady === 'starting') return;
  const r = await api('GET', 'allowlist');
  if (!r.ok) return;
  const was = scannerState;
  scannerState = r.data.scanner || scannerState;
  if (was === 'starting' && scannerState === 'up') {
    renderAllowlist(r.data);
    setAllowStatus('scanner up with this list', false); // the list saved during start-up is applied
  }
  if (r.data.restarting && notReady === null) {
    setReady('restarting');
    setAllowStatus('another tab is restarting the scanner with a new allowlist…', false);
  } else if (!r.data.restarting && notReady === 'restarting') {
    renderAllowlist(r.data);
    setAllowStatus('scanner ready', false);
    info();
  }
}

allowForm.addEventListener('submit', (e) => {
  e.preventDefault();
  const host = allowInput.value.trim();
  if (host) changeAllowlist({ add: host });
});

async function loadAllowlist() {
  for (let i = 0; i < 60; i++) {
    const r = await api('GET', 'allowlist');
    if (r.ok) {
      renderAllowlist(r.data);
      if (r.data.editable || (r.data.note || '').indexOf('starting') < 0) return;
    }
    await new Promise((res) => setTimeout(res, 2000));
  }
}

async function info() {
  for (let i = 0; i < 120; i++) {
    const r = await api('GET', 'info');
    if (r.ok) {
      const d = r.data;
      conn.className = 'conn ok';
      // the chatbot backend answers; whether the scanner's MCP is up is the MCP light's job
      conn.textContent = 'Chatbot ready · roles ' + (d.roles || []).join(',');
      chatRoles = Array.isArray(d.roles) ? d.roles.map(String) : [];
      attachBtn.disabled = !isAdmin();
      attachBtn.title = isAdmin() ? 'Attach source code (.zip, max 10 MB; analysed in the web scan; Python, Java, JavaScript / TypeScript and PHP covered, other languages marked partial)'
        : 'Code uploads ' + ADMIN_HINT;
      const tools = d.tools || {};
      conn.title = 'Scanner MCP endpoint: ' + d.endpoint + '\nAllowlisted: ' + (Array.isArray(d.allowlisted) ? d.allowlisted.join(', ') : d.allowlisted)
        + (d.scanner_llm === false ? ' · scanner without LLM steps' : '')
        + '\nTools on: ' + ((tools.enabled || []).join(', ') || 'none')
        + ((tools.disabled_here || []).length ? '\nSwitched off here: ' + tools.disabled_here.join(', ') : '')
        + ((tools.not_offered_by_server || []).length
          ? '\nNot offered by the server: ' + tools.not_offered_by_server.join(', ') : '');
      loadLlm(); // the backend answers now: show the LLM switch (the first try may come before it is up)
      renderMcp(d.mcp);
      setReady(null);
      return;
    }
    conn.className = 'conn bad';
    if (r.status === 401) { location.reload(); return; } // the session ended: back to sign-in
    conn.textContent = 'starting the chatbot…';
    if (r.status === 401) return;
    await new Promise((res) => setTimeout(res, 2000));
  }
}
// ---------------------------------------------------------------- MCP status + tools
// The page and the chatbot start before the scanner: MCP stays red until the scanner's MCP answers,
// its tools are loaded and every REQUIRED tool is active; then it turns green. While it is red the
// chat answers that it cannot process requests now (the backend does that without calling the
// model). Click the light for the panel: switch MCP, or any single tool, off or on (until the chatbot
// restarts). A required tool switched off makes MCP red; another tool switched off is only left out,
// and the model is told it is not active (it then says it cannot process requests that need it).
const MCP_STATE_TEXT = {
  up: 'up', connecting: 'starting: waiting for the scanner', reconnecting: 'reconnecting: please wait',
  down: 'not available', off: 'switched off',
};
const mcpPill = document.getElementById('mcp-pill');
const mcpPanel = document.getElementById('mcp-panel');
const mcpStatus = document.getElementById('mcp-status');
const mcpDetail = document.getElementById('mcp-detail');
const mcpToggle = document.getElementById('mcp-toggle');
const mcpTools = document.getElementById('mcp-tools');
let mcpState = null; // the last /api/mcp answer

function stateText(v) {
  if (v.status === 'down' && (v.required_down || []).length) return 'down: required tool not active';
  return MCP_STATE_TEXT[v.status] || v.status;
}

function toolRow(t) {
  const li = el('li');
  const dot = el('span', 'tool-dot ' + t.status);
  dot.title = t.status;
  const name = el('span', 'tool-name', t.name);
  if (t.why) name.appendChild(el('span', 'tool-why', t.why));
  li.appendChild(dot);
  li.appendChild(name);
  if (t.required) {
    const req = el('span', 'tool-req', 'required');
    req.title = 'MCP is red while this tool is off or down';
    li.appendChild(req);
  }
  const btn = el('button', 'ghost', t.enabled ? 'Turn off' : 'Turn on');
  btn.type = 'button';
  btn.addEventListener('click', () => switchMcp({ tool: t.name, enabled: !t.enabled }));
  li.appendChild(btn);
  return li;
}

function renderMcp(view) {
  if (!view || !view.status) return;
  const before = mcpState;
  mcpState = view;
  const text = stateText(view);
  mcpPill.classList.toggle('up', !!view.ok);
  mcpPill.classList.toggle('down', !view.ok);
  mcpPill.classList.toggle('off', view.enabled === false);
  mcpPill.title = 'MCP: ' + text + (view.detail ? ' (' + view.detail + ')' : '')
    + (view.endpoint ? '\n' + view.endpoint : '') + '\nClick for MCP and its tools.';
  mcpStatus.textContent = text;
  mcpStatus.classList.toggle('up', !!view.ok);
  mcpDetail.textContent = view.detail || '';
  mcpToggle.textContent = view.enabled === false ? 'Turn MCP on' : 'Turn MCP off';
  mcpTools.replaceChildren(...(view.tools || []).map(toolRow));
  if (before && before.ok !== view.ok) {
    // A restart (new allowlist) or a dropped connection: the chatbot keeps trying, so ask to wait
    // instead of reporting a failure.
    const restarting = view.status === 'reconnecting' || restartingHere || notReady === 'restarting';
    let note;
    if (view.ok) note = 'note: MCP is up: the chat can use the scanner now.';
    else if (restarting) note = 'note: please wait while we reconnect to the scanner.';
    else note = 'note: MCP is ' + text + (view.detail ? ' (' + view.detail + ')' : '')
      + ': scan requests wait until it is green again; other questions are still answered.';
    add(el('div', view.ok || restarting ? 'line' : 'line err', note));
  }
}

async function loadMcp() {
  const r = await api('GET', 'mcp');
  if (r.ok) renderMcp(r.data);
}

async function switchMcp(body) {
  const buttons = mcpPanel.querySelectorAll('button');
  buttons.forEach((b) => { b.disabled = true; });
  const r = await api('POST', 'mcp', body);
  buttons.forEach((b) => { b.disabled = false; });
  if (r.ok) {
    renderMcp(r.data); // adds the note when the light changes
    const what = body.tool ? 'Tool ' + body.tool : 'MCP';
    add(el('div', 'line', 'note: ' + what + ' switched ' + (body.enabled ? 'on.' : 'off.')));
  } else {
    add(el('div', 'line err', 'MCP switch refused: ' + String(r.data.error || ('error ' + r.status)).slice(0, 300)));
  }
}

mcpPill.addEventListener('click', () => {
  mcpPanel.hidden = !mcpPanel.hidden;
  mcpPill.setAttribute('aria-expanded', String(!mcpPanel.hidden));
});
mcpToggle.addEventListener('click', () => switchMcp({ enabled: !(mcpState && mcpState.enabled !== false) }));
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && !mcpPanel.hidden) { mcpPanel.hidden = true; mcpPill.setAttribute('aria-expanded', 'false'); }
});

// ---------------------------------------------------------------- LLM provider switch
// Groq | OpenRouter for the chat model and the scanner (POST /api/llm; until the chatbot restarts,
// the repo's .env is unchanged). The note shows the active provider's calls left today (daily cap,
// one counter shared with the scanner). Never during a reply or scan.
const llmBox = document.getElementById('llm');
const llmNote = document.getElementById('llm-quota');
const llmButtons = Array.from(document.querySelectorAll('#llm .llm-opt'));
let llmState = null;

function quotaText(q) {
  if (!q || !q.capped) return '';
  if (q.error) return 'call counter unreadable';
  return q.remaining + '/' + q.limit + ' calls left today';
}

// Scanner LLM | No LLM: scans the chatbot starts skip the scanner's own LLM steps (probe plan,
// summaries; deterministic fallbacks instead). The chat model keeps its LLM. The backend sets
// use_llm on every start call, so the model cannot change it. Allowed any time; applies to scans
// started afterwards.
const scanLlmButtons = Array.from(document.querySelectorAll('#scan-llm .scan-opt'));

function renderScanLlm(view) {
  const scannerOff = !!view.scanner && view.scanner.mode === 'none'; // scanner started without LLM steps
  const on = view.scanner_use_llm === true && !scannerOff;
  for (const btn of scanLlmButtons) {
    const pressed = (btn.dataset.on === 'true') === on;
    btn.setAttribute('aria-pressed', String(pressed));
    btn.disabled = pressed || scannerOff;
    btn.title = scannerOff ? 'The scanner was started without LLM steps (CHATBOT_NO_SCANNER_LLM / --no-scanner-llm)'
      : btn.dataset.on === 'true' ? 'Scans use the scanner\'s LLM steps (probe plan, summaries)'
        : 'Scans run without the scanner\'s LLM steps; the chat still uses its LLM';
  }
}

async function switchScanLlm(on) {
  for (const btn of scanLlmButtons) btn.disabled = true;
  const r = await api('POST', 'llm', { scanner_use_llm: on });
  if (r.ok) {
    renderLlm(r.data);
    add(el('div', 'line', on ? 'note: scans use the scanner\'s LLM steps again.'
      : 'note: No LLM for the scanner: scans started from now on skip its LLM steps (the chat keeps its LLM).'));
  } else {
    add(el('div', 'line err', 'Scanner LLM switch refused: ' + String(r.data.error || ('error ' + r.status)).slice(0, 300)));
    if (llmState) renderLlm(llmState);
  }
}

for (const btn of scanLlmButtons) btn.addEventListener('click', () => switchScanLlm(btn.dataset.on === 'true'));

function renderLlm(view) {
  if (!view || !Array.isArray(view.providers)) return;
  llmState = view;
  llmBox.hidden = false;
  renderScanLlm(view);
  const busy = !!view.busy || polling;
  for (const btn of llmButtons) {
    const p = view.providers.find((x) => x.id === btn.dataset.provider);
    const active = btn.dataset.provider === view.provider;
    btn.setAttribute('aria-pressed', String(active));
    btn.disabled = active || busy;
    btn.title = !p ? '' : p.label + ' · ' + p.model + (p.key_set ? '' : ' · no API key in the repo .env')
      + (busy && !active ? ' · wait until the reply or scan finishes' : '');
  }
  const q = view.quota;
  llmNote.textContent = quotaText(q);
  llmNote.classList.toggle('bad', !!q && q.capped && q.remaining === 0);
  llmNote.classList.toggle('warn', !!q && q.capped && q.remaining > 0 && q.remaining <= 10);
  const scanner = view.scanner && !view.scanner.error ? view.scanner.provider : null;
  llmNote.title = (q && q.setting ? q.setting + ': every request (retries too) counts, shared with the scanner. ' : '')
    + (scanner ? 'Scanner: ' + scanner + '.' : (view.scanner && view.scanner.error ? 'Scanner: ' + view.scanner.error : ''));
}

async function loadLlm() {
  const r = await api('GET', 'llm');
  if (r.ok) renderLlm(r.data);
}

async function switchLlm(provider) {
  if (polling) {
    add(el('div', 'line err', 'Wait until the reply or scan finishes, then switch the LLM provider.'));
    return;
  }
  for (const btn of llmButtons) btn.disabled = true;
  const r = await api('POST', 'llm', { provider });
  if (r.ok) {
    renderLlm(r.data);
    const label = provider === 'openrouter' ? 'OpenRouter' : 'Groq';
    add(el('div', 'line', 'note: LLM provider switched to ' + label
      + ' for the chat and the scanner (until restart; the conversation is kept).'));
  } else {
    add(el('div', 'line err', 'LLM switch refused: ' + String(r.data.error || ('error ' + r.status)).slice(0, 300)));
    if (llmState) renderLlm(llmState);
  }
}

for (const btn of llmButtons) btn.addEventListener('click', () => switchLlm(btn.dataset.provider));

// ---------------------------------------------------------------- sign-in (launch link)
// serve_ui.py prints http://127.0.0.1:<port>/#code=<single-use code>. The #fragment is never sent to
// a server; the page swaps it once (same-origin POST /login) for an HttpOnly session cookie, which
// script cannot read, and removes it from the address bar and history. No token in the page.
async function postJson(path, body) {
  try {
    const r = await fetch(path, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    let data = {};
    try { data = await r.json(); } catch (e) { data = {}; }
    return { ok: r.ok, status: r.status, data };
  } catch (e) {
    return { ok: false, status: 0, data: { error: 'the chat page server is not reachable' } };
  }
}

// The operator's launch link (#code=..., single use) or an account sign-in; either way the page gets an
// HttpOnly session cookie and never a token.
async function signIn() {
  const code = new URLSearchParams(location.hash.slice(1)).get('code');
  if (location.hash) history.replaceState(null, '', location.pathname + location.search);
  if (code) {
    const r = await postJson('/login', { code });
    if (!r.ok) document.getElementById('si-error').textContent = 'This launch link was used or has expired. Sign in with your account, or restart serve_ui.py for a new link.';
  }
  for (;;) {
    const me = await api('GET', 'me');
    if (me.ok) { pageUser = me.data; break; }
    await askForAccount();
  }
  document.getElementById('signin').hidden = true;
  const who = document.getElementById('who');
  who.textContent = pageUser.kind === 'operator' ? 'operator (launch link)' : pageUser.user + ' · ' + pageUser.roles.join(', ');
  who.title = 'Your profile: ' + who.textContent + ' (allowances, LLM source)';
  who.hidden = false;
  document.getElementById('sign-out').hidden = false;
  document.getElementById('allow-form').hidden = !pageUser.admin;
}

// Sign-up: shown only when the scanner takes new accounts (GET /signup/info, public). The request goes
// through this page's server to the scanner and always waits for an admin's approval.
let signupInfo = null;
async function loadSignupInfo() {
  try {
    const r = await fetch('/signup/info', { cache: 'no-store', credentials: 'same-origin' });
    signupInfo = r.ok ? await r.json() : null;
  } catch (e) { signupInfo = null; }
  const tab = document.getElementById('tab-signup');
  tab.hidden = !(signupInfo && signupInfo.signup);
  if (signupInfo) document.getElementById('su-min').textContent = 'at least ' + signupInfo.password_min_length + ' characters';
}

function authTab(which) {
  const up = which === 'signup';
  document.getElementById('tab-signin').setAttribute('aria-selected', String(!up));
  document.getElementById('tab-signup').setAttribute('aria-selected', String(up));
  document.getElementById('signin-form').hidden = up;
  document.getElementById('signin-mfa').hidden = true;
  document.getElementById('signup-form').hidden = !up;
  document.getElementById('si-title').textContent = up ? 'Create an account' : 'Sign in to the MCP chat';
  document.getElementById('si-intro').hidden = up;
  document.getElementById('si-error').textContent = '';
  document.getElementById(up ? 'su-user' : 'si-user').focus();
}

function wireSignup() {
  document.getElementById('tab-signin').onclick = () => authTab('signin');
  document.getElementById('tab-signup').onclick = () => authTab('signup');
  const show = document.getElementById('su-show');
  show.onchange = () => {
    for (const id of ['su-pass', 'su-pass2']) document.getElementById(id).type = show.checked ? 'text' : 'password';
  };
  const form = document.getElementById('signup-form');
  form.onsubmit = async (e) => {
    e.preventDefault();
    const err = document.getElementById('si-error');
    const done = document.getElementById('su-done');
    const pass = document.getElementById('su-pass');
    const pass2 = document.getElementById('su-pass2');
    const min = (signupInfo && signupInfo.password_min_length) || 12;
    done.hidden = true;
    if (pass.value !== pass2.value) { err.textContent = 'The two passwords differ.'; pass2.focus(); return; }
    if (pass.value.length < min) { err.textContent = 'The password needs at least ' + min + ' characters.'; pass.focus(); return; }
    const button = form.querySelector('button[type="submit"]');
    button.disabled = true;
    const r = await postJson('/signup/account', {
      username: document.getElementById('su-user').value.trim(),
      email: document.getElementById('su-email').value.trim(),
      password: pass.value,
    });
    button.disabled = false;
    if (!r.ok) { err.textContent = r.data.error || ('sign-up failed (' + r.status + ')'); return; }
    pass.value = ''; pass2.value = ''; show.checked = false; show.onchange();
    err.textContent = '';
    const name = document.getElementById('su-user').value.trim();
    authTab('signin');
    document.getElementById('si-user').value = name;
    done.textContent = r.data.message || 'Account requested; an admin approves it.';
    done.hidden = false;
  };
}

function askForAccount() {
  const box = document.getElementById('signin');
  const form = document.getElementById('signin-form');
  const mfa = document.getElementById('signin-mfa');
  const err = document.getElementById('si-error');
  box.hidden = false;
  form.hidden = false;
  mfa.hidden = true;
  if (!signupInfo) { wireSignup(); loadSignupInfo(); }
  document.getElementById('si-user').focus();
  return new Promise((resolve) => {
    let pending = null;
    const done = () => { form.onsubmit = null; mfa.onsubmit = null; resolve(); };
    const answer = (r) => {
      if (r.ok && r.data.mfa_required) {
        pending = r.data.pending; form.hidden = true; mfa.hidden = false; err.textContent = '';
        document.getElementById('si-code').value = ''; document.getElementById('si-code').focus();
        return;
      }
      if (r.ok) { err.textContent = ''; done(); return; }
      if (r.data.pending) pending = r.data.pending; else if (!mfa.hidden) { form.hidden = false; mfa.hidden = true; }
      err.textContent = r.data.error || ('sign-in failed (' + r.status + ')');
    };
    form.onsubmit = async (e) => {
      e.preventDefault();
      const pass = document.getElementById('si-pass');
      const r = await postJson('/login/account', { username: document.getElementById('si-user').value.trim(), password: pass.value });
      pass.value = '';
      answer(r);
    };
    mfa.onsubmit = async (e) => {
      e.preventDefault();
      const r = await postJson('/login/mfa', { pending, code: document.getElementById('si-code').value.replace(/\s+/g, '') });
      answer(r);
    };
    document.getElementById('si-back').onclick = () => { form.hidden = false; mfa.hidden = true; err.textContent = ''; };
  });
}

document.getElementById('sign-out').addEventListener('click', async () => {
  await postJson('/logout', {});
  location.reload();
});

signIn().then(() => {
  info();
  loadAllowlist();
  loadProfiles();
  loadLlm();
  setInterval(() => { if (!document.hidden) loadLlm(); }, 60000);
  setInterval(watchRestart, 3000);
  setInterval(followOthers, 4000);
  setInterval(() => { if (!document.hidden && notReady !== 'starting') loadMcp(); }, 3000);
  // polling pauses while the tab is hidden: back in view, the MCP light and allowlist update at once
  document.addEventListener('visibilitychange', () => {
    if (document.hidden || notReady === 'starting') return;
    loadMcp();
    loadAllowlist();
  });
});

setReady('starting'); // locked until info() hears from the chatbot

// ---------------------------------------------------------------- profile (person symbol)
// Today's allowances and the account's LLM source (own key = no daily limit on console and
// MCP client scans, also the scans approved in this chat; system = the server's LLM and the allowances).
const profileBox = document.getElementById('profile');
const profileBtn = document.getElementById('who');
function profileError(text) { document.getElementById('profile-error').textContent = text ? String(text).slice(0, 300) : ''; }
function allowanceText(x, label) {
  if (!x) return '–';
  return x.limit ? x.used + ' of ' + x.limit + ' ' + label + ' used today (resets 00:00 UTC)' : x.used + ' ' + label + ' today, no limit';
}
function renderProfile(d) {
  const dl = document.getElementById('profile-facts');
  dl.replaceChildren();
  const fact = (k, v) => { dl.append(el('dt', '', k), el('dd', '', v === undefined || v === null || v === '' ? '–' : String(v))); };
  fact('Signed in as', d.user);
  fact('Roles', (d.roles || []).join(', '));
  const account = d.kind === 'account';
  document.getElementById('profile-source').hidden = !account;
  document.getElementById('profile-key').hidden = !account;
  if (!account) { fact('Account', d.note || 'operator launch link'); return; }
  const q = d.quota || {};
  const own = q.own_used || {};
  fact('Chat messages', allowanceText(q.mcp_message, 'message(s)'));
  fact('MCP scans (system)', allowanceText(q.mcp_scan, 'scan(s)'));
  fact('Scans on my key', (own.scan || 0) + (own.mcp_scan || 0) + ' today, no limit');
  const k = d.llm_key;
  const acc = d.llm_access || {};
  const ownOk = !!k && acc.own_key !== false;
  fact('My LLM key', k ? k.provider + ' · ' + k.model + ' (' + k.key_hint + ')' : 'none saved');
  document.getElementById('ps-own').checked = ownOk && d.llm_source === 'own';
  document.getElementById('ps-system').checked = !(ownOk && d.llm_source === 'own');
  document.getElementById('ps-own').disabled = !ownOk;
  document.getElementById('ps-system').disabled = !k;
  document.getElementById('ps-own-what').textContent = acc.own_key === false ? 'own keys are switched off by an admin'
    : k ? '(' + k.provider + ' · ' + k.model + ')' : 'save a key below first';
  document.getElementById('profile-key').hidden = false;
  if (k) { document.getElementById('pk-provider').value = k.provider; document.getElementById('pk-model').value = k.model; }
  const via = { scanner: 'the console', mcp: 'this MCP chat' };
  document.getElementById('pk-hint').textContent = k ? 'saved: ' + k.key_hint + ', set in ' + (via[k.set_via] || 'an agent client') : 'not saved';
  document.getElementById('pk-delete').hidden = !k;
  document.getElementById('pk-save').disabled = true;
  profileTested = null;
}
let profileTested = null;
function pkInputs() {
  return { provider: document.getElementById('pk-provider').value, model: document.getElementById('pk-model').value.trim(),
    api_key: document.getElementById('pk-key').value.trim() };
}
const pkSig = (b) => b.provider + '|' + b.model + '|' + b.api_key;
function pkSteps(d) {
  const ol = document.getElementById('pk-steps');
  ol.replaceChildren();
  for (const s of d.steps || []) ol.append(el('li', s.ok ? 'ok' : 'bad', (s.ok ? '✓ ' : '✗ ') + s.name + ' ' + s.detail));
  for (const w of d.warnings || []) ol.append(el('li', 'warn', '! ' + w));
  const dl = document.getElementById('pk-models');
  dl.replaceChildren();
  for (const m of (d.models || []).slice(0, 400)) { const o = document.createElement('option'); o.value = m; dl.append(o); }
}
async function pkRun(save) {
  profileError('');
  const body = pkInputs();
  if (!body.model) { profileError('Enter a model id.'); return; }
  if (save && profileTested !== pkSig(body)) { profileError('The inputs changed since the test: test again first.'); document.getElementById('pk-save').disabled = true; return; }
  const btn = document.getElementById(save ? 'pk-save' : 'pk-test');
  btn.disabled = true;
  document.getElementById('pk-steps').replaceChildren(el('li', '', save ? 'Checking again, then saving...' : 'Checking the key, the model and one test call...'));
  const r = await api('POST', save ? 'profile/llm-key' : 'profile/llm-key/test', body);
  btn.disabled = false;
  pkSteps(r.data || {});
  if (!r.ok || !r.data.ok) { profileError(r.data.error || (save ? 'Not saved.' : 'The check did not pass.')); document.getElementById('pk-save').disabled = true; return; }
  if (save) { document.getElementById('pk-key').value = ''; openProfile(); return; }
  profileTested = pkSig(body);
  document.getElementById('pk-save').disabled = false;
}
document.getElementById('pk-test').addEventListener('click', () => pkRun(false));
document.getElementById('pk-save').addEventListener('click', () => pkRun(true));
document.getElementById('pk-delete').addEventListener('click', async () => {
  const r = await api('POST', 'profile/llm-key/delete', {});
  if (!r.ok) { profileError(r.data.error || 'Not deleted.'); return; }
  document.getElementById('pk-steps').replaceChildren();
  openProfile();
});
document.getElementById('pk-show').addEventListener('change', (e) => { document.getElementById('pk-key').type = e.target.checked ? 'text' : 'password'; });
for (const id of ['pk-provider', 'pk-model', 'pk-key']) {
  document.getElementById(id).addEventListener('input', () => { document.getElementById('pk-save').disabled = profileTested !== pkSig(pkInputs()); });
}
async function openProfile() {
  profileError('');
  profileBox.hidden = false;
  profileBtn.setAttribute('aria-expanded', 'true');
  const r = await api('GET', 'profile');
  if (!r.ok) { profileError(r.data.error || 'Your profile could not be loaded.'); return; }
  renderProfile(r.data);
  document.getElementById('profile-close').focus();
}
function closeProfile() {
  profileBox.hidden = true;
  profileBtn.setAttribute('aria-expanded', 'false');
  profileBtn.focus();
}
profileBtn.addEventListener('click', openProfile);
// About ScopeGuard and its author: static content (index.html #about), from the header or the sign-in card.
const aboutBox = document.getElementById('about');
let aboutReturn = null;
function openAbout() {
  aboutReturn = document.activeElement;
  aboutBox.hidden = false;
  document.getElementById('about-close').focus();
}
function closeAbout() {
  aboutBox.hidden = true;
  if (aboutReturn && typeof aboutReturn.focus === 'function') aboutReturn.focus();
  aboutReturn = null;
}
document.getElementById('about-open').addEventListener('click', openAbout);
document.getElementById('si-about').addEventListener('click', openAbout);
document.getElementById('about-close').addEventListener('click', closeAbout);
aboutBox.addEventListener('click', (e) => { if (e.target === aboutBox) closeAbout(); });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !aboutBox.hidden) { e.stopImmediatePropagation(); closeAbout(); } }, true);
document.getElementById('profile-close').addEventListener('click', closeProfile);
profileBox.addEventListener('click', (e) => { if (e.target === profileBox) closeProfile(); });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && !profileBox.hidden) closeProfile(); });
for (const id of ['ps-own', 'ps-system']) {
  document.getElementById(id).addEventListener('change', async (e) => {
    if (!e.target.checked) return;
    const r = await api('POST', 'profile/llm-source', { source: e.target.value });
    if (!r.ok) { profileError(r.data.error || 'The choice was not saved.'); }
    openProfile();
  });
}
