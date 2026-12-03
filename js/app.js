/*!
 * CyberPortal - app.js
 * Logique applicative : SPA, authentification + 2FA, RBAC, tickets, coffre-fort,
 * journal SOC chaîné (SHA-256), exports CSV/JSON, mode Sécurisé / Vulnérable, RGPD.
 * Toutes les données sont dans le LocalStorage (aucun backend).
 */
(() => {
  'use strict';

  const CS = window.CyberSec;
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));

  /* ================================================================== *
   * Configuration & stockage
   * ================================================================== */
  const CFG = {
    MAX_ATTEMPTS: 5,
    LOCK_MS: 15 * 60 * 1000,
    IDLE_MS: 10 * 60 * 1000,
    PENDING_MS: 5 * 60 * 1000,
    MAX_LOGS: 500,
    MAX_UPLOAD_HARD: 2 * 1024 * 1024
  };
  const K = {
    users: 'cyberportal.users', tickets: 'cyberportal.tickets', files: 'cyberportal.files',
    logs: 'cyberportal.security_logs', settings: 'cyberportal.settings',
    attempts: 'cyberportal.attempts', consent: 'cyberportal.consent'
  };
  const SESSION_KEY = 'cyberportal.session';
  const PENDING_KEY = 'cyberportal.pending';
  const PRIOS = ['BASSE', 'MOYENNE', 'HAUTE', 'CRITIQUE'];
  const STATUSES = ['OUVERT', 'EN_COURS', 'RESOLU', 'FERME'];
  const GENESIS = '0'.repeat(64);

  const store = (area) => ({
    get(k, d) { try { const v = area.getItem(k); return v === null ? d : JSON.parse(v); } catch (_) { return d; } },
    set(k, v) { try { area.setItem(k, JSON.stringify(v)); return true; } catch (_) { return false; } },
    del(k) { area.removeItem(k); }
  });
  const DB = store(localStorage);
  const SS = store(sessionStorage);

  const getUsers = () => DB.get(K.users, []);
  const saveUsers = (u) => DB.set(K.users, u);
  const getTickets = () => DB.get(K.tickets, []);
  const getFiles = () => DB.get(K.files, []);
  const getSettings = () => Object.assign({ secure: true, demo2fa: true }, DB.get(K.settings, {}));
  const isSecure = () => getSettings().secure !== false;

  const state = {
    user: null, session: null, mfaUserId: null, regSecret: null, accReveal: false,
    lastActivity: Date.now(), persistedAt: 0, currentView: null,
    captchaLogin: new CS.Captcha(), captchaReg: new CS.Captcha()
  };

  /* ================================================================== *
   * Utilitaires
   * ================================================================== */
  const iso = () => new Date().toISOString();
  const fmtDate = (s) => { try { return new Date(s).toLocaleString('fr-FR'); } catch (_) { return String(s); } };
  const fmtClock = (ms) => {
    const t = Math.max(0, Math.ceil(ms / 1000));
    return String(Math.floor(t / 60)).padStart(2, '0') + ':' + String(t % 60).padStart(2, '0');
  };
  const cut = (s, n) => { s = CS.stripControl(String(s == null ? '' : s)); return s.length > n ? s.slice(0, n) + '…' : s; };
  const setMsg = (el, msg) => { el.textContent = msg || ''; };

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  const td = (text, cls) => el('td', cls, text);

  function toast(msg, type) {
    const t = el('div', 'toast ' + (type || 'info'), msg);
    t.setAttribute('role', 'status');
    $('#toast-root').appendChild(t);
    setTimeout(() => t.classList.add('out'), 4200);
    setTimeout(() => t.remove(), 4700);
  }

  /** Affichage de contenu utilisateur : textContent (sûr) en mode sécurisé, innerHTML (XSS) en mode vulnérable */
  function setUserContent(node, text) {
    if (isSecure()) node.textContent = text;
    else node.innerHTML = text; // VOLONTAIREMENT VULNÉRABLE - démonstration pédagogique uniquement
  }

  function download(name, mime, content) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = name; a.rel = 'noopener';
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  }
  const stamp = () => new Date().toISOString().replace(/[-:T]/g, '').slice(0, 14);

  function currentUser() {                       // toujours relu depuis la base (le rôle n'est jamais lu côté session)
    if (!state.user) return null;
    return getUsers().find((u) => u.id === state.user.id) || null;
  }

  /* ================================================================== *
   * Journal SOC (chaîne de hachage SHA-256 : toute modification est détectable)
   * ================================================================== */
  let logQueue = Promise.resolve();
  const canon = (e) => [e.id, e.ts, e.level, e.type, e.user, e.message, e.mode, e.prev].join('|');

  function log(level, type, message, user) {
    const actor = cut(user !== undefined ? user : (state.user ? state.user.username : 'anonyme'), 40);
    const msg = cut(message, 300);
    const mode = isSecure() ? 'SECURE' : 'VULNERABLE';
    logQueue = logQueue.then(async () => {
      const logs = DB.get(K.logs, []);
      const last = logs[logs.length - 1];
      const entry = {
        id: last ? last.id + 1 : 1, ts: iso(), level: level, type: type,
        user: actor, message: msg, mode: mode, prev: last ? last.hash : GENESIS
      };
      entry.hash = await CS.sha256Hex(canon(entry));
      logs.push(entry);
      while (logs.length > CFG.MAX_LOGS) logs.shift();
      DB.set(K.logs, logs);
      document.dispatchEvent(new CustomEvent('cyberportal:log'));
    }).catch(() => {});
    return logQueue;
  }

  async function verifyLogChain() {
    const logs = DB.get(K.logs, []);
    for (let i = 0; i < logs.length; i++) {
      const e = logs[i];
      const h = await CS.sha256Hex(canon(e));
      if (h !== e.hash) return { ok: false, at: e.id, reason: 'empreinte invalide (entrée modifiée)' };
      if (i > 0 && e.prev !== logs[i - 1].hash) return { ok: false, at: e.id, reason: 'chaînage rompu (entrée supprimée ou insérée)' };
    }
    return { ok: true, count: logs.length };
  }

  /* ================================================================== *
   * Initialisation de la base de démonstration
   * ================================================================== */
  async function seed() {
    if (DB.get(K.users, null)) return;
    const mk = async (id, username, email, role, pw, secret) => Object.assign({
      id: id, username: username, email: email, role: role, totpSecret: secret, lastTotpStep: 0,
      consent: { accepted: true, version: '1.0', ts: iso() }, createdAt: iso(), lastLogin: null, sessionHash: null
    }, await CS.hashPassword(pw));
    const users = [
      await mk('u_admin', 'admin', 'admin@cyberportal.local', 'ADMIN', 'Admin#CyberPortal2025', 'JBSWY3DPEHPK3PXP'),
      await mk('u_client', 'client', 'client@cyberportal.local', 'USER', 'Client#CyberPortal2025', 'KRSXG5CTMVRXEZLU')
    ];
    saveUsers(users);
    DB.set(K.tickets, [
      { id: 't_1', authorId: 'u_client', authorName: 'client', title: 'VPN inaccessible depuis ce matin', description: 'Impossible de me connecter au VPN de l\'entreprise depuis 8h. Erreur « timeout ».', priority: 'HAUTE', status: 'EN_COURS', createdAt: iso() },
      { id: 't_2', authorId: 'u_client', authorName: 'client', title: 'Demande de réinitialisation du 2FA', description: 'J\'ai changé de téléphone, merci de réinitialiser mon authentification TOTP.', priority: 'MOYENNE', status: 'OUVERT', createdAt: iso() }
    ]);
    DB.set(K.files, []);
    DB.set(K.logs, []);
    DB.set(K.settings, { secure: true, demo2fa: true });
    await log('INFO', 'SYSTEM_INIT', 'Base de démonstration initialisée (2 comptes, PBKDF2-SHA256 ' + CS.PBKDF2_ITER + ' itérations)', 'système');
  }

  /* ================================================================== *
   * Session, RBAC, inactivité
   * ================================================================== */
  async function createSession(user, mfa) {
    const token = CS.randomHex(32);
    const tokenHash = await CS.sha256Hex(token);
    const users = getUsers();
    const u = users.find((x) => x.id === user.id);
    u.sessionHash = tokenHash; u.lastLogin = iso();
    saveUsers(users);
    const session = { uid: u.id, token: token, mfa: !!mfa, created: Date.now(), last: Date.now() };
    SS.set(SESSION_KEY, session);
    SS.del(PENDING_KEY);
    state.user = u; state.session = session; state.lastActivity = Date.now(); state.mfaUserId = null;
    CS.csrf.issue(); refreshCsrf();
    updateNav();
  }

  async function validateSession() {
    const s = SS.get(SESSION_KEY, null);
    if (!s) return;
    const user = getUsers().find((u) => u.id === s.uid);
    const expired = Date.now() - s.last > CFG.IDLE_MS;
    const valid = user && user.sessionHash && user.sessionHash === await CS.sha256Hex(String(s.token)) &&
      (!isSecure() || s.mfa === true);
    if (!valid || expired) {
      SS.del(SESSION_KEY);
      if (user && expired) await log('INFO', 'SESSION_EXPIREE', 'Session expirée par inactivité', user.username);
      return;
    }
    state.user = user; state.session = s; state.lastActivity = s.last;
  }

  async function logout(reason) {
    const who = state.user ? state.user.username : null;
    if (who) {
      const users = getUsers();
      const u = users.find((x) => x.id === state.user.id);
      if (u) { u.sessionHash = null; saveUsers(users); }
      await log(reason === 'timeout' ? 'WARNING' : 'INFO',
        reason === 'timeout' ? 'SESSION_TIMEOUT' : 'LOGOUT',
        reason === 'timeout' ? 'Déconnexion automatique : 10 min d\'inactivité' : 'Déconnexion volontaire', who);
    }
    SS.del(SESSION_KEY); SS.del(PENDING_KEY);
    state.user = null; state.session = null; state.mfaUserId = null; state.regSecret = null;
    CS.csrf.issue(); refreshCsrf();
    showLoginStep(1);
    updateNav();
    go('#/login');
    if (reason === 'timeout') toast('Session expirée après 10 minutes d\'inactivité.', 'warn');
    else if (reason === 'mode') toast('Session fermée : le mode sécurisé exige une 2FA validée.', 'warn');
    else if (who) toast('Vous êtes déconnecté.', 'success');
  }

  function requireAdmin(action) {
    const u = currentUser();
    if (!u || u.role !== 'ADMIN') {
      log('CRITICAL', 'RBAC_VIOLATION', 'Action réservée ADMIN refusée : ' + action);
      toast('Accès refusé : droits administrateur requis.', 'error');
      return false;
    }
    return true;
  }

  function tick() {
    if (state.user) {
      const left = CFG.IDLE_MS - (Date.now() - state.lastActivity);
      const t = $('#idle-timer');
      t.textContent = fmtClock(left);
      t.parentElement.classList.toggle('warn', left < 60000);
      if (Date.now() - state.persistedAt > 5000 && state.session) {
        state.session.last = state.lastActivity; SS.set(SESSION_KEY, state.session); state.persistedAt = Date.now();
      }
      if (left <= 0) { logout('timeout'); return; }
      if (isSecure() && state.session && !state.session.mfa) { log('CRITICAL', '2FA_SESSION_REVOQUEE', 'Session sans 2FA révoquée (retour en mode sécurisé)'); logout('mode'); return; }
    }
    if (state.currentView === 'login') updateLockUI();
    refreshCodes();
  }

  function onActivity() { if (state.user) state.lastActivity = Date.now(); }

  /* ================================================================== *
   * Mode Sécurisé / Vulnérable
   * ================================================================== */
  function applyMode() {
    const sec = isSecure();
    document.body.dataset.mode = sec ? 'secure' : 'vulnerable';
    $('#mode-banner').hidden = sec;
    const chip = $('#mode-chip');
    chip.textContent = sec ? '🛡 Mode sécurisé' : '⚠ Mode vulnérable';
    chip.className = 'chip ' + (sec ? 'chip-ok' : 'chip-bad');
    $$('.captcha-row').forEach((r) => { r.hidden = !sec; });
    $('#captcha-a').required = sec; $('#reg-captcha-a').required = sec;
    $('#toggle-mode').checked = sec;
    $('#toggle-mode-label').textContent = sec ? 'Mode sécurisé (protections actives)' : 'MODE VULNÉRABLE (protections désactivées)';
    $('#toggle-demo2fa').checked = getSettings().demo2fa;
    renderProtectionTable();
  }

  function setMode(secure) {
    if (!requireAdmin('changement de mode')) { applyMode(); return; }
    const s = getSettings(); s.secure = secure; DB.set(K.settings, s);
    log(secure ? 'WARNING' : 'CRITICAL', 'MODE_CHANGE',
      secure ? 'Retour en MODE SÉCURISÉ - toutes les protections réactivées' : 'MODE VULNÉRABLE activé - protections XSS / brute-force / captcha / upload / 2FA désactivées');
    applyMode(); rerenderAll();
    toast(secure ? 'Mode sécurisé réactivé.' : 'Mode vulnérable activé (démonstration).', secure ? 'success' : 'warn');
  }

  function renderProtectionTable() {
    const sec = isSecure();
    const rows = [
      ['Hachage PBKDF2-SHA256 + sel', true, true], ['Protocole CSRF (jeton par formulaire)', true, true],
      ['Contrôle d\'accès RBAC (USER / ADMIN)', true, true], ['Expiration de session (10 min)', true, true],
      ['Filtre anti-XSS / anti-injection', sec], ['Anti-brute-force (verrou 15 min)', sec],
      ['Captcha mathématique', sec], ['Analyse Magic Bytes des fichiers', sec],
      ['2FA obligatoire (garde de route + anti-rejeu TOTP)', sec], ['Messages d\'erreur génériques (anti-énumération)', sec]
    ];
    const body = $('#protection-table'); body.replaceChildren();
    rows.forEach((r) => {
      const tr = el('tr'); tr.append(td(r[0]));
      const c = el('td'); c.append(el('span', 'badge ' + (r[1] ? 'st-ok' : 'st-bad'), r[1] ? 'ACTIF' : 'DÉSACTIVÉ'));
      tr.append(c); body.append(tr);
    });
  }

  /* ================================================================== *
   * Navigation / routeur
   * ================================================================== */
  const VIEWS = { '#/login': 'login', '#/register': 'register', '#/client': 'client', '#/admin': 'admin' };

  function go(hash) { if (location.hash === hash) route(); else location.hash = hash; }

  function updateNav() {
    const nav = $('#main-nav'); nav.replaceChildren();
    const add = (href, label) => {
      const a = el('a', 'nav-link', label); a.href = href;
      if (location.hash === href) a.classList.add('active');
      nav.append(a);
    };
    if (!state.user) { add('#/login', 'Connexion'); add('#/register', 'Inscription'); }
    else { add('#/client', 'Espace client'); if (state.user.role === 'ADMIN') add('#/admin', 'Admin SOC'); }
    const box = $('#session-box'); box.hidden = !state.user;
    if (state.user) {
      const chip = $('#user-chip'); chip.replaceChildren();
      chip.append(el('span', null, state.user.username), el('span', 'role ' + (state.user.role === 'ADMIN' ? 'admin' : ''), state.user.role));
    }
    $('#main-nav').classList.remove('open'); $('#nav-toggle').setAttribute('aria-expanded', 'false');
  }

  async function tryPendingBypass() {
    const p = SS.get(PENDING_KEY, null);
    if (!p) return false;
    const user = getUsers().find((u) => u.id === p.uid);
    if (!user) return false;
    if (isSecure()) {
      await log('CRITICAL', '2FA_BYPASS_BLOQUE', 'Accès à une page protégée tentée sans validation TOTP - bloqué (compte ' + user.username + ')', user.username);
      SS.del(PENDING_KEY); state.mfaUserId = null; showLoginStep(1);
      toast('Contournement 2FA bloqué : le second facteur est obligatoire.', 'error');
      return false;
    }
    await createSession(user, false);
    await log('CRITICAL', '2FA_CONTOURNEE', 'Accès obtenu SANS code TOTP via l\'URL (garde 2FA désactivée - mode vulnérable)', user.username);
    toast('⚠ 2FA contournée (mode vulnérable).', 'warn');
    return true;
  }

  async function route() {
    let target = VIEWS[location.hash] ? location.hash : '#/login';
    if ((target === '#/client' || target === '#/admin') && !state.user) {
      const bypassed = await tryPendingBypass();
      if (!bypassed) {
        if (!SS.get(PENDING_KEY, null) && !state.user) {
          await log('WARNING', 'ACCES_NON_AUTORISE', 'Accès à ' + target + ' sans session authentifiée', 'anonyme');
        }
        target = '#/login';
      }
    }
    if (target === '#/admin' && state.user) {
      const u = currentUser();
      if (!u || u.role !== 'ADMIN') {
        await log('HIGH', 'RBAC_VIOLATION', 'Tentative d\'accès au panneau ADMIN par un compte USER');
        toast('Accès refusé : espace réservé aux administrateurs.', 'error');
        target = '#/client';
      }
    }
    if ((target === '#/login' || target === '#/register') && state.user) {
      target = state.user.role === 'ADMIN' ? '#/admin' : '#/client';
    }
    if (location.hash !== target) history.replaceState(null, '', target);
    showView(VIEWS[target]);
  }

  function showView(name) {
    state.currentView = name;
    $$('.view').forEach((v) => { v.hidden = v.id !== 'view-' + name; });
    const titles = { login: 'Connexion', register: 'Inscription', client: 'Espace client', admin: 'Admin SOC' };
    document.title = titles[name] + ' · CyberPortal';
    updateNav();
    if (name === 'login') { renderCaptchas(); updateLockUI(); }
    if (name === 'register') renderCaptchas();
    if (name === 'client') { $('#client-name').textContent = state.user.username; renderTickets(); renderFiles(); renderAccount(); }
    if (name === 'admin') renderAdmin();
    const main = $('#main'); window.scrollTo({ top: 0 }); main.focus({ preventScroll: true });
  }

  function initTabs() {
    $$('.tabs').forEach((bar) => {
      const group = bar.dataset.group;
      bar.addEventListener('click', (e) => {
        const btn = e.target.closest('.tab'); if (!btn) return;
        $$('.tab', bar).forEach((b) => b.classList.toggle('active', b === btn));
        $$('.tab-panel[data-group="' + group + '"]').forEach((p) => { p.hidden = p.dataset.panel !== btn.dataset.tab; });
        if (group === 'admin') renderAdmin();
        if (group === 'client') { renderTickets(); renderFiles(); renderAccount(); }
      });
    });
  }

  function rerenderAll() {
    if (state.currentView === 'client') { renderTickets(); renderFiles(); renderAccount(); }
    if (state.currentView === 'admin') renderAdmin();
    renderCaptchas(); updateLockUI();
  }

  function refreshCsrf() { $$('input[name="csrf"]').forEach((i) => { i.value = CS.csrf.current(); }); }

  /* ================================================================== *
   * Captcha, verrouillage
   * ================================================================== */
  function renderCaptchas() {
    $('#captcha-q').textContent = state.captchaLogin.question;
    $('#reg-captcha-q').textContent = state.captchaReg.question;
    $('#captcha-a').value = ''; $('#reg-captcha-a').value = '';
  }

  const attemptKey = (n) => String(n).trim().toLowerCase().slice(0, 64);

  function updateLockUI() {
    const key = attemptKey($('#login-username').value);
    const att = key ? DB.get(K.attempts, {})[key] : null;
    const left = att && att.lockUntil ? att.lockUntil - Date.now() : 0;
    const locked = isSecure() && left > 0;
    $('#lock-alert').hidden = !locked;
    if (locked) $('#lock-timer').textContent = fmtClock(left);
    $('#login-submit').disabled = locked;
  }

  async function registerFailure(name, ctx) {
    const key = attemptKey(name);
    const all = DB.get(K.attempts, {});
    const keys = Object.keys(all);
    if (keys.length > 200) { keys.sort((a, b) => (all[a].last || 0) - (all[b].last || 0)).slice(0, 50).forEach((k) => delete all[k]); }
    const a = all[key] || { count: 0, lockUntil: 0 };
    if (a.lockUntil && a.lockUntil <= Date.now()) { a.count = 0; a.lockUntil = 0; }
    a.count++; a.last = Date.now();
    const shown = cut(name, 40);
    if (isSecure() && a.count >= CFG.MAX_ATTEMPTS) {
      a.lockUntil = Date.now() + CFG.LOCK_MS;
      await log('CRITICAL', 'BRUTE_FORCE', `${a.count} échecs consécutifs (${ctx}) : compte « ${shown} » verrouillé 15 minutes`, shown);
    } else if (!isSecure() && a.count % CFG.MAX_ATTEMPTS === 0) {
      await log('CRITICAL', 'BRUTE_FORCE_NON_BLOQUE', `${a.count} échecs sur « ${shown} » : AUCUN verrouillage (protection désactivée)`, shown);
    } else {
      await log('WARNING', 'LOGIN_ECHEC', `Échec d'authentification (${ctx}) - tentative ${a.count}`, shown);
    }
    all[key] = a; DB.set(K.attempts, all);
    return a;
  }

  function clearAttempts(name) {
    const all = DB.get(K.attempts, {}); delete all[attemptKey(name)]; DB.set(K.attempts, all);
  }

  /* ================================================================== *
   * Authentification
   * ================================================================== */
  function showLoginStep(n) {
    $('#login-form').hidden = n !== 1;
    $('#mfa-form').hidden = n !== 2;
    if (n === 2) { $('#mfa-code').value = ''; setMsg($('#mfa-error'), ''); refreshCodes(); setTimeout(() => $('#mfa-code').focus(), 50); }
  }

  async function onLogin(e) {
    e.preventDefault();
    const f = e.target; const err = $('#login-error'); setMsg(err, '');
    if (!CS.csrf.verify(f.elements.csrf.value)) {
      await log('HIGH', 'CSRF_INVALIDE', 'Jeton CSRF invalide sur le formulaire de connexion');
      setMsg(err, 'Jeton CSRF invalide. Rechargez la page.'); return;
    }
    const username = CS.stripControl(f.elements.username.value).trim();
    const password = f.elements.password.value;
    if (!username || !password) { setMsg(err, 'Renseignez les deux champs.'); return; }
    const secure = isSecure();
    const btn = $('#login-submit'); btn.disabled = true;
    try {
      if (secure) {
        const att = DB.get(K.attempts, {})[attemptKey(username)];
        if (att && att.lockUntil > Date.now()) {
          await log('WARNING', 'LOGIN_BLOQUE', 'Tentative de connexion sur un compte verrouillé', cut(username, 40));
          setMsg(err, 'Compte verrouillé. Patientez avant de réessayer.'); return;
        }
        if (!state.captchaLogin.verify(f.elements.captcha.value)) {
          await log('WARNING', 'CAPTCHA_ECHEC', 'Captcha incorrect lors de la connexion', cut(username, 40));
          setMsg(err, 'Captcha incorrect.'); renderCaptchas(); return;
        }
        const inj = CS.detectAttack(username);
        if (inj.length) {
          await log('HIGH', inj[0].type + '_BLOQUE', 'Injection bloquée dans le champ identifiant : ' + cut(username, 80) + ' [' + inj.map((i) => i.id).join(',') + ']', 'anonyme');
          setMsg(err, 'Saisie refusée : caractères non autorisés.'); renderCaptchas(); return;
        }
      }
      const user = getUsers().find((u) => u.username.toLowerCase() === username.toLowerCase());
      let ok = false;
      if (user) ok = await CS.verifyPassword(password, user);
      else if (secure) await CS.dummyVerify(password);
      if (!ok) {
        const a = await registerFailure(username, user ? 'mot de passe' : 'compte inconnu');
        f.elements.password.value = '';
        if (secure) {
          setMsg(err, a.lockUntil > Date.now() ? 'Trop de tentatives : compte verrouillé 15 minutes.' : `Identifiants invalides. Tentative ${a.count}/${CFG.MAX_ATTEMPTS}.`);
          renderCaptchas();
        } else {
          setMsg(err, (user ? 'Mot de passe incorrect pour ce compte.' : 'Utilisateur inconnu.') + ` (tentative n°${a.count}, aucune limite)`);
        }
        return;
      }
      clearAttempts(username);
      SS.set(PENDING_KEY, { uid: user.id, ts: Date.now() });
      state.mfaUserId = user.id;
      await log('INFO', 'LOGIN_PWD_OK', 'Mot de passe valide - en attente du code TOTP', user.username);
      f.elements.password.value = '';
      showLoginStep(2);
    } finally {
      btn.disabled = false;
      updateLockUI();   // ré-applique l'état verrouillé si nécessaire
    }
  }

  async function onMfa(e) {
    e.preventDefault();
    const f = e.target; const err = $('#mfa-error'); setMsg(err, '');
    if (!CS.csrf.verify(f.elements.csrf.value)) {
      await log('HIGH', 'CSRF_INVALIDE', 'Jeton CSRF invalide sur le formulaire 2FA'); setMsg(err, 'Jeton CSRF invalide.'); return;
    }
    const secure = isSecure();
    const p = SS.get(PENDING_KEY, null);
    const user = p ? getUsers().find((u) => u.id === p.uid) : null;
    if (!user || (secure && Date.now() - p.ts > CFG.PENDING_MS)) {
      SS.del(PENDING_KEY); showLoginStep(1); setMsg($('#login-error'), 'Étape expirée, recommencez la connexion.'); return;
    }
    const att = DB.get(K.attempts, {})[attemptKey(user.username)];
    if (secure && att && att.lockUntil > Date.now()) { setMsg(err, 'Compte verrouillé (trop d\'échecs).'); return; }
    const code = f.elements.code.value.trim();
    if (!/^\d{6}$/.test(code)) { setMsg(err, 'Le code doit contenir exactement 6 chiffres.'); return; }
    const step = await CS.totp.verify(user.totpSecret, code, 1);
    const replay = secure && step !== null && step <= (user.lastTotpStep || 0);
    if (step === null || replay) {
      const a = await registerFailure(user.username, replay ? 'rejeu TOTP' : 'code TOTP');
      f.elements.code.value = '';
      setMsg(err, replay ? 'Code déjà utilisé (anti-rejeu). Attendez le code suivant.' :
        (a.lockUntil > Date.now() ? 'Trop d\'échecs : compte verrouillé 15 minutes.' : 'Code incorrect.'));
      return;
    }
    if (secure) { const users = getUsers(); users.find((u) => u.id === user.id).lastTotpStep = step; saveUsers(users); }
    await createSession(user, true);
    await log('INFO', 'LOGIN_OK', 'Connexion réussie avec 2FA (rôle ' + user.role + ')', user.username);
    toast('Bienvenue ' + user.username + ' 👋', 'success');
    f.reset(); refreshCsrf(); showLoginStep(1);
    go(user.role === 'ADMIN' ? '#/admin' : '#/client');
  }

  async function onRegister(e) {
    e.preventDefault();
    const f = e.target; const err = $('#register-error'); setMsg(err, '');
    if (!CS.csrf.verify(f.elements.csrf.value)) {
      await log('HIGH', 'CSRF_INVALIDE', 'Jeton CSRF invalide sur l\'inscription'); setMsg(err, 'Jeton CSRF invalide.'); return;
    }
    const username = CS.stripControl(f.elements.username.value).trim();
    const email = CS.stripControl(f.elements.email.value).trim();
    const pw = f.elements.password.value; const confirm = f.elements.confirm.value;
    const secure = isSecure();
    if (secure && !state.captchaReg.verify(f.elements.captcha.value)) {
      await log('WARNING', 'CAPTCHA_ECHEC', 'Captcha incorrect lors de l\'inscription', 'anonyme');
      setMsg(err, 'Captcha incorrect.'); renderCaptchas(); return;
    }
    if (!/^[A-Za-z0-9_-]{3,20}$/.test(username)) { setMsg(err, 'Nom d\'utilisateur invalide (3-20 caractères : lettres, chiffres, _ ou -).'); return; }
    if (!/^[^\s@<>"']+@[^\s@<>"']+\.[A-Za-z]{2,}$/.test(email)) { setMsg(err, 'Adresse e-mail invalide.'); return; }
    const inj = CS.detectAttack(username + ' ' + email);
    if (inj.length) {
      await log('HIGH', inj[0].type + '_BLOQUE', 'Injection bloquée à l\'inscription : ' + cut(username + ' ' + email, 80), 'anonyme');
      setMsg(err, 'Saisie refusée.'); return;
    }
    const ev = CS.evaluatePassword(pw);
    if (!ev.valid) { setMsg(err, 'Le mot de passe ne respecte pas la politique de sécurité.'); return; }
    if (pw !== confirm) { setMsg(err, 'Les mots de passe ne correspondent pas.'); return; }
    if (!f.elements.consent.checked) { setMsg(err, 'Le consentement RGPD est obligatoire.'); return; }
    if (getUsers().some((u) => u.username.toLowerCase() === username.toLowerCase())) { setMsg(err, 'Ce nom d\'utilisateur est déjà pris.'); return; }

    const secret = CS.totp.generateSecret();
    const rec = Object.assign({
      id: 'u_' + CS.randomHex(6), username: username, email: email, role: 'USER',   // le rôle est TOUJOURS USER à l'inscription
      totpSecret: secret, lastTotpStep: 0, consent: { accepted: true, version: '1.0', ts: iso() },
      createdAt: iso(), lastLogin: null, sessionHash: null
    }, await CS.hashPassword(pw));
    const users = getUsers(); users.push(rec); saveUsers(users);
    await log('INFO', 'REGISTER', 'Nouveau compte créé (rôle USER, consentement RGPD enregistré)', username);
    state.regSecret = secret;
    $('#reg-secret').textContent = secret;
    $('#reg-uri').textContent = CS.totp.uri(secret, username);
    f.hidden = true; $('#register-success').hidden = false;
    refreshCodes();
    f.reset(); updatePasswordMeter('');
  }

  async function refreshCodes() {
    const left = CS.totp.secondsLeft();
    const demo = getSettings().demo2fa;
    try {
      if (state.regSecret && !$('#register-success').hidden) $('#reg-code').textContent = await CS.totp.code(state.regSecret);
      if (state.mfaUserId && !$('#mfa-form').hidden) {
        const u = getUsers().find((x) => x.id === state.mfaUserId);
        const hint = $('#mfa-hint');
        hint.hidden = !(demo && u);
        if (demo && u) hint.textContent = `Mode démo - code actuel : ${await CS.totp.code(u.totpSecret)} (expire dans ${left} s). Sur un vrai déploiement ce code n'est jamais affiché.`;
      }
      if (state.currentView === 'client' && state.accReveal && state.user) {
        const u = currentUser();
        if (u) $('#acc-code').textContent = await CS.totp.code(u.totpSecret) + ' (' + left + ' s)';
      }
    } catch (_) { /* ignore */ }
  }

  function updatePasswordMeter(pw) {
    const ev = CS.evaluatePassword(pw);
    $('#pw-meter').dataset.score = String(ev.score);
    $('#pw-label').textContent = pw ? 'Robustesse : ' + ev.label : '-';
    $('#pw-entropy').textContent = pw ? '≈ ' + ev.entropy + ' bits d\'entropie' : '';
    $$('#pw-rules li').forEach((li) => li.classList.toggle('ok', !!ev.checks[li.dataset.rule]));
  }

  /* ================================================================== *
   * Tickets
   * ================================================================== */
  const PAYLOADS = {
    xss1: { title: 'Problème d\'imprimante', desc: '<img src=x onerror="alert(\'XSS exécuté ! Cookie/session volés en vrai…\')">' },
    xss2: { title: 'Bug page d\'accueil', desc: '<script>alert("XSS")<\/script>' },
    sqli: { title: "admin' OR 1=1 --", desc: "' UNION SELECT username, password FROM users --" }
  };

  async function onTicket(e) {
    e.preventDefault();
    const f = e.target; const err = $('#ticket-error'); setMsg(err, '');
    const u = currentUser(); if (!u) return;
    if (!CS.csrf.verify(f.elements.csrf.value)) {
      await log('HIGH', 'CSRF_INVALIDE', 'Jeton CSRF invalide sur la création de ticket'); setMsg(err, 'Jeton CSRF invalide.'); return;
    }
    let title = f.elements.title.value; let desc = f.elements.description.value;
    const prio = f.elements.priority.value;
    if (!PRIOS.includes(prio)) { setMsg(err, 'Priorité invalide.'); return; }
    if (isSecure()) { title = CS.stripControl(title).trim(); desc = CS.stripControl(desc).trim(); }
    if (title.length < 3 || title.length > 100) { setMsg(err, 'Titre : 3 à 100 caractères.'); return; }
    if (desc.length < 5 || desc.length > 2000) { setMsg(err, 'Description : 5 à 2000 caractères.'); return; }
    const inj = CS.detectAttack(title + '\n' + desc);
    if (inj.length) {
      if (isSecure()) {
        await log('HIGH', inj[0].type + '_BLOQUE', 'Payload malveillant bloqué dans un ticket : ' + cut(title + ' ' + desc, 100) + ' [' + inj.map((i) => i.id).join(',') + ']');
        setMsg(err, '🛡 Contenu refusé : ' + inj[0].type + ' détecté (' + inj[0].id + '). L\'incident a été journalisé.');
        toast('Attaque ' + inj[0].type + ' bloquée et journalisée.', 'error');
        return;
      }
      await log('CRITICAL', inj[0].type + '_ACCEPTE', 'Payload ' + inj[0].type + ' ACCEPTÉ sans filtrage (mode vulnérable) : ' + cut(title + ' ' + desc, 100));
    }
    const tickets = getTickets();
    tickets.unshift({ id: 't_' + CS.randomHex(5), authorId: u.id, authorName: u.username, title: title, description: desc, priority: prio, status: 'OUVERT', createdAt: iso() });
    DB.set(K.tickets, tickets);
    if (!inj.length) await log('INFO', 'TICKET_CREE', 'Ticket créé : ' + cut(title, 60));
    f.reset(); refreshCsrf(); toast('Ticket envoyé.', 'success');
    renderTickets();
  }

  function ticketCard(t, admin) {
    const prio = PRIOS.includes(t.priority) ? t.priority : 'BASSE';
    const status = STATUSES.includes(t.status) ? t.status : 'OUVERT';
    const art = el('article', 'ticket prio-' + prio.toLowerCase());
    const head = el('header');
    const h = el('h3'); setUserContent(h, t.title);
    const right = el('div', 'ticket-meta');
    right.append(el('span', 'badge', prio));
    if (admin) {
      const sel = el('select'); sel.setAttribute('aria-label', 'Statut du ticket');
      STATUSES.forEach((s) => { const o = el('option', null, s); o.value = s; if (s === status) o.selected = true; sel.append(o); });
      sel.addEventListener('change', () => {
        if (!requireAdmin('changement de statut')) return;
        const all = getTickets(); const x = all.find((y) => y.id === t.id);
        if (x && STATUSES.includes(sel.value)) { x.status = sel.value; DB.set(K.tickets, all); log('INFO', 'TICKET_STATUT', 'Ticket ' + t.id + ' → ' + sel.value); toast('Statut mis à jour.', 'success'); }
      });
      right.append(sel);
    } else right.append(el('span', 'badge st-warn', status));
    head.append(h, right);
    const desc = el('p', 'ticket-desc'); setUserContent(desc, t.description);
    const meta = el('div', 'ticket-meta');
    meta.append(el('span', null, '👤 ' + t.authorName), el('span', null, '🕒 ' + fmtDate(t.createdAt)), el('span', null, '#' + t.id));
    const del = el('button', 'btn ghost small', 'Supprimer'); del.type = 'button';
    del.addEventListener('click', () => deleteTicket(t.id));
    meta.append(del);
    art.append(head, desc, meta);
    return art;
  }

  function deleteTicket(id) {
    const u = currentUser(); const all = getTickets(); const t = all.find((x) => x.id === id);
    if (!u || !t) return;
    if (t.authorId !== u.id && u.role !== 'ADMIN') { log('CRITICAL', 'IDOR_BLOQUE', 'Suppression du ticket ' + id + ' refusée (non propriétaire)'); toast('Accès refusé.', 'error'); return; }
    DB.set(K.tickets, all.filter((x) => x.id !== id));
    log('INFO', 'TICKET_SUPPR', 'Ticket supprimé : ' + id); renderTickets(); if (state.currentView === 'admin') renderAdmin();
  }

  function renderTickets() {
    const u = currentUser(); if (!u) return;
    const mine = getTickets().filter((t) => t.authorId === u.id);
    $('#ticket-count').textContent = String(mine.length);
    const box = $('#ticket-list'); box.replaceChildren();
    if (!mine.length) box.append(el('p', 'empty', 'Aucun ticket pour le moment.'));
    mine.forEach((t) => box.append(ticketCard(t, false)));
  }

  /* ================================================================== *
   * Coffre-fort de fichiers
   * ================================================================== */
  function demoFile(kind) {
    const text = (s) => new TextEncoder().encode(s);
    const pdf = '%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 200 100]>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n';
    switch (kind) {
      case 'real-pdf': return new File([text(pdf)], 'rapport_incident.pdf', { type: 'application/pdf' });
      case 'real-png': return new File([CS.b64ToBytes('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==')], 'capture.png', { type: 'image/png' });
      case 'fake-pdf': return new File([new Uint8Array([0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00]), text('This program cannot be run in DOS mode.')], 'facture_2025.pdf', { type: 'application/pdf' });
      case 'webshell-jpg': return new File([text('<?php system($_GET["cmd"]); ?>')], 'photo_profil.jpg', { type: 'image/jpeg' });
      case 'polyglot': return new File([text(pdf + '<?php eval(base64_decode($_POST["x"])); ?>')], 'document.php.pdf', { type: 'application/pdf' });
      default: return null;
    }
  }

  function showAnalysis(a, secure) {
    const box = $('#file-analysis'); box.replaceChildren(); box.hidden = false;
    const accepted = secure ? a.ok : true;
    box.className = 'analysis ' + (a.ok ? 'ok' : 'ko');
    box.append(el('h3', null, a.ok ? '✔ Fichier conforme' : (secure ? '⛔ Fichier bloqué' : '⚠ Fichier DANGEREUX accepté (filtre désactivé)')));
    box.append(el('div', null, `Nom : ${a.name} · Extension déclarée : .${a.ext || '?'} · Taille : ${a.size} octets`));
    box.append(el('div', null, 'Octets d\'en-tête (hex) :'));
    box.append(el('code', 'hex', a.headHex || '(vide)'));
    box.append(el('div', null, `Type réel détecté : ${a.detected}` + (a.expected ? ` · Type attendu pour .${a.ext} : ${a.expected}` : '')));
    if (a.reasons.length) {
      const ul = el('ul'); a.reasons.forEach((r) => ul.append(el('li', null, r))); box.append(ul);
    }
    if (!accepted) box.append(el('p', 'muted small', 'Aucune donnée n\'a été enregistrée.'));
  }

  async function processFile(file) {
    const u = currentUser(); if (!u) return;
    const secure = isSecure();
    if (file.size > CFG.MAX_UPLOAD_HARD) { toast('Fichier > 2 Mo refusé (limite technique du LocalStorage).', 'error'); return; }
    const a = await CS.analyzeFile(file);
    showAnalysis(a, secure);
    if (secure && !a.ok) {
      await log('HIGH', 'UPLOAD_SUSPECT', `Upload bloqué « ${cut(file.name, 50)} » : ${a.reasons.join(' ; ')} [en-tête ${a.headHex.split(' ').slice(0, 8).join(' ')}]`);
      toast('Fichier malveillant bloqué : ' + (a.reasons[0] || ''), 'error'); return;
    }
    if (!a.ok) await log('CRITICAL', 'UPLOAD_DANGEREUX_ACCEPTE', `Fichier non conforme ACCEPTÉ « ${cut(file.name, 50)} » (${a.detected}) - filtre désactivé`);
    else await log('INFO', 'UPLOAD_OK', `Fichier déposé « ${cut(file.name, 50)} » (${a.detected}, ${a.size} octets)`);
    const rec = {
      id: 'f_' + CS.randomHex(6), ownerId: u.id, ownerName: u.username, name: CS.sanitizeFilename(file.name), size: a.size,
      detected: a.detected, flagged: !a.ok, sha256: await CS.sha256Hex(a.bytes), data: CS.bytesToB64(a.bytes), uploadedAt: iso()
    };
    const files = getFiles(); files.push(rec);
    if (!DB.set(K.files, files)) { toast('Quota LocalStorage dépassé : supprimez des fichiers.', 'error'); return; }
    renderFiles();
    toast('Fichier enregistré dans le coffre-fort.', a.ok ? 'success' : 'warn');
  }

  async function handleFiles(list) { for (const f of Array.from(list)) await processFile(f); }

  async function downloadFile(id) {
    const u = currentUser(); const rec = getFiles().find((f) => f.id === id);
    if (!u || !rec) return;
    if (rec.ownerId !== u.id && u.role !== 'ADMIN') {
      await log('CRITICAL', 'IDOR_BLOQUE', 'Téléchargement refusé du fichier ' + id + ' (non propriétaire)'); toast('Accès refusé.', 'error'); return;
    }
    const bytes = CS.b64ToBytes(rec.data);
    if (isSecure()) {
      if (await CS.sha256Hex(bytes) !== rec.sha256) {
        await log('CRITICAL', 'INTEGRITE_FICHIER', 'Empreinte SHA-256 invalide pour ' + rec.name + ' : fichier altéré'); toast('Intégrité compromise : téléchargement bloqué.', 'error'); return;
      }
      const a = CS.analyzeBytes(rec.name, bytes);
      if (!a.ok) {
        await log('HIGH', 'DOWNLOAD_BLOQUE', 'Téléchargement bloqué (fichier non conforme) : ' + rec.name); toast('Téléchargement bloqué : fichier non conforme.', 'error'); return;
      }
    } else {
      await log('WARNING', 'DOWNLOAD_NON_VERIFIE', 'Téléchargement sans contrôle d\'intégrité : ' + rec.name);
    }
    download(rec.name, 'application/octet-stream', bytes);   // type neutre : jamais d'exécution dans le navigateur
    await log('INFO', 'DOWNLOAD_OK', 'Fichier téléchargé : ' + rec.name);
  }

  function deleteFile(id) {
    const u = currentUser(); const files = getFiles(); const f = files.find((x) => x.id === id);
    if (!u || !f) return;
    if (f.ownerId !== u.id && u.role !== 'ADMIN') { log('CRITICAL', 'IDOR_BLOQUE', 'Suppression du fichier ' + id + ' refusée'); toast('Accès refusé.', 'error'); return; }
    DB.set(K.files, files.filter((x) => x.id !== id));
    log('INFO', 'FICHIER_SUPPR', 'Fichier supprimé : ' + f.name); renderFiles();
  }

  function renderFiles() {
    const u = currentUser(); if (!u) return;
    const list = getFiles().filter((f) => u.role === 'ADMIN' || f.ownerId === u.id);
    $('#file-count').textContent = String(list.length);
    const body = $('#file-list'); body.replaceChildren();
    if (!list.length) { const tr = el('tr'); const c = el('td', 'empty', 'Coffre-fort vide.'); c.colSpan = 6; tr.append(c); body.append(tr); return; }
    list.forEach((f) => {
      const tr = el('tr');
      const name = el('td'); name.append(el('span', null, f.name)); if (f.flagged) { name.append(' ', el('span', 'badge st-bad', '⚠ DANGEREUX')); }
      tr.append(name, td(f.ownerName), td(f.detected), td((f.size / 1024).toFixed(1) + ' Ko'), td(f.sha256.slice(0, 12) + '…', 'mono'));
      const act = el('td'); const wrap = el('div', 'actions');
      const dl = el('button', 'btn ghost small', '⬇'); dl.type = 'button'; dl.title = 'Télécharger'; dl.setAttribute('aria-label', 'Télécharger ' + f.name);
      dl.addEventListener('click', () => downloadFile(f.id));
      const rm = el('button', 'btn ghost small', '🗑'); rm.type = 'button'; rm.title = 'Supprimer'; rm.setAttribute('aria-label', 'Supprimer ' + f.name);
      rm.addEventListener('click', () => deleteFile(f.id));
      wrap.append(dl, rm); act.append(wrap); tr.append(act); body.append(tr);
    });
  }

  /* ================================================================== *
   * Compte & RGPD
   * ================================================================== */
  function renderAccount() {
    const u = currentUser(); if (!u) return;
    const dl = $('#acc-info'); dl.replaceChildren();
    [['Identifiant', u.username], ['E-mail', u.email], ['Rôle', u.role], ['Créé le', fmtDate(u.createdAt)],
      ['Dernière connexion', u.lastLogin ? fmtDate(u.lastLogin) : '-'], ['Algorithme', `${u.algo} · ${u.iter} itérations`],
      ['Consentement RGPD', u.consent ? 'v' + u.consent.version + ' - ' + fmtDate(u.consent.ts) : '-']]
      .forEach((r) => { dl.append(el('dt', null, r[0]), el('dd', null, r[1])); });
    $('#acc-secret').textContent = state.accReveal ? u.totpSecret : '••••••••••••••••';
    $('#acc-code-box').hidden = !state.accReveal;
    $('#btn-reveal-2fa').textContent = state.accReveal ? 'Masquer le secret' : 'Afficher le secret';
    refreshCodes();
  }

  function exportMyData() {
    const u = currentUser(); if (!u) return;
    const data = {
      exported_at: iso(), legal_basis: 'RGPD art. 15 & 20',
      profile: { id: u.id, username: u.username, email: u.email, role: u.role, createdAt: u.createdAt, lastLogin: u.lastLogin, consent: u.consent },
      tickets: getTickets().filter((t) => t.authorId === u.id),
      files: getFiles().filter((f) => f.ownerId === u.id).map((f) => ({ id: f.id, name: f.name, size: f.size, type: f.detected, sha256: f.sha256, uploadedAt: f.uploadedAt }))
    };
    download('mes_donnees_cyberportal_' + stamp() + '.json', 'application/json', JSON.stringify(data, null, 2));
    log('INFO', 'RGPD_EXPORT', 'Export des données personnelles (portabilité)');
  }

  async function eraseMyData() {
    const u = currentUser(); if (!u) return;
    const users = getUsers();
    if (u.role === 'ADMIN' && users.filter((x) => x.role === 'ADMIN').length <= 1) {
      toast('Impossible : vous êtes le dernier administrateur.', 'error'); return;
    }
    DB.set(K.users, users.filter((x) => x.id !== u.id));
    DB.set(K.tickets, getTickets().filter((t) => t.authorId !== u.id));
    DB.set(K.files, getFiles().filter((f) => f.ownerId !== u.id));
    clearAttempts(u.username);
    await log('INFO', 'RGPD_EFFACEMENT', 'Droit à l\'oubli exercé : compte ' + u.id + ' et données associées supprimés', 'anonymisé-' + u.id.slice(-4));
    $('#dlg-erase').close();
    SS.del(SESSION_KEY); state.user = null; state.session = null; state.accReveal = false;
    updateNav(); go('#/login');
    toast('Vos données ont été définitivement supprimées.', 'success');
  }

  /* ================================================================== *
   * Panneau Admin SOC
   * ================================================================== */
  const BLOCKED_RE = /BLOQUE|^BRUTE_FORCE$|UPLOAD_SUSPECT|RBAC|CSRF|CAPTCHA/;

  function renderAdmin() {
    if (!state.user) return;
    const u = currentUser();
    if (!u || u.role !== 'ADMIN') return;
    const active = $('.tabs[data-group="admin"] .tab.active').dataset.tab;
    renderStats();
    if (active === 'soc') renderLogs();
    if (active === 'users') renderUsers();
    if (active === 'tickets') renderAdminTickets();
    if (active === 'settings') applyMode();
  }

  function renderStats() {
    const logs = DB.get(K.logs, []);
    const attempts = DB.get(K.attempts, {});
    $('#stat-total').textContent = String(logs.length);
    $('#stat-critical').textContent = String(logs.filter((l) => l.level === 'CRITICAL').length);
    $('#stat-blocked').textContent = String(logs.filter((l) => BLOCKED_RE.test(l.type)).length);
    $('#stat-locked').textContent = String(Object.values(attempts).filter((a) => a.lockUntil > Date.now()).length);
  }

  function filteredLogs() {
    const lvl = $('#log-level').value; const q = $('#log-search').value.trim().toLowerCase();
    return DB.get(K.logs, []).filter((l) => (!lvl || l.level === lvl) &&
      (!q || (l.user + ' ' + l.type + ' ' + l.message).toLowerCase().includes(q)));
  }

  function renderLogs() {
    const body = $('#log-body'); body.replaceChildren();
    const logs = filteredLogs().slice().reverse().slice(0, 300);
    if (!logs.length) { const tr = el('tr'); const c = el('td', 'empty', 'Aucun événement.'); c.colSpan = 7; tr.append(c); body.append(tr); return; }
    const LV = ['INFO', 'WARNING', 'HIGH', 'CRITICAL'];
    logs.forEach((l) => {          // Les logs sont TOUJOURS affichés via textContent (jamais interprétés comme HTML)
      const tr = el('tr');
      const lv = el('td'); lv.append(el('span', 'badge lvl-' + (LV.includes(l.level) ? l.level.toLowerCase() : 'info'), l.level));
      const md = el('td'); md.append(el('span', 'badge ' + (l.mode === 'SECURE' ? 'st-ok' : 'st-bad'), l.mode === 'SECURE' ? 'SÉCURISÉ' : 'VULNÉRABLE'));
      tr.append(td(String(l.id)), td(fmtDate(l.ts)), lv, td(l.type, 'mono'), td(l.user), td(l.message), md);
      body.append(tr);
    });
  }

  function renderUsers() {
    const me = currentUser(); const body = $('#users-body'); body.replaceChildren();
    const attempts = DB.get(K.attempts, {});
    getUsers().forEach((u) => {
      const tr = el('tr');
      const att = attempts[attemptKey(u.username)];
      const locked = att && att.lockUntil > Date.now();
      const role = el('td'); role.append(el('span', 'role ' + (u.role === 'ADMIN' ? 'admin' : ''), u.role));
      const st = el('td'); st.append(el('span', 'badge ' + (locked ? 'st-bad' : 'st-ok'), locked ? '🔒 Verrouillé ' + fmtClock(att.lockUntil - Date.now()) : 'Actif'));
      const act = el('td'); const wrap = el('div', 'actions');
      const unlock = el('button', 'btn ghost small', 'Déverrouiller'); unlock.type = 'button';
      unlock.addEventListener('click', () => {
        if (!requireAdmin('déverrouillage')) return;
        clearAttempts(u.username); log('INFO', 'ADMIN_UNLOCK', 'Compte déverrouillé : ' + u.username); renderAdmin(); toast('Compte déverrouillé.', 'success');
      });
      wrap.append(unlock);
      if (u.id !== me.id) {
        const del = el('button', 'btn danger small', 'Supprimer'); del.type = 'button';
        del.addEventListener('click', () => {
          if (!requireAdmin('suppression d\'utilisateur')) return;
          if (!confirm('Supprimer ' + u.username + ' et toutes ses données ?')) return;
          DB.set(K.users, getUsers().filter((x) => x.id !== u.id));
          DB.set(K.tickets, getTickets().filter((t) => t.authorId !== u.id));
          DB.set(K.files, getFiles().filter((f) => f.ownerId !== u.id));
          log('WARNING', 'ADMIN_DELETE_USER', 'Utilisateur supprimé par l\'administrateur : ' + u.username); renderAdmin();
        });
        wrap.append(del);
      }
      act.append(wrap);
      tr.append(td(u.username), td(u.email), role, st, td(u.lastLogin ? fmtDate(u.lastLogin) : '-'), act);
      body.append(tr);
    });
  }

  function renderAdminTickets() {
    const box = $('#admin-ticket-list'); box.replaceChildren();
    const all = getTickets();
    if (!all.length) box.append(el('p', 'empty', 'Aucun ticket.'));
    all.forEach((t) => box.append(ticketCard(t, true)));
  }

  function exportLogs(kind) {
    if (!requireAdmin('export des logs')) return;
    const logs = filteredLogs();
    if (kind === 'csv') {
      const cell = (v) => { let s = String(v == null ? '' : v); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
      const cols = ['id', 'ts', 'level', 'type', 'user', 'message', 'mode', 'hash'];
      const csv = '\ufeff' + cols.join(';') + '\r\n' + logs.map((l) => cols.map((c) => cell(l[c])).join(';')).join('\r\n');
      download('security_logs_' + stamp() + '.csv', 'text/csv;charset=utf-8', csv);
    } else {
      download('security_logs_' + stamp() + '.json', 'application/json', JSON.stringify({ exported_at: iso(), exported_by: state.user.username, count: logs.length, logs: logs }, null, 2));
    }
    log('INFO', 'EXPORT_LOGS', 'Export des journaux au format ' + kind.toUpperCase() + ' (' + logs.length + ' entrées)');
    toast('Export ' + kind.toUpperCase() + ' téléchargé.', 'success');
  }

  async function onVerifyLogs() {
    if (!requireAdmin('vérification d\'intégrité')) return;
    await logQueue;
    const r = await verifyLogChain(); const box = $('#log-integrity'); box.hidden = false;
    box.className = 'alert ' + (r.ok ? 'info' : 'danger');
    box.textContent = r.ok ? `✔ Chaîne de hachage SHA-256 intègre (${r.count} entrées vérifiées).` : `✖ Intégrité compromise à l'entrée #${r.at} : ${r.reason}.`;
    if (!r.ok) log('CRITICAL', 'LOG_TAMPERING', 'Altération du journal détectée à l\'entrée #' + r.at + ' : ' + r.reason);
  }

  async function onClearLogs() {
    if (!requireAdmin('purge des logs')) return;
    if (!confirm('Purger tout le journal de sécurité ?')) return;
    DB.set(K.logs, []);
    await log('WARNING', 'LOGS_PURGE', 'Journal de sécurité purgé par l\'administrateur');
    $('#log-integrity').hidden = true; renderAdmin();
  }

  function resetDemo() {
    if (!requireAdmin('réinitialisation')) return;
    if (!confirm('Effacer toutes les données et recréer les comptes par défaut ?')) return;
    Object.keys(localStorage).filter((k) => k.startsWith('cyberportal.')).forEach((k) => localStorage.removeItem(k));
    sessionStorage.clear(); location.hash = '#/login'; location.reload();
  }

  /* ================================================================== *
   * Liaison des événements
   * ================================================================== */
  function bind() {
    $('#login-form').addEventListener('submit', onLogin);
    $('#mfa-form').addEventListener('submit', onMfa);
    $('#register-form').addEventListener('submit', onRegister);
    $('#ticket-form').addEventListener('submit', onTicket);
    $('#login-username').addEventListener('input', updateLockUI);
    $('#mfa-cancel').addEventListener('click', () => { SS.del(PENDING_KEY); state.mfaUserId = null; showLoginStep(1); });
    $('#toggle-pwd').addEventListener('click', () => {
      const i = $('#login-password'); i.type = i.type === 'password' ? 'text' : 'password';
    });
    $('#captcha-refresh').addEventListener('click', () => { state.captchaLogin.generate(); renderCaptchas(); });
    $('#reg-captcha-refresh').addEventListener('click', () => { state.captchaReg.generate(); renderCaptchas(); });
    $('#reg-password').addEventListener('input', (e) => updatePasswordMeter(e.target.value));
    $('#reg-goto-login').addEventListener('click', () => {
      state.regSecret = null; $('#register-success').hidden = true; $('#register-form').hidden = false;
    });
    $$('[data-fill]').forEach((b) => b.addEventListener('click', () => {
      $('#login-username').value = b.dataset.user; $('#login-password').value = b.dataset.pass; updateLockUI(); $('#captcha-a').focus();
    }));
    $$('[data-payload]').forEach((b) => b.addEventListener('click', () => {
      const p = PAYLOADS[b.dataset.payload]; $('#t-title').value = p.title; $('#t-desc').value = p.desc;
    }));
    $$('[data-demo-file]').forEach((b) => b.addEventListener('click', () => { const f = demoFile(b.dataset.demoFile); if (f) handleFiles([f]); }));
    $('#file-input').addEventListener('change', (e) => { handleFiles(e.target.files); e.target.value = ''; });
    const dz = $('#drop-zone');
    ['dragenter', 'dragover'].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.add('over'); }));
    ['dragleave', 'drop'].forEach((ev) => dz.addEventListener(ev, (e) => { e.preventDefault(); dz.classList.remove('over'); }));
    dz.addEventListener('drop', (e) => { if (e.dataTransfer && e.dataTransfer.files) handleFiles(e.dataTransfer.files); });

    $('#btn-logout').addEventListener('click', () => logout());
    $('#btn-reveal-2fa').addEventListener('click', () => { state.accReveal = !state.accReveal; renderAccount(); });
    $('#btn-export-me').addEventListener('click', exportMyData);
    $('#btn-erase').addEventListener('click', () => { $('#erase-input').value = ''; $('#erase-confirm').disabled = true; $('#dlg-erase').showModal(); });
    $('#erase-input').addEventListener('input', (e) => { $('#erase-confirm').disabled = e.target.value.trim() !== 'SUPPRIMER'; });
    $('#erase-confirm').addEventListener('click', eraseMyData);

    $('#btn-export-csv').addEventListener('click', () => exportLogs('csv'));
    $('#btn-export-json').addEventListener('click', () => exportLogs('json'));
    $('#btn-verify-logs').addEventListener('click', onVerifyLogs);
    $('#btn-clear-logs').addEventListener('click', onClearLogs);
    $('#log-level').addEventListener('change', renderLogs);
    $('#log-search').addEventListener('input', renderLogs);
    $('#toggle-mode').addEventListener('change', (e) => setMode(e.target.checked));
    $('#toggle-demo2fa').addEventListener('change', (e) => {
      if (!requireAdmin('option démo 2FA')) { applyMode(); return; }
      const s = getSettings(); s.demo2fa = e.target.checked; DB.set(K.settings, s);
      log('INFO', 'SETTINGS', 'Affichage du code TOTP à l\'écran : ' + (s.demo2fa ? 'activé' : 'désactivé'));
    });
    $('#btn-reset-demo').addEventListener('click', resetDemo);

    $$('[data-open-legal]').forEach((b) => b.addEventListener('click', () => $('#dlg-legal').showModal()));
    $$('[data-close-dialog]').forEach((b) => b.addEventListener('click', () => b.closest('dialog').close()));
    $('#consent-accept').addEventListener('click', () => { DB.set(K.consent, { accepted: true, ts: iso() }); $('#consent-banner').hidden = true; });
    $('#nav-toggle').addEventListener('click', () => {
      const n = $('#main-nav'); const open = n.classList.toggle('open'); $('#nav-toggle').setAttribute('aria-expanded', String(open));
    });

    window.addEventListener('hashchange', route);
    document.addEventListener('cyberportal:log', () => { if (state.currentView === 'admin') renderAdmin(); });
    window.addEventListener('storage', (e) => {
      if (e.key === K.settings) { applyMode(); rerenderAll(); }
      if (e.key === K.logs && state.currentView === 'admin') renderAdmin();
    });
    ['mousemove', 'keydown', 'click', 'scroll', 'touchstart'].forEach((ev) => document.addEventListener(ev, onActivity, { passive: true }));
  }

  /* ================================================================== *
   * Démarrage
   * ================================================================== */
  async function init() {
    if (!CS || !CS.supported) {
      $('#boot').querySelector('p').textContent = 'Web Crypto API indisponible : ouvrez le site en HTTPS (ou localhost).';
      $('#boot').querySelector('.spinner').hidden = true; return;
    }
    initTabs(); bind();
    await seed();
    await validateSession();
    CS.csrf.current(); refreshCsrf();
    applyMode(); renderCaptchas();
    if (!DB.get(K.consent, null)) $('#consent-banner').hidden = false;
    await route();
    setInterval(tick, 1000);
    $('#boot').classList.add('done'); setTimeout(() => $('#boot').remove(), 500);
  }

  init();
})();
