/*!
 * CyberPortal - crypto-security.js
 * Moteur de sécurité 100 % client (Web Crypto API native, aucune dépendance).
 *  - Hachage de mots de passe : PBKDF2-HMAC-SHA256 + sel aléatoire 128 bits
 *  - SHA-256 (intégrité des fichiers, chaînage des journaux)
 *  - Jetons CSRF simulés (CSPRNG) / session
 *  - Sanitisation anti-XSS et détection d'injections (XSS, SQLi, commandes)
 *  - Validation des fichiers par signature hexadécimale (Magic Bytes)
 *  - TOTP RFC 6238 (HMAC-SHA1, 30 s, 6 chiffres) compatible Google Authenticator
 *  - Politique de mot de passe ANSSI / CNIL + captcha mathématique
 *
 * ATTENTION : toute sécurité exécutée dans le navigateur est contournable par
 * l'utilisateur. Ce moteur sert à la démonstration pédagogique (voir README).
 */
(function (global) {
  'use strict';

  const subtle = global.crypto && global.crypto.subtle;
  const supported = !!(subtle && global.crypto.getRandomValues);
  const enc = new TextEncoder();

  const PBKDF2_ITER = 210000;          // OWASP 2023 : >= 210 000 pour SHA-256
  const MAX_FILE_SIZE = 300 * 1024;    // 300 Ko (limite LocalStorage)

  /* ------------------------------------------------------------------ *
   * Utilitaires binaires
   * ------------------------------------------------------------------ */
  const toHex = (buf) =>
    Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');

  function bytesToB64(bytes) {
    let s = '';
    const CH = 0x8000;
    for (let i = 0; i < bytes.length; i += CH) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + CH));
    }
    return btoa(s);
  }

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  const randomBytes = (n) => global.crypto.getRandomValues(new Uint8Array(n));
  const randomHex = (n) => toHex(randomBytes(n));

  /** Entier aléatoire uniforme dans [0, max[ (sans biais de modulo) */
  function randomInt(max) {
    const lim = Math.floor(0x100000000 / max) * max;
    let x;
    do { x = global.crypto.getRandomValues(new Uint32Array(1))[0]; } while (x >= lim);
    return x % max;
  }

  /** Comparaison en temps constant (anti timing-attack) */
  function timingSafeEqual(a, b) {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  }
  function timingSafeStr(a, b) {
    a = String(a); b = String(b);
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return diff === 0;
  }

  /* ------------------------------------------------------------------ *
   * Hachage
   * ------------------------------------------------------------------ */
  async function sha256Hex(data) {
    const buf = typeof data === 'string' ? enc.encode(data) : data;
    return toHex(await subtle.digest('SHA-256', buf));
  }

  async function pbkdf2(password, saltBytes, iterations) {
    const key = await subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    const bits = await subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: saltBytes, iterations: iterations },
      key, 256);
    return new Uint8Array(bits);
  }

  /** Crée un enregistrement { algo, iter, salt, hash } - le mot de passe n'est jamais stocké */
  async function hashPassword(password, iterations = PBKDF2_ITER) {
    const salt = randomBytes(16);
    const hash = await pbkdf2(password, salt, iterations);
    return { algo: 'PBKDF2-SHA256', iter: iterations, salt: bytesToB64(salt), hash: bytesToB64(hash) };
  }

  async function verifyPassword(password, rec) {
    const derived = await pbkdf2(password, b64ToBytes(rec.salt), rec.iter || PBKDF2_ITER);
    return timingSafeEqual(derived, b64ToBytes(rec.hash));
  }

  /** Dérivation factice : égalise le temps de réponse pour un utilisateur inconnu (anti-énumération) */
  async function dummyVerify(password) {
    await pbkdf2(password, new Uint8Array(16), PBKDF2_ITER);
    return false;
  }

  /* ------------------------------------------------------------------ *
   * CSRF (simulé : jeton aléatoire lié à l'onglet, vérifié à chaque formulaire)
   * ------------------------------------------------------------------ */
  const CSRF_KEY = 'cyberportal.csrf';
  const csrf = {
    issue() { const t = randomHex(32); sessionStorage.setItem(CSRF_KEY, t); return t; },
    current() { return sessionStorage.getItem(CSRF_KEY) || csrf.issue(); },
    verify(token) {
      const c = sessionStorage.getItem(CSRF_KEY);
      return !!c && typeof token === 'string' && timingSafeStr(c, token);
    }
  };

  /* ------------------------------------------------------------------ *
   * Sanitisation / détection d'attaques
   * ------------------------------------------------------------------ */
  const HTML_MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;', '/': '&#47;', '=': '&#61;' };
  const escapeHTML = (s) => String(s).replace(/[&<>"'`\/=]/g, (c) => HTML_MAP[c]);

  /** Supprime les caractères de contrôle et normalise l'Unicode */
  const stripControl = (s) =>
    String(s).normalize('NFC').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');

  const ATTACK_PATTERNS = [
    { id: 'XSS_SCRIPT', type: 'XSS', re: /<\s*\/?\s*script/i },
    { id: 'XSS_EVENT', type: 'XSS', re: /\bon[a-z]{3,20}\s*=/i },
    { id: 'XSS_JSURI', type: 'XSS', re: /(javascript|vbscript)\s*:/i },
    { id: 'XSS_DATAURI', type: 'XSS', re: /data\s*:\s*text\/html/i },
    { id: 'XSS_TAG', type: 'XSS', re: /<\/?[a-z!]/i },
    { id: 'SQLI_TAUTOLOGY', type: 'SQLI', re: /['"]\s*(or|and)\s+['"\w]+\s*=\s*['"\w]+/i },
    { id: 'SQLI_UNION', type: 'SQLI', re: /\bunion\s+(all\s+)?select\b/i },
    { id: 'SQLI_STACKED', type: 'SQLI', re: /;\s*(drop|delete|insert|update|alter|truncate)\s+/i },
    { id: 'SQLI_COMMENT', type: 'SQLI', re: /['"]\s*(--|#|\/\*)/ },
    { id: 'SQLI_BOOL', type: 'SQLI', re: /\b(or|and)\s+1\s*=\s*1\b/i },
    { id: 'SQLI_TIME', type: 'SQLI', re: /\b(sleep|benchmark|pg_sleep)\s*\(/i },
    { id: 'CMDI_SHELL', type: 'CMDI', re: /(\$\(|;\s*(cat|ls|rm|wget|curl|nc|bash|sh|powershell)\b|\|\s*(cat|nc|bash|sh)\b)/i },
    { id: 'PATH_TRAVERSAL', type: 'CMDI', re: /(\.\.\/|\.\.\\|%2e%2e%2f)/i }
  ];

  /** Retourne la liste des motifs malveillants détectés (vide = saisie saine) */
  function detectAttack(input) {
    const raw = String(input == null ? '' : input);
    let decoded = raw;
    try { decoded = decodeURIComponent(raw); } catch (_) { /* ignore */ }
    const found = [];
    for (const p of ATTACK_PATTERNS) {
      if ((p.re.test(raw) || p.re.test(decoded)) && !found.some((f) => f.id === p.id)) {
        found.push({ id: p.id, type: p.type });
      }
    }
    return found;
  }

  function sanitizeFilename(name) {
    let n = stripControl(name).replace(/[\\/]/g, '_').replace(/[^A-Za-z0-9._-]/g, '_');
    n = n.replace(/\.{2,}/g, '.').replace(/^\.+/, '');
    if (n.length > 80) {
      const dot = n.lastIndexOf('.');
      const ext = dot > 0 ? n.slice(dot) : '';
      n = n.slice(0, 80 - ext.length) + ext;
    }
    return n || 'fichier';
  }

  /* ------------------------------------------------------------------ *
   * Validation de fichiers : extension + Magic Bytes + contenu actif
   * ------------------------------------------------------------------ */
  const ALLOWED = { pdf: 'PDF', png: 'PNG', jpg: 'JPEG', jpeg: 'JPEG', gif: 'GIF', txt: 'TEXT' };
  const SIGNATURES = [
    { type: 'PDF', bytes: [0x25, 0x50, 0x44, 0x46, 0x2D] },
    { type: 'PNG', bytes: [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A] },
    { type: 'JPEG', bytes: [0xFF, 0xD8, 0xFF] },
    { type: 'GIF', bytes: [0x47, 0x49, 0x46, 0x38] }
  ];
  const DANGEROUS = [
    { type: 'EXE Windows (PE / MZ)', bytes: [0x4D, 0x5A] },
    { type: 'ELF Linux', bytes: [0x7F, 0x45, 0x4C, 0x46] },
    { type: 'Script shell (#!)', bytes: [0x23, 0x21] },
    { type: 'Archive ZIP / JAR / APK', bytes: [0x50, 0x4B, 0x03, 0x04] },
    { type: 'Classe Java', bytes: [0xCA, 0xFE, 0xBA, 0xBE] }
  ];
  const DANGEROUS_TEXT_START = ['<?php', '<?=', '<?', '<script', '<%', '<html', '<!doctype', '<svg'];

  const startsWith = (bytes, sig) => sig.length <= bytes.length && sig.every((v, i) => bytes[i] === v);
  const latin1 = (bytes) => { let s = ''; for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]); return s; };

  /**
   * Analyse un contenu binaire. Ne se fie JAMAIS à l'extension ni au type MIME déclaré.
   * @returns {{name,ext,size,headHex,detected,expected,dangerous,reasons,ok}}
   */
  function analyzeBytes(name, bytes, opts) {
    const maxSize = (opts && opts.maxSize) || MAX_FILE_SIZE;
    const reasons = [];
    const size = bytes.length;
    const parts = String(name).split('.');
    const ext = parts.length > 1 ? parts.pop().toLowerCase() : '';
    const headHex = Array.from(bytes.subarray(0, 16), (b) => b.toString(16).padStart(2, '0').toUpperCase()).join(' ');

    let detected = 'INCONNU';
    let dangerous = false;
    const sig = SIGNATURES.find((s) => startsWith(bytes, s.bytes));
    if (sig) {
      detected = sig.type;
    } else {
      const bad = DANGEROUS.find((d) => startsWith(bytes, d.bytes));
      const asciiHead = latin1(bytes.subarray(0, 64)).replace(/^\xEF\xBB\xBF/, '').trimStart().toLowerCase();
      if (bad) {
        detected = bad.type; dangerous = true;
      } else if (DANGEROUS_TEXT_START.some((p) => asciiHead.startsWith(p))) {
        detected = 'Script web (PHP / HTML / JS)'; dangerous = true;
      } else {
        const sample = bytes.subarray(0, 4096);
        let ctrl = 0;
        for (let i = 0; i < sample.length; i++) {
          const b = sample[i];
          if (b === 0 || (b < 9) || (b > 13 && b < 32)) ctrl++;
        }
        detected = (sample.length === 0 || ctrl === 0) ? 'TEXT' : 'BINAIRE INCONNU';
      }
    }

    if (size === 0) reasons.push('Fichier vide');
    if (size > maxSize) reasons.push(`Taille ${(size / 1024).toFixed(0)} Ko > limite ${(maxSize / 1024).toFixed(0)} Ko`);
    if (!ALLOWED[ext]) reasons.push(`Extension .${ext || '(aucune)'} non autorisée (liste blanche : ${Object.keys(ALLOWED).join(', ')})`);
    if (/\.(php\d?|phtml|phar|exe|dll|bat|cmd|sh|js|jar|msi|vbs|ps1|py|html?|svg)\.[a-z0-9]+$/i.test(name)) {
      reasons.push('Double extension suspecte');
    }
    if (dangerous) reasons.push(`Signature exécutable / script détectée : ${detected}`);
    if (ALLOWED[ext] && !dangerous && detected !== ALLOWED[ext]) {
      reasons.push(`Signature ${detected} incohérente avec l'extension .${ext} (attendu : ${ALLOWED[ext]})`);
    }
    // Fichiers "polyglottes" : image/PDF valide contenant du code actif
    if (!dangerous && ['PDF', 'PNG', 'JPEG', 'GIF', 'TEXT'].includes(detected)) {
      const body = latin1(bytes.subarray(0, 65536));
      if (/<\?php|<script[\s>]|<%@|eval\s*\(\s*base64_decode/i.test(body)) {
        reasons.push('Code actif (PHP / script) incorporé dans le fichier (polyglotte)');
      }
      if (detected === 'PDF' && /\/(JavaScript|JS|Launch)\b/.test(body)) {
        reasons.push('PDF contenant du JavaScript ou une action /Launch');
      }
    }

    return {
      name: name, ext: ext, size: size, headHex: headHex, detected: detected,
      expected: ALLOWED[ext] || null, dangerous: dangerous, reasons: reasons, ok: reasons.length === 0
    };
  }

  async function analyzeFile(file, opts) {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const res = analyzeBytes(file.name, bytes, opts);
    res.bytes = bytes;
    return res;
  }

  /* ------------------------------------------------------------------ *
   * TOTP (RFC 6238 / RFC 4226) - HMAC-SHA1, pas de 30 s, 6 chiffres
   * ------------------------------------------------------------------ */
  const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  function base32Encode(bytes) {
    let bits = 0, value = 0, out = '';
    for (const b of bytes) {
      value = (value << 8) | b; bits += 8;
      while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
    }
    if (bits > 0) out += B32[(value << (5 - bits)) & 31];
    return out;
  }
  function base32Decode(str) {
    const clean = String(str).replace(/=+$/, '').replace(/\s+/g, '').toUpperCase();
    let bits = 0, value = 0;
    const out = [];
    for (const ch of clean) {
      const idx = B32.indexOf(ch);
      if (idx < 0) throw new Error('Base32 invalide');
      value = (value << 5) | idx; bits += 5;
      if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; }
    }
    return new Uint8Array(out);
  }

  async function hotp(keyBytes, counter, digits) {
    digits = digits || 6;
    const key = await subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
    const buf = new ArrayBuffer(8);
    const dv = new DataView(buf);
    dv.setUint32(0, Math.floor(counter / 0x100000000));
    dv.setUint32(4, counter >>> 0);
    const mac = new Uint8Array(await subtle.sign('HMAC', key, buf));
    const off = mac[19] & 0x0f;
    const bin = ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
    return String(bin % Math.pow(10, digits)).padStart(digits, '0');
  }

  const totp = {
    PERIOD: 30,
    generateSecret() { return base32Encode(randomBytes(20)); },
    step(t) { return Math.floor((t || Date.now()) / 1000 / 30); },
    secondsLeft() { return 30 - (Math.floor(Date.now() / 1000) % 30); },
    async code(secret, t) { return hotp(base32Decode(secret), totp.step(t)); },
    /** Retourne le pas de temps validé (pour bloquer le rejeu) ou null */
    async verify(secret, code, window) {
      const w = window === undefined ? 1 : window;
      const key = base32Decode(secret);
      const cur = totp.step();
      let matched = null;
      for (let i = -w; i <= w; i++) {
        const c = await hotp(key, cur + i);
        if (timingSafeStr(c, String(code))) matched = cur + i;
      }
      return matched;
    },
    uri(secret, account, issuer) {
      issuer = issuer || 'CyberPortal';
      return `otpauth://totp/${encodeURIComponent(issuer)}:${encodeURIComponent(account)}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
    }
  };

  /* ------------------------------------------------------------------ *
   * Politique de mot de passe (ANSSI / CNIL) : 12 car. + 4 classes
   * ------------------------------------------------------------------ */
  const COMMON = ['password', 'motdepasse', 'azerty', 'qwerty', '123456', 'letmein', 'welcome', 'iloveyou'];
  function evaluatePassword(pw) {
    pw = String(pw || '');
    const checks = {
      length: pw.length >= 12,
      upper: /[A-Z]/.test(pw),
      lower: /[a-z]/.test(pw),
      digit: /\d/.test(pw),
      special: /[^A-Za-z0-9]/.test(pw)
    };
    const passed = Object.values(checks).filter(Boolean).length;
    const lower = pw.toLowerCase();
    const common = COMMON.some((w) => lower.includes(w)) || /(.)\1{3,}/.test(pw);
    let pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/\d/.test(pw)) pool += 10;
    if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
    const entropy = pool ? Math.round(pw.length * Math.log2(pool)) : 0;
    const valid = passed === 5 && !common;
    let score;
    if (!valid) score = passed <= 2 ? 0 : 1;
    else score = entropy >= 100 ? 4 : entropy >= 80 ? 3 : 2;
    const labels = ['Très faible', 'Faible', 'Correct', 'Fort', 'Excellent'];
    return { checks: checks, valid: valid, common: common, entropy: entropy, score: pw ? score : -1, label: pw ? labels[score] : '' };
  }

  /* ------------------------------------------------------------------ *
   * Captcha mathématique (usage unique, expire en 5 minutes)
   * ------------------------------------------------------------------ */
  class Captcha {
    constructor() { this.generate(); }
    generate() {
      const op = ['+', '-', '×'][randomInt(3)];
      let a = randomInt(9) + 2;
      let b = randomInt(9) + 2;
      if (op === '-' && b > a) { const t = a; a = b; b = t; }
      this.answer = op === '+' ? a + b : op === '-' ? a - b : a * b;
      this.question = `${a} ${op} ${b} = ?`;
      this.issuedAt = Date.now();
      return this.question;
    }
    verify(value) {
      const ok = String(value).trim() === String(this.answer) && (Date.now() - this.issuedAt) < 5 * 60 * 1000;
      this.generate();   // usage unique : nouveau défi à chaque tentative
      return ok;
    }
  }

  global.CyberSec = {
    supported: supported, PBKDF2_ITER: PBKDF2_ITER, MAX_FILE_SIZE: MAX_FILE_SIZE,
    toHex: toHex, bytesToB64: bytesToB64, b64ToBytes: b64ToBytes,
    randomBytes: randomBytes, randomHex: randomHex, randomInt: randomInt,
    timingSafeEqual: timingSafeEqual, timingSafeStr: timingSafeStr,
    sha256Hex: sha256Hex, hashPassword: hashPassword, verifyPassword: verifyPassword, dummyVerify: dummyVerify,
    csrf: csrf,
    escapeHTML: escapeHTML, stripControl: stripControl, detectAttack: detectAttack, sanitizeFilename: sanitizeFilename,
    analyzeBytes: analyzeBytes, analyzeFile: analyzeFile, ALLOWED_TYPES: ALLOWED,
    totp: totp, base32Encode: base32Encode, base32Decode: base32Decode,
    evaluatePassword: evaluatePassword, Captcha: Captcha
  };
})(window);
