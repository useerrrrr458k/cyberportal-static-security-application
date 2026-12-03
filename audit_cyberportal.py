#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
audit_cyberportal.py - Audit de sécurité passif de CyberPortal (GitHub Pages)
Projet Terminale Bac Pro CIEL - à lancer depuis Kali Linux (Python 3.8+, bibliothèque standard uniquement).

Exemples :
    python3 audit_cyberportal.py https://MON-COMPTE.github.io/cyberportal/
    python3 audit_cyberportal.py https://MON-COMPTE.github.io/cyberportal/ --json rapport.json --no-color

⚠ N'auditez QUE votre propre site (ou avec autorisation écrite). Le script n'envoie que des requêtes
   HTTP GET/HEAD classiques : aucune attaque, aucun fuzzing, aucun brute-force.

Contrôles réalisés :
  1. Disponibilité et HTTPS            5. Fichiers statiques attendus
  2. Redirection HTTP -> HTTPS         6. Fichiers sensibles exposés (.git, .env, backups…)
  3. Certificat et version TLS         7. Analyse statique du JavaScript (eval, innerHTML, PBKDF2…)
  4. En-têtes de sécurité + CSP meta   8. Intégrité SRI, contenu mixte, fingerprinting
"""
import argparse
import json
import re
import socket
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

UA = "CyberPortal-Audit/1.0 (+projet-bac-pro-ciel)"
COLORS = {"PASS": "\033[92m", "WARN": "\033[93m", "FAIL": "\033[91m", "INFO": "\033[96m", "END": "\033[0m", "BOLD": "\033[1m"}
USE_COLOR = True
FINDINGS = []


def c(level, text):
    return f"{COLORS[level]}{text}{COLORS['END']}" if USE_COLOR else text


def add(level, title, detail=""):
    FINDINGS.append({"level": level, "title": title, "detail": detail})
    tag = {"PASS": "[ OK ]", "WARN": "[WARN]", "FAIL": "[FAIL]", "INFO": "[INFO]"}[level]
    print(f"{c(level, tag)} {title}" + (f"\n         {detail}" if detail else ""))


def section(name):
    print("\n" + (COLORS["BOLD"] if USE_COLOR else "") + f"=== {name} ===" + (COLORS["END"] if USE_COLOR else ""))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def fetch(url, method="GET", follow=True, timeout=10):
    """Retourne (status, headers, body, final_url) ; status=None si erreur réseau."""
    req = urllib.request.Request(url, method=method, headers={"User-Agent": UA})
    opener = urllib.request.build_opener() if follow else urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read(2_000_000), r.geturl()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read(200_000) if method == "GET" else b"", url
    except Exception as e:  # noqa: BLE001
        return None, {}, str(e).encode(), url


def hdr(headers, name):
    for k, v in headers.items():
        if k.lower() == name.lower():
            return v
    return None


# --------------------------------------------------------------------------- 1/2 HTTPS
def check_https(base, timeout):
    section("1. Disponibilité & HTTPS")
    p = urlparse(base)
    status, headers, body, _ = fetch(base, timeout=timeout)
    if status is None:
        add("FAIL", "Site injoignable", body.decode(errors="ignore"))
        return None
    add("PASS" if status == 200 else "FAIL", f"Page d'accueil répond HTTP {status}")
    add("PASS" if p.scheme == "https" else "FAIL", "Accès en HTTPS" if p.scheme == "https" else "Site servi en HTTP clair")

    section("2. Redirection HTTP → HTTPS")
    if p.scheme == "https":
        s, h, _, _ = fetch("http://" + p.netloc + p.path, follow=False, timeout=timeout)
        loc = hdr(h, "Location") or ""
        if s in (301, 302, 307, 308) and loc.startswith("https://"):
            add("PASS", f"HTTP redirige vers HTTPS ({s})", loc)
        elif s is None:
            add("INFO", "Port 80 non joignable (acceptable)")
        else:
            add("WARN", f"Pas de redirection HTTPS claire (HTTP {s})", "Activez « Enforce HTTPS » dans Settings > Pages")
    return body.decode("utf-8", errors="replace"), headers


# --------------------------------------------------------------------------- 3 TLS
def check_tls(base, timeout):
    section("3. Certificat & TLS")
    p = urlparse(base)
    if p.scheme != "https":
        add("WARN", "TLS non applicable (site non HTTPS)")
        return
    host, port = p.hostname, p.port or 443
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                cert, ver, cipher = s.getpeercert(), s.version(), s.cipher()
        add("PASS", "Certificat valide et chaîne de confiance vérifiée")
        add("PASS" if ver in ("TLSv1.2", "TLSv1.3") else "FAIL", f"Version du protocole : {ver}")
        add("INFO", f"Suite de chiffrement : {cipher[0]} ({cipher[2]} bits)")
        exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (exp - datetime.now(timezone.utc)).days
        add("PASS" if days > 14 else "WARN", f"Expiration du certificat dans {days} jours ({exp:%d/%m/%Y})")
        issuer = dict(x[0] for x in cert.get("issuer", []))
        add("INFO", f"Émetteur : {issuer.get('organizationName', '?')}")
    except ssl.SSLCertVerificationError as e:
        add("FAIL", "Certificat invalide", str(e))
    except Exception as e:  # noqa: BLE001
        add("FAIL", "Erreur TLS", str(e))


# --------------------------------------------------------------------------- 4 Headers / CSP
EXPECTED_HEADERS = {
    "Strict-Transport-Security": "HSTS (GitHub Pages l'ajoute en général)",
    "X-Content-Type-Options": "Empêche le MIME sniffing (nosniff)",
    "X-Frame-Options": "Anti-clickjacking",
    "Content-Security-Policy": "Politique de contenu",
    "Referrer-Policy": "Fuite du Referer",
    "Permissions-Policy": "Restriction des API navigateur",
}


def check_headers(headers, html):
    section("4. En-têtes HTTP de sécurité & CSP")
    for name, why in EXPECTED_HEADERS.items():
        v = hdr(headers, name)
        if v:
            add("PASS", f"{name} présent", v[:110])
        else:
            lvl = "INFO" if name != "Strict-Transport-Security" else "WARN"
            add(lvl, f"{name} absent ({why})", "GitHub Pages ne permet pas de configurer les en-têtes : placer le site derrière Cloudflare pour les ajouter.")
    m = re.search(r'<meta[^>]+http-equiv=["\']Content-Security-Policy["\'][^>]+content=["\']([^"\']+)["\']', html, re.I)
    if not m:
        add("WARN", "Aucune CSP en balise <meta>")
        return
    csp = m.group(1)
    add("PASS", "CSP définie via <meta>", csp[:140] + ("…" if len(csp) > 140 else ""))
    for bad, msg in (("unsafe-eval", "FAIL"), ("unsafe-inline", "WARN")):
        if bad in csp:
            add(msg, f"CSP contient '{bad}'", "Attendu pour la démo XSS du mode vulnérable ; à retirer en production.")
    for need in ("default-src", "object-src", "base-uri"):
        add("PASS" if need in csp else "WARN", f"Directive {need} {'définie' if need in csp else 'manquante'}")
    sv = hdr(headers, "Server") or hdr(headers, "X-Powered-By")
    add("INFO" if not sv else "WARN", "Fingerprinting serveur : " + (sv or "aucune information divulguée"))
    add("PASS" if not hdr(headers, "Set-Cookie") else "WARN", "Aucun cookie posé par le serveur" if not hdr(headers, "Set-Cookie") else "Cookie détecté : vérifier Secure/HttpOnly/SameSite")


# --------------------------------------------------------------------------- 5/8 Ressources, SRI
def check_resources(base, html, timeout):
    section("5. Ressources statiques & intégrité (SRI)")
    expected = ["css/style.css", "js/crypto-security.js", "js/app.js"]
    js_sources = {}
    for path in expected:
        s, _, body, _ = fetch(urljoin(base, path), timeout=timeout)
        add("PASS" if s == 200 else "FAIL", f"{path} → HTTP {s}")
        if s == 200 and path.endswith(".js"):
            js_sources[path] = body.decode("utf-8", errors="replace")
    base_host = urlparse(base).netloc
    for tag in re.findall(r"<(?:script|link)\b[^>]*>", html, re.I):
        m = re.search(r'(?:src|href)=["\'](https?://[^"\']+)["\']', tag, re.I)
        if not m:
            continue
        url = m.group(1)
        if url.startswith("http://"):
            add("FAIL", "Contenu mixte (HTTP) détecté", url)
        elif urlparse(url).netloc != base_host and "rel=\"icon\"" not in tag:
            ok = "integrity=" in tag.lower()
            add("PASS" if ok else "WARN", ("Ressource externe avec SRI : " if ok else "Ressource externe SANS SRI : ") + url)
    if not re.search(r"<(?:script|link)[^>]+(?:src|href)=[\"']https?://", html, re.I):
        add("PASS", "Aucune dépendance externe (CDN) : surface d'attaque supply-chain minimale")
    return js_sources


# --------------------------------------------------------------------------- 6 Fichiers sensibles
SENSITIVE = ["/.git/HEAD", "/.git/config", "/.env", "/.DS_Store", "/config.json", "/backup.zip", "/backup.sql",
             "/package.json", "/admin/", "/phpinfo.php", "/wp-login.php", "/.htaccess", "/audit_cyberportal.py.bak"]


def check_sensitive(base, timeout):
    section("6. Fichiers sensibles exposés")
    root = urlparse(base)
    origin = f"{root.scheme}://{root.netloc}"
    prefix = root.path.rstrip("/")
    exposed = 0
    for p in SENSITIVE:
        s, _, body, _ = fetch(origin + prefix + p, timeout=timeout)
        if s == 200 and len(body) > 0 and b"<html" not in body[:300].lower():
            exposed += 1
            add("FAIL", f"{p} accessible (HTTP 200)")
    if not exposed:
        add("PASS", f"{len(SENSITIVE)} chemins sensibles testés : aucun fichier exposé")
    s, _, _, _ = fetch(urljoin(base, ".well-known/security.txt"), timeout=timeout)
    add("PASS" if s == 200 else "INFO", "security.txt " + ("présent" if s == 200 else "absent (recommandé : RFC 9116)"))


# --------------------------------------------------------------------------- 7 Analyse statique JS
def check_js(js_sources):
    section("7. Analyse statique du JavaScript")
    if not js_sources:
        add("WARN", "Aucun fichier JS analysé")
        return
    code = "\n".join(js_sources.values())
    lines = code.count("\n")
    add("INFO", f"{len(js_sources)} fichiers JS analysés ({lines} lignes)")
    for pattern, label, lvl in ((r"\beval\s*\(", "eval()", "FAIL"), (r"new\s+Function\s*\(", "new Function()", "FAIL"),
                                (r"document\.write\s*\(", "document.write()", "FAIL"), (r"setTimeout\s*\(\s*['\"]", "setTimeout(string)", "WARN")):
        n = len(re.findall(pattern, code))
        add(lvl if n else "PASS", f"{label} : {n} occurrence(s)")
    n = len(re.findall(r"\.innerHTML\s*=", code))
    add("WARN" if n else "PASS", f"innerHTML : {n} affectation(s)", "Volontaire : une seule, utilisée dans le mode vulnérable (démo XSS)." if n else "")
    n = len(re.findall(r"Math\.random\s*\(", code))
    add("FAIL" if n else "PASS", f"Math.random() : {n} occurrence(s)" + (" - utiliser crypto.getRandomValues" if n else " (CSPRNG utilisé)"))
    add("PASS" if "getRandomValues" in code else "WARN", "crypto.getRandomValues utilisé")
    add("PASS" if "PBKDF2" in code else "FAIL", "Dérivation PBKDF2 présente")
    m = re.search(r"PBKDF2_ITER\s*=\s*([\d_]+)", code)
    if m:
        it = int(m.group(1).replace("_", ""))
        add("PASS" if it >= 210000 else "WARN", f"Itérations PBKDF2 : {it}", "OWASP 2023 : ≥ 210 000 pour PBKDF2-HMAC-SHA256")
    add("PASS" if re.search(r"timingSafe", code) else "WARN", "Comparaison en temps constant")
    add("PASS" if "localStorage" in code and "sessionStorage" in code else "INFO", "Séparation LocalStorage (données) / SessionStorage (session)")
    secrets = re.findall(r"(?i)(api[_-]?key|secret[_-]?key|BEGIN (?:RSA )?PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})", code)
    add("FAIL" if secrets else "PASS", "Secrets réels dans le code : " + (", ".join(set(secrets)) if secrets else "aucun"))
    demo = re.findall(r"'([A-Z][A-Za-z]+#CyberPortal\d{4})'", code)
    if demo:
        add("INFO", "Mots de passe de démonstration présents dans le code", "Acceptable pour une démo ; à proscrire en production (secrets côté serveur).")
    add("WARN", "Limite structurelle : sécurité 100 % côté client",
        "Un attaquant peut modifier le JS / LocalStorage. Une vraie application nécessite un backend (voir docs/DEMO_ET_JURY.md).")


# --------------------------------------------------------------------------- Rapport
def report(base, json_path):
    section("SYNTHÈSE")
    counts = {k: sum(1 for f in FINDINGS if f["level"] == k) for k in ("PASS", "WARN", "FAIL", "INFO")}
    scored = counts["PASS"] + counts["WARN"] + counts["FAIL"]
    score = round(100 * (counts["PASS"] + 0.5 * counts["WARN"]) / scored) if scored else 0
    print(f"{c('PASS', 'OK')}: {counts['PASS']}   {c('WARN', 'WARN')}: {counts['WARN']}   {c('FAIL', 'FAIL')}: {counts['FAIL']}   {c('INFO', 'INFO')}: {counts['INFO']}")
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D"
    print(f"Score de conformité : {score}/100 (note {grade})")
    if json_path:
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump({"target": base, "date": datetime.now(timezone.utc).isoformat(), "score": score, "grade": grade,
                       "counts": counts, "findings": FINDINGS}, fh, ensure_ascii=False, indent=2)
        print(f"Rapport JSON écrit : {json_path}")
    return 1 if counts["FAIL"] else 0


def main():
    global USE_COLOR
    ap = argparse.ArgumentParser(description="Audit passif de CyberPortal (GitHub Pages)")
    ap.add_argument("url", help="URL publique, ex : https://compte.github.io/cyberportal/")
    ap.add_argument("--json", metavar="FICHIER", help="écrire un rapport JSON")
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--no-color", action="store_true")
    a = ap.parse_args()
    USE_COLOR = not a.no_color and sys.stdout.isatty()
    base = a.url if a.url.endswith("/") else a.url + "/"
    print(f"CyberPortal Audit - cible : {base} - {datetime.now():%d/%m/%Y %H:%M:%S}")
    res = check_https(base, a.timeout)
    if res is None:
        sys.exit(2)
    html, headers = res
    check_tls(base, a.timeout)
    check_headers(headers, html)
    js = check_resources(base, html, a.timeout)
    check_sensitive(base, a.timeout)
    check_js(js)
    sys.exit(report(base, a.json))


if __name__ == "__main__":
    main()
