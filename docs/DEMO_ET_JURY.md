# Démonstration, architecture et préparation du jury

## A. Scénario Attaque / Défense (≈ 10 minutes)

**Préparation (avant le jury)** : ouvrir le site, se connecter `admin` (+ code TOTP), onglet *Admin SOC → Journal*. Garder un second onglet sur le site. Si besoin : *Sécurité & Mode démo → Réinitialiser toute la démo*.

> Principe : chaque attaque est jouée **d'abord en Mode Vulnérable** (elle réussit), puis **en Mode Sécurisé** (elle est bloquée et journalisée). Le journal SOC montre la différence en direct.

### Attaque 1 - Injection XSS (stockée)
1. *Admin SOC → Sécurité & Mode démo* : basculer l'interrupteur en **Mode vulnérable** (bandeau rouge).
2. Se déconnecter, se connecter `client` ; *Espace client → Tickets* ; dérouler « Charges de test » → **XSS `<img onerror>`** → *Envoyer*.
3. **Résultat** : une boîte `alert` s'exécute immédiatement. Le ticket vole la page de n'importe quel lecteur (l'admin la déclenchera aussi). Journal : `XSS_ACCEPTE` (CRITICAL).
4. Se reconnecter `admin` → **Mode sécurisé** → onglet *Tous les tickets* : le même ticket s'affiche en texte inerte (échappement `textContent`).
5. Rejouer l'envoi : message « Contenu refusé : XSS détecté » + log `XSS_BLOQUE` (HIGH). Faire de même avec `<script>` et `' OR 1=1 --` (SQLi).
- **À expliquer** : validation en entrée + encodage en sortie + CSP en défense en profondeur (OWASP A03).

### Attaque 2 - Brute force
1. **Mode vulnérable**, déconnexion. Sur *Connexion*, taper 6+ mots de passe faux pour `client` (pas de captcha) : aucun blocage ; messages différents (« Utilisateur inconnu » / « Mot de passe incorrect ») = énumération possible. Log `BRUTE_FORCE_NON_BLOQUE`.
2. **Mode sécurisé** : refaire 5 essais (captcha à résoudre). Au 5ᵉ : **verrouillage 15 min**, bouton désactivé et compte à rebours visible. Message générique.
3. Admin : *Utilisateurs* → statut 🔒, bouton **Déverrouiller** ; log `BRUTE_FORCE` (CRITICAL).
- **À expliquer** : limitation de débit, PBKDF2 coûteux (210 000 itérations ≈ plusieurs essais/s seulement), anti-énumération.

### Attaque 3 - Faux PDF malveillant (Magic Bytes)
1. **Mode vulnérable** : *Coffre-fort* → « Fichiers de test » → **EXE renommé .pdf** : accepté, badge ⚠ DANGEREUX, log `UPLOAD_DANGEREUX_ACCEPTE`.
2. **Mode sécurisé** : même fichier → **⛔ bloqué**. La carte d'analyse affiche l'en-tête `4D 5A 90 00…` (MZ = exécutable Windows) face à l'attendu `25 50 44 46` (%PDF). Log `UPLOAD_SUSPECT`.
3. Rejouer avec **Webshell PHP .jpg** (`<?php`) et **Polyglotte .php.pdf**, puis montrer qu'un **vrai PDF** passe.
- **À expliquer** : l'extension et le type MIME sont fournis par le client donc falsifiables ; seul le contenu fait foi. Compléments serveur : antivirus, stockage hors webroot, renommage aléatoire, `Content-Disposition: attachment`, `nosniff`.

### Attaque 4 - Contournement de la 2FA
1. **Mode vulnérable**, déconnexion. Entrer `client` + son mot de passe : l'écran demande le code TOTP. **Sans le saisir**, modifier l'URL en `…/#/client` : **accès accordé**. Log `2FA_CONTOURNEE` (CRITICAL). (Essayer `#/admin` : refusé par le RBAC, log `RBAC_VIOLATION`.)
2. **Mode sécurisé** : refaire la manipulation : retour à la connexion, toast « Contournement 2FA bloqué », log `2FA_BYPASS_BLOQUE`.
3. Bonus : réutiliser un code TOTP déjà validé : **« Code déjà utilisé (anti-rejeu) »**.
- **À expliquer** : la session n'est créée qu'après validation du second facteur ; le contrôle d'accès doit être vérifié à chaque requête (OWASP A01 / A07).

### Conclusion de démonstration (1 min)
Onglet *Journal SOC* : montrer les compteurs, filtrer par `CRITICAL`, cliquer **Vérifier l'intégrité** (✔), exporter le **CSV** et le **JSON**, puis lancer `python3 audit_cyberportal.py <URL>` depuis Kali.

---

## B. Architecture de données (LocalStorage / SessionStorage)

Toutes les clés sont préfixées `cyberportal.`

```jsonc
// cyberportal.users  (LocalStorage) - tableau
{
  "id": "u_ab12cd34ef56",
  "username": "client",
  "email": "client@cyberportal.local",
  "role": "USER",                    // "USER" | "ADMIN"
  "algo": "PBKDF2-SHA256",
  "iter": 210000,
  "salt": "base64(16 octets)",       // unique par utilisateur
  "hash": "base64(32 octets)",       // jamais le mot de passe en clair
  "totpSecret": "BASE32(20 octets)",
  "lastTotpStep": 58372011,          // anti-rejeu
  "sessionHash": "sha256(token)|null",
  "consent": { "accepted": true, "version": "1.0", "ts": "ISO-8601" },
  "createdAt": "ISO-8601", "lastLogin": "ISO-8601|null"
}

// cyberportal.tickets - tableau
{ "id": "t_x", "authorId": "u_…", "authorName": "client", "title": "…", "description": "…",
  "priority": "BASSE|MOYENNE|HAUTE|CRITIQUE", "status": "OUVERT|EN_COURS|RESOLU|FERME", "createdAt": "ISO-8601" }

// cyberportal.files - tableau
{ "id": "f_x", "ownerId": "u_…", "ownerName": "client", "name": "rapport.pdf", "size": 1234,
  "detected": "PDF", "flagged": false, "sha256": "hex", "data": "base64", "uploadedAt": "ISO-8601" }

// cyberportal.security_logs - tableau (500 max), chaîné
{ "id": 42, "ts": "ISO-8601", "level": "INFO|WARNING|HIGH|CRITICAL", "type": "UPLOAD_SUSPECT",
  "user": "client", "message": "…", "mode": "SECURE|VULNERABLE",
  "prev": "hash entrée n-1", "hash": "sha256(id|ts|level|type|user|message|mode|prev)" }

// cyberportal.attempts - { "<username>": { "count": 3, "lockUntil": epoch_ms, "last": epoch_ms } }
// cyberportal.settings - { "secure": true, "demo2fa": true }
// cyberportal.consent  - { "accepted": true, "ts": "ISO-8601" }

// SessionStorage (effacé à la fermeture de l'onglet)
// cyberportal.session  - { "uid", "token"(256 bits), "mfa": true, "created", "last" }
// cyberportal.pending  - { "uid", "ts" }   // mot de passe validé, 2FA en attente
// cyberportal.csrf     - jeton CSRF (256 bits)
```

**Flux d'authentification** : `Formulaire (CSRF + captcha) → contrôle verrou → PBKDF2 → état « pending » → TOTP → session (jeton aléatoire, hash stocké) → route protégée → rôle relu en base à chaque action`.

---

## C. Plan du dossier écrit (20 pages)

| Pages | Partie |
|---|---|
| 1 | Page de garde, remerciements, sommaire |
| 2 | Introduction : contexte, problématique, objectifs, cahier des charges |
| 3-4 | Analyse des besoins, acteurs (USER / ADMIN / SOC), cas d'usage, contraintes (GitHub Pages) |
| 5 | Analyse de risques : actifs, menaces, vulnérabilités (méthode EBIOS RM simplifiée, OWASP Top 10) |
| 6-7 | Architecture : choix technologiques, schéma fonctionnel, modèle de données (JSON), flux d'authentification |
| 8-10 | Réalisation de la sécurité : PBKDF2, TOTP, politique MDP, captcha, anti-brute-force, RBAC, sessions |
| 11-12 | Protection des données entrantes : anti-XSS/SQLi, Magic Bytes, intégrité SHA-256, CSP |
| 13 | Journalisation SOC, chaînage des logs, exports d'audit |
| 14 | Conformité RGPD / CNIL / ANSSI : consentement, droit à l'oubli, minimisation, mentions légales |
| 15-16 | Plan de tests et recette : 4 attaques en mode vulnérable vs sécurisé (captures d'écran), tests unitaires manuels |
| 17 | Audit externe : `audit_cyberportal.py`, nmap, résultats et corrections |
| 18 | Limites et pistes d'amélioration (backend, Argon2id, WebAuthn, SIEM) |
| 19 | Conclusion, bilan personnel, compétences du référentiel CIEL mobilisées |
| 20 | Annexes : extraits de code commentés, glossaire, sources (ANSSI, CNIL, OWASP, RFC 6238 / 2898) |

---

## D. 5 questions pièges du jury et réponses techniques

**1. « Votre site est 100 % côté client : quelle différence entre sécurité côté client et côté serveur ? Ce que vous avez fait est-il vraiment sûr ? »**
Non, pas au sens d'une production, et c'est volontaire de le dire. Le navigateur est un environnement **contrôlé par l'utilisateur** : avec les DevTools on peut modifier le JavaScript, le LocalStorage, forcer une variable ou rejouer une requête. Les contrôles client (captcha, verrou, validation) servent à l'**expérience utilisateur et à la démonstration** ; ils ne sont **jamais une frontière de confiance**. Côté serveur, le code et les secrets restent hors de portée de l'attaquant : on y refait *toutes* les validations, on gère sessions et rôles, et on stocke les données dans une base protégée. Mon projet démontre les mécanismes (PBKDF2, TOTP, Magic Bytes, journal chaîné) et leur logique ; en production, ils migrent côté serveur et le client ne garde que l'ergonomie.

**2. « Pourquoi PBKDF2 et pas simplement SHA-256 ? Pourquoi un sel ? »**
SHA-256 est un hachage **rapide** : un GPU teste des milliards d'empreintes par seconde. PBKDF2 itère HMAC-SHA256 210 000 fois (recommandation OWASP) pour **ralentir** chaque essai. Le **sel** aléatoire unique par utilisateur empêche les tables arc-en-ciel et fait que deux mots de passe identiques donnent des empreintes différentes. PBKDF2 est disponible nativement dans la Web Crypto API (FIPS-compatible) ; Argon2id est préférable en production car résistant à la parallélisation GPU (mémoire-dur), mais il n'est pas natif dans le navigateur.

**3. « Votre 2FA est contournable en mode vulnérable : comment le corrigez-vous réellement, et le TOTP est-il sûr ? »**
Le défaut vient d'une **vérification d'accès incomplète** : la route protégée acceptait un état « mot de passe validé » sans exiger le second facteur. La correction : la session n'est émise **qu'après** validation du TOTP, et chaque route/action contrôle `session.mfa === true`. Je bloque aussi le **rejeu** (pas de temps déjà consommé) et le brute-force du code (6 chiffres = 10⁶ possibilités, donc comptage des échecs et verrouillage). Le TOTP (RFC 6238) est un HMAC-SHA1 du compteur de temps avec un secret partagé ; il résiste au vol de mot de passe mais **pas au phishing en temps réel** : pour cela on utilise WebAuthn/FIDO2. Ici le secret est dans le LocalStorage : en production il est chiffré côté serveur.

**4. « Les Magic Bytes suffisent-ils à sécuriser un upload ? »**
Non, c'est **une** couche. Ils vérifient que le contenu correspond au format annoncé (un `MZ` caché sous `.pdf` est détecté), mais un **fichier polyglotte** peut être un vrai PNG contenant du PHP ; d'où mes contrôles complémentaires (recherche de `<?php`, `<script`, `/JavaScript` dans les PDF, double extension, liste blanche, limite de taille, SHA-256). Côté serveur : renommage aléatoire, stockage hors de la racine web, aucun droit d'exécution, `Content-Type` forcé + `X-Content-Type-Options: nosniff`, `Content-Disposition: attachment`, analyse antivirale (ClamAV) et ré-encodage des images.

**5. « Pourquoi le RGPD s'applique-t-il si les données restent dans le navigateur ? Et le droit à l'oubli face aux journaux de sécurité ? »**
Le RGPD s'applique dès qu'on traite des **données à caractère personnel** (e-mail, identifiant) dans le cadre d'un service : le fait qu'elles soient en LocalStorage ne l'exclut pas, mais il réduit les risques (pas de transfert, pas de serveur à protéger). J'applique le **consentement explicite** horodaté, la **minimisation**, la **portabilité** (export JSON), l'**information** (mentions) et le **droit à l'effacement** (suppression du compte, des tickets et fichiers). Les journaux de sécurité peuvent être conservés après effacement sous forme **pseudonymisée** car ils reposent sur l'**intérêt légitime** de sécurité (art. 6.1.f) et sur l'obligation de traçabilité, avec une durée limitée (500 entrées ici ; 6 mois à 1 an en entreprise selon la CNIL).

### Bonus : questions rapides
- *Pourquoi `textContent` et pas `innerHTML` ?* Le texte n'est jamais interprété comme du HTML : le payload reste inerte.
- *Pourquoi une CSP en meta ?* GitHub Pages n'autorise pas les en-têtes ; la meta est l'alternative (sans `frame-ancestors`).
- *Que protège la chaîne de hachage des logs ?* Elle rend **détectable** toute modification/suppression d'une entrée (intégrité), mais pas infalsifiable côté client : en production, on envoie les logs vers un SIEM distant en écriture seule.
