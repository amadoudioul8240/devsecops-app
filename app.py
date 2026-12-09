import json
import os
import sqlite3
from datetime import datetime, timezone
from urllib.parse import quote

import requests
from flask import Flask, jsonify, redirect, render_template_string, request, url_for

app = Flask(__name__)

DATA_DIR = os.environ.get("APP_DATA_DIR", os.path.dirname(os.path.abspath(__file__)))
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, "vuln_tracker.db")
NVD_API_KEY = os.environ.get("NVD_API_KEY", "").strip()


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS environments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                env_name TEXT NOT NULL,
                os_name TEXT DEFAULT '',
                packages TEXT NOT NULL,
                versions TEXT DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS cves (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                severity TEXT NOT NULL,
                cvss_score REAL,
                source TEXT NOT NULL,
                matched_component TEXT NOT NULL,
                reference_url TEXT DEFAULT '',
                published_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS user_cve_status (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                cve_id TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'NOUVEAU',
                admin_note TEXT DEFAULT '',
                updated_by TEXT DEFAULT '',
                updated_at TEXT NOT NULL,
                UNIQUE(username, cve_id)
            );
            """
        )
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT OR IGNORE INTO environments (username, env_name, os_name, packages, versions, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                "admin",
                "Prod-Web-Linux",
                "Ubuntu 22.04",
                "flask, openssl, requests",
                "",
                now,
            ),
        )


def parse_csv_items(raw_value: str) -> list[str]:
    if not raw_value:
        return []
    return [item.strip().lower() for item in raw_value.split(",") if item.strip()]


def normalize_severity(score, raw_sev: str = "") -> str:
    sev = (raw_sev or "").upper()
    if sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return sev
    if score is not None:
        try:
            val = float(score)
            if val >= 9.0:
                return "CRITICAL"
            if val >= 7.0:
                return "HIGH"
            if val >= 4.0:
                return "MEDIUM"
            return "LOW"
        except (TypeError, ValueError):
            pass
    return "MEDIUM"


def fetch_osv_for_component(component: str) -> list[dict]:
    findings = []
    queries = [
        {"package": {"name": component, "ecosystem": "PyPI"}},
        {"package": {"name": component}},
    ]
    for payload in queries:
        try:
            resp = requests.post("https://api.osv.dev/v1/query", json=payload, timeout=10)
            if resp.status_code != 200:
                continue
            vulns = resp.json().get("vulns") or []
            for v in vulns[:15]:
                aliases = v.get("aliases") or []
                cve_id = next((a for a in aliases if a.startswith("CVE-")), v.get("id", "OSV-UNKNOWN"))
                summary = (v.get("summary") or v.get("details") or "Vulnérabilité signalée par OSV").strip()
                refs = v.get("references") or []
                ref_url = refs[0].get("url", "") if refs else f"https://osv.dev/vulnerability/{v.get('id', '')}"

                score = None
                for sev_item in v.get("severity") or []:
                    if sev_item.get("type", "").startswith("CVSS"):
                        try:
                            score = float(sev_item.get("score"))
                        except (TypeError, ValueError):
                            pass

                db_specific_sev = (v.get("database_specific") or {}).get("severity", "")
                severity = normalize_severity(score, db_specific_sev)
                published = v.get("published") or datetime.now(timezone.utc).isoformat()

                findings.append(
                    {
                        "cve_id": cve_id,
                        "title": f"{component} — {cve_id}",
                        "summary": summary[:600],
                        "severity": severity,
                        "cvss_score": score,
                        "source": "OSV.dev",
                        "matched_component": component,
                        "reference_url": ref_url,
                        "published_at": published,
                    }
                )
            if findings:
                break
        except requests.RequestException:
            continue
    return findings


def fetch_nvd_for_keyword(keyword: str) -> list[dict]:
    findings = []
    headers = {"User-Agent": "DevSecOps-VulnTracker/1.0"}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={quote(keyword)}&resultsPerPage=10"
    try:
        resp = requests.get(url, headers=headers, timeout=12)
        if resp.status_code != 200:
            return findings
        items = resp.json().get("vulnerabilities") or []
        for entry in items:
            cve = entry.get("cve") or {}
            cve_id = cve.get("id", "")
            if not cve_id:
                continue

            descriptions = cve.get("descriptions") or []
            en_desc = next((d.get("value") for d in descriptions if d.get("lang") == "en"), "")
            summary = (en_desc or "CVE publiée sur NVD").strip()

            metrics = cve.get("metrics") or {}
            score = None
            raw_sev = ""
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                metric_list = metrics.get(key) or []
                if metric_list:
                    cvss_data = metric_list[0].get("cvssData") or {}
                    score = cvss_data.get("baseScore")
                    raw_sev = cvss_data.get("baseSeverity") or metric_list[0].get("baseSeverity", "")
                    break

            refs = cve.get("references") or []
            ref_url = refs[0].get("url", "") if refs else f"https://nvd.nist.gov/vuln/detail/{cve_id}"
            published = cve.get("published") or datetime.now(timezone.utc).isoformat()

            findings.append(
                {
                    "cve_id": cve_id,
                    "title": f"{keyword} — {cve_id}",
                    "summary": summary[:600],
                    "severity": normalize_severity(score, raw_sev),
                    "cvss_score": score,
                    "source": "NVD",
                    "matched_component": keyword,
                    "reference_url": ref_url,
                    "published_at": published,
                }
            )
    except requests.RequestException:
        pass
    return findings


def sync_cves_for_user(username: str) -> dict:
    with get_db() as conn:
        env = conn.execute(
            "SELECT * FROM environments WHERE username = ?",
            (username,),
        ).fetchone()
        if not env:
            return {"synced": 0, "error": "Environnement utilisateur introuvable"}

        components = parse_csv_items(env["packages"])
        if env["os_name"]:
            components.append(env["os_name"].strip().lower())

        seen_comp = []
        for c in components:
            if c not in seen_comp:
                seen_comp.append(c)

        collected = []
        for comp in seen_comp[:6]:
            collected.extend(fetch_osv_for_component(comp))
            collected.extend(fetch_nvd_for_keyword(comp))

        now = datetime.now(timezone.utc).isoformat()
        count = 0
        for item in collected:
            conn.execute(
                """
                INSERT INTO cves (
                    cve_id, title, summary, severity, cvss_score,
                    source, matched_component, reference_url, published_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    summary = excluded.summary,
                    severity = excluded.severity,
                    cvss_score = COALESCE(excluded.cvss_score, cves.cvss_score),
                    reference_url = CASE WHEN excluded.reference_url != '' THEN excluded.reference_url ELSE cves.reference_url END
                """,
                (
                    item["cve_id"],
                    item["title"],
                    item["summary"],
                    item["severity"],
                    item["cvss_score"],
                    item["source"],
                    item["matched_component"],
                    item["reference_url"],
                    item["published_at"],
                ),
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO user_cve_status (
                    username, cve_id, status, admin_note, updated_by, updated_at
                )
                VALUES (?, ?, 'NOUVEAU', '', '', ?)
                """,
                (username, item["cve_id"], now),
            )
            count += 1

        return {"synced": count, "username": username, "components": seen_comp}


init_db()

BASE_STYLE = """
<style>
  body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 2rem; }
  .container { max-width: 980px; margin: 0 auto; }
  .card { background: #1e293b; border-radius: 12px; padding: 1.5rem 2rem; margin-bottom: 1.5rem; box-shadow: 0 12px 30px rgba(0,0,0,0.35); }
  .nav { display: flex; gap: 0.75rem; flex-wrap: wrap; margin-bottom: 1.5rem; }
  a.btn, button.btn { cursor: pointer; border: none; text-decoration: none; background: #0284c7; color: #fff; padding: 0.5rem 1rem; border-radius: 8px; font-weight: 600; font-size: 0.9rem; }
  a.btn:hover, button.btn:hover { background: #0369a1; }
  button.btn-green { background: #16a34a; }
  button.btn-green:hover { background: #15803d; }
  .badge { display: inline-block; padding: 0.2rem 0.65rem; border-radius: 999px; font-size: 0.8rem; font-weight: 700; }
  .sev-CRITICAL { background: #dc2626; color: #fff; }
  .sev-HIGH { background: #ea580c; color: #fff; }
  .sev-MEDIUM { background: #d97706; color: #fff; }
  .sev-LOW { background: #2563eb; color: #fff; }
  .status-pill { display: inline-block; padding: 0.2rem 0.6rem; border-radius: 6px; background: #334155; color: #e2e8f0; font-size: 0.8rem; font-weight: 600; }
  input, select, textarea { background: #0f172a; color: #f8fafc; border: 1px solid #334155; border-radius: 8px; padding: 0.5rem 0.75rem; font-size: 0.9rem; }
  label { display: block; margin-top: 0.85rem; margin-bottom: 0.3rem; color: #cbd5e1; font-size: 0.9rem; }
  input[type="text"], textarea { width: 100%; box-sizing: border-box; }
  .vuln-item { border-top: 1px solid #334155; padding: 1.1rem 0; }
  .vuln-item:first-child { border-top: none; }
  .meta { color: #94a3b8; font-size: 0.85rem; margin: 0.35rem 0; }
  .inline-form { display: flex; gap: 0.5rem; flex-wrap: wrap; align-items: center; margin-top: 0.6rem; }
  pre { background: #0f172a; padding: 1rem; border-radius: 8px; overflow-x: auto; color: #38bdf8; }
</style>
"""

UI_TEMPLATE = """
<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>DevSecOps App & CVE Tracker</title>
""" + BASE_STYLE + """
</head>
<body>
  <div class="container">
    <div class="card">
      <span class="badge sev-LOW" id="status-badge">Vérification...</span>
      <h1>Pipeline DevSecOps & Suivi CVE</h1>
      <p>Application déployée sur <strong>k3s</strong> avec collecte de vulnérabilités CVE par environnement utilisateur.</p>
      <div class="nav">
        <a class="btn" href="/cves">Tableau CVE & Admin</a>
        <a class="btn" href="/env">Mon Environnement</a>
        <a class="btn" href="/">JSON Accueil (/)</a>
        <a class="btn" href="/health">Santé (/health)</a>
      </div>
      <h3>Réponse /health :</h3>
      <pre id="health-output">Chargement...</pre>
    </div>
  </div>
  <script>
    fetch("/health")
      .then((res) => res.json())
      .then((data) => {
        document.getElementById("health-output").textContent = JSON.stringify(data, null, 2);
        const badge = document.getElementById("status-badge");
        badge.textContent = data.healthy ? "ACTIF & SAIN" : "INDISPONIBLE";
        badge.className = "badge " + (data.healthy ? "sev-LOW" : "sev-CRITICAL");
      })
      .catch(() => {
        document.getElementById("health-output").textContent = "Erreur de lecture de /health";
      });
  </script>
</body>
</html>
"""

ENV_TEMPLATE = """
<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Configuration Environnement — Suivi CVE</title>
""" + BASE_STYLE + """
</head>
<body>
  <div class="container">
    <div class="card">
      <h1>Configuration de l'environnement utilisateur</h1>
      <div class="nav">
        <a class="btn" href="/cves">Retour aux CVE</a>
        <a class="btn" href="/ui">Accueil UI</a>
      </div>
      <form method="post" action="/env">
        <label for="username">Identifiant utilisateur / équipe</label>
        <input id="username" name="username" type="text" value="{{ env['username'] if env else 'admin' }}" required />

        <label for="env_name">Nom de l'environnement</label>
        <input id="env_name" name="env_name" type="text" value="{{ env['env_name'] if env else 'Prod-Web-Linux' }}" required />

        <label for="os_name">Système d'exploitation cible (optionnel)</label>
        <input id="os_name" name="os_name" type="text" value="{{ env['os_name'] if env else '' }}" placeholder="Ex: Ubuntu 22.04, Debian 12" />

        <label for="packages">Composants / packages surveillés (séparés par des virgules)</label>
        <input id="packages" name="packages" type="text" value="{{ env['packages'] if env else 'flask, openssl' }}" placeholder="Ex: flask, requests, openssl, nginx" required />

        <label for="versions">Versions cibles / repères (optionnel, séparés par des virgules)</label>
        <input id="versions" name="versions" type="text" value="{{ env['versions'] if env else '' }}" placeholder="Ex: 3.0, 1.1.1" />

        <div class="inline-form" style="margin-top: 1.2rem;">
          <button class="btn btn-green" type="submit">Enregistrer l'environnement</button>
        </div>
      </form>
    </div>
  </div>
</body>
</html>
"""

CVES_TEMPLATE = """
<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Suivi des Vulnérabilités CVE</title>
""" + BASE_STYLE + """
</head>
<body>
  <div class="container">
    <div class="card">
      <h1>Vulnérabilités CVE — {{ current_user }}</h1>
      {% if active_env %}
      <p class="meta">
        Environnement : <strong>{{ active_env['env_name'] }}</strong>
        {% if active_env['os_name'] %} | OS : <strong>{{ active_env['os_name'] }}</strong>{% endif %}
        | Périmètre : <strong>{{ active_env['packages'] }}</strong>
      </p>
      {% endif %}
      {% if sync_message %}
      <p><span class="status-pill">{{ sync_message }}</span></p>
      {% endif %}

      <div class="nav">
        <form method="post" action="/api/cves/sync" style="display:inline;">
          <input type="hidden" name="username" value="{{ current_user }}" />
          <input type="hidden" name="redirect_ui" value="1" />
          <button class="btn btn-green" type="submit">Synchroniser les CVE (OSV + NVD)</button>
        </form>
        <a class="btn" href="/env?username={{ current_user }}">Adapter mon environnement</a>
        <a class="btn" href="/ui">Accueil UI</a>
      </div>

      <form method="get" action="/cves" class="inline-form">
        <label style="margin:0;">Utilisateur :</label>
        <select name="username" onchange="this.form.submit()">
          {% for u in users %}
          <option value="{{ u['username'] }}" {% if u['username'] == current_user %}selected{% endif %}>
            {{ u['username'] }} ({{ u['env_name'] }})
          </option>
          {% endfor %}
        </select>

        <label style="margin:0;">Sévérité :</label>
        <select name="severity" onchange="this.form.submit()">
          <option value="">Toutes</option>
          {% for s in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] %}
          <option value="{{ s }}" {% if severity_filter == s %}selected{% endif %}>{{ s }}</option>
          {% endfor %}
        </select>

        <label style="margin:0;">Statut admin :</label>
        <select name="status" onchange="this.form.submit()">
          <option value="">Tous</option>
          {% for st in ['NOUVEAU', 'EN_COURS', 'CORRIGE', 'IGNORE'] %}
          <option value="{{ st }}" {% if status_filter == st %}selected{% endif %}>{{ st }}</option>
          {% endfor %}
        </select>
      </form>
    </div>

    <div class="card">
      <h2>Résultats ({{ vulns|length }})</h2>
      {% if not vulns %}
      <p class="meta">Aucune vulnérabilité enregistrée pour ce filtre. Cliquez sur <strong>Synchroniser les CVE</strong> ou ajustez votre environnement.</p>
      {% endif %}
      {% for v in vulns %}
      <div class="vuln-item">
        <div>
          <span class="badge sev-{{ v['severity'] }}">{{ v['severity'] }}</span>
          {% if v['cvss_score'] is not none %}<span class="meta">CVSS {{ v['cvss_score'] }}</span>{% endif %}
          <strong>{{ v['cve_id'] }}</strong>
          <span class="meta">— Composant : <strong>{{ v['matched_component'] }}</strong> ({{ v['source'] }})</span>
          <span class="status-pill">{{ v['status'] }}</span>
        </div>
        <p style="margin: 0.5rem 0;">{{ v['summary'] }}</p>
        <div class="meta">
          Publiée : {{ v['published_at'] }}
          {% if v['reference_url'] %} | <a href="{{ v['reference_url'] }}" target="_blank" style="color:#38bdf8;">Référence / Correctif</a>{% endif %}
          {% if v['admin_note'] %} | Note admin : <em>{{ v['admin_note'] }}</em>{% endif %}
        </div>
        <form method="post" action="/api/cves/{{ v['cve_id'] }}/status" class="inline-form">
          <input type="hidden" name="username" value="{{ current_user }}" />
          <input type="hidden" name="redirect_ui" value="1" />
          <select name="status">
            {% for st in ['NOUVEAU', 'EN_COURS', 'CORRIGE', 'IGNORE'] %}
            <option value="{{ st }}" {% if v['status'] == st %}selected{% endif %}>{{ st }}</option>
            {% endfor %}
          </select>
          <input type="text" name="admin_note" value="{{ v['admin_note'] or '' }}" placeholder="Action / ticket / version corrigée..." style="width: 280px;" />
          <input type="text" name="updated_by" value="{{ v['updated_by'] or current_user }}" placeholder="Admin" style="width: 120px;" />
          <button class="btn" type="submit">Mettre à jour</button>
        </form>
      </div>
      {% endfor %}
    </div>
  </div>
</body>
</html>
"""


@app.route("/")
def home():
    return jsonify({"status": "ok", "message": "Pipeline DevSecOps actif"})


@app.route("/health")
def health():
    return jsonify({"healthy": True}), 200


@app.route("/ui")
def ui():
    return render_template_string(UI_TEMPLATE)


@app.route("/env", methods=["GET", "POST"])
def env_page():
    username = (request.values.get("username") or "admin").strip().lower()
    with get_db() as conn:
        if request.method == "POST":
            username = (request.form.get("username") or "admin").strip().lower()
            env_name = (request.form.get("env_name") or "Environnement").strip()
            os_name = (request.form.get("os_name") or "").strip()
            packages = (request.form.get("packages") or "").strip()
            versions = (request.form.get("versions") or "").strip()
            now = datetime.now(timezone.utc).isoformat()

            conn.execute(
                """
                INSERT INTO environments (username, env_name, os_name, packages, versions, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET
                    env_name = excluded.env_name,
                    os_name = excluded.os_name,
                    packages = excluded.packages,
                    versions = excluded.versions,
                    updated_at = excluded.updated_at
                """,
                (username, env_name, os_name, packages, versions, now),
            )
            return redirect(url_for("cves_page", username=username))

        env_row = conn.execute(
            "SELECT * FROM environments WHERE username = ?",
            (username,),
        ).fetchone()

    return render_template_string(ENV_TEMPLATE, env=env_row)


@app.route("/cves")
def cves_page():
    username = (request.args.get("username") or "admin").strip().lower()
    severity_filter = (request.args.get("severity") or "").strip().upper()
    status_filter = (request.args.get("status") or "").strip().upper()
    sync_msg = request.args.get("synced")

    with get_db() as conn:
        users = conn.execute("SELECT * FROM environments ORDER BY username").fetchall()
        active_env = conn.execute("SELECT * FROM environments WHERE username = ?", (username,)).fetchone()
        if not active_env and users:
            username = users[0]["username"]
            active_env = users[0]

        allowed_components = parse_csv_items(active_env["packages"]) if active_env else []
        if active_env and active_env["os_name"]:
            allowed_components.append(active_env["os_name"].strip().lower())

        query = """
            SELECT c.*, COALESCE(ucs.status, 'NOUVEAU') AS status,
                   COALESCE(ucs.admin_note, '') AS admin_note,
                   COALESCE(ucs.updated_by, '') AS updated_by
            FROM cves c
            LEFT JOIN user_cve_status ucs
              ON c.cve_id = ucs.cve_id AND ucs.username = ?
            WHERE 1=1
        """
        params = [username]

        if allowed_components:
            placeholders = ",".join("?" for _ in allowed_components)
            query += f" AND LOWER(c.matched_component) IN ({placeholders})"
            params.extend(allowed_components)

        if severity_filter:
            query += " AND c.severity = ?"
            params.append(severity_filter)

        if status_filter:
            query += " AND COALESCE(ucs.status, 'NOUVEAU') = ?"
            params.append(status_filter)

        query += " ORDER BY COALESCE(c.cvss_score, 0) DESC, c.published_at DESC"
        vulns = conn.execute(query, params).fetchall()

    sync_message = f"{sync_msg} vulnérabilité(s) synchronisée(s) pour {username}." if sync_msg is not None else None
    return render_template_string(
        CVES_TEMPLATE,
        users=users,
        current_user=username,
        active_env=active_env,
        vulns=vulns,
        severity_filter=severity_filter,
        status_filter=status_filter,
        sync_message=sync_message,
    )


@app.route("/api/env", methods=["GET", "POST"])
def api_env():
    if request.method == "GET":
        username = (request.args.get("username") or "admin").strip().lower()
        with get_db() as conn:
            row = conn.execute("SELECT * FROM environments WHERE username = ?", (username,)).fetchone()
        if not row:
            return jsonify({"error": "Not found"}), 404
        return jsonify(dict(row)), 200

    data = request.get_json(silent=True) or request.form.to_dict()
    username = (data.get("username") or "").strip().lower()
    packages = (data.get("packages") or "").strip()
    if not username or not packages:
        return jsonify({"error": "username and packages are required"}), 400

    env_name = (data.get("env_name") or username).strip()
    os_name = (data.get("os_name") or "").strip()
    versions = (data.get("versions") or "").strip()
    now = datetime.now(timezone.utc).isoformat()

    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO environments (username, env_name, os_name, packages, versions, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(username) DO UPDATE SET
                env_name = excluded.env_name,
                os_name = excluded.os_name,
                packages = excluded.packages,
                versions = excluded.versions,
                updated_at = excluded.updated_at
            """,
            (username, env_name, os_name, packages, versions, now),
        )
    return jsonify({"status": "saved", "username": username}), 200


@app.route("/api/cves/sync", methods=["POST"])
def api_sync_cves():
    data = request.get_json(silent=True) or request.form.to_dict()
    username = (data.get("username") or "admin").strip().lower()
    result = sync_cves_for_user(username)
    if data.get("redirect_ui") == "1":
        return redirect(url_for("cves_page", username=username, synced=result.get("synced", 0)))
    return jsonify(result), 200


@app.route("/api/cves/<cve_id>/status", methods=["POST"])
def api_update_cve_status(cve_id):
    data = request.get_json(silent=True) or request.form.to_dict()
    username = (data.get("username") or "admin").strip().lower()
    status = (data.get("status") or "NOUVEAU").strip().upper()
    if status not in {"NOUVEAU", "EN_COURS", "CORRIGE", "IGNORE"}:
        return jsonify({"error": "Invalid status"}), 400

    admin_note = (data.get("admin_note") or "").strip()
    updated_by = (data.get("updated_by") or username).strip()
    now = datetime.now(timezone.utc).isoformat()

    with get_db() as conn:
        conn.execute(
            """
            INSERT INTO user_cve_status (username, cve_id, status, admin_note, updated_by, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(username, cve_id) DO UPDATE SET
                status = excluded.status,
                admin_note = excluded.admin_note,
                updated_by = excluded.updated_by,
                updated_at = excluded.updated_at
            """,
            (username, cve_id, status, admin_note, updated_by, now),
        )

    if data.get("redirect_ui") == "1":
        return redirect(url_for("cves_page", username=username))
    return jsonify({"cve_id": cve_id, "username": username, "status": status}), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
