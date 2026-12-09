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
            CREATE TABLE IF NOT EXISTS _env_migration_check (ok INTEGER);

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
        cols = [r["name"] for r in conn.execute("PRAGMA table_info(environments)").fetchall()]
        if "tools_keywords" not in cols:
            conn.execute("ALTER TABLE environments ADD COLUMN tools_keywords TEXT DEFAULT ''")
        now = datetime.now(timezone.utc).isoformat()
        conn.execute(
            """
            INSERT OR IGNORE INTO environments (username, env_name, os_name, packages, versions, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            ("admin", "Prod-Web-Linux", "Ubuntu 22.04", "flask, openssl, requests", "", now),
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
        {"package": {"name": component}},
        {"package": {"name": component, "ecosystem": "PyPI"}},
        {"package": {"name": component, "ecosystem": "npm"}},
        {"package": {"name": component, "ecosystem": "Go"}},
        {"package": {"name": component, "ecosystem": "crates.io"}},
        {"package": {"name": component, "ecosystem": "Maven"}},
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
        env = conn.execute("SELECT * FROM environments WHERE username = ?", (username,)).fetchone()
        if not env:
            return {"synced": 0, "error": "Environnement utilisateur introuvable"}

        tools_raw = env["tools_keywords"] if "tools_keywords" in env.keys() else ""
        components = (
            parse_csv_items(env["packages"])
            + parse_csv_items(tools_raw)
            + parse_csv_items(env["versions"] if "versions" in env.keys() else "")
        )
        if env["os_name"]:
            components.append(env["os_name"].strip().lower())

        seen_comp = []
        for c in components:
            if c not in seen_comp:
                seen_comp.append(c)

        collected = []
        for comp in seen_comp[:15]:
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

PLATFORM_STYLE = """
<style>
  :root {
    --bg-main: #090d16;
    --bg-sidebar: #0e1525;
    --bg-card: #131c31;
    --bg-elevated: #19243f;
    --border-subtle: rgba(148, 163, 184, 0.14);
    --text-primary: #f1f5f9;
    --text-secondary: #94a3b8;
    --accent: #38bdf8;
    --accent-strong: #0284c7;
    --success: #10b981;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: "Inter", system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    background: var(--bg-main);
    color: var(--text-primary);
    line-height: 1.5;
  }
  .app-shell { display: flex; min-height: 100vh; }
  .sidebar {
    width: 250px; flex-shrink: 0; background: var(--bg-sidebar);
    border-right: 1px solid var(--border-subtle); padding: 1.5rem 1rem;
    display: flex; flex-direction: column; justify-content: space-between;
  }
  .brand {
    display: flex; align-items: center; gap: 0.65rem;
    padding: 0.25rem 0.5rem 1.5rem; border-bottom: 1px solid var(--border-subtle);
  }
  .brand-dot {
    width: 10px; height: 10px; border-radius: 50%;
    background: var(--success); box-shadow: 0 0 10px var(--success);
  }
  .brand-title { font-weight: 700; font-size: 0.98rem; }
  .brand-sub { font-size: 0.75rem; color: var(--text-secondary); }
  .nav-group-label {
    font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.08em;
    color: #64748b; font-weight: 700; margin: 1.25rem 0.65rem 0.45rem;
  }
  .nav-link {
    display: flex; align-items: center; justify-content: space-between;
    padding: 0.6rem 0.75rem; border-radius: 8px; color: var(--text-secondary);
    text-decoration: none; font-size: 0.9rem; font-weight: 500; margin-bottom: 0.2rem;
  }
  .nav-link:hover { background: var(--bg-elevated); color: var(--text-primary); }
  .nav-link.active { background: rgba(56, 189, 248, 0.14); color: var(--accent); font-weight: 600; }
  .sidebar-footer { border-top: 1px solid var(--border-subtle); padding-top: 1rem; font-size: 0.78rem; color: var(--text-secondary); }
  .main-content { flex: 1; padding: 2rem 2.5rem; max-width: 1280px; margin: 0 auto; width: 100%; }
  .topbar { display: flex; justify-content: space-between; align-items: flex-start; gap: 1rem; flex-wrap: wrap; margin-bottom: 1.75rem; }
  .page-title { margin: 0; font-size: 1.55rem; font-weight: 700; letter-spacing: -0.02em; }
  .page-subtitle { margin: 0.25rem 0 0; color: var(--text-secondary); font-size: 0.9rem; }
  .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }
  .kpi-card { background: var(--bg-card); border: 1px solid var(--border-subtle); border-radius: 12px; padding: 1.1rem 1.25rem; }
  .kpi-label { font-size: 0.78rem; color: var(--text-secondary); font-weight: 600; }
  .kpi-value { font-size: 1.65rem; font-weight: 700; margin-top: 0.25rem; }
  .panel { background: var(--bg-card); border: 1px solid var(--border-subtle); border-radius: 12px; padding: 1.5rem; margin-bottom: 1.5rem; }
  .panel-header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 0.75rem; margin-bottom: 1rem; }
  .panel-title { margin: 0; font-size: 1.05rem; font-weight: 600; }
  .btn {
    display: inline-flex; align-items: center; gap: 0.4rem; border: 1px solid transparent;
    border-radius: 8px; padding: 0.52rem 0.95rem; font-size: 0.87rem; font-weight: 600;
    text-decoration: none; cursor: pointer;
  }
  .btn-primary { background: var(--accent-strong); color: #fff; }
  .btn-primary:hover { background: #0369a1; }
  .btn-success { background: #059669; color: #fff; }
  .btn-success:hover { background: #047857; }
  .btn-ghost { background: var(--bg-elevated); color: var(--text-primary); border-color: var(--border-subtle); }
  .badge { display: inline-flex; align-items: center; padding: 0.2rem 0.6rem; border-radius: 999px; font-size: 0.73rem; font-weight: 700; }
  .sev-CRITICAL { background: rgba(239, 68, 68, 0.18); color: #fca5a5; border: 1px solid rgba(239, 68, 68, 0.35); }
  .sev-HIGH { background: rgba(249, 115, 22, 0.18); color: #fdba74; border: 1px solid rgba(249, 115, 22, 0.35); }
  .sev-MEDIUM { background: rgba(245, 158, 11, 0.18); color: #fcd34d; border: 1px solid rgba(245, 158, 11, 0.35); }
  .sev-LOW { background: rgba(16, 185, 129, 0.16); color: #6ee7b7; border: 1px solid rgba(16, 185, 129, 0.35); }
  .status-badge { display: inline-flex; align-items: center; padding: 0.2rem 0.55rem; border-radius: 6px; font-size: 0.74rem; font-weight: 600; background: var(--bg-elevated); color: #cbd5e1; border: 1px solid var(--border-subtle); }
  .filter-bar { display: flex; gap: 0.65rem; flex-wrap: wrap; align-items: center; }
  input, select, textarea { background: var(--bg-main); color: var(--text-primary); border: 1px solid var(--border-subtle); border-radius: 8px; padding: 0.48rem 0.75rem; font-size: 0.88rem; }
  label { display: block; font-size: 0.84rem; font-weight: 600; color: #cbd5e1; margin-top: 0.9rem; margin-bottom: 0.35rem; }
  .form-input { width: 100%; }
  .cve-row { border-top: 1px solid var(--border-subtle); padding: 1.15rem 0; }
  .cve-row:first-child { border-top: none; padding-top: 0.25rem; }
  .cve-head { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 0.5rem; }
  .cve-id { font-weight: 700; font-size: 1rem; color: var(--text-primary); }
  .cve-meta { font-size: 0.8rem; color: var(--text-secondary); margin-top: 0.35rem; }
  .cve-summary { margin: 0.55rem 0; color: #e2e8f0; font-size: 0.9rem; }
  .remediation-form { display: flex; gap: 0.5rem; flex-wrap: wrap; align-items: center; margin-top: 0.7rem; padding-top: 0.7rem; border-top: 1px dashed rgba(148, 163, 184, 0.12); }
  pre { background: var(--bg-main); border: 1px solid var(--border-subtle); padding: 1rem; border-radius: 8px; overflow-x: auto; color: #7dd3fc; font-size: 0.84rem; margin: 0; }
  .banner-info { background: rgba(56, 189, 248, 0.1); border: 1px solid rgba(56, 189, 248, 0.28); color: #bae6fd; padding: 0.65rem 1rem; border-radius: 8px; font-size: 0.88rem; margin-bottom: 1rem; }
  @media (max-width: 860px) {
    .app-shell { flex-direction: column; }
    .sidebar { width: 100%; border-right: none; border-bottom: 1px solid var(--border-subtle); }
    .main-content { padding: 1.25rem; }
  }
</style>
"""


def render_shell(active_nav: str, page_title: str, page_subtitle: str, body_html: str, current_user: str = "admin"):
    shell = f"""<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{page_title} — SecOps CVE Platform</title>
  {PLATFORM_STYLE}
</head>
<body>
  <div class="app-shell">
    <aside class="sidebar">
      <div>
        <div class="brand">
          <span class="brand-dot"></span>
          <div>
            <div class="brand-title">SecOps &amp; CVE Hub</div>
            <div class="brand-sub">k3s • Jenkins • Sonar • Trivy</div>
          </div>
        </div>
        <div class="nav-group-label">Navigation</div>
        <a class="nav-link {'active' if active_nav == 'ui' else ''}" href="/ui">Vue d'ensemble</a>
        <a class="nav-link {'active' if active_nav == 'cves' else ''}" href="/cves?username={current_user}">Vulnérabilités CVE</a>
        <a class="nav-link {'active' if active_nav == 'env' else ''}" href="/env?username={current_user}">Mon Environnement</a>
      </div>
      <div class="sidebar-footer">
        Profil actif : <strong>{current_user}</strong><br/>
        Suivi de remédiation admin
      </div>
    </aside>
    <main class="main-content">
      <div class="topbar">
        <div>
          <h1 class="page-title">{page_title}</h1>
          <p class="page-subtitle">{page_subtitle}</p>
        </div>
      </div>
      {body_html}
    </main>
  </div>
</body>
</html>"""
    return render_template_string(shell)


@app.route("/")
def home():
    return jsonify({"status": "ok", "message": "Pipeline DevSecOps actif"})


@app.route("/health")
def health():
    return jsonify({"healthy": True}), 200


@app.route("/ui")
def ui():
    body = """
    <div class="kpi-grid">
      <div class="kpi-card">
        <div class="kpi-label">État du service</div>
        <div class="kpi-value"><span class="badge sev-LOW" id="status-badge">VÉRIFICATION...</span></div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Sources CVE</div>
        <div class="kpi-value" style="font-size:1.15rem; margin-top:0.5rem;">OSV.dev &amp; NVD 2.0</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Filtrage</div>
        <div class="kpi-value" style="font-size:1.15rem; margin-top:0.5rem;">Par environnement</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Workflow Admin</div>
        <div class="kpi-value" style="font-size:1.15rem; margin-top:0.5rem;">Suivi &amp; correction</div>
      </div>
    </div>
    <div class="panel">
      <div class="panel-header">
        <h2 class="panel-title">Actions rapides</h2>
        <div class="filter-bar">
          <a class="btn btn-primary" href="/cves">Ouvrir le tableau CVE</a>
          <a class="btn btn-ghost" href="/env">Configurer mon environnement</a>
        </div>
      </div>
      <p style="color:var(--text-secondary); margin:0 0 1rem;">
        Définissez les composants et OS de votre environnement, synchronisez les vulnérabilités CVE publiées, puis pilotez leur correction depuis la console administrateur.
      </p>
      <h3 style="font-size:0.92rem; margin:0 0 0.5rem; color:#cbd5e1;">Sonde de santé (/health)</h3>
      <pre id="health-output">Chargement...</pre>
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
    """
    return render_shell(active_nav="ui", page_title="Vue d'ensemble", page_subtitle="Plateforme DevSecOps & gestion des vulnérabilités CVE sur k3s", body_html=body)


@app.route("/env", methods=["GET", "POST"])
def env_page():
    username = (request.values.get("username") or "admin").strip().lower()
    with get_db() as conn:
        if request.method == "POST":
            username = (request.form.get("username") or "admin").strip().lower()
            env_name = (request.form.get("env_name") or "Environnement").strip()
            os_name = (request.form.get("os_name") or "").strip()
            packages = (request.form.get("packages") or "").strip()
            tools_keywords = (request.form.get("tools_keywords") or "").strip()
            versions = (request.form.get("versions") or "").strip()
            now = datetime.now(timezone.utc).isoformat()
            conn.execute(
                """
                INSERT INTO environments (username, env_name, os_name, packages, tools_keywords, versions, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET
                    env_name = excluded.env_name,
                    os_name = excluded.os_name,
                    packages = excluded.packages,
                    tools_keywords = excluded.tools_keywords,
                    versions = excluded.versions,
                    updated_at = excluded.updated_at
                """,
                (username, env_name, os_name, packages, tools_keywords, versions, now),
            )
            return redirect(url_for("cves_page", username=username))
        env_row = conn.execute("SELECT * FROM environments WHERE username = ?", (username,)).fetchone()

    u_val = env_row["username"] if env_row else "admin"
    e_val = env_row["env_name"] if env_row else "Prod-Web-Linux"
    o_val = env_row["os_name"] if env_row else ""
    p_val = env_row["packages"] if env_row else "flask, openssl"
    t_val = (env_row["tools_keywords"] if (env_row and "tools_keywords" in env_row.keys()) else "")
    v_val = env_row["versions"] if env_row else ""

    body = f"""
    <div class="panel" style="max-width: 760px;">
      <div class="panel-header">
        <h2 class="panel-title">Périmètre surveillé par utilisateur</h2>
        <a class="btn btn-ghost" href="/cves?username={u_val}">Voir les CVE</a>
      </div>
      <form method="post" action="/env">
        <label for="username">Identifiant utilisateur ou équipe</label>
        <input id="username" name="username" type="text" class="form-input" value="{u_val}" required />
        <label for="env_name">Nom de l'environnement</label>
        <input id="env_name" name="env_name" type="text" class="form-input" value="{e_val}" required />
        <label for="os_name">Système d'exploitation cible (optionnel)</label>
        <input id="os_name" name="os_name" type="text" class="form-input" value="{o_val}" placeholder="Ex: Ubuntu 22.04, Debian 12" />
        <label for="packages">Composants / packages surveillés (séparés par des virgules)</label>
        <input id="packages" name="packages" type="text" class="form-input" value="{p_val}" placeholder="Ex: flask, requests, openssl, nginx" required />
        <label for="tools_keywords">Autres outils, services, frameworks ou mots-clés (séparés par des virgules)</label>
        <input id="tools_keywords" name="tools_keywords" type="text" class="form-input" value="{t_val}" placeholder="Ex: jenkins, sonarqube, docker, kubernetes, postgresql, redis, react" />
        <label for="versions">Versions de référence (optionnel, séparées par des virgules)</label>
        <input id="versions" name="versions" type="text" class="form-input" value="{v_val}" placeholder="Ex: 3.0, 1.1.1" />
        <div style="margin-top: 1.35rem; display:flex; gap:0.65rem;">
          <button class="btn btn-success" type="submit">Enregistrer l'environnement</button>
          <a class="btn btn-ghost" href="/ui">Annuler</a>
        </div>
      </form>
    </div>
    """
    return render_shell(active_nav="env", page_title="Configuration de l'environnement", page_subtitle="Ne collecter et n'afficher que les CVE correspondant à votre stack", body_html=body, current_user=u_val)


@app.route("/cves")
def cves_page():
    username = (request.args.get("username") or "admin").strip().lower()
    severity_filter = (request.args.get("severity") or "").strip().upper()
    status_filter = (request.args.get("status") or "").strip().upper()
    search_q = (request.args.get("q") or "").strip()
    sync_msg = request.args.get("synced")

    with get_db() as conn:
        users = conn.execute("SELECT * FROM environments ORDER BY username").fetchall()
        active_env = conn.execute("SELECT * FROM environments WHERE username = ?", (username,)).fetchone()
        if not active_env and users:
            username = users[0]["username"]
            active_env = users[0]

        allowed_components = []
        if active_env:
            allowed_components.extend(parse_csv_items(active_env["packages"]))
            if "tools_keywords" in active_env.keys():
                allowed_components.extend(parse_csv_items(active_env["tools_keywords"]))
            if active_env["os_name"]:
                allowed_components.append(active_env["os_name"].strip().lower())
            allowed_components = list(dict.fromkeys(allowed_components))

        base_query = """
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
            base_query += f" AND LOWER(c.matched_component) IN ({placeholders})"
            params.extend(allowed_components)

        all_env_vulns = conn.execute(base_query, params).fetchall()
        total_count = len(all_env_vulns)
        crit_high_count = sum(1 for r in all_env_vulns if r["severity"] in {"CRITICAL", "HIGH"})
        in_prog_count = sum(1 for r in all_env_vulns if r["status"] == "EN_COURS")
        fixed_count = sum(1 for r in all_env_vulns if r["status"] == "CORRIGE")

        filtered_query = base_query
        filtered_params = list(params)
        if severity_filter:
            filtered_query += " AND c.severity = ?"
            filtered_params.append(severity_filter)
        if status_filter:
            filtered_query += " AND COALESCE(ucs.status, 'NOUVEAU') = ?"
            filtered_params.append(status_filter)
        if search_q:
            filtered_query += " AND (c.cve_id LIKE ? OR c.summary LIKE ? OR c.matched_component LIKE ?)"
            like_q = f"%{search_q}%"
            filtered_params.extend([like_q, like_q, like_q])

        filtered_query += " ORDER BY COALESCE(c.cvss_score, 0) DESC, c.published_at DESC"
        vulns = conn.execute(filtered_query, filtered_params).fetchall()

    user_options = "".join(
        f'<option value="{u["username"]}" {"selected" if u["username"] == username else ""}>{u["username"]} ({u["env_name"]})</option>'
        for u in users
    )
    sev_options = '<option value="">Toutes sévérités</option>' + "".join(
        f'<option value="{s}" {"selected" if severity_filter == s else ""}>{s}</option>'
        for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
    )
    status_options = '<option value="">Tous statuts</option>' + "".join(
        f'<option value="{st}" {"selected" if status_filter == st else ""}>{st}</option>'
        for st in ["NOUVEAU", "EN_COURS", "CORRIGE", "IGNORE"]
    )

    env_summary = ""
    if active_env:
        os_part = f" • OS : <strong>{active_env['os_name']}</strong>" if active_env["os_name"] else ""
        env_summary = f"Environnement : <strong>{active_env['env_name']}</strong>{os_part} • Composants : <strong>{active_env['packages']}</strong>"

    banner = f'<div class="banner-info">{sync_msg} vulnérabilité(s) synchronisée(s) pour <strong>{username}</strong>.</div>' if sync_msg is not None else ""

    rows_html = ""
    if not vulns:
        rows_html = '<p style="color:var(--text-secondary); margin:0.5rem 0;">Aucune vulnérabilité ne correspond aux filtres sélectionnés.</p>'
    else:
        for v in vulns:
            cvss_txt = f"CVSS {v['cvss_score']}" if v["cvss_score"] is not None else "CVSS N/A"
            ref_link = f' • <a href="{v["reference_url"]}" target="_blank" style="color:var(--accent);">Advisory / Référence</a>' if v["reference_url"] else ""
            note_txt = f' • Note : <em>{v["admin_note"]}</em>' if v["admin_note"] else ""
            st_opts = "".join(
                f'<option value="{st}" {"selected" if v["status"] == st else ""}>{st}</option>'
                for st in ["NOUVEAU", "EN_COURS", "CORRIGE", "IGNORE"]
            )
            rows_html += f"""
            <div class="cve-row">
              <div class="cve-head">
                <div style="display:flex; align-items:center; gap:0.55rem; flex-wrap:wrap;">
                  <span class="badge sev-{v['severity']}">{v['severity']}</span>
                  <span class="cve-id">{v['cve_id']}</span>
                  <span class="status-badge">{v['status']}</span>
                </div>
                <span style="font-size:0.82rem; color:var(--text-secondary); font-weight:600;">{cvss_txt} • {v['source']}</span>
              </div>
              <p class="cve-summary">{v['summary']}</p>
              <div class="cve-meta">
                Composant : <strong>{v['matched_component']}</strong> • Publiée : {v['published_at']}{ref_link}{note_txt}
              </div>
              <form method="post" action="/api/cves/{v['cve_id']}/status" class="remediation-form">
                <input type="hidden" name="username" value="{username}" />
                <input type="hidden" name="redirect_ui" value="1" />
                <select name="status">{st_opts}</select>
                <input type="text" name="admin_note" value="{v['admin_note']}" placeholder="Plan d'action, ticket ou version corrigée..." style="min-width:250px; flex:1;" />
                <input type="text" name="updated_by" value="{v['updated_by'] or username}" placeholder="Admin" style="width:120px;" />
                <button class="btn btn-primary" type="submit">Enregistrer</button>
              </form>
            </div>
            """

    body = f"""
    <div class="kpi-grid">
      <div class="kpi-card"><div class="kpi-label">CVE dans le périmètre</div><div class="kpi-value">{total_count}</div></div>
      <div class="kpi-card"><div class="kpi-label">Critiques &amp; Élevées</div><div class="kpi-value" style="color:#fca5a5;">{crit_high_count}</div></div>
      <div class="kpi-card"><div class="kpi-label">En cours de correction</div><div class="kpi-value" style="color:#fcd34d;">{in_prog_count}</div></div>
      <div class="kpi-card"><div class="kpi-label">Corrigées</div><div class="kpi-value" style="color:#6ee7b7;">{fixed_count}</div></div>
    </div>
    {banner}
    <div class="panel">
      <div class="panel-header">
        <div class="cve-meta" style="margin:0;">{env_summary}</div>
        <div class="filter-bar">
          <form method="post" action="/api/cves/sync" style="margin:0;">
            <input type="hidden" name="username" value="{username}" />
            <input type="hidden" name="redirect_ui" value="1" />
            <button class="btn btn-success" type="submit">Synchroniser les CVE</button>
          </form>
          <a class="btn btn-ghost" href="/env?username={username}">Adapter l'environnement</a>
        </div>
      </div>
      <form method="get" action="/cves" class="filter-bar" style="margin-top:0.75rem;">
        <select name="username" onchange="this.form.submit()">{user_options}</select>
        <select name="severity" onchange="this.form.submit()">{sev_options}</select>
        <select name="status" onchange="this.form.submit()">{status_options}</select>
        <input type="text" name="q" value="{search_q}" placeholder="Rechercher CVE-ID, composant, mot-clé..." style="min-width:220px;" />
        <button class="btn btn-ghost" type="submit">Filtrer</button>
      </form>
    </div>
    <div class="panel">
      <div class="panel-header"><h2 class="panel-title">Vulnérabilités à traiter ({len(vulns)})</h2></div>
      {rows_html}
    </div>
    """
    return render_shell(active_nav="cves", page_title="Console Vulnérabilités & Remédiation", page_subtitle=f"Suivi administrateur pour {username}", body_html=body, current_user=username)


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
