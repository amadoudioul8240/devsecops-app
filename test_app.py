import app as app_module


def test_home():
    client = app_module.app.test_client()
    response = client.get("/")
    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"


def test_health():
    client = app_module.app.test_client()
    response = client.get("/health")
    assert response.status_code == 200
    assert response.get_json() == {"healthy": True}


def test_ui():
    client = app_module.app.test_client()
    response = client.get("/ui")
    assert response.status_code == 200
    assert b"SecOps CVE Platform" in response.data
    assert b"DevSecOps" in response.data


def test_env_sync_filter_and_admin_status(tmp_path, monkeypatch):
    db_file = tmp_path / "test_vuln.db"
    monkeypatch.setattr(app_module, "DB_PATH", str(db_file))
    app_module.init_db()

    monkeypatch.setattr(
        app_module,
        "fetch_osv_for_component",
        lambda comp: [
            {
                "cve_id": "CVE-2025-0001",
                "title": f"{comp} — CVE-2025-0001",
                "summary": f"Faille critique sur {comp}",
                "severity": "HIGH",
                "cvss_score": 8.1,
                "source": "OSV.dev",
                "matched_component": comp,
                "reference_url": "https://example.org/cve-2025-0001",
                "published_at": "2025-05-01T00:00:00Z",
            }
        ]
        if comp == "nginx"
        else [],
    )
    monkeypatch.setattr(app_module, "fetch_nvd_for_keyword", lambda kw: [])

    client = app_module.app.test_client()

    res_env = client.post(
        "/api/env",
        json={"username": "alice", "env_name": "Ingress-Nginx", "packages": "nginx"},
    )
    assert res_env.status_code == 200

    res_sync = client.post("/api/cves/sync", json={"username": "alice"})
    assert res_sync.status_code == 200
    assert res_sync.get_json()["synced"] == 1

    res_page = client.get("/cves?username=alice")
    assert res_page.status_code == 200
    assert b"CVE-2025-0001" in res_page.data

    res_status = client.post(
        "/api/cves/CVE-2025-0001/status",
        json={"username": "alice", "status": "CORRIGE", "admin_note": "Mis à jour vers la version corrigée"},
    )
    assert res_status.status_code == 200

    res_page_updated = client.get("/cves?username=alice&status=CORRIGE")
    assert b"CORRIGE" in res_page_updated.data
