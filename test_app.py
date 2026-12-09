from app import app

def test_home():
    client = app.test_client()
    response = client.get("/")
    assert response.status_code == 200
    assert response.get_json()["status"] == "ok"

def test_health():
    client = app.test_client()
    response = client.get("/health")
    assert response.status_code == 200

def test_ui():
    client = app.test_client()
    response = client.get("/ui")
    assert response.status_code == 200
    assert b"Pipeline DevSecOps" in response.data
