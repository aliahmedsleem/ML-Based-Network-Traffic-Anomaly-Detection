from app.main import create_app

def test_health():
    client = create_app().test_client()
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json["status"] == "ok"

def test_capabilities_do_not_claim_readiness():
    response = create_app().test_client().get("/api/capabilities")
    assert response.json["models_ready"] is False
    assert response.json["capture_ready"] is False
