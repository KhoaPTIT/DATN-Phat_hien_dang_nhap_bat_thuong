"""Backend chạy được và báo đúng trạng thái kết nối DB."""


def test_health_returns_200_and_connected(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "connected"}


def test_health_reports_an_unreachable_database_instead_of_failing(client, monkeypatch):
    def unreachable():
        raise OSError("không kết nối được DB")

    monkeypatch.setattr("app.main.SessionLocal", unreachable)
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "database": "unavailable"}
