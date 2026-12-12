"""Run directly in a fresh process with an isolated SQLite database."""
import os
import sys
import subprocess
import secrets
import tempfile
from fastapi.testclient import TestClient


def run(directory):
    os.environ["DATABASE_URL"] = f"sqlite:///{directory}/lab.db"
    os.environ["SECRET_KEY"] = secrets.token_hex(32)
    from backend.app.main import app, engine
    with TestClient(app) as client:
        assert client.get("/api/dashboard").status_code == 401
        login = client.post("/api/auth/login", json={"email":"analyst@soc.local","password":"ChangeMe123!"})
        client.headers["Authorization"] = "Bearer " + login.json()["access_token"]
        assert client.get("/api/dashboard").json()["events"] == 0
        event = dict(source_ip="192.0.2.14", event_type="authentication", status="failed")
        for count in range(1, 5):
            response = client.post("/api/events", json=event).json()
            assert response["detected"] == (count == 4)
        path = f"/api/alerts/{response['alert_id']}/status"
        assert client.post(path, json={"status":"invalid"}).status_code == 422
        assert client.post(path, json={"status":"resolved"}).status_code == 200
        assert client.get("/api/dashboard").json()["open_alerts"] == 0
        assert len(client.get("/api/events").json()) == 4
    engine.dispose()


def test_local_workflow():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = os.environ.copy()
    env["PYTHONPATH"] = root + os.pathsep + env.get("PYTHONPATH", "")
    subprocess.run([sys.executable, os.path.abspath(__file__)], cwd=root, env=env, check=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        run(directory)
    print("SOC Sentinel workflow passed")
