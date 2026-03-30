#test_main.py

from fastapi.testclient import TestClient
from main import app
import time

client = TestClient(app)

def test_jwks_endpoint():
    # Verify that the JWKS endpoint returns a 200 and has the 'keys' list
    response = client.get("/.well-known/jwks.json")
    assert response.status_code == 200
    assert "keys" in response.json()

def test_auth_unexpired():
    # Verify that the /auth endpoint returns a token
    response = client.post("/auth")
    assert response.status_code == 200
    assert len(response.text) > 0

def test_auth_expired():
    # Verify that the /auth endpoint with the expired parameter works
    response = client.post("/auth?expired=true")
    assert response.status_code == 200
    assert len(response.text) > 0

def test_key_generation_on_the_fly():
    # TVerify that the generates keys functionality works.
    response = client.post("/auth?expired=false")
    assert response.status_code == 200