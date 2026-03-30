#main.py
import time
import jwt
import sqlite3
import uvicorn
from fastapi import FastAPI, Response
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.utils import int_to_bytes 
from jwt.utils import base64url_encode

#Added an import for larger sizes!
#Also had to add uvicorn import!

app = FastAPI()
DB_FILE = "totally_not_my_privateKeys.db"

# The new def for the database
def init_db():
    with sqlite3.connect(DB_FILE) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS keys(
                kid INTEGER PRIMARY KEY AUTOINCREMENT,
                key BLOB NOT NULL,
                exp INTEGER NOT NULL
            )
        """)
    save_key_to_db(is_expired=False)
    save_key_to_db(is_expired=True)

#Need to save the keys as PEM
def save_key_to_db(is_expired=False):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    expiry = int(time.time()) - 3600 if is_expired else int(time.time()) + 3600
    with sqlite3.connect(DB_FILE) as conn:
        conn.execute("INSERT INTO keys (key, exp) VALUES (?, ?)", (pem, expiry))

# Initialize the DB file right when the script runs
init_db()

@app.get("/.well-known/jwks.json")
def get_jwks():
    jwks = []
    now = int(time.time())
    with sqlite3.connect(DB_FILE) as conn:
        # Only get keys that are NOT expired
        cursor = conn.execute("SELECT key, kid FROM keys WHERE exp > ?", (now,))
        for row in cursor:
            # Turn the stored bytes back into a real key object
            priv_key = serialization.load_pem_private_key(row[0], password=None)
            pn = priv_key.public_key().public_numbers()
            
            n_bytes = int_to_bytes(pn.n)
            e_bytes = int_to_bytes(pn.e)
            
            jwks.append({
                "kty": "RSA", 
                "use": "sig", 
                "kid": str(row[1]), 
                "alg": "RS256",
                "n": base64url_encode(n_bytes).decode('utf-8'),
                "e": base64url_encode(e_bytes).decode('utf-8'),
            })
    return {"keys": jwks}

@app.post("/auth")
def auth(expired: bool = False, body: dict = None):
    now = int(time.time())
    # SQL query for if we want an expired key or a good one
    query = "SELECT key, kid, exp FROM keys WHERE exp < ?" if expired else "SELECT key, kid, exp FROM keys WHERE exp > ?"
    
    with sqlite3.connect(DB_FILE) as conn:
        row = conn.execute(query, (now,)).fetchone()
        
    if row is None:
        # If no key found, make a new one and try again
        save_key_to_db(is_expired=expired)
        with sqlite3.connect(DB_FILE) as conn:
            row = conn.execute(query, (now,)).fetchone()

    # Load the key from the DB results
    priv_key = serialization.load_pem_private_key(row[0], password=None)
    kid = str(row[1])
    expiry = row[2]

    # Creating the JWT
    token = jwt.encode(
        {"sub": "user123", "iat": int(time.time()), "exp": expiry}, 
        priv_key, 
        algorithm="RS256", 
        headers={"kid": kid}
    )
    return Response(content=token, media_type="text/plain")

# This part is for the Gradebot to read. Added after first run
if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8080)