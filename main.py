#main.py
import time
import jwt
import sqlite3
import uvicorn
import os
import uuid
import threading
from fastapi import FastAPI, Response, Request, HTTPException
from pydantic import BaseModel
from cryptography.hazmat.primitives import serialization, padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.utils import int_to_bytes
from jwt.utils import base64url_encode
from argon2 import PasswordHasher

app = FastAPI()
# Requirement: Must use this exact filename
DB_FILE = "totally_not_my_privateKeys.db" 
ph = PasswordHasher()

# Global dictionary and Lock to fix the "Race Condition" in Rate Limiting
request_history = {}
rate_limit_lock = threading.Lock()

class UserRegistration(BaseModel):
    username: str
    email: str

def get_aes_key():
    # Requirement: Use NOT_MY_KEY from environment
    key = os.environ.get('NOT_MY_KEY')
    if not key:
        raise RuntimeError("NOT_MY_KEY environment variable not set")
    return key.encode().ljust(32)[:32]

def encrypt_key(data: bytes):
    key = get_aes_key()
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(data) + padder.finalize()
    encrypted_data = encryptor.update(padded_data) + encryptor.finalize()
    # FIX: Combine IV and encrypted data to keep the database schema simple
    return iv + encrypted_data

def decrypt_key(combined_data: bytes):
    key = get_aes_key()
    # Extract the 16-byte IV from the start of the blob
    iv = combined_data[:16]
    encrypted_data = combined_data[16:]
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    decrypted_padded_data = decryptor.update(encrypted_data) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(decrypted_padded_data) + unpadder.finalize()

def init_db():
    with sqlite3.connect(DB_FILE) as conn:
        # FIX: Revert keys table to the original schema (kid, key, exp) 
        # but store the IV inside the 'key' BLOB
        conn.execute("""
            CREATE TABLE IF NOT EXISTS keys(
                kid INTEGER PRIMARY KEY AUTOINCREMENT,
                key BLOB NOT NULL,
                exp INTEGER NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                email TEXT UNIQUE,
                date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP      
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS auth_logs(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_ip TEXT NOT NULL,
                request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                user_id INTEGER,  
                FOREIGN KEY(user_id) REFERENCES users(id)
            )
        """)
        cursor = conn.execute("SELECT count(*) FROM keys")
        if cursor.fetchone()[0] == 0:
            save_key_to_db(is_expired=False)
            save_key_to_db(is_expired=True)

def save_key_to_db(is_expired=False):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    # Encrypt and package with IV
    encrypted_blob = encrypt_key(pem)
    expiry = int(time.time()) - 3600 if is_expired else int(time.time()) + 3600
    with sqlite3.connect(DB_FILE) as conn:
        conn.execute("INSERT INTO keys (key, exp) VALUES (?, ?)", (encrypted_blob, expiry))

init_db()

@app.post("/register", status_code=201)
def register(user: UserRegistration):
    password = str(uuid.uuid4())
    hashed_pw = ph.hash(password)
    try:
        with sqlite3.connect(DB_FILE) as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)",
                (user.username, hashed_pw, user.email)
            )
        return {"password": password}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail="User already exists")

@app.get("/.well-known/jwks.json")
def get_jwks():
    jwks = []
    now = int(time.time())
    with sqlite3.connect(DB_FILE) as conn:
        cursor = conn.execute("SELECT key, kid FROM keys WHERE exp > ?", (now,))
        for row in cursor:
            decrypted_pem = decrypt_key(row[0])
            priv_key = serialization.load_pem_private_key(decrypted_pem, password=None)
            pn = priv_key.public_key().public_numbers()
            jwks.append({
                "kty": "RSA", "use": "sig", "kid": str(row[1]), "alg": "RS256",
                "n": base64url_encode(int_to_bytes(pn.n)).decode('utf-8'),
                "e": base64url_encode(int_to_bytes(pn.e)).decode('utf-8'),
            })
    return {"keys": jwks}

@app.post("/auth")
async def auth(request: Request, expired: bool = False):
    client_ip = request.client.host if request.client else "127.0.0.1"
    now_ts = time.time()
    
    with rate_limit_lock:
        history = request_history.get(client_ip, [])
        history = [ts for ts in history if ts > now_ts - 1]
        if len(history) >= 10:
            raise HTTPException(status_code=429, detail="Too Many Requests")
        history.append(now_ts)
        request_history[client_ip] = history
    
    try:
        body = await request.json()
    except Exception:
        body = {}

    now = int(time.time())
    query = "SELECT key, kid, exp FROM keys WHERE exp < ?" if expired else "SELECT key, kid, exp FROM keys WHERE exp > ?"
    
    with sqlite3.connect(DB_FILE) as conn:
        row = conn.execute(query, (now,)).fetchone()
        
    if row is None:
        save_key_to_db(is_expired=expired)
        with sqlite3.connect(DB_FILE) as conn:
            row = conn.execute(query, (now,)).fetchone()

    # Decrypt from the combined blob
    decrypted_pem = decrypt_key(row[0])
    priv_key = serialization.load_pem_private_key(decrypted_pem, password=None)
    kid, expiry = str(row[1]), row[2]

    user_id = None
    if body and "username" in body:
        with sqlite3.connect(DB_FILE) as conn:
            user_row = conn.execute("SELECT id FROM users WHERE username = ?", (body["username"],)).fetchone()
            if user_row:
                user_id = user_row[0]

    with sqlite3.connect(DB_FILE) as conn:
        conn.execute("INSERT INTO auth_logs (request_ip, user_id) VALUES (?, ?)", (client_ip, user_id))

    token = jwt.encode(
        {"sub": "user123", "iat": int(time.time()), "exp": expiry}, 
        priv_key, algorithm="RS256", headers={"kid": kid}
    )
    return Response(content=token, media_type="text/plain")

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8080)