"""Örnek test dosyası: TriageGuard'ı denemek için
kasıtlı olarak bırakılmış yaygın güvenlik hataları içerir.
Üretim ortamında kullanmayın!
"""

import os
import pickle
import sqlite3
import hashlib


# 1. Sabitlenmiş sahte API anahtarı / şifre (Hardcoded Secret)
API_SECRET = "EXAMPLE_HARDCODED_SECRET_VALUE_NOT_REAL"
ADMIN_PASSWORD = "demo_password_123"


def kullanici_getir(kullanici_adi: str):
    """2. SQL Injection riski: string birleştirme ile sorgu."""
    conn = sqlite3.connect("demo.db")
    cur = conn.cursor()
    query = "SELECT * FROM users WHERE username = '" + kullanici_adi + "'"
    cur.execute(query)
    return cur.fetchall()


def sifre_ozetle(sifre: str) -> str:
    """3. Zayıf kriptografi: tuzsuz (unsalted) MD5."""
    return hashlib.md5(sifre.encode()).hexdigest()


def klasor_listele(dizin: str):
    """4. Komut enjeksiyonu riski: doğrulanmamış girdiyle os.system."""
    os.system(f"dir {dizin}")


def oturum_yukle(veri: bytes):
    """5. Güvensiz serileştirme: pickle.loads."""
    return pickle.loads(veri)
