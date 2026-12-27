import hashlib
import os
import pickle
import sqlite3


def load_user(cursor, username, payload):
    query = "SELECT * FROM users WHERE name = '" + username
    cursor.execute(query)
    digest = hashlib.md5(username.encode()).hexdigest()
    os.system(f"echo {username}")
    return pickle.loads(payload)
