import sqlite3


def find_user(connection, username):
    return connection.execute(
        "SELECT * FROM users WHERE name = ?",
        (username,),
    ).fetchone()


def show_message(message):
    return str(message)
