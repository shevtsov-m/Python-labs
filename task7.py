import sqlite3
import hashlib
import secrets
import hmac


DB_NAME = "users.db"


def initialize_database():
    connection = sqlite3.connect(DB_NAME)

    connection.execute("""
        CREATE TABLE IF NOT EXISTS users (
            login TEXT PRIMARY KEY,
            password TEXT NOT NULL,
            full_name TEXT NOT NULL
        )
    """)

    connection.commit()
    connection.close()

    print("Database is ready")

def hash_password(password):
    salt = secrets.token_bytes(16)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        200000
    )

    return salt.hex() + ":" + password_hash.hex()


def verify_password(password, stored_password):
    salt_hex, hash_hex = stored_password.split(":")

    salt = bytes.fromhex(salt_hex)
    saved_hash = bytes.fromhex(hash_hex)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        200000
    )

    return hmac.compare_digest(password_hash, saved_hash)

def add_user():
    login = input("Enter login: ").strip()
    full_name = input("Enter full name: ").strip()
    password = input("Enter password: ")

    if not login or not full_name or not password:
        print("All fields must be filled in")
        return

    password_hash = hash_password(password)

    connection = sqlite3.connect(DB_NAME)

    try:
        connection.execute(
            "INSERT INTO users (login, password, full_name) VALUES (?, ?, ?)",
            (login, password_hash, full_name)
        )

        connection.commit()
        print("User has been successfully added")

    except sqlite3.IntegrityError:
        print("User with this login already exists")

    finally:
        connection.close()

def update_password():
    login = input("Enter login: ").strip()

    connection = sqlite3.connect(DB_NAME)

    try:
        result = connection.execute(
            "SELECT login FROM users WHERE login = ?",
            (login,)
        )

        if result.fetchone() is None:
            print("User not found")
            return

        new_password = input("Enter new password: ")

        if not new_password:
            print("Password cannot be empty")
            return

        password_hash = hash_password(new_password)

        connection.execute(
            "UPDATE users SET password = ? WHERE login = ?",
            (password_hash, login)
        )

        connection.commit()

        print("Password has been successfully updated")

    finally:
        connection.close()

def authenticate_user():
    login = input("Enter login: ").strip()

    connection = sqlite3.connect(DB_NAME)

    try:
        result = connection.execute(
            "SELECT password, full_name FROM users WHERE login = ?",
            (login,)
        )

        user = result.fetchone()

        if user is None:
            print("User not found")
            return

        password = input("Enter password: ")

        if verify_password(password, user[0]):
            print(f"Authentication successful. Welcome, {user[1]}!")
        else:
            print("Incorrect password")

    finally:
        connection.close()

def delete_user():
    login = input("Enter login: ").strip()

    connection = sqlite3.connect(DB_NAME)

    try:
        result = connection.execute(
            "SELECT login FROM users WHERE login = ?",
            (login,)
        )

        if result.fetchone() is None:
            print("User not found")
            return

        connection.execute(
            "DELETE FROM users WHERE login = ?",
            (login,)
        )

        connection.commit()

        print("User has been successfully deleted")

    finally:
        connection.close()

def main():
    initialize_database()

    while True:
        print("\n--- User Management ---")
        print("1. Add user")
        print("2. Update password")
        print("3. Authenticate user")
        print("4. Delete user")
        print("0. Exit")

        choice = input("Choose an action: ")

        if choice == "1":
            add_user()
        elif choice == "2":
            update_password()
        elif choice == "3":
            authenticate_user()
        elif choice == "4":
            delete_user()
        elif choice == "0":
            print("Program finished")
            break
        else:
            print("Invalid choice. Try again")

if __name__ == "__main__":
    main()