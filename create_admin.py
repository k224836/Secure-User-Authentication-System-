"""Create an administrator account for the local demonstration."""

from getpass import getpass

from utils import DATA_LOCK, load_json, make_password_record, save_json


def main() -> None:
    username = input("Admin username: ").strip()
    password = getpass("Admin password (minimum 8 characters): ")
    if not username or len(password) < 8:
        raise SystemExit("A username and a password of at least 8 characters are required.")
    with DATA_LOCK:
        users = load_json("users.json")
        if username in users:
            raise SystemExit("That username already exists. Remove it or change its role manually while the server is stopped.")
        users[username] = make_password_record(password, "admin")
        save_json("users.json", users)
    print(f"Administrator account '{username}' created.")


if __name__ == "__main__":
    main()
