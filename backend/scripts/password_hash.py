from getpass import getpass
from werkzeug.security import generate_password_hash
password = getpass("Administrator password (minimum 12 characters): ")
if len(password) < 12:
    raise SystemExit("Password too short")
print(generate_password_hash(password))
