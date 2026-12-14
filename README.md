# Secure User Authentication System

A small educational client-server authentication project built with Python, Flask, TCP sockets, Fernet authenticated encryption, and PBKDF2-HMAC-SHA-256 password hashing.

## Features

- Flask pages for registration, login, a user dashboard, and logout.
- A separate threaded TCP authentication server; Flask acts as its socket client.
- Fernet encryption for JSON messages exchanged between client and server.
- Per-user random salts and PBKDF2-HMAC-SHA-256 password hashes.
- Random session tokens, eight-hour maximum age, and explicit logout/revocation.
- Role-based access control: public registration creates regular users; an administrator is created separately with create_admin.py; only admins can open /admin.
- Local JSON storage. Runtime data and cryptographic keys are excluded from Git.

## Requirements

- Python 3.10 or newer
- pip

## Setup

Create and activate a virtual environment:

~~~bash
python -m venv .venv
~~~

On Windows PowerShell:

~~~powershell
.venv\Scripts\Activate.ps1
~~~

On macOS/Linux:

~~~bash
source .venv/bin/activate
~~~

Install dependencies:

~~~bash
pip install -r requirements.txt
~~~

The encryption key (secret.key) is generated locally on first import. It is ignored by Git and must remain available to both the Flask process and socket server. Do not share it publicly.

**Important key-rotation note:** the key included in the original project material was exposed in the conversation. Do not reuse it. If you have an old local \`secret.key\` from that original project, delete it before running this revised version; a fresh key will be generated automatically. The old sample \`users.json\` and \`token_store.json\` were also intentionally not included. Register fresh accounts and create a new administrator using the steps below.

Set a unique Flask session secret before starting the app. Example for Windows PowerShell:

~~~powershell
$env:FLASK_SECRET_KEY = "replace-this-with-a-long-random-value"
~~~

## Run

Open two terminals in the project directory. Start the authentication server in the first:

~~~bash
python server.py
~~~

Start Flask in the second:

~~~bash
python app.py
~~~

Open http://127.0.0.1:5000 and register a regular user.

To create an administrator, stop the authentication server, run the helper, then restart the server:

~~~bash
python create_admin.py
~~~

The helper prompts for an admin username and password. Sign in with that account and open /admin to see the administrator-only page.

## Tests

~~~bash
python -m unittest discover -s tests -v
~~~

Tests cover salted password hashing, registration, login, token verification/revocation, and prevention of public registration assigning an administrator role.

## Project structure

- app.py — Flask front-end and role-restricted routes
- client.py — encrypted TCP client used by Flask
- server.py — threaded authentication server
- utils.py — Fernet, password hashing, and JSON storage helpers
- create_admin.py — local administrator bootstrap helper
- tests/test_authentication.py — unit tests
- requirements.txt — Python dependencies
- .env.example — environment variable example
- .gitignore — excludes local secrets and runtime data

## Security notes and limitations

This is an educational, local-machine demonstration, not a production authentication service. The socket server binds to 127.0.0.1; the shared Fernet key is stored locally and must be provisioned securely if the processes are moved to separate machines. The Flask development server is not suitable for public deployment. Before production use, replace JSON files with a transactional database, add rate limiting and CSRF protection, use HTTPS/TLS and managed secrets, and review session/token lifecycle and operational logging.

Never commit secret.key, .env, users.json, or token_store.json.
