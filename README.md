# Multi-Client Secure File Transfer System

A Python application for transferring files between multiple clients and a central server over persistent TCP connections. It provides account registration and login, session-based authentication, TLS transport, concurrent client handling, and SHA-256 file-integrity verification.

Clients can upload, list, and download files through an interactive command-line interface. The server supports both an in-memory mock backend for testing and a MySQL-backed implementation for persistent users, sessions, files, and audit logs.

## Features

- Multi-client server using one thread per connection
- Interactive command-line client
- `REGISTER`, `LOGIN`, `LOGOUT`, `LIST`, `PUT`, and `GET` commands
- TLS encryption by default with local certificate verification
- Argon2id password hashing
- SHA-256 verification for uploads and downloads
- MySQL persistence for users, sessions, file metadata, and audit events
- In-memory mock mode with no database required
- Protection against path traversal, unsafe filenames, oversized files, and unauthorized file access
- Configurable limits, ports, storage location, and session lifetime
- Concurrent-client stress testing

## Technology Stack

- Python 3
- TCP sockets and TLS via the Python `ssl` module
- MySQL or MariaDB
- `mysql-connector-python`
- `argon2-cffi`
- `python-dotenv`
- `pytest`

## How It Works

```text
Client (client.py)                         Server (app.py)
      |                                            |
      | TCP connection, normally wrapped in TLS    |
      | 4-byte frame length + JSON control message |
      | raw file bytes for PUT and GET             |
      |                                            |
      +----------------< TCP/TLS >-----------------+
                                                   |
                                      Controllers and services
                                                   |
                                      +------------+-------------+
                                      |                          |
                                     MySQL                     storage/
```

The protocol uses a 4-byte big-endian length followed by a UTF-8 JSON message. Upload and download file content is sent as raw bytes after the corresponding control message. The server supports up to 100 concurrent clients by default.

## Requirements

- Python 3.9 or newer
- OpenSSL, for generating the local development certificate
- MySQL or MariaDB, only when using the real database backend
- Linux, macOS, or Windows

## Quick Start: Mock Server

Mock mode is the fastest way to run and test the project. It requires Python dependencies but no MySQL database.

### 1. Clone the repository

```bash
git clone https://github.com/khenikhushi/Multi-client-Secure-File-Transfer-System.git
cd Multi-client-Secure-File-Transfer-System
```

### 2. Create a virtual environment

Linux/macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Windows (PowerShell):

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
```

### 3. Install dependencies

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### 4. Generate a TLS certificate

Linux/macOS:

```bash
bash scripts/gen_certs.sh
```

Windows with Git Bash or WSL:

```bash
bash scripts/gen_certs.sh
```

This creates `certs/server.crt` and `certs/server.key` for local use. The certificate is ignored by Git.

### 5. Start the mock server

```bash
python app.py --mock
```

The server listens on `127.0.0.1:5000` by default.

### 6. Start the client in another terminal

Activate the virtual environment in the second terminal, then run:

```bash
python client.py
```

## Client Commands

Run `help` in the client shell to display the command list.

```text
register <username>                  Create an account
login <username>                     Log in
list                                 List files owned by the current user
put <local-path> [--overwrite]       Upload a file
get <remote-name> [folder] [--overwrite]
                                     Download a file
logout                               Revoke the current session
help                                 Show commands
quit                                 Disconnect
```

Example session:

```text
sft> register alice
Password:
sft> login alice
Password:
sft> put ./example.txt
sft> list
sft> get example.txt downloads
sft> logout
sft> quit
```

File names must start with a letter or digit and may contain up to 128 characters. Path separators, traversal sequences, trailing periods, hidden names, and Windows reserved device names are rejected. The default maximum upload size is 100 MiB.

## Running with MySQL

Use the real backend when you need persistent accounts and file records.

### 1. Start MySQL or MariaDB

Create a database user with permission to create the configured database and tables, or create the database manually first. The initialization script can create the database if the configured user has `CREATE` privilege.

### 2. Configure the environment

Create a `.env` file in the project root:

```dotenv
SERVER_HOST=127.0.0.1
SERVER_PORT=5000
USE_TLS=true
TLS_CERT=certs/server.crt
TLS_KEY=certs/server.key
MAX_CLIENTS=100
MAX_FILE_SIZE=104857600
SESSION_TTL_SECONDS=1800
STORAGE_DIR=storage
LOG_DIR=logs

DB_HOST=127.0.0.1
DB_PORT=3306
DB_USER=secure_ft_user
DB_PASSWORD=replace-with-a-real-password
DB_NAME=secure_ft
DB_POOL_SIZE=20
```

Do not commit `.env`. It is intentionally excluded by `.gitignore`. Use a strong, environment-specific database password.

### 3. Initialize the database

```bash
python -m database.init_db
```

The script creates or updates the database tables and inserts the `user` and `admin` roles.

### 4. Start the real server

```bash
python app.py
```

Then connect in another terminal:

```bash
python client.py
```

## Configuration

| Setting | Default | Description |
|---|---:|---|
| `SERVER_HOST` | `127.0.0.1` | Server listen address |
| `SERVER_PORT` | `5000` | Server TCP port |
| `USE_TLS` | `true` | Enable TLS |
| `TLS_CERT` | `certs/server.crt` | Server certificate path |
| `TLS_KEY` | `certs/server.key` | Server private key path |
| `MAX_CLIENTS` | `100` | Maximum concurrent connections |
| `MAX_FILE_SIZE` | `104857600` | Maximum upload size in bytes (100 MiB) |
| `SESSION_TTL_SECONDS` | `1800` | Session lifetime in seconds |
| `STORAGE_DIR` | `storage` | Uploaded-file storage directory |
| `LOG_DIR` | `logs` | Server log directory |
| `DB_HOST` | `127.0.0.1` | MySQL host |
| `DB_PORT` | `3306` | MySQL port |
| `DB_USER` | empty | MySQL application user |
| `DB_PASSWORD` | empty | MySQL application password |
| `DB_NAME` | `secure_ft` | Database name |
| `DB_POOL_SIZE` | `20` | Database connection pool size |

Server options can also override selected settings:

```bash
python app.py --host 0.0.0.0 --port 5000
python app.py --mock --host 127.0.0.1 --port 5001
```

## Running Across Computers

To let clients on another computer connect:

1. Start the server on a machine reachable by the clients.
2. Set `SERVER_HOST` to `0.0.0.0` or the server machine's LAN IP.
3. Open or forward the selected port in the host firewall/router.
4. Generate a certificate with a matching DNS name or IP address.
5. Start each client with the server address:

```bash
python client.py --host SERVER_IP --port 5000
```

The included certificate is for local development and lists `localhost`, `127.0.0.1`, and no external LAN IP. For a remote or production host, replace it with a certificate that is valid for the server address or hostname.

## Plain-TCP Lab Mode

Plain TCP is available only for an isolated test or Wireshark lab:

```bash
python app.py --mock --plain --host 127.0.0.1 --port 5000
python client.py --no-tls --host 127.0.0.1 --port 5000
```

Do not use `--plain` or `USE_TLS=false` on an untrusted network. Plain TCP transmits credentials, session tokens, and file data without transport encryption.

## Tests

Run all tests:

```bash
pytest -v
```

Database tests are skipped automatically when MySQL is unreachable. Initialize MySQL and configure `.env` before running database tests if you want those tests to execute.

Run focused test modules:

```bash
pytest tests/test_protocol.py -v
pytest tests/test_auth.py -v
pytest tests/test_files.py -v
pytest tests/test_database.py -v
```

## Concurrent Stress Test

Start a server, preferably with mock mode:

```bash
python app.py --mock --plain --host 127.0.0.1 --port 5000
```

Run 50 simulated clients:

```bash
python tests/stress_test.py \
  --host 127.0.0.1 \
  --port 5000 \
  --no-tls \
  --clients 50 \
  --backend mock
```

Save the report:

```bash
python tests/stress_test.py --no-tls --clients 50 --backend mock \
  --report evidence/stress-50.txt
```

Remove `--no-tls` to test against a TLS server.

## Project Structure

```text
app.py                 Application entry point
client.py              Interactive client
server.py              TCP/TLS listener and connection threads
config.py              Environment configuration
protocol.py            Request validation

database/              MySQL schema, initialization, and connection pool
models/                Database record operations
controllers/           Request-to-service adapters
middleware/            Authentication and input validation
services/              Authentication, session, file, and audit logic
routes/                Protocol command dispatch
mocks/                 In-memory backend for local testing
utils/                 Framing, hashing, password, and path helpers

certs/                 Local TLS certificate and private key
scripts/               Certificate generation scripts
storage/               Uploaded files
logs/                  Server and audit logs
tests/                 Unit, database, protocol, and stress tests
docs/                  Protocol, threat-model, and test-plan documentation
```

## Security Notes

- Passwords are hashed with Argon2id and are never written to audit or server logs.
- Session records store only SHA-256 hashes of session tokens.
- Database queries use parameterized statements.
- Uploaded filenames and resolved storage paths are validated to prevent traversal.
- Uploads and downloads use SHA-256 integrity checks.
- File data is isolated per user.
- Account login is temporarily locked after five failed attempts.
- TLS is enabled by default.

Plain-TCP mode, session-to-IP binding, and IP-level rate limiting are not intended for production use. Review [the threat model](docs/threat-model.md) before deploying the system.

## Troubleshooting

### `TLS certificate not found`

Generate the certificate:

```bash
bash scripts/gen_certs.sh
```

Confirm that `certs/server.crt` and `certs/server.key` exist.

### `cannot connect`

- Confirm the server process is running.
- Check `SERVER_HOST`, `SERVER_PORT`, and firewall settings.
- Use `--host 127.0.0.1` for a server and client running on the same machine.
- If TLS is enabled on the server, do not pass `--no-tls` to the client.

### Certificate hostname verification error

The generated certificate is valid for `localhost` and `127.0.0.1`. If connecting by another address, generate a matching certificate or use a certificate signed for that address.

### `DB_PASSWORD is empty`

Set `DB_PASSWORD` and the other `DB_*` values in `.env`, then initialize the database.

### Database connection fails

- Confirm MySQL/MariaDB is running.
- Confirm the host and port.
- Confirm the database user exists and has the required privileges.
- Confirm the password in `.env` is correct.

### Upload or download integrity error

The project rejects or removes partial data when SHA-256 verification fails. Retry the transfer and confirm that the server certificate and local files have not changed.

## Documentation

- [Protocol specification](docs/protocol.md)
- [Threat model](docs/threat-model.md)
- [Test plan](docs/test-plan.md)
- [Interface contract](interface_contract.md)
