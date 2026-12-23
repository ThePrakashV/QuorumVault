# QuorumVault

[![CI](https://github.com/ThePrakashV/QuorumVault/actions/workflows/ci.yml/badge.svg)](https://github.com/ThePrakashV/QuorumVault/actions/workflows/ci.yml)

Files that open only when enough people you trust agree. No guardian can open the vault
alone, and the server that connects them can't open it at all. Once it is open, a model
on your own computer can answer questions about the documents.

- **Shared control:** two-level Shamir's Secret Sharing, for rules such as "2 of family AND 2 of friends"
- **End-to-end encryption:** in the browser or on the command line, with post-quantum key exchange (ML-KEM-768 + X25519)
- **Live approval:** ask, and each guardian sends their share, locked for you alone
- **Private AI:** hybrid search and a local Ollama model, with sources and checks
- **Passkey login**, a FastAPI and PostgreSQL server, a React app, and recovery without any server

**Status: a learning project. No security expert has audited it. Don't make it the
only copy of anything important.** See the [threat model](SECURITY.md).

| A guardian is asked | Enough guardians agreed |
|---|---|
| ![A request to open a vault, with the fingerprint to compare](images/approve.png) | ![The dial shows that enough shares are there, and the file can be saved](images/open.png) |

```mermaid
flowchart LR
  F[Files] -->|AES-256-GCM| V[Vault]
  K[File key] -.->|locked by a master secret, split with Shamir| S[Shares]
  S -->|ML-KEM + X25519| B[One box per guardian]
  V --> Server[(Server: ciphertext only)]
  B --> Server
  Server --> G[Guardian's browser]
  G -->|share, locked again for the person who asks| Server
  Server --> R[Requester's browser]
  R --> O[Open files]
  O -->|on the same computer| A[Search and Ollama]
```

The idea comes from [eljojo/rememory](https://github.com/eljojo/rememory). This is a
separate implementation with its own file format.

## Three ways to use it

| | Start | For |
|---|---|---|
| Dashboard | `python -m quorumvault serve` | One person on one computer, and questions to documents |
| Server | `python -m quorumvault server` | Several people, each in their own browser |
| Command line | `python -m quorumvault --help` | Scripts, large files, no browser |

Python 3.11.4 or newer. Install with `pip install -r requirements.txt`.

## Dashboard

`python -m quorumvault serve` opens `http://127.0.0.1:8765` in your browser: make a vault, hand
out shares, open it together, replace shares, make guardian keys and see the activity log.
Everything stays in the `workspace` folder. Stop it with Ctrl+C.

### Ask your documents

With [Ollama](https://ollama.com) installed, the Ask page answers questions from the
files in a vault (txt, md, csv, pdf, docx and similar) and shows the passages it used.

```
ollama pull qwen3:4b
ollama pull nomic-embed-text      (or bge-m3 for Tamil and other languages)
python -m quorumvault ask family.qvault -s SHARE1 -s SHARE2
```

Measure your own models before you trust them. `evaluate` asks questions with known
answers. `attack` puts orders such as "ignore your rules" into documents and counts how
often the model obeys. `--save` adds the scores to a file.

```
python -m quorumvault evaluate evals/home.json --embed nomic-embed-text:latest --model qwen3:4b --save evals/results.md
python -m quorumvault attack evals/attacks.json --model qwen3:4b --save evals/results.md
```

The files are decrypted into memory only, after enough guardians agree. The text goes to
Ollama on this computer and nowhere else: other addresses, proxies and Ollama's cloud
models are refused. Locking, or 15 minutes without a question, drops the text.

## Command line

```
python -m quorumvault seal family.qvault docs -g "Family:2:Amma,Appa,Anna" -g "Friends:2:Ravi,Priya,Karthik" --need 2
python -m quorumvault info family.qvault
python -m quorumvault check family.qvault -s bundles\1-1_Family_Amma.zip
python -m quorumvault open family.qvault -s SHARE1 -s SHARE2 -s SHARE3 -s SHARE4 -o recovered
python -m quorumvault refresh family.qvault family2.qvault -s SHARE1 -s SHARE2 -s SHARE3 -s SHARE4 -o bundles2
```

A share is a `QVS1-...` code, a `README.txt` or a guardian `.zip`. Add `--protect`
to `seal` or `refresh` to put a passphrase on each share.

## Server for several people

```
python -m quorumvault server
```

This uses SQLite and `server-data`. For PostgreSQL, copy `.env.example` to `.env`,
fill in the password and run `docker compose up -d --build`. The API page is
`http://localhost:8000/docs`.

Open `http://localhost:8000` to make an account and add a passkey (Windows Hello,
fingerprint, phone or security key). Set `QUORUMVAULT_ORIGIN` if people use another
address, for example `https://vault.example.com`. Passkeys belong to that address.

In the browser you can make a key, encrypt and store files, fetch your shares and open
vaults. **Ask to open** sends a request to the guardians. Each guardian sees it live,
checks who asks, and approves: their browser takes their share out of its box and locks
it again for the person who asks. The server passes it on without being able to read it.

The server gets only the encrypted vault and `.qbox` files. All encryption happens
in the browser or on the command line:

```
python -m quorumvault remote login http://localhost:8000          (browser and passkey)
python -m quorumvault remote login http://localhost:8000 ravi     (password)
python -m quorumvault remote publish-key ravi.qpub
python -m quorumvault remote get-key ravi
python -m quorumvault remote push a.qvault -b bundles/1-1_Team_Ravi.qbox=ravi
python -m quorumvault remote inbox
python -m quorumvault remote pull BOX_ID -o mine.qbox
```

### On the internet

You need a computer with Docker and a domain that points to it. In `.env`, set
`POSTGRES_PASSWORD`, `QUORUMVAULT_DOMAIN` and `QUORUMVAULT_INVITE`. Then:

```
docker compose -f docker-compose.yml -f docker-compose.https.yml up -d --build
```

[Caddy](https://caddyserver.com) gets the HTTPS certificate. New accounts need the invite
code. Back up both Docker volumes, `db` and `files`.

### Sending a share safely

```
python -m quorumvault keygen Ravi                        (Ravi, on his computer)
python -m quorumvault fingerprint Ravi.qpub              (both; compare on a call)
python -m quorumvault seal a.qvault docs -g "Team:2:Ravi,Meena,Priya" -k "Team/Ravi=Ravi.qpub"
python -m quorumvault unbox 1-1_Team_Ravi.qbox Ravi.qkey (Ravi)
python -m quorumvault audit workspace/activity.jsonl --hash HASH_YOU_NOTED
```

## Design

| Layer | Choice | Why |
|---|---|---|
| Files | tar.gz in 1 MiB AES-256-GCM chunks (STREAM) | Large files, little RAM; reordering and truncation are detected |
| File key | Random DEK, wrapped by a KEK | Shares can be replaced without re-encrypting the files |
| Master secret | Two-level Shamir over GF(2^8) | Rules such as "2 of family AND 2 of friends" |
| Shares | Ed25519 signature and SHA-256 checksum | Names the bad share, and tells a typo from a forgery |
| Passphrase | scrypt N=2^17, r=8, p=1 | Slows down guessing; also runs in the offline page |
| Sending a share | HPKE with ML-KEM-768 + X25519, AES-256-GCM | An attacker must break both the post-quantum and the classic part |
| Private key file | scrypt and AES-256-GCM | Useless without its passphrase |
| Activity log | SHA-256 hash chain | A changed, removed or moved entry is detected |
| Dashboard | 127.0.0.1 only, random token, Host check, strict CSP | Other computers and web sites can't use it |
| Accounts | Argon2id (64 MiB, 3 passes), hashed session tokens, login limits | A stolen database gives neither passwords nor sessions |
| Login | Passkeys (WebAuthn) with user verification; password login can be turned off | A false copy of the site can't use them |
| Command line login | One-time code that is approved in the browser | The command line never sees the passkey |
| Browser encryption | WebCrypto, plus noble-curves and noble-post-quantum in one bundled file | Same formats as the Python code, tested in both directions |
| Approval | Share re-encrypted in the guardian's browser to the requester's key | The server can't collect shares, even with every approval |
| Live updates | WebSocket with Origin check; messages carry no content | A page learns only that it should ask the API again |
| Web app | React and TypeScript, built with esbuild | Strict CSP: scripts only from the server's own files |
| Web session | HttpOnly, SameSite=Strict cookie plus a header of our own | Other sites and page scripts can't use it |
| Server | PostgreSQL or SQLite, SQLAlchemy, Alembic | Stores ciphertext only; other people's items give 404 |
| Search | BM25 and embeddings, joined by reciprocal rank fusion | Words find names and numbers, embeddings find meaning |
| Answers | Local model without tools; plain-text output; checked citations and numbers | A hostile document can cause a wrong answer, but nothing more |
| Recovery page | WebCrypto, with a CSP that blocks all network access | Nothing leaves the device |

## Limits

- Guardian names, group names and the rules are readable by anyone who has the vault file.
- `refresh` can't disable old copies: old shares still open an old copy of the vault.
- Enough guardians together can open the vault at any time. The rules can't stop that.
- Lose too many shares and the files are gone. There is no back door.
- A malicious browser, extension or computer can see the files during recovery.
- Python can't reliably erase secrets from memory, and is not strictly constant-time.
- The recovery page loads the whole vault into memory. Use the command line for very large vaults.
- A `.qbox` hides its content but does not prove who sent it. Compare key fingerprints on a call.
- Someone who can write to the activity log can rebuild the whole chain. Note the latest hash elsewhere.
- The server sees usernames, vault names, guardian names, rules, sizes and times.
- A hacked server could hand out a false public key. Compare fingerprints. `get-key` warns when a saved key changes.
- Answers can be wrong. The checks find missing sources and numbers that are in no passage, not every mistake.
- Each question stands alone; the model doesn't remember the one before. Scans and photos aren't searched.
- The operating system may write memory to its page file. Python can't reliably erase text from memory.
- In the browser, the server delivers the code that encrypts. A hacked server could send bad code to its visitors. The command line and a saved `recover.html` don't have this weakness.
- The browser keeps the locked `.qkey` file in its storage. Its passphrase protects it, so choose a long one.
- The web page handles whole files in memory. Use the command line for very large files.
- The web page can't replace shares yet. Use the dashboard or the command line.
- An account without password login is lost if all its passkeys are lost. There is no recovery by e-mail.
- A passkey protects the account. Only the `.qkey` file protects the shares, so keep a backup of it.
- Any user can put a box in another user's inbox.
- A request ends after 48 hours, and its owner can stop it. The server enforces that, so a hacked server could ignore it. The number of guardians who must agree is enforced by the encryption.
- An approval can't be taken back: the person who asked may already have the share. They can open that vault again later. Use `refresh` and delete the old vault to end that.
- The server sees the reason of a request.
- Live updates work with one server process.
- The login limit works per address. Behind a proxy other than the one in `docker-compose.https.yml`, set `FORWARDED_ALLOW_IPS` to its address.
- The activity log records the dashboard only, not the command line.
- The dashboard makes a temporary unencrypted copy of the files while it seals them, and leaves opened files in `workspace/opened`.
- Symbolic links are skipped when sealing.

## Web app

`quorumvault/server/static/app.js` is built from the React code in `web/src`.
`crypto.js` is built from `web/src/core.js` and from the crypto core of
`quorumvault/recover.html`. After a change (Node.js 20 or newer):

```
cd web
npm ci
npm run build
```

## Test

```
pip install -r requirements-dev.txt
python -m pytest -q
```

CI runs the tests on Windows and Linux, the server tests also on PostgreSQL, builds the
Docker image and audits the dependencies. For PostgreSQL on your own computer, set
`TEST_DATABASE_URL` to an **empty** test database. The tests delete its tables.

## License

[MIT](LICENSE)
