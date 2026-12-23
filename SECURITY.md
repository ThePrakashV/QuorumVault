# Security

**QuorumVault is a learning project. No security expert has audited it.** Don't make it
the only protection, or the only copy, of anything important.

Found a problem? Use "Report a vulnerability" on the Security tab of the repository
instead of a public issue.

## Threat model

| Attacker | What they can get | What stops the rest |
|---|---|---|
| Finds a vault file | Guardian and group names, the rule, the size | AES-256-GCM; the key exists only as shares |
| Has fewer shares than the rule needs | Nothing about the content | Shamir's Secret Sharing |
| Intercepts a `.qbox` | Which key it is for, its size | ML-KEM-768 + X25519 |
| Steals the server's database and files | Usernames, vault names, rules, times, request reasons | Ciphertext only; Argon2id; hashed sessions |
| Controls the server | The same, and it can delete data, ignore its own rules, lie about public keys and send bad JavaScript | Fingerprint comparison and key pinning; the command line and `recover.html` don't run server code |
| Runs a false copy of the site | A password, if someone types it | Passkeys work only at the true address |
| Another web site in the same browser | Nothing | SameSite cookie, own header, Origin check for WebSockets |
| Writes a hostile document into a vault | A wrong answer from the AI | The model has no tools; answers are plain text; citations and numbers are checked |
| Controls the computer or browser of a guardian | That guardian's share, and the files when they are opened there | Nothing. Shares limit the damage to one guardian |
| Enough guardians who work together | Everything | Nothing. That is the purpose of the vault |

## What is enforced by encryption, and what only by the server

- **Encryption:** how many guardians must agree, who can open a box, that no byte was changed.
- **Server:** who may ask, that a request ends after 48 hours, that the owner can stop it, login limits, invite codes.

## How it is tested

- Every format is checked between the Python and the JavaScript code in both directions.
- `tests/test_fuzz.py` gives random and damaged input to every parser.
- Server tests run on SQLite and PostgreSQL and check access for each kind of user.
- CI audits the dependencies every week.
- `python -m quorumvault attack evals/attacks.json --model MODEL` measures prompt injection.

## Not covered

Traffic analysis, denial of service by many computers, hardware attacks, side channels in
Python, and recovery when too many shares are lost.
