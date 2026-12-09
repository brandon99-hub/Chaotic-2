# Chaotic: password proof and TPM boot-state sign-in for ERPNext

Sign in to a Frappe/ERPNext site **without the password ever leaving your PC**,
and only from a PC you set up whose start-up state has not changed.

This file is the record of how the whole system works, from creating an account
to signing in and everything between. If you change the code, change this too.

## Contents

1. [The idea in plain words](#1-the-idea-in-plain-words)
2. [The parts and how they talk](#2-the-parts-and-how-they-talk)
3. [What is stored where](#3-what-is-stored-where)
4. [The journey of a user](#4-the-journey-of-a-user)
   - [Step 0: an administrator creates the account](#step-0-an-administrator-creates-the-account)
   - [Step 1: getting into My devices](#step-1-getting-into-my-devices)
   - [Step 2: installing the agent](#step-2-installing-the-agent-once-per-pc)
   - [Step 3: first-time setup (registration)](#step-3-first-time-setup-registration)
   - [Step 4: signing in](#step-4-signing-in)
   - [Step 5: more PCs, updates, lost passwords, lost PCs](#step-5-more-pcs-updates-lost-passwords-lost-pcs)
5. [The cryptography, step by step](#5-the-cryptography-step-by-step)
6. [Every check, and what a failure means](#6-every-check-and-what-a-failure-means)
7. [Time limits and rate limits](#7-time-limits-and-rate-limits)
8. [Setup and deployment](#8-setup-and-deployment)
9. [Reference: endpoints, methods, files](#9-reference-endpoints-methods-files)
10. [Security: what it protects and what it does not](#10-security-what-it-protects-and-what-it-does-not)
11. [Testing and measurements](#11-testing-and-measurements)
12. [Troubleshooting](#12-troubleshooting)
13. [How this differs from the paper and from the earlier version](#13-how-this-differs-from-the-paper-and-from-the-earlier-version)

---

## 1. The idea in plain words

To sign in you must show **two things**, and both must answer the same one-time
question from the server:

| | Question it answers | How |
|---|---|---|
| **Password proof** | Do you know the password? | A zkSNARK: maths that proves you know a secret without showing it |
| **TPM quote** | Is this one of your PCs, started up the same way as when you set it up? | The security chip in the PC signs its boot measurements |

Words used below:

| Word | Meaning |
|---|---|
| **Challenge** | A random number the server makes for one attempt. Used once, then thrown away. |
| **Binding** | A fingerprint (SHA-256) of: what you are doing, who you are, which website, and the challenge. Both proofs sign over it, so neither can be reused elsewhere. |
| **Salt** | A random value, different per user, mixed into the password so two equal passwords look different. Not secret. |
| **OPRF** | "Oblivious pseudorandom function" (RFC 9497). The browser disguises the password, the authority mixes in a secret key without seeing the password, the browser removes the disguise. The result depends on both the password and that key, so nobody without the key can test password guesses. |
| **Commitment** | A one-way fingerprint of your password-derived secret. The server keeps this instead of the password. |
| **zkSNARK (Groth16)** | A short proof that you know the secret behind a commitment, revealing nothing else. |
| **Trusted setup** | The one-time creation of the proving key (makes proofs) and verification key (checks them). |
| **TPM 2.0** | A security chip in the PC. It holds keys that cannot be copied out. |
| **PCRs** | Values inside the TPM that record how the PC booted: firmware (0, 1), add-on firmware (2, 3), Secure Boot state (7). |
| **PIN** | A short secret for one PC, chosen when it is set up. The TPM key will not sign without it, and the TPM locks after too many wrong PINs. It is typed into the agent's own window, never into the web page. |
| **Quote** | The TPM's signed statement: "these are my PCR values, and here is your challenge". |
| **Baseline** | The PCR values recorded when the PC was set up. |
| **Authority** | The backend server that issues challenges and checks proofs. |
| **Agent** | A small program on the user's PC that lets the website ask the TPM for a quote. |
| **Chaos generator** | The 6D chaotic system from the source paper, mixed with operating-system randomness, used to make salts and challenges. |

## 2. The parts and how they talk

```mermaid
flowchart LR
    subgraph PC["User's Windows PC"]
        B["Browser<br/>chaotic.js + snarkjs"]
        A["Agent<br/>127.0.0.1:8765"]
        T["TPM 2.0"]
        B -- "quote request" --> A
        A --> T
    end
    subgraph Cloud["Frappe Cloud"]
        F["Frappe site<br/>chaotic_erpnext (api.py)"]
        M["Outgoing email"]
        F --> M
    end
    subgraph Host["Your server or PC"]
        Au["Authority<br/>FastAPI 127.0.0.1:8088"]
        D[("Database")]
        Au --> D
    end
    B -- "HTTPS" --> F
    F -- "HTTPS via ngrok + API key" --> Au
```

Three rules keep this safe:

1. **The browser never talks to the authority.** Only Frappe does, and every
   request carries the secret API key.
2. **Frappe decides who is asking** (emailed link, or the user the authority
   confirmed). It never trusts a username sent by the browser for that.
3. **The agent never goes through ngrok.** The browser reaches it directly on
   the same PC, and it answers only your Frappe site.

## 3. What is stored where

| Place | Holds | Never holds |
|---|---|---|
| **Browser** | The password while you type it; a 15-minute device-management token (session storage) | Anything permanent |
| **User's PC** `%LOCALAPPDATA%\ChaoticAgent\` | `key.json` (TPM key, encrypted by the TPM so it only works on this PC), `config.json` (site address) | The password, a usable private key |
| **TPM** | The root key that protects `key.json`; the PCR values | |
| **Frappe** | Normal User records; short-lived link, session and challenge entries in its cache | Password, salt, commitment, device keys |
| **Authority database** | `accounts`: user, salt, commitment, how the secret was derived (`kdf`) · `tpm_devices`: device id, label, public key, PCR baseline, active/revoked/held/released, last sign-in · `device_alerts`: which PCRs changed, the reported values, when, who released it · `auth_events`: what happened, success, reason, time taken | Password, password hash, private keys |
| **Authority files** `data/` | `oprf_seed` (the secret every user's OPRF key comes from; **back it up**, losing it means everyone sets up again), `challenges/` (open challenges), `transparency_ledger.jsonl` (event log) | |

Tables from the earlier version (`users`, `devices`, `audit_logs`) are left in
the database untouched and are no longer used.

## 4. The journey of a user

### Step 0: an administrator creates the account

An administrator creates the user in Frappe as normal. There is **no public
signup**, and this system never creates users or gives roles. `Administrator`
and `Guest` cannot use this sign-in.

### Step 1: getting into My devices

`/chaotic-devices` is where a user manages their PCs. Typing an email is not
enough; they must prove the mailbox is theirs.

```mermaid
sequenceDiagram
    actor U as User
    participant B as Browser
    participant F as Frappe
    participant E as Email
    U->>B: Open /chaotic-devices, type email
    B->>F: request_device_link(email)
    F-->>B: "If that account exists, a link has been emailed"
    F->>E: In the background, only if the user is real and enabled
    E-->>U: Link /chaotic-devices#35;token=...
    U->>B: Click link, then press "Open My devices"
    B->>F: confirm_device_link(token)
    F-->>B: Session token (15 minutes) and the user's name
```

- The reply is the same whether or not the account exists, so nobody can use it
  to find out who has an account.
- The token sits after `#`, so it is not sent to web servers or their logs.
- Frappe stores only a hash of the token. It works **once**.
- A button press is required, so email scanners that open links do not use it up.
- The session only allows device management. It is not a Frappe login.

### Step 2: installing the agent (once per PC)

The page checks `http://127.0.0.1:8765/status` every few seconds. If nothing
answers, it shows three short steps:

1. **Download the installer** (`chaotic-agent-setup.exe`, SHA-256 shown).
2. **Open it.** Windows will say "Windows protected your PC" because the program
   is not code-signed: choose **More info**, then **Run anyway**.
3. Nothing else. The page notices the agent by itself.

The installer is one file with the site address built in, so the user types
nothing. It needs **no administrator rights and no Python**. It:

- checks this PC's TPM can be used, and stops with a clear message if not;
- copies itself to `%LOCALAPPDATA%\ChaoticAgent\chaotic-agent.exe`;
- records the site address and starts the agent;
- makes it start again each time the user signs in to Windows;
- lists it in Settings, Apps, Installed apps (that is how to remove it).

Your browser may ask permission for the page to reach apps on your device; allow
it. Running the installer again upgrades the agent in place. Removing it keeps
the device key file, so setting the PC up again gives it the same identity.

For IT teams: `chaotic-agent-setup.exe --quiet` installs without any pop-ups.

The installer is made for one site by `scripts/build_agent_exe.py` (see 8.1).
The page also offers the source files (`chaotic-agent.zip` with `install.ps1`,
needs Python 3.9+) under "Advanced", for anyone who wants to read what they run.

### Step 3: first-time setup (registration)

The user names the PC, **chooses the Chaotic password** (at least 12 characters,
typed twice) and presses **Set up this PC**. A **Show** button beside each
password box reveals what was typed. This password is separate from any Frappe
password.

```mermaid
sequenceDiagram
    participant B as Browser
    participant F as Frappe
    participant Au as Authority
    participant A as Agent + TPM
    Note over B: Disguise the password (OPRF blind)
    B->>F: device_challenge(session, "enroll", blinded)
    F->>Au: POST /api/challenge {user, purpose: enroll, blinded}
    Note over Au: Apply this user's OPRF key to the disguised password
    Au-->>F: challenge, new salt, binding value, evaluated, registered=false
    F-->>B: (same)
    B->>A: POST /quote {challenge, user, purpose}
    Note over A: Works out the binding itself using its configured site.<br/>Asks the person to choose a PIN (or for the PIN of the key it already has),<br/>then creates a TPM key that needs that PIN.
    A-->>B: public key, signed quote, PCR values
    Note over B: Remove the disguise: OPRF output<br/>X = PBKDF2(OPRF output, salt)<br/>Proof: "I know X, commitment = Poseidon(X)", for this binding
    B->>F: device_submit(session, "enroll", proof, quote, label)
    F->>Au: POST /api/enroll
    Note over Au: Checks the quote and the proof
    Au->>Au: Save account (salt, commitment) and device (public key, PCR baseline)
    Au-->>F: success
    F-->>B: "This PC is set up"
```

After this the account exists, and this PC is its first device.

### Step 4: signing in

On the normal `/login` page the user types email and Chaotic password and presses
"Sign in with this PC". The agent then opens its own window: "Sign in to <site>
as <email>?" with a box for this PC's **PIN**. The TPM signs only with the right
PIN; Cancel, or no answer within 60 seconds, signs nothing. A wrong PIN may be
typed again, three times in all per sign-in. Setting up a PC asks the person to
choose a PIN (typed twice); resetting the password chooses a new PIN and a new
key, which is the way back from a forgotten PIN.
The email is remembered in the browser for next time. A
collapsed "Use my Frappe password instead" form stays for Administrator and for
accounts with no enrolled PC. (The old `/chaotic-auth` address redirects to `/login`.)

This is two-factor, not passwordless: the password proof is something you know, the
TPM quote is something you have. The password is still typed because the server's
commitment is a lock, not a key: only someone holding the secret derived from the
password can produce a proof for it, and storing that secret on the PC would turn it
into a stealable credential. What changes against Frappe's own login is that the
server never receives the password and sign-in works only from an enrolled PC in its
recorded boot state.

```mermaid
sequenceDiagram
    participant B as Browser
    participant F as Frappe
    participant Au as Authority
    participant A as Agent + TPM
    Note over B: Disguise the password (OPRF blind)
    B->>F: login_challenge(email, blinded)
    F->>Au: POST /api/challenge {user, purpose: login, client address, blinded}
    Au-->>B: (through Frappe) challenge, salt, binding value, evaluated
    B->>A: POST /quote {challenge, user, purpose: login}
    Note over A: Asks for this PC's PIN (in its own window)
    A-->>B: quote signed by this PC's enrolled key
    Note over B: X = PBKDF2(OPRF output, salt)<br/>Make the zkSNARK proof
    B->>F: login(challenge_id, proof, public values, quote)
    F->>Au: POST /api/login
    Note over Au: 1 Use up the challenge<br/>2 Is this device known and active?<br/>3 Quote: signature, challenge, PCRs equal baseline<br/>4 Proof: right commitment, this binding, maths checks out
    Au-->>F: success, and which user
    F->>F: Is that user still enabled? Start the session
    F-->>B: redirect to /app (or /me for website users)
```

The password is never sent anywhere. The server learns only that you know it.

An unknown email still gets a challenge with a stable made-up salt and an OPRF
answer made the same way, so the sign-in page does not reveal who is registered.
It then fails like a wrong password.

### Step 5: more PCs, updates, lost passwords, lost PCs

All of these start from `/chaotic-devices` with a fresh emailed link.

| Situation | What the user does | What happens | Needs |
|---|---|---|---|
| **Another PC** | Install the agent there, "Set up this PC" with the same password | A second device is added | Link + password |
| **PCRs changed** (firmware or boot update, or tampering; sign-in shows a warning) | Nothing yet: the PC is **on hold**. The user and every System Manager get an email listing what changed. When the user confirms it was an update, a System Manager presses **Release** on the Auth Benchmarks page; the user then does "Set up this PC" again | Baseline is replaced with the current values; everyone is emailed what changed | Admin release + link + password |
| **Account set up before the OPRF update** (sign-in says "everyone must set up once more", only after this PC's TPM has signed) | "I forgot my password", choose a password (it may be the same one) | The secret is derived the new way; other PCs are revoked and are set up again one by one | Link only |
| **PC set up with an agent before 2.0** (its key signs without a PIN) | Install the new agent, then "I forgot my password" | New PIN and key; the old key is no longer accepted | Link only |
| **Forgot this PC's PIN** | "I forgot my password", choose a new password and a new PIN | As for a forgotten password | Link only |
| **Forgot password** | "I forgot my password", choose a new one | New salt and commitment, **all other PCs revoked**, this one enrolled | Link only |
| **Lost or stolen PC** | "Revoke" next to it | It can no longer sign in | Link only |
| **Revoked a PC by mistake** | "Set up this PC" on it | Active again | Link + password |
| **Email not arriving** | Administrator signs in with Frappe's own password login and fixes outgoing email | | |

## 5. The cryptography, step by step

**Binding.** Each of `purpose`, `user`, `site address`, `challenge` is written as a
4-byte length followed by its bytes, after the label `chaotic-binding-v1`, then
hashed with SHA-256. The authority and the agent compute it **separately**; the
agent uses the site address it was installed for, so a quote cannot be made for
another website.

**Password to secret.** Two stages.

1. *OPRF* (RFC 9497, suite P256-SHA256, mode OPRF). The browser picks a random
   blind `r` and sends `blinded = r · HashToGroup(password)`. The authority
   answers `evaluated = k_user · blinded`, where
   `k_user = DeriveKeyPair(oprf_seed, "chaotic-user-v1:" + user)`. The browser
   computes `output = Hash(password, (1/r) · evaluated)`. The blind is new every
   time, so the authority (and anyone watching) learns nothing about the password,
   and the same password always gives the same `output` for that user.
2. *Stretching.* `X = PBKDF2-HMAC-SHA256(output, salt, 600 000 rounds)`, reduced
   to the number field the proof system uses.

Why: a salt is public (anyone can ask for one), so with PBKDF2 alone an attacker
could prepare guesses in advance, or test guesses against a stolen database or
watched traffic. With the OPRF, every guess needs one answer from the authority's
challenge route, which is rate limited and logged. If the database **and**
`oprf_seed` are both stolen, offline guessing is possible again, slowed by PBKDF2
(OPAQUE has the same limit).

Code: authority `backend/oprf.py` (pycryptodome for the curve); browser
`public/js/oprf.min.js`, a bundle of [@noble/curves](https://github.com/paulmillr/noble-curves)
2.2.0 built by `scripts/build_oprf.ps1`. Both are tested against the RFC's own
test vectors (`backend/tests/test_oprf.py`).

**The circuit** (`circuits/auth.circom`):

| Signal | Visibility | Meaning |
|---|---|---|
| `X` | private | the secret; never leaves the browser |
| `challenge` | public | the binding, as a number |
| `commitment` | public output | `Poseidon(X)` |

The public values sent with a proof are `[commitment, challenge]`.

**The quote.** The TPM key is a *restricted* RSA-2048 signing key: the TPM will
only sign its own genuine reports with it, not arbitrary data. A quote carries
the binding, the list of PCRs and a digest of their values. The authority
recomputes that digest from the reported values and compares it with the
baseline. The device id is the SHA-256 of the key's public part.

**Randomness.** Each block of random output is
`SHA-256(counter ‖ chaotic state ‖ 32 fresh bytes from the operating system)`.
Security rests on the operating-system bytes; the chaotic system is an extra
mixing input. It starts from the paper's initial values, each shifted randomly.

## 6. Every check, and what a failure means

The authority records the exact reason (see `auth_events` and the dashboard).
The user sees only a short code, so an attacker learns little.

| Check | Recorded reason | User sees |
|---|---|---|
| Challenge exists, unused, right purpose | | `challenge_expired` |
| Device is known for this user | `unknown_user_or_device` | `denied` |
| Device not revoked | `revoked_device` | `denied` |
| Device not on hold (checked after its key signed this challenge) | `device_on_hold` | `device_on_hold` |
| Key has the attestation-key properties | `unsuitable_key` | `denied` |
| Setting up: the key needs a PIN (no `noDA`, `userWithAuth`, no policy) | `agent_update_needed` | `agent_update_needed` |
| Signing in: account and key are from after the OPRF and PIN update (checked after the key signed) | `set_up_again_needed` | `set_up_again_needed` |
| Quote signed by that key | `bad_signature` | `denied` |
| Really a TPM-made quote | `not_a_quote` | `denied` |
| Quote answers this binding | `wrong_challenge` | `denied` |
| Covers exactly PCRs 0,1,2,3,7 | `wrong_pcr_set` | `denied` |
| Reported PCRs match the signed digest | `pcr_digest_mismatch` | `denied` |
| PCRs equal the baseline | `pcr_mismatch`; the ledger notes which PCRs changed; an active PC is put on hold and Frappe emails the user and System Managers (once per hold) | a warning (`pcr_mismatch`), or `set_up_again` if already released |
| Proof's public values well formed | `malformed_signals`, `commitment_out_of_range` | `denied` |
| Proof made for this binding | `proof_for_another_challenge` | `denied` |
| Commitment equals the stored one | `wrong_password` | `denied` |
| Proof verifies | `invalid_proof` | `denied` |
| Account unchanged since the challenge | `account_changed_since_challenge` | `denied` |

Whatever the outcome, a challenge is destroyed the first time it is answered.

## 7. Time limits and rate limits

| What | Limit |
|---|---|
| Emailed link | 15 minutes, one use |
| Device-management session | 15 minutes |
| Sign-in challenge | 2 minutes |
| Setup / reset challenge | 5 minutes |
| Challenges per user and caller address | 20 per minute (authority) |
| Link emails to one user | 1 per minute |
| Link requests per IP address | 10 per hour |
| Link confirmations per IP address | 30 per hour |
| Sign-in attempts per IP address | 100 per hour |

## 8. Setup and deployment

Needs Python 3.11, Node.js, circom 2, and snarkjs (`npm install -g snarkjs`).

### 8.1 Circuit and keys (once, and after changing the circuit)

```powershell
npm install --ignore-scripts
```

Download `ppot_0080_12.ptau` from the
[Perpetual Powers of Tau](https://github.com/privacy-ethereum/perpetualpowersoftau)
into `build/ptau/`, then:

```powershell
pwsh scripts/setup_snark.ps1
```

It verifies the ceremony file (slow, many minutes), compiles the circuit, creates
the keys and copies `auth.wasm`, `auth.zkey` and `snarkjs.min.js` into the Frappe
app's `public/zk/`.

The OPRF bundle `public/js/oprf.min.js` is kept in the Frappe app's repository.
Rebuild it only after changing `scripts/oprf/browser_entry.mjs` or the pinned
`@noble/curves` version (a test fails if the bundle and its sources disagree):

```powershell
pwsh scripts/build_oprf.ps1
```

**After rebuilding keys:** redeploy the Frappe app and restart the authority
together, or no proof will verify. Existing users keep working only if the
circuit itself did not change.

If the agent's code changed, rebuild both downloads, and redeploy the Frappe app:

```powershell
python scripts/build_agent_package.py
```

The one-click installer needs [PyInstaller](https://pyinstaller.org) (use a
separate virtual environment) and is built for your site address:

```powershell
pip install pyinstaller
python scripts/build_agent_exe.py --origin https://yoursite.frappe.cloud
```

Unsigned installers trigger the Windows SmartScreen warning, and some antivirus
products distrust any program made with PyInstaller. A code-signing certificate
fixes the first; sending the file to the antivirus vendor fixes the second.

### 8.2 Authority

```powershell
pip install -r backend/requirements.txt
```

Add to `.env` (see `.env.example`):

| Setting | Meaning |
|---|---|
| `CHAOTIC_API_KEY` | Shared secret with Frappe, 32+ characters |
| `CHAOTIC_SITE_ORIGIN` | Exactly the address users type for the site, e.g. `https://yoursite.frappe.cloud` |
| `DATABASE_URL` | Database; without it, SQLite |
| `CHAOTIC_OPRF_SEED` | Optional, 64 hex characters. Without it, `data/oprf_seed` is created on first start. Keep it secret and backed up |
| `CHAOTIC_BIND`, `CHAOTIC_PORT` | Optional; default `127.0.0.1:8088` |

```powershell
python backend/api_server.py
```

New tables, and the new `accounts.kdf` column, are created at startup (or with
`alembic upgrade head`). Accounts that already existed are marked `pbkdf2`, and
those users have to set up once more (see Step 5). It refuses to start without
the API key and site address.

For a hosted Frappe site to reach it:

```powershell
ngrok http 8088
```

### 8.3 Frappe site

1. Push the `chaotic_erpnext` repository and update the app on Frappe Cloud.
2. Site config: `chaotic_api_url` (the ngrok address) and `chaotic_api_key`
   (same value as `CHAOTIC_API_KEY`).
3. Configure outgoing email.
4. Migrate. This **erases the old `chaotic_g0` and `chaotic_y` values** from User
   records.

If the ngrok address changes, update `chaotic_api_url`. Set-up PCs are unaffected.

### 8.4 Users' PCs

Windows with TPM 2.0. Follow [step 2](#step-2-installing-the-agent-once-per-pc).

## 9. Reference: endpoints, methods, files

### Frappe methods (`chaotic_erpnext.api.*`)

| Method | Who may call | Does |
|---|---|---|
| `request_device_link` | anyone | Emails a one-time link |
| `confirm_device_link` | holder of a link | Gives a management session |
| `device_challenge` | management session | Challenge for `enroll` or `reset` |
| `device_submit` | management session | Sets up a PC or resets the password |
| `device_list`, `device_revoke` | management session | Lists and revokes PCs |
| `login_challenge`, `login` | anyone | Sign-in |
| `get_chaotic_benchmarks`, `get_chaotic_health` | System Manager | Dashboard |
| `get_held_devices`, `release_device` | System Manager | PCs on hold; release one so it can be set up again |

### Authority API (all need header `X-Chaotic-Key`)

| Route | Does |
|---|---|
| `POST /api/challenge` | `{user, purpose, client, blinded}` returns challenge, salt, binding value, `kdf`, `evaluated` (the user's OPRF key applied to `blinded`); `400 invalid_request` if `blinded` is not a valid point |
| `POST /api/login` · `/api/enroll` · `/api/reset` | `{challenge_id, proof, public_signals, quote, label}` |
| `GET /api/devices?user=` · `POST /api/devices/revoke` | Device list and revocation (a PC on hold cannot be revoked: `409 device_on_hold`) |
| `GET /api/devices/held` · `POST /api/devices/release` | PCs on hold with the changed PCRs; `{user, device_id, by}` releases one |
| `GET /api/health` · `/api/benchmarks` · `/api/audit/verify` · `/metrics` | Status, measured figures, ledger check, Prometheus |

API documentation pages (`/docs`) are switched off.

### Agent (`127.0.0.1:8765`, only your site)

| Route | Does |
|---|---|
| `GET /status` | Is it running; does this PC have a key |
| `POST /quote` | `{challenge, user, purpose}`: asks for the PIN in the agent's own window, then returns public key, quote, signature, PCRs and `confirm_ms` (time spent in the window). `reset`, and `enroll` on a PC without a PIN key, choose a new PIN and create a new key. `403 declined` if cancelled; `403 wrong_pin` after three wrong PINs; `423 pin_locked` after five wrong PINs in a row (for 10 minutes) and `423 tpm_locked` when the TPM itself has locked; `429 busy` while a window is already open. |

### Files

| Path | Contents |
|---|---|
| `backend/api_server.py` | HTTP routes and API-key check |
| `backend/auth_service.py` | Sign-in, setup, reset and revoke rules |
| `backend/quote_verifier.py` | TPM quote checks |
| `backend/zksnark_utils.py` | Proof verification (calls snarkjs) |
| `backend/protocol.py` | Binding, PCR list, derivation rounds and scheme |
| `backend/oprf.py` | The authority's half of the OPRF (RFC 9497) |
| `backend/chaotic_generator.py` | The 6D system and random output |
| `backend/models.py`, `db_store.py`, `database.py` | Database |
| `backend/settings.py` | Required configuration |
| `backend/tests/` | Tests |
| `agent/server.py`, `tpm2.py`, `feasibility.py` | Agent, TPM commands, TPM self-test |
| `agent/agent_main.py`, `agent_install.py` | The one-click installer program: install, start-up entry, removal |
| `agent/install.ps1` | Script installer for the zip download (needs Python) |
| `circuits/auth.circom` | The circuit |
| `keys/`, `build/` | Proving and verification keys, compiled circuit |
| `alembic/` | Database migrations |
| `srs/` | Transparency ledger |
| `scripts/` | `setup_snark.ps1`, `build_agent_package.py`, `build_agent_exe.py`, `chaos_analysis.py`, `benchmark.py`, `load_test.py` (with `bench_stats.py`, `bench_prover.py`, `load_server.py`, `verify_worker.js`), `build_oprf.ps1` and `oprf/` (the browser's OPRF code), `oprf_browser.py` (the browser's key derivation, for tests and timings) |
| `frappe_addons/chaotic_erpnext/` | Frappe app, a separate repository: `api.py`, `www/` pages, `public/js/chaotic.js`, `public/js/oprf.min.js`, `public/zk/`, `public/agent/`, dashboard page, migration patch |

## 10. Security: what it protects and what it does not

Protects against:

- a stolen password used from a PC that was not set up;
- a replayed or redirected sign-in (one-time challenge, tied to the site address);
- the authority database revealing passwords directly, or (without `oprf_seed`) letting anyone test guesses;
- password guesses prepared in advance from public salts;
- sign-in from a set-up PC whose measured boot state changed;
- a stolen or lost PC, once revoked.

**Limits. State these in any report:**

- **Mailbox control is account control**, because the emailed link can reset.
- **A leaked database together with `oprf_seed` allows offline guessing** of
  weak passwords, slowed by PBKDF2. Either one alone does not. Online guessing
  through the sign-in page is limited per user and caller address, so an
  attacker with many addresses can try more. The 12-character minimum is
  enforced only in the browser.
- **Setup is trust-on-first-use.** The TPM maker's certificate is not checked, so
  the server cannot prove a key lives in real hardware.
- **PCRs do not detect malware inside Windows.** Software running as the user
  can capture the PIN as it is typed, and then use the TPM key. Without the PIN
  it cannot: the TPM refuses, and counts each wrong PIN towards its lockout.
- **The server cannot see the PIN's strength, or whether there is one.** It
  checks that the key was made to need a password and to count wrong ones, but
  the TPM does not reveal the password itself, so this relies on an honest agent
  at setup (trust-on-first-use, as above).
- **The TPM's lockout is shared** with other keys on the PC, such as the
  Windows Hello PIN. On this PC it locks after 32 wrong tries and forgets one
  every 2 hours (`agent/feasibility.py` prints the values). The agent stops
  asking after 5 wrong PINs in a row, for 10 minutes, so ordinary mistakes do
  not get near it; software running as the user could still use up the tries.
- **No fingerprint or face check.** Being at the PC with the password is enough.
- **Trusted setup:** phase 1 is a public ceremony, but phase 2 has a single
  contributor (whoever ran the script), who could forge password proofs.
- **The ledger chain is not anchored elsewhere:** a removed, moved or edited line
  is detected, but lines cut from the end are noticed only by comparing
  `last_hash` from `/api/audit/verify` with one noted earlier, and someone who
  rewrites the whole file can rebuild the chain.
- **Rate limits are per caller address:** someone sharing the user's internet
  address can still use up their allowance.
- The proof runs in a page served by Frappe, so a compromised site could capture
  the password.
- Windows only for now. iPhone and iPad need WebAuthn, which is future work.
- Not post-quantum.

## 11. Testing and measurements

```powershell
python -m pytest backend/tests
```

Tests use a temporary SQLite database. Some use this PC's TPM and are skipped
without one. Real-proof tests are skipped until the circuit is built. Frappe is
replaced by a stand-in in tests, so **a real Frappe site still has to be tested by
hand**:

- [ ] Request a link; it arrives; it works once
- [ ] Agent is detected after installing; browser permission prompt allowed
- [ ] An existing user (from before the OPRF and PIN update) is told to set up once more;
      "I forgot my password" does it
- [ ] An old agent (before 2.0) is reported as out of date on My devices
- [ ] Set up the PC: the agent's window asks to choose a PIN twice; the PC appears in the list
- [ ] Sign in with the right password; wrong password refused
- [ ] Sign in: a wrong PIN is refused and can be typed again; Cancel signs nothing
- [ ] The PIN window comes to the front over the browser
- [ ] A PC that was not set up is refused
- [ ] Revoke; sign-in is then refused
- [ ] Forgot password; old password and other PCs stop working
- [ ] Restart the PC and sign in again (shows the PCR values stay stable)
- [ ] Change Secure Boot or update the firmware, sign in: warning shown, PC on hold, emails
      arrive; Release on Auth Benchmarks; set up again; sign in works

```powershell
python agent/feasibility.py
```

```powershell
python scripts/chaos_analysis.py
```

```powershell
python scripts/benchmark.py --runs 50
```

```powershell
python scripts/load_test.py
```

Browser timings on the live site: open **Auth Benchmarks** in Desk, click
**Switch timing on**, sign in at `/login` about ten times, then download the
results from the same page.

Measured results: [docs/security_and_measurements.md](docs/security_and_measurements.md)
and the Word report [docs/Chaotic_benchmark_report.docx](docs/Chaotic_benchmark_report.docx).

## 12. Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| "Cannot reach the Chaotic agent" | Not running, built for another site address, or browser blocked it | Run the installer again; make sure it was built for the exact address in the browser; allow access to apps on this device |
| "The site could not complete the request (error 417: ...)" | The Frappe side is not configured, e.g. `chaotic_api_url` or `chaotic_api_key` missing | Read the text after the error number; fix the site config |
| Page has the new layout but behaves like the old version (old generic error, Show buttons dead) | The browser cached an older script (the site serves `/assets` with a one-year cache). Fixed from this version: script URLs carry a content fingerprint | Ctrl+Shift+R once on versions before the fix |
| Installer says the TPM could not be used | No TPM 2.0, or it is disabled in the BIOS | Enable it, or use another PC |
| Windows says "Windows protected your PC" | The installer is not code-signed | More info, then Run anyway |
| "You cancelled on this PC, or did not enter the PIN in time" | Cancel was chosen, the window timed out, or it was hidden behind another window | Try again and enter the PIN |
| "Wrong PIN" | Three wrong PINs in one sign-in | Try again; if forgotten, "I forgot my password" chooses a new PIN |
| "Too many wrong PINs" / "security chip has locked" | Five wrong in a row (agent, 10 minutes), or the TPM's own lockout | Wait: the agent's pause ends after 10 minutes; the TPM forgets one wrong try per lockout interval (`agent/feasibility.py` shows it) |
| "This PC's agent is out of date" | An agent before 2.0 (no PIN) | Install the new agent from My devices, then set up the PC again |
| "This PC is not set up yet" | No TPM key on this PC | Set it up in My devices |
| "Start-up state has changed" | Firmware, boot or Secure Boot change | Set up the PC again |
| Sign-in fails with the right password | PC revoked, or not set up for this account, or `CHAOTIC_SITE_ORIGIN` differs from the browser address | Check the recorded reason in the dashboard |
| "The sign-in service is not reachable" | Authority or ngrok down, wrong `chaotic_api_url` or key, or keys not built | Check `/api/health` with the key |
| No email | Outgoing email not configured, or a link was sent less than a minute ago | Configure email; wait a minute |
| `wrong_challenge` recorded | Agent and authority use different site addresses | Make them identical |
| `invalid_proof` for everyone | Deployed proving key and server verification key differ | Rebuild, redeploy and restart together |
| Authority will not start | Missing API key or site address | Fill in `.env` |

## 13. How this differs from the paper and from the earlier version

**From the paper** (Mohammed and Mehdi, 2020): the paper uses `Y = g0^X`, MD5 and
an RSA exchange. This project uses a Groth16 proof over a Poseidon commitment,
PBKDF2 and TPM quotes, and uses the paper's chaotic system as a mixing input to
random generation. Simulating the paper's equations gives one clearly positive
Lyapunov exponent where the paper reports two, so do not call it "hyperchaotic"
without resolving that.

**From the earlier version of this project:**

| Before | Now |
|---|---|
| `g0 * X = Y`, so the password hash could be computed | `Poseidon(X)`, one-way |
| `{"machine_verified": true}` accepted instead of a proof | A real proof is required |
| Server held device keys and signed for anyone | Key stays in the PC's TPM |
| PCR values were hashes of fixed text | Real PCR values, signed by the TPM |
| Public signup that granted System Manager | Administrator creates users |
| React app, simple login, hardware login, remote ping | One Frappe sign-in; React app removed |
| Chaos code was a different system and crashed after 333 values | The paper's system |

Users from the earlier version must set up again. See the git history for the old
design, and [docs/competitive_benchmark_v2.md](docs/competitive_benchmark_v2.md)
for the withdrawn results.
