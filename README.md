# SecureAuth 🔐

A full-stack, stateless JWT authentication system built entirely from scratch. No frameworks, no external JWT libraries, no magic. Every cryptographic operation is implemented using PHP 8 native functions to demonstrate a raw understanding of token lifecycles, password security, and network-level attack prevention.

---

## Table of Contents

- [What This Project Does](#what-this-project-does)
- [Why "From Scratch"?](#why-from-scratch)
- [Tech Stack](#tech-stack)
- [Project Structure](#project-structure)
- [Architecture Overview](#architecture-overview)
- [Security Concepts Implemented](#security-concepts-implemented)
  - [BCrypt Password Hashing](#1-bcrypt-password-hashing)
  - [JWT - JSON Web Tokens](#2-jwt--json-web-tokens)
  - [HMAC-SHA256 Signing](#3-hmac-sha256-signing)
  - [Timing-Safe Comparison](#4-timing-safe-comparison)
  - [User Enumeration Prevention](#5-user-enumeration-prevention)
  - [SQL Injection Prevention](#6-sql-injection-prevention)
- [API Endpoints](#api-endpoints)
- [How the JWT Works](#how-the-jwt-works)
- [Frontend Architecture](#frontend-architecture)
- [Getting Started](#getting-started)
  - [Prerequisites](#prerequisites)
  - [Installation](#installation)
  - [Database Setup](#database-setup)
  - [Configuration](#configuration)
- [Testing the API](#testing-the-api)
- [Folder Reference](#folder-reference)
- [Interview Defence Notes](#interview-defence-notes)
- [Known Limitations & Production Considerations](#known-limitations--production-considerations)

---

## What This Project Does

SecureAuth is a login and registration system where:

1. A user registers with a username and password
2. The password is **hashed with BCrypt** and stored - the raw password never touches the database
3. On login, the server verifies the password and issues a **JWT (JSON Web Token)**
4. The client stores the JWT in `localStorage` and sends it as a `Bearer` token on every subsequent request
5. Protected endpoints verify the token's **cryptographic signature** - no database session lookup required

The server is completely **stateless**. It stores no session data. The JWT itself carries all identity information, and the signature proves it has not been tampered with.

---

## Why "From Scratch"?

Most developers use libraries like `firebase/php-jwt` or `lcobucci/jwt`. This project deliberately avoids them to demonstrate:

- Exactly how Base64URL encoding differs from standard Base64 and why
- How HMAC-SHA256 produces a tamper-proof fingerprint
- Why `hash_equals()` must be used instead of `===` for cryptographic comparisons
- How BCrypt embeds the salt inside its own output string
- How PDO prepared statements prevent SQL injection at the wire level

Understanding the mechanism, not just the API, is what separates a developer who can debug authentication failures from one who cannot.

---

## Tech Stack

| Layer | Technology | Why |
|---|---|---|
| Backend | PHP 8+ (no frameworks) | Native `password_hash`, `hash_hmac`, PDO |
| Database | MySQL via PDO | Prepared statements, ACID transactions |
| Frontend | Vanilla HTML + CSS + JavaScript | No build step, no dependencies |
| Server | Apache (XAMPP) | `.htaccess` support, PHP module |
| Styling | Glassmorphism dark mode | `backdrop-filter`, CSS custom properties |

---

## Project Structure

```
secureAuth-2.0-/
├── index.html          # Single Page Application shell
├── style.css           # Glassmorphism dark mode UI
├── app.js              # Client-side state machine + Fetch API engine
├── config.php          # PDO connection + JWT constants
├── schema.sql          # MySQL table definition
└── api/
    ├── jwt.php         # Raw JWT engine (generate + verify)
    ├── register.php    # POST /api/register.php
    ├── login.php       # POST /api/login.php
    └── dashboard.php   # GET  /api/dashboard.php (protected)
```

---

## Architecture Overview

```
Browser (Vanilla JS)
│
│  POST { username, password }          GET /dashboard
│  ──────────────────────────►          Authorization: Bearer <JWT>
│                                       ──────────────────────────►
│
├── register.php                    ├── dashboard.php
│   ├── Validate input              │   ├── Read Authorization header
│   ├── password_hash() BCrypt      │   ├── Split JWT on "."
│   └── INSERT user row             │   ├── Re-compute HMAC-SHA256
│                                   │   ├── hash_equals() compare
├── login.php                       │   ├── Check exp claim
│   ├── SELECT user by username     │   └── Return payload JSON
│   ├── password_verify()           │
│   ├── jwt_generate()              │
│   │   ├── Base64URL(header)       │
│   │   ├── Base64URL(payload)      │
│   │   └── HMAC-SHA256(h.p, key)   │
│   └── Return { token }            │
│                                   │
▼                                   ▼
MySQL (users table)             JWT is stateless - no DB lookup
username | password_hash        on protected routes
```

---

## Security Concepts Implemented

### 1. BCrypt Password Hashing

Passwords are never stored in plain text or with reversible encryption. BCrypt is a one-way adaptive hashing algorithm.

```php
$hash = password_hash($password, PASSWORD_BCRYPT);
// Produces: $2y$10$<22-char-salt><31-char-hash>
```

**Key properties:**
- Automatically generates a cryptographically random **salt** per user, embedded in the output string
- **Cost factor** (default 10) means 2¹⁰ = 1024 internal rounds, deliberately slow (about 100ms), making brute-force economically infeasible
- Two identical passwords produce completely different hashes because the random salt prevents rainbow table attacks
- The salt is stored inside the hash string itself, and `password_verify()` extracts it automatically

**How verification works:**

```
Signup:  BCrypt("mypassword" + RANDOM_SALT) → stores "$2y$10$SALT...HASH"
Login:   BCrypt("mypassword" + SALT_from_db) → compare → match ✓
Login:   BCrypt("wrongpass"  + SALT_from_db) → compare → no match ✗
```

The salt is never regenerated on login. It is read from the stored hash. This is why `password_verify()` is always correct and `password_hash()` must never be used for comparison.

---

### 2. JWT - JSON Web Tokens

A JWT is a compact, URL-safe string of three Base64URL-encoded segments separated by dots:

```
eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9   ← Header
.
eyJzdWIiOiIxIiwidXNlcm5hbWUiOiJhbGljZSIsImlhdCI6MTcwMDAwMDAwMCwiZXhwIjoxNzAwMDAzNjAwfQ==   ← Payload
.
SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c   ← Signature
```

**Header** - declares the algorithm and token type:
```json
{ "alg": "HS256", "typ": "JWT" }
```

**Payload** - holds the claims (user data + metadata):
```json
{
  "sub": 1,
  "username": "alice",
  "iat": 1700000000,
  "exp": 1700003600
}
```

- `sub` is the subject, or user ID. It is immutable, unlike a username.
- `iat` is the issued-at timestamp.
- `exp` is the expiration timestamp. The token self-expires without server state.

**Important:** The payload is NOT encrypted. It is only Base64URL-encoded, so anyone can decode it. Security comes from the signature, not secrecy of the payload. Never store sensitive data such as passwords or secrets in a JWT payload.

---

### 3. HMAC-SHA256 Signing

The signature is computed using HMAC (Hash-based Message Authentication Code) with SHA-256:

```php
$signingInput = base64url_encode($header) . '.' . base64url_encode($payload);
$signature    = hash_hmac('sha256', $signingInput, JWT_SECRET, true);
```

HMAC uses a nested hash construction:

```
HMAC(K, m) = H( (K ⊕ opad) ∥ H( (K ⊕ ipad) ∥ m ) )
```

This prevents **length-extension attacks** that would be possible with a naive `sha256(secret + data)` approach.

**Base64URL encoding** is required because standard Base64 uses `+`, `/`, and `=` which are reserved characters in URLs and HTTP headers. Base64URL substitutes:

```
+  →  -
/  →  _
=  →  (stripped)
```

---

### 4. Timing-Safe Comparison

PHP's `===` operator short-circuits. It stops comparing the moment it finds a differing byte. This creates a timing side-channel: an attacker can measure microsecond differences in response times to guess the correct signature one byte at a time.

```php
// VULNERABLE - leaks information through response time:
if ($received === $expected) { ... }

// SAFE - always compares all bytes in constant time:
if (hash_equals($expected, $received)) { ... }
```

`hash_equals()` is a constant-time comparison function. It always takes the same amount of time regardless of where the strings differ, eliminating the timing oracle entirely.

---

### 5. User Enumeration Prevention

If a login endpoint returns different responses for "username not found" versus "wrong password", an attacker can probe the system to discover valid usernames. Even with identical messages, different response times leak the same information because BCrypt takes about 100ms while an early return for missing users takes about 1ms.

**Defence - always run `password_verify()`, even for missing users:**

```php
$dummyHash    = '$2y$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234';
$hashToCheck  = $user ? $user['password_hash'] : $dummyHash;
$passwordValid = password_verify($password, $hashToCheck); // always runs

if (!$user || !$passwordValid) {
    // Generic message - never reveals whether username or password was wrong
    echo json_encode(['error' => 'Invalid credentials']);
}
```

Both code paths now take nearly identical time. The attacker learns nothing from the clock.

---

### 6. SQL Injection Prevention

User input is never concatenated into SQL strings. PDO prepared statements send the query template and data as two separate messages to MySQL, so the data cannot be interpreted as SQL code.

```php
// VULNERABLE:
"SELECT * FROM users WHERE username = '" . $username . "'"

// SAFE - real prepared statements at the wire level:
$stmt = $pdo->prepare('SELECT * FROM users WHERE username = :username');
$stmt->execute([':username' => $username]);
```

`PDO::ATTR_EMULATE_PREPARES => false` is set explicitly to force real prepared statements rather than PHP-side string emulation.

---

## API Endpoints

### `POST /api/register.php`

Registers a new user.

**Request body:**
```json
{ "username": "alice", "password": "mypassword123" }
```

**Responses:**

| Status | Meaning |
|---|---|
| 201 | Account created successfully |
| 409 | Username already taken |
| 422 | Validation failed (username too short, password too short, or malformed input) |
| 500 | Internal server error |

---

### `POST /api/login.php`

Authenticates a user and returns a JWT.

**Request body:**
```json
{ "username": "alice", "password": "mypassword123" }
```

**Success response (200):**
```json
{
  "token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "message": "Login successful"
}
```

**Failure response (401):**
```json
{ "error": "Invalid credentials" }
```

---

### `GET /api/dashboard.php`

Protected endpoint. Requires a valid JWT.

**Request header:**
```
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

**Success response (200):**
```json
{
  "message": "Welcome back, alice! Your session is active.",
  "user": { "id": 1, "username": "alice" },
  "token_meta": {
    "issued_at": "2025-01-01 10:00:00",
    "expires_at": "2025-01-01 11:00:00",
    "valid_for": "3542 seconds remaining"
  }
}
```

**Failure responses:**

| Status | Reason |
|---|---|
| 401 | Missing/malformed Authorization header |
| 401 | Invalid signature (tampered token) |
| 401 | Token expired |

---

## How the JWT Works

### Generation (login.php → jwt.php)

```
1. Build Header JSON     →  Base64URL encode
2. Build Payload JSON    →  Base64URL encode  (adds iat + exp automatically)
3. Concatenate:          encodedHeader + "." + encodedPayload
4. Sign:                 HMAC-SHA256(step 3, JWT_SECRET)  →  Base64URL encode
5. Assemble:             step3 + "." + step4
```

### Verification (dashboard.php → jwt.php)

```
1. Split token on "."           →  must be exactly 3 parts
2. Re-compute signature         →  HMAC-SHA256(part1 + "." + part2, JWT_SECRET)
3. hash_equals(expected, got)   →  reject if mismatch (timing-safe)
4. Decode payload               →  JSON parse part2
5. Check exp claim              →  reject if time() >= exp
6. Return payload               →  caller can trust it
```

---

## Frontend Architecture

`app.js` is structured as a set of focused modules:

| Module | Responsibility |
|---|---|
| `CONFIG` | Central configuration - API base path, token key name, endpoint paths |
| `TokenStore` | Read/write/delete JWT from localStorage, client-side expiry pre-check, payload decode for display |
| `Http` | Fetch wrapper - automatic Bearer injection, centralised 401 handling, JSON serialisation |
| `UI` | DOM manipulation - show/hide messages, loading states, JWT inspector renderer, payload pretty-printer |
| `App` | State machine - view transitions, login/register/logout handlers, page initialisation |

**SPA view management** - both views exist in the DOM at all times, toggled with a CSS class:

```javascript
// Show dashboard:
authView.classList.remove('active');
dashboardView.classList.add('active');

// CSS: .view { display: none } .view.active { display: flex }
```

**Optimistic UI** - on page load with an existing token, the dashboard renders immediately from localStorage while the API call runs in the background. This avoids a visible loading flash.

---

## Getting Started

### Prerequisites

- [XAMPP](https://www.apachefriends.org) (Apache + MySQL + PHP 8+)
- A browser with DevTools
- Optional: curl or [Hoppscotch](https://hoppscotch.io) for API testing

### Installation

1. Start XAMPP Control Panel and start **Apache** and **MySQL**

2. Place the project folder inside XAMPP's web root. For this workspace, the folder name is:
   ```
   C:\xampp\htdocs\secureAuth-2.0-\
   ```
   or the equivalent path for your OS.

3. Start Apache and MySQL in XAMPP.

> This project does not rely on a root `.htaccess` file for basic functionality, so no extra Apache rewrite config is required unless you want to add custom rules for your local environment.

### Database Setup

1. Open `http://localhost/phpmyadmin` in your browser
2. Click the **SQL** tab
3. Paste the contents of `schema.sql` and click **Go**

You should see the `secureauth` database with a `users` table appear in the left sidebar.

### Configuration

Open `config.php` and update:

```php
define('DB_HOST', 'localhost');
define('DB_NAME', 'secureauth');
define('DB_USER', 'root');
define('DB_PASS', '');          // XAMPP default is blank

// Generate a secure secret:
// php -r "echo bin2hex(random_bytes(32));"
define('JWT_SECRET', 'your-long-random-secret-here');
define('JWT_EXPIRY',  3600);    // Token lifetime in seconds
```

Open the app at: **`http://localhost/secureAuth-2.0-`**

---

## Testing the API

**Register:**
```bash
curl -X POST http://localhost/secureAuth-2.0-/api/register.php \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"password123"}'
```

**Login:**
```bash
curl -X POST http://localhost/secureAuth-2.0-/api/login.php \
  -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"password123"}'
```

**Access protected route:**
```bash
curl -X GET http://localhost/secureAuth-2.0-/api/dashboard.php \
  -H "Authorization: Bearer <paste token here>"
```

**Inspect your token in the browser console:**
```javascript
// Read raw token
localStorage.getItem('secureauth_token')

// Decode payload (no library needed - payload is just Base64)
JSON.parse(atob(localStorage.getItem('secureauth_token').split('.')[1]))

// Simulate logout
localStorage.removeItem('secureauth_token')
```

---

## Folder Reference

| File | Purpose |
|---|---|
| `schema.sql` | Run once - creates the `secureauth` database and `users` table |
| `config.php` | DB credentials, JWT secret, JWT expiry constant, `getPDO()` singleton |
| `api/jwt.php` | `base64url_encode()`, `base64url_decode()`, `jwt_generate()`, `jwt_verify()` |
| `api/register.php` | Validates input, BCrypt hashes password, inserts user row |
| `api/login.php` | Fetches user, runs `password_verify()`, calls `jwt_generate()` |
| `api/dashboard.php` | Reads Bearer header, calls `jwt_verify()`, returns trusted payload |
| `index.html` | SPA shell - auth view + dashboard view, both always in DOM |
| `style.css` | Dark mode glassmorphism - `backdrop-filter`, CSS custom properties |
| `app.js` | `TokenStore`, `Http`, `UI`, `App` modules - full client state machine |

---

## Interview Defence Notes

These are the questions most likely to come up and the one-line answers:

**"Why not store passwords in plain text?"**
A database breach exposes every user instantly. BCrypt is one-way - you can verify against a hash but never reverse it.

**"Why BCrypt over SHA-256 for passwords?"**
SHA-256 is fast - designed for speed. BCrypt is deliberately slow (adaptive cost factor). Fast hashing makes brute-force cheap; slow hashing makes it economically infeasible.

**"Can you decrypt a JWT payload?"**
No - the payload is Base64URL-encoded, not encrypted. Anyone can decode it. Security comes from the signature, not secrecy. Never store sensitive data in a payload.

**"Why HMAC over a plain hash?"**
Plain `sha256(secret + data)` is vulnerable to length-extension attacks. HMAC's nested construction prevents this.

**"Why `hash_equals()` instead of `===`?"**
`===` short-circuits on the first differing byte - an attacker can measure microsecond timing differences to guess the signature. `hash_equals()` always compares every byte in constant time.

**"How do you log out in a stateless system?"**
Delete the token from localStorage. The server holds no session to clear. For hard server-side revocation, you'd maintain a Redis denylist of invalidated token JTI (JWT ID) claims - one cache lookup per request.

**"What's the difference between stateless and stateful auth?"**
Stateful stores a session in the database - every request does a lookup. Stateless embeds identity in the token itself - the signature proves its authenticity without any storage.

---

## Known Limitations & Production Considerations

| What | Current (dev) | Production recommendation |
|---|---|---|
| Token storage | `localStorage` (XSS-accessible) | `HttpOnly; Secure; SameSite=Strict` cookie |
| Token revocation | Not possible until expiry | Redis denylist keyed on `jti` claim |
| HTTPS | Not enforced | Mandatory - tokens in plain HTTP are stolen trivially |
| JWT_SECRET | Hardcoded in config.php | Environment variable or secrets manager (AWS Secrets Manager, Vault) |
| Password cost factor | BCrypt default (10) | Benchmark your server - target ~200-300ms per hash |
| Error logging | `error_log()` | Structured logging (Monolog) to a log aggregator |
| Rate limiting | None | Limit login attempts per IP (nginx, or a Redis counter) |
| Payload encryption | None (Base64 only) | Use JWE if payload contains sensitive data |

---

*Built as a portfolio and interview demonstration project. Every security decision is intentional and documented in the source code comments.*
