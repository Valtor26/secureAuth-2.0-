<?php
// api/register.php
// Accepts: POST { "username": "...", "password": "..." }
// Returns: 201 on success, 4xx on failure.

declare(strict_types=1);

require_once __DIR__ . '/../config.php';

// ── CORS & CONTENT TYPE ──────────────────────────────────────────────────────
// Allow the browser to POST JSON from any origin (adjust in production).
// Content-Type: application/json tells the client to parse the body as JSON.
header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Headers: Content-Type, Authorization');
header('Access-Control-Allow-Methods: POST, OPTIONS');

// Preflight request from the browser's CORS check — respond 204 and exit.
if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

// ── METHOD GUARD ──────────────────────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method Not Allowed']);
    exit;
}

// ── READ AND DECODE THE REQUEST BODY ─────────────────────────────────────────
// fetch() sends JSON in the body stream, not in $_POST.
// php://input is the raw request body — we read it once, then decode.
$body = json_decode(file_get_contents('php://input'), true);

// ── INPUT VALIDATION ──────────────────────────────────────────────────────────
// We validate BEFORE touching the database.
// Never let malformed data reach a prepared statement — fail fast.
$username = trim($body['username'] ?? '');
$password = $body['password'] ?? '';

if (strlen($username) < 3 || strlen($username) > 50) {
    http_response_code(422); // 422 Unprocessable Entity: valid JSON, invalid data.
    echo json_encode(['error' => 'Username must be between 3 and 50 characters']);
    exit;
}

if (strlen($password) < 8) {
    http_response_code(422);
    echo json_encode(['error' => 'Password must be at least 8 characters']);
    exit;
}

// ── BCRYPT HASHING ────────────────────────────────────────────────────────────
// password_hash() with PASSWORD_BCRYPT does several things automatically:
//
//   1. Generates a cryptographically random 22-character SALT.
//      The salt ensures that two users with the same password get different hashes.
//      It is embedded IN the output string — you never store it separately.
//
//   2. Applies the BCrypt algorithm with a cost factor (default: 10).
//      Cost 10 means 2^10 = 1024 rounds of hashing.
//      This makes brute-forcing slow: ~100ms per attempt on modern hardware.
//      If GPUs get faster, you raise the cost factor and re-hash on next login.
//
//   3. Produces a 60-character string like:
//      $2y$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234567
//      │   │  │────────────────────│───────────────────────────────────│
//      algo cost    salt (22 chars)          hash (31 chars)
//
// The raw password NEVER touches the database. Not even in a log.
$passwordHash = password_hash($password, PASSWORD_BCRYPT);

// ── DATABASE INSERT ───────────────────────────────────────────────────────────
try {
    $pdo  = getPDO();

    // Prepared statement: the query template is sent to MySQL first.
    // The value (:username) is a named placeholder — bound separately below.
    // MySQL's engine substitutes it safely — no string interpolation.
    $stmt = $pdo->prepare(
        'INSERT INTO users (username, password_hash) VALUES (:username, :password_hash)'
    );

    $stmt->execute([
        ':username'      => $username,
        ':password_hash' => $passwordHash,
    ]);

    // 201 Created: the standard HTTP status for a successfully created resource.
    http_response_code(201);
    echo json_encode(['message' => 'Account created successfully']);

} catch (PDOException $e) {
    // MySQL error code 23000 = Integrity Constraint Violation.
    // This fires when our UNIQUE KEY on `username` is violated.
    // We catch this specifically to return a friendly message,
    // rather than leaking internal DB error details to the client.
    if ($e->getCode() === '23000') {
        http_response_code(409); // 409 Conflict: resource already exists.
        echo json_encode(['error' => 'Username already taken']);
    } else {
        // Any other DB error: log it server-side, return a generic message.
        // NEVER echo $e->getMessage() to the client — it exposes table names,
        // column names, and query structure to a potential attacker.
        error_log('DB Error in register.php: ' . $e->getMessage());
        http_response_code(500);
        echo json_encode(['error' => 'Internal server error']);
    }
}