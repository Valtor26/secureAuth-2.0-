<?php
// api/login.php
// Accepts: POST { "username": "...", "password": "..." }
// Returns: 200 { "token": "<JWT>" } on success, 401 on failure.

declare(strict_types=1);

require_once __DIR__ . '/../config.php';
require_once __DIR__ . '/jwt.php'; // Our custom JWT engine.

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Headers: Content-Type, Authorization');
header('Access-Control-Allow-Methods: POST, OPTIONS');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method Not Allowed']);
    exit;
}

$body     = json_decode(file_get_contents('php://input'), true);
$username = trim($body['username'] ?? '');
$password = $body['password'] ?? '';

// ── BASIC PRESENCE CHECK ──────────────────────────────────────────────────────
if (empty($username) || empty($password)) {
    http_response_code(400); // 400 Bad Request: required fields missing.
    echo json_encode(['error' => 'Username and password are required']);
    exit;
}

// ── FETCH THE USER RECORD ─────────────────────────────────────────────────────
try {
    $pdo  = getPDO();
    $stmt = $pdo->prepare('SELECT id, username, password_hash FROM users WHERE username = :username');
    $stmt->execute([':username' => $username]);
    $user = $stmt->fetch(); // Returns an associative array or false.

} catch (PDOException $e) {
    error_log('DB Error in login.php: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode(['error' => 'Internal server error']);
    exit;
}

// ── CONSTANT-TIME AUTHENTICATION ─────────────────────────────────────────────
// CRITICAL SECURITY PATTERN — this is a top interview question:
//
// WRONG approach:
//   if (!$user) { return 401; }           // Fast path: user not found
//   if (!password_verify(...)) { return 401; } // Slow path: hash comparison
//
// WHY WRONG: An attacker can measure the response time. Requests for
// non-existent usernames return faster than requests for valid usernames
// (because password_verify is slow by design). This leaks which usernames
// exist — a "user enumeration" attack.
//
// CORRECT approach:
// Always run password_verify(), even if the user wasn't found.
// We use a dummy hash so the timing is identical for both cases.
// Both branches take the same ~100ms that BCrypt requires.
//
// The generic error message "Invalid credentials" also prevents enumeration
// through the response body — the client learns nothing about whether the
// username or the password was wrong.
$dummyHash = '$2y$10$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234'; // valid bcrypt format

$hashToCheck = $user ? $user['password_hash'] : $dummyHash;
$passwordValid = password_verify($password, $hashToCheck);

if (!$user || !$passwordValid) {
    http_response_code(401);
    echo json_encode(['error' => 'Invalid credentials']);
    exit;
}

// ── GENERATE THE JWT ─────────────────────────────────────────────────────────
// 'sub' (Subject) is the standard JWT claim for the user identifier.
// We use the numeric DB id — not the username — because:
//   a) IDs are immutable; usernames might be changeable.
//   b) Numeric lookups are slightly faster than string lookups.
//
// 'username' is a custom (private) claim. The spec allows this.
// We embed it so the dashboard can display it without a DB lookup —
// that's the "stateless" payoff: the server needs no session store.
$payload = [
    'sub'      => $user['id'],
    'username' => $user['username'],
];

$token = jwt_generate($payload, JWT_SECRET);

// ── RESPOND ───────────────────────────────────────────────────────────────────
http_response_code(200);
echo json_encode([
    'token'   => $token,
    'message' => 'Login successful',
]);