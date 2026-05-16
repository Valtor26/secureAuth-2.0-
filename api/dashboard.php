<?php
// api/dashboard.php
// A secured endpoint. Requires a valid JWT in the Authorization header.
// Returns: 200 { "message": "...", "user": {...} } or 401.

declare(strict_types=1);

require_once __DIR__ . '/../config.php';
require_once __DIR__ . '/jwt.php';

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Headers: Content-Type, Authorization');
header('Access-Control-Allow-Methods: GET, OPTIONS');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit;
}

// ── READ THE AUTHORIZATION HEADER ─────────────────────────────────────────────
// The standard format is: Authorization: Bearer <token>
// PHP exposes HTTP headers via $_SERVER with the prefix HTTP_ and
// hyphens converted to underscores. So "Authorization" → HTTP_AUTHORIZATION.
//
// Note: some Apache configurations strip the Authorization header before
// it reaches PHP. The fallback apache_request_headers() catches that case.
$authHeader = $_SERVER['HTTP_AUTHORIZATION']
    ?? (function_exists('apache_request_headers')
        ? (apache_request_headers()['Authorization'] ?? '')
        : '');

// ── EXTRACT THE TOKEN ─────────────────────────────────────────────────────────
// "Bearer " is a 7-character prefix. We validate it explicitly before stripping.
// A header like "Token abc123" or just "abc123" must be rejected.
if (!str_starts_with($authHeader, 'Bearer ')) {
    http_response_code(401);
    echo json_encode(['error' => 'Authorization header missing or malformed']);
    exit;
}

// strpos + substr alternative for PHP < 8.0:
// if (strpos($authHeader, 'Bearer ') !== 0) { ... }
$rawToken = substr($authHeader, 7); // Strip "Bearer " (7 chars)

// Explicitly check if the token part is empty after stripping "Bearer ".
if (empty($rawToken)) {
    http_response_code(401);
    echo json_encode(['error' => 'Authorization token is missing']);
    exit;
}

// ── VERIFY THE TOKEN ──────────────────────────────────────────────────────────
// jwt_verify() encapsulates all validation:
//   ✓ Structural check (exactly 3 parts)
//   ✓ Cryptographic signature verification (hash_equals, timing-safe)
//   ✓ Expiry check (time() >= exp)
//
// It returns the decoded payload array on success, or null on ANY failure.
// We treat null as a hard 401 — no partial trust, no fallback.
$payload = jwt_verify($rawToken, JWT_SECRET);

if ($payload === null) {
    http_response_code(401);
    echo json_encode(['error' => 'Token is invalid or expired']);
    exit;
}

// ── PAYLOAD IS NOW TRUSTED ────────────────────────────────────────────────────
// At this point we have cryptographic proof that:
//   1. This token was signed by our server (only we know JWT_SECRET).
//   2. The payload content has not been altered since we signed it.
//   3. The token has not expired.
//
// We can use $payload['sub'] and $payload['username'] with confidence.
// No database lookup is required — that's the entire point of stateless auth.
//
// For more sensitive operations (e.g. changing a password, making a payment),
// you WOULD do a DB lookup here to confirm the user still exists and is active.
// For read-only data display, the JWT payload alone is sufficient.

$userId   = $payload['sub'];
$username = $payload['username'];

// ── RETURN SECURED RESPONSE ───────────────────────────────────────────────────
http_response_code(200);

$response = [
    'message'    => "Welcome back, {$username}! Your session is active.",
    'user'       => [
        'id'       => $userId,
        'username' => $username,
    ],
];

if (defined('APP_ENV') && APP_ENV === 'development') {
    $response['token_meta'] = [
        'issued_at'  => date('Y-m-d H:i:s', $payload['iat']),
        'expires_at' => date('Y-m-d H:i:s', $payload['exp']),
        'valid_for'  => ($payload['exp'] - time()) . ' seconds remaining',
    ];
}

echo json_encode($response);