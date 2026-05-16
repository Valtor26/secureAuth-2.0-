<?php
// api/jwt.php
// The raw cryptographic JWT engine. Zero external dependencies.
// Required by login.php (to generate) and dashboard.php (to verify).

declare(strict_types=1);

require_once __DIR__ . '/../config.php';

/**
 * BASE64URL ENCODING — Why not standard Base64?
 *
 * Standard Base64 uses '+', '/', and '=' as special characters.
 * These are reserved or meaningful in URLs and HTTP headers.
 * JWT spec (RFC 7519) requires Base64URL, which makes three substitutions:
 *   '+' → '-'
 *   '/' → '_'
 *   '=' → (stripped, padding is implicit)
 *
 * This makes the token safe to put in a URL query string or an
 * Authorization header without any percent-encoding.
 */
function base64url_encode(string $data): string
{
    // Step 1: Standard base64 encode.
    $base64 = base64_encode($data);

    // Step 2: Replace URL-unsafe characters.
    $base64url = strtr($base64, '+/', '-_');

    // Step 3: Strip padding '=' characters.
    return rtrim($base64url, '=');
}

/**
 * The inverse — used during verification to decode the payload.
 * We must restore the padding before PHP's base64_decode will accept it.
 * Padding length = (4 - strlen % 4) % 4 — always 0, 1, or 2 chars of '='.
 */
function base64url_decode(string $data): string
{
    // Restore URL-safe chars back to standard Base64 chars.
    $base64 = strtr($data, '-_', '+/');

    // Restore padding. base64_decode requires length to be a multiple of 4.
    $padLength = (4 - strlen($base64) % 4) % 4;
    $base64 .= str_repeat('=', $padLength);

    return base64_decode($base64);
}

/**
 * JWT GENERATOR
 *
 * Builds a standards-compliant JWT (RFC 7519) using only PHP built-ins.
 *
 * @param array $payload  The claims to embed. We add 'iat' and 'exp' here.
 * @param string $secret  The HMAC signing key (from config.php).
 * @return string         The complete JWT string: header.payload.signature
 */
function jwt_generate(array $payload, string $secret): string
{
    // ── STEP 1: BUILD THE HEADER ──────────────────────────────────────────
    // The header declares the algorithm and token type.
    // 'alg' => 'HS256' means HMAC + SHA-256. This is what we implement below.
    // 'typ' => 'JWT'   is the media type. Required by the spec.
    $header = [
        'alg' => 'HS256',
        'typ' => 'JWT',
    ];

    // Encode header: JSON → Base64URL
    // JSON_UNESCAPED_SLASHES prevents '/' from becoming '\/' — keeps it compact.
    $encodedHeader = base64url_encode(json_encode($header, JSON_UNESCAPED_SLASHES));

    // ── STEP 2: BUILD THE PAYLOAD ─────────────────────────────────────────
    // We inject two standard "registered claims" (RFC 7519 Section 4.1):
    //
    //   'iat' (Issued At)  — Unix timestamp when the token was created.
    //                        Used for audit and to calculate token age.
    //
    //   'exp' (Expiration) — Unix timestamp after which the token is invalid.
    //                        This is what makes JWTs self-expiring without
    //                        needing a server-side session lookup.
    //
    // The caller's custom claims (e.g. 'sub', 'username') are merged in.
    // The '+' operator preserves the caller's keys; our iat/exp don't overwrite them.
    $payload = $payload + [
        'iat' => time(),
        'exp' => time() + JWT_EXPIRY,
    ];

    $encodedPayload = base64url_encode(json_encode($payload, JSON_UNESCAPED_SLASHES));

    // ── STEP 3: CREATE THE SIGNING INPUT ─────────────────────────────────
    // The JWT spec defines the signing input as exactly this string.
    // Both the header AND payload are covered by the signature.
    // If either is altered, the signature will not match on verification.
    $signingInput = $encodedHeader . '.' . $encodedPayload;

    // ── STEP 4: COMPUTE THE SIGNATURE ────────────────────────────────────
    // hash_hmac() computes an HMAC (Hash-based Message Authentication Code).
    //
    // HMAC(K, m) = H((K ⊕ opad) ∥ H((K ⊕ ipad) ∥ m))
    //
    // In plain English: the secret key is mixed with the message in two
    // nested hash rounds. This construction prevents length-extension attacks
    // that would be possible with a naive hash(secret + message) approach.
    //
    // Arguments:
    //   'sha256'      — The hash algorithm. SHA-256 produces a 32-byte digest.
    //   $signingInput — The data to authenticate (header.payload).
    //   $secret       — Our secret key. Anyone who knows this can forge tokens.
    //   true          — Return raw binary bytes, not a hex string.
    //                   We Base64URL-encode it next, so raw is more compact.
    $rawSignature = hash_hmac('sha256', $signingInput, $secret, true);
    $encodedSignature = base64url_encode($rawSignature);

    // ── STEP 5: ASSEMBLE THE TOKEN ────────────────────────────────────────
    // The final JWT is always three Base64URL segments joined by dots.
    return $signingInput . '.' . $encodedSignature;
}

/**
 * JWT VERIFIER
 *
 * Accepts a raw token string, verifies cryptographic integrity,
 * checks expiry, and returns the decoded payload — or null on any failure.
 *
 * SECURITY CONTRACT: This function returns null for ANY invalid condition.
 * The caller must treat null as a hard 401. Never partially trust a token.
 *
 * @param string $token   The raw JWT from the Authorization header.
 * @param string $secret  The same secret key used during generation.
 * @return array|null     The decoded payload array, or null if invalid.
 */
function jwt_verify(string $token, string $secret): ?array
{
    // ── STEP 1: STRUCTURAL VALIDATION ────────────────────────────────────
    // A valid JWT must have exactly 3 parts separated by dots.
    // Anything else is malformed — reject immediately.
    $parts = explode('.', $token);
    if (count($parts) !== 3) {
        return null;
    }

    [$encodedHeader, $encodedPayload, $receivedSignature] = $parts;

    // ── STEP 2: RE-COMPUTE THE EXPECTED SIGNATURE ─────────────────────────
    // We reconstruct the signing input from the received header and payload.
    // Then we sign it ourselves with our secret key.
    // If the token was issued by us (and not tampered with), our computed
    // signature should match the received one exactly.
    $signingInput = $encodedHeader . '.' . $encodedPayload;
    $rawExpected  = hash_hmac('sha256', $signingInput, $secret, true);
    $expectedSignature = base64url_encode($rawExpected);

    // ── STEP 3: TIMING-SAFE COMPARISON ────────────────────────────────────
    // WHY NOT: ($receivedSignature === $expectedSignature) ?
    //
    // PHP's === operator short-circuits — it stops comparing the moment it
    // finds a differing character. This creates a TIMING SIDE-CHANNEL:
    //
    //   A signature that differs at byte 1 returns faster than one that
    //   differs at byte 30. An attacker making thousands of requests can
    //   measure these microsecond differences to learn the correct signature
    //   one byte at a time — a "timing oracle" attack.
    //
    // hash_equals() is guaranteed to take the SAME amount of time regardless
    // of where the strings differ. It compares ALL bytes, every time.
    // This eliminates the timing oracle completely.
    if (!hash_equals($expectedSignature, $receivedSignature)) {
        return null;
    }

    // ── STEP 4: DECODE THE PAYLOAD ────────────────────────────────────────
    // Only after the signature is confirmed valid do we trust the payload content.
    // Decoding an unverified payload is a logic error — the data could be forged.
    $payload = json_decode(base64url_decode($encodedPayload), true);

    if (!is_array($payload)) {
        return null; // Malformed JSON in payload.
    }

    // ── STEP 5: EXPIRY CHECK ──────────────────────────────────────────────
    // The 'exp' claim is just a number in the payload. The signature proves
    // nobody tampered with it. Now we enforce it.
    // time() returns the current Unix timestamp (seconds since Jan 1 1970 UTC).
    if (!isset($payload['exp']) || time() >= $payload['exp']) {
        return null; // Token is expired or missing expiry.
    }

    return $payload;
}