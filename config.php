<?php
// config.php
// This file is the single source of truth for DB credentials.
// In production, these values come from environment variables, not hardcoded strings.
// Example: $_ENV['DB_HOST'] or getenv('DB_HOST')

declare(strict_types=1); // Enforce strict type checking across the entire file.

// Application environment ('development' or 'production')
// In production, this would be set via a server environment variable.
define('APP_ENV', 'development');

define('DB_HOST', 'localhost');
define('DB_NAME', 'secureauth');
define('DB_USER', 'root');         // Use a dedicated DB user in production, not root.
define('DB_PASS', '');  //<----- Add your root password
define('DB_CHARSET', 'utf8mb4');

// JWT configuration — the SECRET_KEY is what makes our signatures trustworthy.
// In production, this is a 256-bit+ random string from a secrets manager.
// NEVER commit this to version control.
define('JWT_SECRET', ''); //<--------- Add you secret key
define('JWT_EXPIRY', 3600); // Token lifetime in seconds (1 hour).

/**
 * Returns a singleton PDO connection.
 *
 * Why a function instead of a global variable?
 * A global $pdo would be accessible (and mutable) anywhere.
 * A function gives us lazy initialization and a clean interface.
 */
function getPDO(): PDO
{
    static $pdo = null; // Static variable persists between calls within the same request.

    if ($pdo === null) {
        $dsn = sprintf(
            'mysql:host=%s;dbname=%s;charset=%s',
            DB_HOST,
            DB_NAME,
            DB_CHARSET
        );

        $options = [
            // ERRMODE_EXCEPTION: PDO throws a PDOException on any error.
            // Without this, errors fail silently — a debugging nightmare.
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,

            // FETCH_ASSOC: rows come back as ['column' => 'value'] arrays.
            // This is more predictable than FETCH_BOTH (which duplicates data).
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,

            // EMULATE_PREPARES = false means REAL prepared statements are sent
            // to MySQL. The parameter binding happens at the DB engine level,
            // making SQL injection impossible at the wire level.
            PDO::ATTR_EMULATE_PREPARES   => false,
        ];

        $pdo = new PDO($dsn, DB_USER, DB_PASS, $options);
    }

    return $pdo;
}