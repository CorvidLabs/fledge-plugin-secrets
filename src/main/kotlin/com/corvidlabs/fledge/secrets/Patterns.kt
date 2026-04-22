package com.corvidlabs.fledge.secrets

data class SecretPattern(
    val name: String,
    val regex: Regex,
    val severity: Severity,
    val description: String,
)

enum class Severity { CRITICAL, HIGH, MEDIUM, LOW }

val SECRET_PATTERNS: List<SecretPattern> = listOf(
    // AWS
    SecretPattern(
        "AWS Access Key ID",
        Regex("""(?<![A-Z0-9])(AKIA[0-9A-Z]{16})(?![A-Z0-9])"""),
        Severity.CRITICAL,
        "AWS access key — grants API access to AWS services"
    ),
    SecretPattern(
        "AWS Secret Access Key",
        Regex("""(?i)aws[_\-]?secret[_\-]?access[_\-]?key\s*[=:]\s*['"]?([A-Za-z0-9/+=]{40})['"]?"""),
        Severity.CRITICAL,
        "AWS secret key — full access to AWS account"
    ),

    // GitHub
    SecretPattern(
        "GitHub Token (ghp)",
        Regex("""ghp_[A-Za-z0-9]{36}"""),
        Severity.CRITICAL,
        "GitHub personal access token"
    ),
    SecretPattern(
        "GitHub Token (gho)",
        Regex("""gho_[A-Za-z0-9]{36}"""),
        Severity.HIGH,
        "GitHub OAuth access token"
    ),
    SecretPattern(
        "GitHub Token (ghu)",
        Regex("""ghu_[A-Za-z0-9]{36}"""),
        Severity.HIGH,
        "GitHub user-to-server token"
    ),
    SecretPattern(
        "GitHub Token (ghs)",
        Regex("""ghs_[A-Za-z0-9]{36}"""),
        Severity.HIGH,
        "GitHub server-to-server token"
    ),
    SecretPattern(
        "GitHub Token (ghr)",
        Regex("""ghr_[A-Za-z0-9]{36}"""),
        Severity.HIGH,
        "GitHub refresh token"
    ),

    // Google / GCP
    SecretPattern(
        "Google API Key",
        Regex("""AIza[0-9A-Za-z\-_]{35}"""),
        Severity.HIGH,
        "Google API key"
    ),
    SecretPattern(
        "Google OAuth Secret",
        Regex("""(?i)client[_\-]?secret\s*[=:]\s*['"]?([A-Za-z0-9\-_]{24})['"]?"""),
        Severity.HIGH,
        "Google OAuth client secret"
    ),

    // Slack
    SecretPattern(
        "Slack Bot Token",
        Regex("""xoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}"""),
        Severity.CRITICAL,
        "Slack bot user OAuth token"
    ),
    SecretPattern(
        "Slack Webhook URL",
        Regex("""https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8,}/B[a-zA-Z0-9_]{8,}/[a-zA-Z0-9_]{24}"""),
        Severity.HIGH,
        "Slack incoming webhook URL"
    ),

    // Stripe
    SecretPattern(
        "Stripe Secret Key",
        Regex("""sk_live_[0-9a-zA-Z]{24,}"""),
        Severity.CRITICAL,
        "Stripe live secret key — can charge cards"
    ),
    SecretPattern(
        "Stripe Publishable Key",
        Regex("""pk_live_[0-9a-zA-Z]{24,}"""),
        Severity.LOW,
        "Stripe live publishable key (low risk but shouldn't be hardcoded)"
    ),

    // Private Keys
    SecretPattern(
        "RSA Private Key",
        Regex("""-----BEGIN RSA PRIVATE KEY-----"""),
        Severity.CRITICAL,
        "RSA private key material"
    ),
    SecretPattern(
        "EC Private Key",
        Regex("""-----BEGIN EC PRIVATE KEY-----"""),
        Severity.CRITICAL,
        "EC private key material"
    ),
    SecretPattern(
        "PGP Private Key",
        Regex("""-----BEGIN PGP PRIVATE KEY BLOCK-----"""),
        Severity.CRITICAL,
        "PGP private key block"
    ),
    SecretPattern(
        "SSH Private Key (OpenSSH)",
        Regex("""-----BEGIN OPENSSH PRIVATE KEY-----"""),
        Severity.CRITICAL,
        "OpenSSH private key"
    ),

    // Generic patterns
    SecretPattern(
        "Generic API Key Assignment",
        Regex("""(?i)(?:api[_\-]?key|apikey)\s*[=:]\s*['"]([A-Za-z0-9\-_]{20,})['"]"""),
        Severity.MEDIUM,
        "Possible API key in assignment"
    ),
    SecretPattern(
        "Generic Secret Assignment",
        Regex("""(?i)(?:secret|password|passwd|pwd|token|auth)\s*[=:]\s*['"]([A-Za-z0-9\-_!@#$%^&*]{8,})['"]"""),
        Severity.MEDIUM,
        "Possible secret/password in assignment"
    ),
    SecretPattern(
        "Generic Bearer Token",
        Regex("""(?i)bearer\s+[A-Za-z0-9\-_\.]{20,}"""),
        Severity.MEDIUM,
        "Bearer token in code"
    ),

    // Database
    SecretPattern(
        "Database Connection String",
        Regex("""(?i)(?:mysql|postgres|postgresql|mongodb|redis|amqp)://[^\s'"]{10,}"""),
        Severity.HIGH,
        "Database connection string with possible credentials"
    ),

    // JWT
    SecretPattern(
        "JWT Token",
        Regex("""eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_.+/=]+"""),
        Severity.MEDIUM,
        "JSON Web Token — may contain sensitive claims"
    ),

    // Algorand
    SecretPattern(
        "Algorand Mnemonic",
        Regex("""(?i)(?:mnemonic|passphrase|seed)\s*[=:]\s*['"](\w+(?:\s+\w+){24})['"]"""),
        Severity.CRITICAL,
        "Algorand 25-word mnemonic — full wallet access"
    ),

    // Heroku
    SecretPattern(
        "Heroku API Key",
        Regex("""(?i)heroku[_\-]?api[_\-]?key\s*[=:]\s*['"]?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})['"]?"""),
        Severity.HIGH,
        "Heroku API key"
    ),

    // Twilio
    SecretPattern(
        "Twilio API Key",
        Regex("""SK[0-9a-fA-F]{32}"""),
        Severity.HIGH,
        "Twilio API key"
    ),

    // SendGrid
    SecretPattern(
        "SendGrid API Key",
        Regex("""SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}"""),
        Severity.HIGH,
        "SendGrid API key"
    ),

    // npm
    SecretPattern(
        "npm Token",
        Regex("""npm_[A-Za-z0-9]{36}"""),
        Severity.HIGH,
        "npm access token"
    ),
)
