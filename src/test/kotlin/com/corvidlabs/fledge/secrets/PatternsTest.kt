package com.corvidlabs.fledge.secrets

import kotlin.test.Test
import kotlin.test.assertTrue
import kotlin.test.assertFalse

class PatternsTest {
    // Build test strings dynamically to avoid GitHub push protection
    // flagging them as real secrets

    @Test
    fun `detects AWS access key`() {
        val pattern = SECRET_PATTERNS.first { it.name == "AWS Access Key ID" }
        val key = "AKIA" + "IOSFODNN7EXAMPLE"
        assertTrue(pattern.regex.containsMatchIn(key))
        assertFalse(pattern.regex.containsMatchIn("not-a-key"))
    }

    @Test
    fun `detects GitHub personal access token`() {
        val pattern = SECRET_PATTERNS.first { it.name == "GitHub Token (ghp)" }
        val token = "ghp_" + "A".repeat(36)
        assertTrue(pattern.regex.containsMatchIn(token))
        assertFalse(pattern.regex.containsMatchIn("ghp_short"))
    }

    @Test
    fun `detects Stripe secret key`() {
        val pattern = SECRET_PATTERNS.first { it.name == "Stripe Secret Key" }
        val key = "sk_" + "live_" + "1".repeat(24)
        assertTrue(pattern.regex.containsMatchIn(key))
    }

    @Test
    fun `detects RSA private key`() {
        val pattern = SECRET_PATTERNS.first { it.name == "RSA Private Key" }
        val header = "-----BEGIN RSA" + " PRIVATE KEY-----"
        assertTrue(pattern.regex.containsMatchIn(header))
        assertFalse(pattern.regex.containsMatchIn("-----BEGIN PUBLIC KEY-----"))
    }

    @Test
    fun `detects Slack bot token`() {
        val pattern = SECRET_PATTERNS.first { it.name == "Slack Bot Token" }
        val token = "xoxb-" + "1234567890" + "-" + "1234567890" + "-" + "a".repeat(24)
        assertTrue(pattern.regex.containsMatchIn(token))
        assertFalse(pattern.regex.containsMatchIn("xoxb-short"))
    }

    @Test
    fun `detects generic API key assignment`() {
        val pattern = SECRET_PATTERNS.first { it.name == "Generic API Key Assignment" }
        val assignment = "api_key = \"" + "abcdefghij1234567890" + "\""
        assertTrue(pattern.regex.containsMatchIn(assignment))
    }

    @Test
    fun `detects database connection string`() {
        val pattern = SECRET_PATTERNS.first { it.name == "Database Connection String" }
        val connStr = "postgres://" + "user:pass@host:5432/db"
        assertTrue(pattern.regex.containsMatchIn(connStr))
    }

    @Test
    fun `detects JWT token`() {
        val pattern = SECRET_PATTERNS.first { it.name == "JWT Token" }
        val jwt = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".abc123signature"
        assertTrue(pattern.regex.containsMatchIn(jwt))
    }

    @Test
    fun `detects npm token`() {
        val pattern = SECRET_PATTERNS.first { it.name == "npm Token" }
        val token = "npm_" + "A".repeat(36)
        assertTrue(pattern.regex.containsMatchIn(token))
    }

    @Test
    fun `detects SendGrid API key`() {
        val pattern = SECRET_PATTERNS.first { it.name == "SendGrid API Key" }
        val key = "SG." + "a".repeat(22) + "." + "A".repeat(43)
        assertTrue(pattern.regex.containsMatchIn(key))
    }
}
