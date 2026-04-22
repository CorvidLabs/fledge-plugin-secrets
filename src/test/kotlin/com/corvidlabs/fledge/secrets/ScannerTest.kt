package com.corvidlabs.fledge.secrets

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ScannerTest {
    @Test
    fun `shannon entropy of random string is high`() {
        val entropy = shannonEntropy("aB3kL9mP2qR7sT1uV5wX8yZ0")
        assertTrue(entropy > 4.0, "Expected high entropy, got $entropy")
    }

    @Test
    fun `shannon entropy of repeated chars is low`() {
        val entropy = shannonEntropy("aaaaaaaaaa")
        assertEquals(0.0, entropy)
    }

    @Test
    fun `redact hides middle of string`() {
        val input = "sk_" + "live_" + "1234567890abcdefghijklmn"
        val result = redact(input)
        assertTrue(result.contains("****"))
        assertTrue(result.length < input.length)
    }

    @Test
    fun `redact handles short strings`() {
        assertEquals("****", redact("short"))
    }

    @Test
    fun `fingerprint is deterministic`() {
        val a = fingerprint("src/main.kt", "AWS Key", 42)
        val b = fingerprint("src/main.kt", "AWS Key", 42)
        assertEquals(a, b)
    }
}
