package com.corvidlabs.fledge.secrets

import java.io.File

fun main(args: Array<String>) {
    val config = parseArgs(args)

    when (config.command) {
        Command.SCAN -> scan(config)
        Command.HELP -> printHelp()
        Command.VERSION -> println("fledge-plugin-secrets 0.1.0")
    }
}

enum class Command { SCAN, HELP, VERSION }

data class Config(
    val command: Command = Command.SCAN,
    val path: String = ".",
    val format: OutputFormat = OutputFormat.TEXT,
    val verbose: Boolean = false,
    val entropy: Boolean = true,
    val minEntropy: Double = 4.5,
    val gitHistory: Boolean = false,
    val baseline: String? = null,
)

enum class OutputFormat { TEXT, JSON, MARKDOWN }

fun parseArgs(args: Array<String>): Config {
    var command = Command.SCAN
    var path = "."
    var format = OutputFormat.TEXT
    var verbose = false
    var entropy = true
    var minEntropy = 4.5
    var gitHistory = false
    var baseline: String? = null

    var i = 0
    while (i < args.size) {
        when (args[i]) {
            "help", "--help", "-h" -> command = Command.HELP
            "version", "--version", "-V" -> command = Command.VERSION
            "--format", "-f" -> {
                i++
                format = when (args.getOrNull(i)?.lowercase()) {
                    "json" -> OutputFormat.JSON
                    "markdown", "md" -> OutputFormat.MARKDOWN
                    else -> OutputFormat.TEXT
                }
            }
            "--verbose", "-v" -> verbose = true
            "--no-entropy" -> entropy = false
            "--min-entropy" -> {
                i++
                minEntropy = args.getOrNull(i)?.toDoubleOrNull() ?: 4.5
            }
            "--git-history" -> gitHistory = true
            "--baseline" -> {
                i++
                baseline = args.getOrNull(i)
            }
            else -> if (!args[i].startsWith("-")) path = args[i]
        }
        i++
    }

    return Config(command, path, format, verbose, entropy, minEntropy, gitHistory, baseline)
}

fun printHelp() {
    println("""
        |fledge secrets — scan your codebase for leaked secrets
        |
        |USAGE:
        |  fledge secrets [PATH] [OPTIONS]
        |
        |ARGUMENTS:
        |  PATH                Directory to scan (default: .)
        |
        |OPTIONS:
        |  -f, --format TEXT|JSON|MD   Output format (default: text)
        |  -v, --verbose               Show matched content (redacted)
        |  --no-entropy                Disable entropy-based detection
        |  --min-entropy FLOAT         Minimum Shannon entropy threshold (default: 4.5)
        |  --git-history               Also scan git commit history
        |  --baseline FILE             Ignore known findings from baseline file
        |  -h, --help                  Show this help
        |  -V, --version               Show version
    """.trimMargin())
}
