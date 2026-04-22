package com.corvidlabs.fledge.secrets

fun printText(findings: List<Finding>, config: Config) {
    if (findings.isEmpty()) {
        println("✓ No secrets found")
        return
    }

    val grouped = findings.groupBy { it.severity }
    val counts = Severity.entries.mapNotNull { sev ->
        grouped[sev]?.let { "${it.size} ${sev.name.lowercase()}" }
    }

    println("⚠ Found ${findings.size} potential secret(s): ${counts.joinToString(", ")}")
    println()

    for ((severity, group) in grouped) {
        val icon = when (severity) {
            Severity.CRITICAL -> "🔴"
            Severity.HIGH -> "🟠"
            Severity.MEDIUM -> "🟡"
            Severity.LOW -> "🔵"
        }
        println("$icon ${severity.name} (${group.size})")

        for (f in group) {
            println("  ${f.file}:${f.line} — ${f.pattern}")
            if (config.verbose) {
                println("    ${f.snippet}")
                println("    ${f.description}")
            }
        }
        println()
    }

    val critCount = grouped[Severity.CRITICAL]?.size ?: 0
    val highCount = grouped[Severity.HIGH]?.size ?: 0
    if (critCount + highCount > 0) {
        System.exit(1)
    }
}

fun printJson(findings: List<Finding>) {
    println("[")
    findings.forEachIndexed { i, f ->
        val comma = if (i < findings.size - 1) "," else ""
        println("""  {
    "pattern": "${escape(f.pattern)}",
    "severity": "${f.severity.name}",
    "file": "${escape(f.file)}",
    "line": ${f.line},
    "snippet": "${escape(f.snippet)}",
    "description": "${escape(f.description)}",
    "detector": "${f.detector}"
  }$comma""")
    }
    println("]")

    val hasCritical = findings.any { it.severity == Severity.CRITICAL || it.severity == Severity.HIGH }
    if (hasCritical) System.exit(1)
}

fun printMarkdown(findings: List<Finding>) {
    if (findings.isEmpty()) {
        println("# Secret Scan Results\n\n✓ No secrets found.")
        return
    }

    println("# Secret Scan Results\n")
    println("Found **${findings.size}** potential secret(s).\n")
    println("| Severity | File | Line | Pattern | Description |")
    println("|----------|------|------|---------|-------------|")

    for (f in findings) {
        println("| ${f.severity} | `${f.file}` | ${f.line} | ${f.pattern} | ${f.description} |")
    }

    val hasCritical = findings.any { it.severity == Severity.CRITICAL || it.severity == Severity.HIGH }
    if (hasCritical) System.exit(1)
}

private fun escape(s: String): String = s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n")
