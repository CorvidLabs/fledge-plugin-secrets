package com.corvidlabs.fledge.secrets

import java.io.File
import kotlin.math.ln

data class Finding(
    val pattern: String,
    val severity: Severity,
    val file: String,
    val line: Int,
    val snippet: String,
    val description: String,
    val detector: String,
)

private val BINARY_EXTENSIONS = setOf(
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "svg", "webp",
    "mp3", "mp4", "wav", "avi", "mov", "mkv",
    "zip", "tar", "gz", "bz2", "xz", "7z", "rar",
    "pdf", "doc", "docx", "xls", "xlsx", "ppt",
    "exe", "dll", "so", "dylib", "o", "a", "class", "jar",
    "woff", "woff2", "ttf", "eot", "otf",
    "pyc", "pyo", "wasm",
)

private val IGNORE_DIRS = setOf(
    ".git", "node_modules", "target", "build", "dist", ".gradle",
    "__pycache__", ".mypy_cache", ".pytest_cache", "vendor",
    ".idea", ".vscode", ".DS_Store", "coverage", ".next",
)

fun scan(config: Config) {
    val root = File(config.path).canonicalFile
    if (!root.exists()) {
        System.err.println("Error: path '${config.path}' does not exist")
        return
    }

    val baseline = config.baseline?.let { loadBaseline(it) } ?: emptySet()
    val findings = mutableListOf<Finding>()

    scanDirectory(root, root, config, baseline, findings)

    if (config.gitHistory) {
        scanGitHistory(root, config, baseline, findings)
    }

    findings.sortWith(compareBy<Finding> { it.severity.ordinal }.thenBy { it.file }.thenBy { it.line })

    when (config.format) {
        OutputFormat.TEXT -> printText(findings, config)
        OutputFormat.JSON -> printJson(findings)
        OutputFormat.MARKDOWN -> printMarkdown(findings)
    }
}

private fun scanDirectory(
    dir: File,
    root: File,
    config: Config,
    baseline: Set<String>,
    findings: MutableList<Finding>,
) {
    val files = dir.listFiles() ?: return

    for (file in files) {
        if (file.isDirectory) {
            if (file.name !in IGNORE_DIRS) {
                scanDirectory(file, root, config, baseline, findings)
            }
            continue
        }

        if (isBinary(file)) continue

        val relativePath = file.relativeTo(root).path
        scanFile(file, relativePath, config, baseline, findings)
    }
}

private fun isBinary(file: File): Boolean {
    val ext = file.extension.lowercase()
    if (ext in BINARY_EXTENSIONS) return true
    if (file.length() > 1_000_000) return true
    return false
}

private fun scanFile(
    file: File,
    relativePath: String,
    config: Config,
    baseline: Set<String>,
    findings: MutableList<Finding>,
) {
    val lines = try {
        file.readLines()
    } catch (_: Exception) {
        return
    }

    for ((index, line) in lines.withIndex()) {
        val lineNum = index + 1

        for (pattern in SECRET_PATTERNS) {
            if (pattern.regex.containsMatchIn(line)) {
                val fingerprint = fingerprint(relativePath, pattern.name, lineNum)
                if (fingerprint in baseline) continue

                findings.add(Finding(
                    pattern = pattern.name,
                    severity = pattern.severity,
                    file = relativePath,
                    line = lineNum,
                    snippet = redact(line.trim()),
                    description = pattern.description,
                    detector = "pattern",
                ))
            }
        }

        if (config.entropy) {
            checkEntropy(line, lineNum, relativePath, config.minEntropy, baseline, findings)
        }
    }
}

private fun checkEntropy(
    line: String,
    lineNum: Int,
    file: String,
    minEntropy: Double,
    baseline: Set<String>,
    findings: MutableList<Finding>,
) {
    val assignmentRegex = Regex("""(?i)(?:key|secret|token|password|passwd|pwd|api_key|apikey|auth)\s*[=:]\s*['"]?([A-Za-z0-9+/=\-_]{20,})['"]?""")
    val match = assignmentRegex.find(line) ?: return
    val candidate = match.groupValues[1]

    val entropy = shannonEntropy(candidate)
    if (entropy >= minEntropy) {
        val fingerprint = fingerprint(file, "high-entropy", lineNum)
        if (fingerprint in baseline) return

        findings.add(Finding(
            pattern = "High Entropy String",
            severity = Severity.MEDIUM,
            file = file,
            line = lineNum,
            snippet = redact(line.trim()),
            description = "Shannon entropy %.2f ≥ %.2f threshold — likely a secret".format(entropy, minEntropy),
            detector = "entropy",
        ))
    }
}

fun shannonEntropy(s: String): Double {
    if (s.isEmpty()) return 0.0
    val freq = mutableMapOf<Char, Int>()
    for (c in s) freq[c] = (freq[c] ?: 0) + 1
    val len = s.length.toDouble()
    return -freq.values.sumOf { count ->
        val p = count / len
        p * ln(p) / ln(2.0)
    } + 0.0
}

fun redact(s: String): String {
    if (s.length <= 12) return "****"
    val visible = 6.coerceAtMost(s.length / 4)
    return s.take(visible) + "****" + s.takeLast(visible)
}

fun fingerprint(file: String, pattern: String, line: Int): String = "$file:$pattern:$line"

private fun loadBaseline(path: String): Set<String> {
    val file = File(path)
    if (!file.exists()) return emptySet()
    return file.readLines().filter { it.isNotBlank() && !it.startsWith("#") }.toSet()
}

private fun scanGitHistory(
    root: File,
    config: Config,
    baseline: Set<String>,
    findings: MutableList<Finding>,
) {
    try {
        val process = ProcessBuilder("git", "log", "--all", "-p", "--diff-filter=A", "--no-color", "-50")
            .directory(root)
            .redirectErrorStream(true)
            .start()

        val output = process.inputStream.bufferedReader().readText()
        process.waitFor()

        var currentFile = ""
        var lineNum = 0

        for (line in output.lines()) {
            if (line.startsWith("diff --git")) {
                currentFile = line.substringAfterLast(" b/")
                lineNum = 0
            } else if (line.startsWith("+") && !line.startsWith("+++")) {
                lineNum++
                val content = line.removePrefix("+")

                for (pattern in SECRET_PATTERNS) {
                    if (pattern.regex.containsMatchIn(content)) {
                        val fp = fingerprint("git:$currentFile", pattern.name, lineNum)
                        if (fp in baseline) continue

                        findings.add(Finding(
                            pattern = pattern.name,
                            severity = pattern.severity,
                            file = "git:$currentFile",
                            line = lineNum,
                            snippet = redact(content.trim()),
                            description = "${pattern.description} (found in git history)",
                            detector = "pattern+git",
                        ))
                    }
                }
            }
        }
    } catch (_: Exception) {
        System.err.println("Warning: could not scan git history")
    }
}
