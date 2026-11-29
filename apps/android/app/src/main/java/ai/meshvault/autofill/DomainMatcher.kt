package ai.meshvault.autofill

import java.net.URI

data class DomainMatchResult(
    val matches: Boolean,
    val exactHost: Boolean,
    val insecureHttpDowngrade: Boolean,
    val suspiciousPunycode: Boolean
)

/**
 * Anti-phishing domain & URI matcher for Android AutofillService & Passkeys.
 * Prevents subdomain confusion, flags cleartext HTTP downgrades, and alerts on `xn--` homographs.
 */
object DomainMatcher {

    private val twoPartPublicSuffixes = setOf(
        "co.uk", "org.uk", "gov.uk", "ac.uk",
        "com.au", "net.au", "org.au",
        "co.jp", "ne.jp", "or.jp",
        "com.br", "com.mx", "co.nz", "co.kr", "com.cn"
    )

    fun extractHost(uriOrDomain: String): String? {
        val trimmed = uriOrDomain.trim().lowercase()
        if (trimmed.isEmpty()) return null
        return runCatching {
            val withScheme = if ("://" in trimmed) trimmed else "https://$trimmed"
            URI(withScheme).host?.trimEnd('.')?.takeIf { it.isNotBlank() }
        }.getOrNull()
    }

    fun baseDomain(host: String): String {
        val clean = host.lowercase().trimEnd('.')
        val parts = clean.split('.').filter { it.isNotEmpty() }
        if (parts.size <= 2) return clean
        val lastTwo = "${parts[parts.size - 2]}.${parts[parts.size - 1]}"
        return if (lastTwo in twoPartPublicSuffixes && parts.size >= 3) {
            "${parts[parts.size - 3]}.$lastTwo"
        } else {
            lastTwo
        }
    }

    fun evaluate(savedUri: String?, targetDomainOrUri: String?, targetIsHttp: Boolean = false): DomainMatchResult {
        val savedHost = savedUri?.let(::extractHost)
        val targetHost = targetDomainOrUri?.let(::extractHost)
        if (savedHost == null || targetHost == null) {
            return DomainMatchResult(
                matches = false,
                exactHost = false,
                insecureHttpDowngrade = false,
                suspiciousPunycode = false
            )
        }

        val exact = savedHost == targetHost
        val sameBase = baseDomain(savedHost) == baseDomain(targetHost)
        val savedHttps = savedUri.trim().lowercase().startsWith("https://")
        val targetHttp = targetIsHttp || targetDomainOrUri.trim().lowercase().startsWith("http://")
        val downgrade = savedHttps && targetHttp && !isLocalLoopback(targetHost)
        val punycode = targetHost.split('.').any { it.startsWith("xn--") }

        return DomainMatchResult(
            matches = exact || sameBase,
            exactHost = exact,
            insecureHttpDowngrade = downgrade,
            suspiciousPunycode = punycode
        )
    }

    private fun isLocalLoopback(host: String): Boolean =
        host == "localhost" || host == "127.0.0.1" || host == "::1"
}
