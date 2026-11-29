package ai.meshvault.passkey

/**
 * Pure-Kotlin WebAuthn JSON options extractor & candidate matcher.
 * Runs identically inside Android CredentialProviderService and standalone JVM unit tests.
 */
data class PasskeyGetOptions(
    val rpId: String?,
    val allowCredentialIds: List<String>
)

data class PasskeyCreateDisplayInfo(
    val rpId: String?,
    val rpName: String?,
    val userName: String?,
    val userDisplayName: String?
)

object PasskeyRequestParser {

    fun parseGetOptions(requestJson: String): PasskeyGetOptions {
        val obj = parseJsonObject(requestJson) ?: return PasskeyGetOptions(null, emptyList())
        val rpId = (obj["rpId"] as? String)?.trim()?.takeIf { it.isNotEmpty() }
        val allowList = (obj["allowCredentials"] as? List<*>)
            ?.mapNotNull { item ->
                ((item as? Map<*, *>)?.get("id") as? String)?.trim()?.takeIf { it.isNotEmpty() }
            }
            .orEmpty()
        return PasskeyGetOptions(rpId = rpId, allowCredentialIds = allowList)
    }

    fun parseCreateDisplayInfo(requestJson: String): PasskeyCreateDisplayInfo {
        val obj = parseJsonObject(requestJson) ?: return PasskeyCreateDisplayInfo(null, null, null, null)
        val rp = obj["rp"] as? Map<*, *>
        val user = obj["user"] as? Map<*, *>
        return PasskeyCreateDisplayInfo(
            rpId = (rp?.get("id") as? String)?.trim()?.takeIf { it.isNotEmpty() },
            rpName = (rp?.get("name") as? String)?.trim()?.takeIf { it.isNotEmpty() },
            userName = (user?.get("name") as? String)?.trim()?.takeIf { it.isNotEmpty() },
            userDisplayName = (user?.get("displayName") as? String)?.trim()?.takeIf { it.isNotEmpty() }
        )
    }

    fun matchesCandidate(
        secretRpId: String?,
        secretCredentialId: String?,
        requestOptions: PasskeyGetOptions,
        callingPackageName: String?
    ): Boolean {
        val storedRp = secretRpId?.trim()?.lowercase()?.takeIf { it.isNotEmpty() } ?: return false
        val reqRp = requestOptions.rpId?.trim()?.lowercase()
        if (reqRp != null) {
            if (!rpIdMatches(storedRp, reqRp)) return false
        } else if (!callingPackageName.isNullOrBlank()) {
            val pkg = callingPackageName.lowercase()
            if (pkg != storedRp && !pkg.endsWith(".$storedRp")) return false
        }

        if (requestOptions.allowCredentialIds.isNotEmpty()) {
            val cid = secretCredentialId?.trim() ?: return false
            if (cid !in requestOptions.allowCredentialIds) return false
        }
        return true
    }

    private fun rpIdMatches(storedRpId: String, requestRpId: String): Boolean {
        return storedRpId == requestRpId ||
            storedRpId.endsWith(".$requestRpId") ||
            requestRpId.endsWith(".$storedRpId")
    }

    @Suppress("UNCHECKED_CAST")
    internal fun parseJsonObject(src: String): Map<String, Any?>? {
        return runCatching { MiniJsonReader(src).readTopObject() }.getOrNull()
    }

    private class MiniJsonReader(private val s: String) {
        private var pos = 0

        fun readTopObject(): Map<String, Any?>? {
            skipWs()
            if (pos >= s.length || s[pos] != '{') return null
            return readObject()
        }

        private fun readValue(): Any? {
            skipWs()
            if (pos >= s.length) throw IllegalArgumentException("EOF")
            return when (s[pos]) {
                '{' -> readObject()
                '[' -> readArray()
                '"' -> readString()
                't' -> { expect("true"); true }
                'f' -> { expect("false"); false }
                'n' -> { expect("null"); null }
                else -> readNumber()
            }
        }

        private fun readObject(): Map<String, Any?> {
            pos++ // '{'
            val map = LinkedHashMap<String, Any?>()
            skipWs()
            if (pos < s.length && s[pos] == '}') {
                pos++
                return map
            }
            while (true) {
                skipWs()
                val key = readString()
                skipWs()
                if (pos >= s.length || s[pos] != ':') throw IllegalArgumentException("Expected ':'")
                pos++
                map[key] = readValue()
                skipWs()
                if (pos >= s.length) throw IllegalArgumentException("Unterminated object")
                when (s[pos]) {
                    ',' -> pos++
                    '}' -> { pos++; return map }
                    else -> throw IllegalArgumentException("Expected ',' or '}'")
                }
            }
        }

        private fun readArray(): List<Any?> {
            pos++ // '['
            val list = ArrayList<Any?>()
            skipWs()
            if (pos < s.length && s[pos] == ']') {
                pos++
                return list
            }
            while (true) {
                list.add(readValue())
                skipWs()
                if (pos >= s.length) throw IllegalArgumentException("Unterminated array")
                when (s[pos]) {
                    ',' -> pos++
                    ']' -> { pos++; return list }
                    else -> throw IllegalArgumentException("Expected ',' or ']'")
                }
            }
        }

        private fun readString(): String {
            if (pos >= s.length || s[pos] != '"') throw IllegalArgumentException("Expected '\"'")
            pos++
            val sb = StringBuilder()
            while (pos < s.length) {
                val c = s[pos++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (pos >= s.length) throw IllegalArgumentException("Bad escape")
                        when (val esc = s[pos++]) {
                            '"', '\\', '/' -> sb.append(esc)
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                val hex = s.substring(pos, pos + 4)
                                pos += 4
                                sb.append(hex.toInt(16).toChar())
                            }
                            else -> sb.append(esc)
                        }
                    }
                    else -> sb.append(c)
                }
            }
            throw IllegalArgumentException("Unterminated string")
        }

        private fun readNumber(): Number {
            val start = pos
            while (pos < s.length && s[pos] in "-0123456789.eE+") pos++
            val token = s.substring(start, pos)
            if (token.isEmpty()) throw IllegalArgumentException("Unexpected token")
            return token.toLongOrNull() ?: token.toDouble()
        }

        private fun expect(lit: String) {
            if (!s.startsWith(lit, pos)) throw IllegalArgumentException("Expected $lit")
            pos += lit.length
        }

        private fun skipWs() {
            while (pos < s.length && s[pos].isWhitespace()) pos++
        }
    }
}
