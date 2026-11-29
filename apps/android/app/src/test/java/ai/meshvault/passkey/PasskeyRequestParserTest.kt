package ai.meshvault.passkey

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PasskeyRequestParserTest {

    @Test
    fun parsesCreateDisplayMetadataCleanly() {
        val json = """
            {
              "rp": { "id": "github.com", "name": "GitHub" },
              "user": { "id": "dXNlcjE", "name": "knox@example.com", "displayName": "Knox" },
              "challenge": "Y2hhbGxlbmdl",
              "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }]
            }
        """.trimIndent()
        val parsed = PasskeyRequestParser.parseCreateDisplayInfo(json)
        assertEquals("github.com", parsed.rpId)
        assertEquals("GitHub", parsed.rpName)
        assertEquals("knox@example.com", parsed.userName)
        assertEquals("Knox", parsed.userDisplayName)
    }

    @Test
    fun parsesGetOptionsAndEnforcesRpAndAllowCredentials() {
        val json = """
            {
              "challenge": "Y2hhbGxlbmdl",
              "rpId": "github.com",
              "allowCredentials": [
                { "type": "public-key", "id": "cred_abc" },
                { "type": "public-key", "id": "cred_xyz" }
              ]
            }
        """.trimIndent()
        val opts = PasskeyRequestParser.parseGetOptions(json)
        assertEquals("github.com", opts.rpId)
        assertEquals(listOf("cred_abc", "cred_xyz"), opts.allowCredentialIds)

        assertTrue(PasskeyRequestParser.matchesCandidate("github.com", "cred_abc", opts, null))
        assertFalse(PasskeyRequestParser.matchesCandidate("githuh.com", "cred_abc", opts, null))
        assertFalse(PasskeyRequestParser.matchesCandidate("github.com", "other_cred", opts, null))
    }
}
