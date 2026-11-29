package ai.meshvault.autofill

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DomainMatcherTest {

    @Test
    fun matchesExactAndSameBaseDomain() {
        val res = DomainMatcher.evaluate("https://github.com/login", "gist.github.com", targetIsHttp = false)
        assertTrue(res.matches)
        assertFalse(res.exactHost)
        assertFalse(res.insecureHttpDowngrade)
    }

    @Test
    fun rejectsUnrelatedDomainAndFlagsHttpDowngrade() {
        val unrelated = DomainMatcher.evaluate("https://github.com", "evilgithub.com", targetIsHttp = false)
        assertFalse(unrelated.matches)

        val downgrade = DomainMatcher.evaluate("https://bank.co.uk", "http://login.bank.co.uk", targetIsHttp = true)
        assertTrue(downgrade.matches)
        assertTrue(downgrade.insecureHttpDowngrade)
    }

    @Test
    fun detectsPunycodeHomograph() {
        val res = DomainMatcher.evaluate("https://xn--pple-43d.com", "xn--pple-43d.com", targetIsHttp = false)
        assertTrue(res.matches)
        assertTrue(res.suspiciousPunycode)
    }
}
