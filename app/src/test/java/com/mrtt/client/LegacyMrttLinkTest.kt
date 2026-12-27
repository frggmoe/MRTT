package com.mrtt.client

import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.*
import org.junit.Test

class LegacyMrttLinkTest {
    private fun link(query: String): String {
        val key = MessageDigest.getInstance("SHA-256").digest("mrtt-chiper-key".toByteArray())
        val nonce = ByteArray(12) { it.toByte() }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        return "mrtt://" + Base64.getUrlEncoder().withoutPadding().encodeToString(nonce + cipher.doFinal(query.toByteArray()))
    }

    @Test
    fun importsIpv6PortAndPasswordWithoutImportingProviderSecrets() {
        val result = LegacyMrttLink.importProfile(
            link("connect?v=2&host=2001%3Adb8%3A%3A1&peer=46000&password=a%2Bb&workers=12&token=test"),
        )!!
        assertEquals("[2001:db8::1]:46000", result.peer)
        assertEquals("a+b", result.password)
        assertEquals(12, result.workersPerHash)
        assertEquals("", result.vkHashes)
    }

    @Test
    fun teamsServiceSurvivesSharing() {
        val key = "key-for-test-0001"
        for (access in listOf("""{"prov":"teams"}""", """{"pin":"sha256/AA=","prov":"teams","dns":"t.example.com","dk":"$key"}""")) {
            val sa = java.net.URLEncoder.encode(access, "UTF-8")
            val profile = LegacyMrttLink.importProfile(link("connect?v=2&host=vpn.example&peer=56000&password=example&sa=$sa"))!!
            assertEquals("teams", linkService(profile.serverAccess))
            val shared = sharedAccess(profile.serverAccess, "vk", "teams")
            assertEquals(access, LegacyMrttLink.importProfile(LegacyMrttLink.shareProfile(profile.copy(serverAccess = shared)))!!.serverAccess)
        }
        val access = """{"dns":"t.example.com","dk":"$key"}"""
        assertEquals(access, sharedAccess(access, "vk", null))
        assertEquals(access, sharedAccess(access, "vk", "account"))
        val teams = sharedAccess(access, "vk", "teams")
        assertEquals("teams", linkService(teams))
        assertEquals(key, org.json.JSONObject(teams).getString("dk"))
        assertEquals("max", linkService(sharedAccess(teams, "max", "teams")))
        assertEquals("vk", linkService(sharedAccess(teams, null, null)))
        assertEquals("teams", linkService(sharedAccess("", "vk", "teams")))
    }

    @Test
    fun rejectsAmbiguousAndTamperedLinks() {
        val valid = link("connect?v=2&host=vpn.example&peer=46000&password=example")
        assertNotNull(LegacyMrttLink.importProfile(valid))
        val tampered = valid.substring(0, 20) + (if (valid[20] == 'A') 'B' else 'A') + valid.substring(21)
        assertNull(LegacyMrttLink.importProfile(tampered))
        assertNull(LegacyMrttLink.importProfile(link("connect?v=2&host=vpn.example&peer=1&peer=2")))
    }
}
