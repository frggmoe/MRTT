package com.mrtt.client

import kotlinx.coroutines.runBlocking
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.*
import org.junit.Test

class SubscriptionLinksTest {
    private fun link(query: String): String {
        val key = MessageDigest.getInstance("SHA-256").digest("mrtt-chiper-key".toByteArray())
        val nonce = ByteArray(12) { (it + 3).toByte() }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        return "mrtt://" + Base64.getUrlEncoder().withoutPadding().encodeToString(nonce + cipher.doFinal(query.toByteArray()))
    }

    // Any subscription is accepted: only MRTT links are imported, the rest is skipped.
    @Test
    fun mixedSubscriptionKeepsOnlyMrttProfiles() {
        val mrtt = link("connect?v=2&host=vpn.example&peer=46000&password=example")
        val text = "vless://uuid@1.2.3.4:443?type=tcp#VLESS\r\nhysteria2://pw@5.6.7.8:443#HY2\n$mrtt\n\n"
        for (payload in listOf(text, Base64.getEncoder().encodeToString(text.toByteArray()),
            Base64.getUrlEncoder().withoutPadding().encodeToString(text.toByteArray()),
            """{"profiles":[{"protocol":"qwdtt","peer":"vpn.example:443","password":"foreign"},"wdtt://ignored",{"uri":"$mrtt"}]}""",
            """{"payload":{"uri":"$mrtt"}}""",
            "proxies:\n  - \"vless://ignored\"\n  - \"$mrtt\"\n",
            """["qwdtt://ignored","$mrtt"]""")) {
            val parsed = SubscriptionImport.parsePayload(payload)!!
            assertEquals(1, parsed.profiles.size)
            assertEquals("example", parsed.profiles[0].password)
        }
        assertNull(SubscriptionImport.parsePayload("vless://uuid@1.2.3.4:443#only-foreign"))
    }

    @Test
    fun damagedMrttEntriesRejectRefreshButForeignEntriesDoNot() = runBlocking {
        val valid = link("connect?v=2&host=vpn.example&peer=56000&password=example")
        val mixed = "vless://skip\n$valid"
        val broken = listOf("$mixed\nmrtt://!", """["$valid",{"protocol":"mrtt","password":"missing-server"}]""")
        for (body in broken) {
            assertTrue(SubscriptionImport.fetch("https://example.com/subscription") { url ->
                response(url, 200, body = body.toByteArray())
            }.isFailure)
        }
        assertEquals(1, SubscriptionImport.fetch("https://example.com/subscription") { url ->
            response(url, 200, body = mixed.toByteArray())
        }.getOrThrow().profiles.size)
    }

    @Test
    fun profileVariantsHaveStableSeparateIdentities() {
        val first = """{"protocol":"mrtt","peer":"vpn.example:56000","password":"one","goDns":"yandex"}"""
        val second = """{"protocol":"mrtt","peer":"vpn.example:56000","password":"one","goDns":"google"}"""
        fun ids(body: String) = SubscriptionImport.parsePayload(body)!!.profiles.map { it.subscriptionIdentity() }
        val variants = ids("[$first,$second,$first]")
        assertNotEquals(variants[0], variants[1])
        assertEquals(variants[0], variants[2])
        assertEquals(variants.take(2).reversed(), ids("[$second,$first]"))
        val withId = first.replace("{", """{"id":"stable",""")
        val updated = withId.replace("yandex", "google").replace("56000", "56003")
        assertEquals(ids("[$withId]"), ids("[$updated]"))
    }

    @Test
    fun remoteSubscriptionIsFetchedAndUsesHeaderTitle() = runBlocking {
        val mrtt = link("connect?v=2&host=vpn.example&peer=56800&password=example")
        val body = Base64.getEncoder().encode("vless://skip\n$mrtt".toByteArray())
        val title = "base64:" + Base64.getEncoder().encodeToString("Подписка панели".toByteArray())
        val parsed = SubscriptionImport.fetch("https://example.com/subscription") { url ->
            response(url, 200, mapOf("Profile-Title" to title), body)
        }.getOrThrow()
        assertEquals("Подписка панели", parsed.subscriptionName)
        assertEquals("vpn.example:56800", parsed.profiles.single().peer)
    }

    @Test
    fun rejectsCleartextAndOversizedSubscriptions() = runBlocking {
        var requests = 0
        val redirect = SubscriptionImport.fetch("https://example.com/subscription") { url ->
            requests++
            response(url, 302, mapOf("Location" to "http://example.com/subscription"))
        }
        assertTrue(redirect.isFailure)
        assertEquals(1, requests)
        val cleartext = SubscriptionImport.fetch("http://example.com/subscription") {
            error("Cleartext subscription must be rejected before opening a connection")
        }
        assertTrue(cleartext.isFailure)
        val oversized = SubscriptionImport.fetch("https://example.com/subscription") { url ->
            response(url, 200, body = ByteArray(2 * 1024 * 1024 + 1))
        }
        assertTrue(oversized.isFailure)
    }

    private fun add(json: String, url: Boolean = true) = "rawline://add/" + (if (url) Base64.getUrlEncoder().withoutPadding()
        else Base64.getEncoder()).encodeToString(json.toByteArray())

    private fun rawline(tag: String, extra: String = "") =
        """{"type":"mrtt","tag":"$tag","server":"vpn.example","server_port":46000,"password":"example?>~"$extra}"""

    private fun fetched(body: String) = runBlocking {
        SubscriptionImport.fetch("https://example.com/subscription") { url -> response(url, 200, body = body.toByteArray()) }
    }

    @Test
    fun rawlineLinksGiveOnlyMrttProfilesWhenPastedAndInSubscriptions() {
        val foreign = """{"type":"vless","tag":"other","server":"192.0.2.1","server_port":443}"""
        val valid = link("connect?v=2&host=vpn.example&peer=56000&password=example")
        val cases = mapOf(
            add(rawline("Один")) to listOf("Один"),
            add(rawline("Один"), url = false) to listOf("Один"),
            add("[$foreign,${rawline("Два")},${rawline("Три")}]") to listOf("Два", "Три"),
            add("""{"outbounds":[$foreign,${rawline("Два")}]}""") to listOf("Два"),
            add("""[{"outbounds":[$foreign,${rawline("Два")}]}]""") to listOf("Два"),
            "vless://uuid@192.0.2.1:443#skip\n${add(rawline("Один"))}\n$valid\n${add(foreign)}\nrawline://addsub/AAAA" to
                listOf("Один", "MRTT vpn.example"),
            """["${add(rawline("Один"))}"]""" to listOf("Один"),
            rawline("Один") to listOf("Один"),
        )
        for ((text, names) in cases) {
            for (body in listOf(text, Base64.getEncoder().encodeToString(text.toByteArray()))) {
                assertEquals(names, SubscriptionImport.parsePayload(body)!!.profiles.map { it.name })
                assertEquals(names, fetched(body).getOrThrow().profiles.map { it.name })
            }
        }
        for (empty in listOf(add(foreign), add("[$foreign]"), "rawline://add/", "rawline://add/!!", "rawline://addsub/AAAA")) {
            assertNull(SubscriptionImport.parsePayload(empty))
            assertEquals("В подписке нет совместимых профилей MRTT", fetched(empty).exceptionOrNull()?.message)
        }
    }

    @Test
    fun damagedMrttInsideRawlineLinkIsNotTakenForForeign() {
        val broken = """{"type":"mrtt","tag":"bad","server":"","server_port":46000,"password":"example"}"""
        for (body in listOf(add("[$broken,${rawline("Один")}]"), "${add(broken)}\n${add(rawline("Один"))}")) {
            // Pasted text gives what can be read; a refresh keeps the saved profiles instead.
            assertEquals(listOf("Один"), SubscriptionImport.parsePayload(body)!!.profiles.map { it.name })
            assertTrue(fetched(body).exceptionOrNull()!!.message!!.contains("повреждённые"))
        }
    }

    @Test
    fun nestedRawlineLinksStop() {
        var text = add(rawline("Один"))
        repeat(2) { text = add("""["$text"]""") }
        assertEquals("Один", SubscriptionImport.parsePayload(text)!!.profiles.single().name)
        repeat(8) { text = add("""["$text"]""") }
        assertNull(SubscriptionImport.parsePayload(text))
    }

    @Test
    fun rawlineProfileKeepsItsSettings() {
        val pin = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        val access = """{\"pin\":\"$pin\",\"prov\":\"max\",\"dns\":\"t.example.com\",\"dk\":\"key-for-test-0001\"}"""
        fun parse(extra: String) = SubscriptionImport.parsePayload("[" + rawline("Имя", extra) + "]")!!.profiles.single()
        val full = parse(""","provider":"teams","server_access":"$access","use_server":true,"workers":30,"client_port":9100,"diag_key":"dkey"""" )
        assertEquals("vpn.example:46000", full.peer)
        assertEquals("example?>~", full.password)
        assertEquals(30, full.workersPerHash)
        assertEquals(9100, full.listenPort)
        assertEquals("dkey", full.diagKey)
        val saved = org.json.JSONObject(full.serverAccess)
        assertEquals("teams", linkService(full.serverAccess))
        assertEquals("t.example.com", saved.getString("dns"))
        assertEquals("key-for-test-0001", saved.getString("dk"))

        assertEquals("", parse(""","provider":"vk","server_access":"","binding":"","use_server":true""").serverAccess)
        assertEquals("max", linkService(parse(""","provider":"max"""").serverAccess))
        val own = org.json.JSONObject(parse(""","provider":"vk","server_access":"$access","use_server":false""").serverAccess)
        assertEquals("vk", own.getString("prov"))
        assertFalse(own.getBoolean("server_selected"))
        val v6 = rawline("v6").replace("vpn.example", "2001:db8::1")
        assertEquals("[2001:db8::1]:46000", SubscriptionImport.parsePayload(v6)!!.profiles.single().peer)

        val grant = """{\"provider\":\"max\",\"peer\":\"vpn.example:46000\",\"url\":\"https://vpn.example/api/turn-binding\",\"grant\":\"${"A".repeat(43)}\"}"""
        val bound = ProfileTurnBindings.parse(parse(""","provider":"max","binding":"$grant","use_server":false""").importedBinding!!)
        assertEquals("max", bound.selected)
        assertFalse(bound.serverSelected)
        assertNull(SubscriptionImport.parsePayload(rawline("bad", ""","provider":"other"""")))
    }

    private fun response(url: URL, code: Int, headers: Map<String, String> = emptyMap(), body: ByteArray = byteArrayOf()) =
        object : HttpURLConnection(url) {
            override fun connect() {}
            override fun disconnect() {}
            override fun usingProxy() = false
            override fun getResponseCode() = code
            override fun getHeaderField(name: String) = headers[name]
            override fun getInputStream() = body.inputStream()
        }
}
