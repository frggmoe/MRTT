package com.mrtt.client.network

import com.mrtt.client.PeerAddress
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PeerAddressTest {
    private val known = mapOf(
        "vpn.example.com" to setOf("192.0.2.1", "2001:db8::1"),
        "192.0.2.1" to setOf("192.0.2.1"),
        "192.0.2.2" to setOf("192.0.2.2"),
    )

    private fun same(first: String, second: String) = PeerAddress.sameServer(first, second) { known[it].orEmpty() }

    @Test
    fun aServerIsTheSameByNameAndByAddress() {
        assertTrue(same("192.0.2.1:56000", "vpn.example.com:56000"))
        assertTrue(same("vpn.example.com:56000", "192.0.2.1"))
        assertTrue(same("unknown.example.com:56000", "Unknown.example.com:56000"))
        assertFalse(same("192.0.2.1:56000", "192.0.2.2:56000"))
        assertFalse(same("unknown.example.com:56000", "other.example.com:56000"))
    }

    @Test
    fun anotherPortIsAnotherServerWithoutALookup() {
        assertFalse(PeerAddress.sameServer("192.0.2.1:56000", "vpn.example.com:56001") { error("looked up $it") })
        assertFalse(PeerAddress.sameServer("192.0.2.1", "vpn.example.com") { error("looked up $it") })
    }
}
