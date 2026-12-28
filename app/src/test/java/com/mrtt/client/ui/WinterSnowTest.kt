package com.mrtt.client.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WinterSnowTest {
    @Test
    fun flakesStayWithinTheAgreedLook() {
        assertEquals(16, snowflakeCount(200f, 200f))
        assertEquals(41, snowflakeCount(360f, 800f))
        assertEquals(60, snowflakeCount(1280f, 800f))
        for (index in 0 until 60) for (seconds in listOf(0.0, 1.0, 59.5, 3600.0, 86_400.0)) {
            val flake = snowflake(index, seconds, 360f, 800f)
            assertTrue("$flake", flake.radius in .8f..1.9f && flake.alpha in 70..180)
            assertTrue("$flake", flake.y in -6f..806f && flake.x in -16f..376f)
        }
    }

    @Test
    fun crystalsAreFewAndFallSlowly() {
        assertEquals(2, snowCrystalCount(360f, 800f))
        assertEquals(3, snowCrystalCount(1280f, 800f))
        for (index in 0 until 3) for (seconds in listOf(0.0, 1.0, 59.5, 3600.0, 86_400.0)) {
            val flake = snowCrystal(index, seconds, 360f, 800f)
            assertTrue("$flake", flake.radius in 9f..13f && flake.y in -20f..820f && flake.x in -18f..378f)
            // One frame at 120 Hz moves it by a fraction of a dp, also after a day.
            val next = snowCrystal(index, seconds + 1 / 120.0, 360f, 800f)
            val step = (next.y - flake.y) * 120
            assertTrue("$step dp/s", step in 12.9f..22.1f || next.y < flake.y)
        }
    }
}
