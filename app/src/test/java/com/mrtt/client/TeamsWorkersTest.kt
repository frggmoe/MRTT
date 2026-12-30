package com.mrtt.client

import org.junit.Assert.assertEquals
import org.junit.Test

class TeamsWorkersTest {
    @Test
    fun linkServiceDoesNotOverrideTheUsersChoice() {
        val prefs = androidx.datastore.preferences.core.mutablePreferencesOf()
        val provider = androidx.datastore.preferences.core.stringPreferencesKey("preferred_provider_id")
        val common = androidx.datastore.preferences.core.booleanPreferencesKey("vk_teams_creds")
        prefs[common] = false
        SettingsStore.adoptServerProvider(prefs, "id", "teams")
        assertEquals("vk", prefs[provider])
        assertEquals(true, SettingsStore.teamsSelected(prefs, "id"))
        assertEquals(false, SettingsStore.teamsSelected(prefs, "other"))

        // The user picks the account; refreshing the same link changes nothing.
        SettingsStore.setOwnMethod(prefs, "id", "account")
        prefs[common] = true
        SettingsStore.adoptServerProvider(prefs, "id", "teams")
        assertEquals(false, SettingsStore.teamsSelected(prefs, "id"))
        SettingsStore.setOwnMethod(prefs, "id", null) // the server's account
        SettingsStore.adoptServerProvider(prefs, "id", "teams")
        assertEquals(null, SettingsStore.ownMethod(prefs, "id"))

        // The server has changed the service.
        SettingsStore.adoptServerProvider(prefs, "id", "max")
        assertEquals("max", prefs[provider])
        SettingsStore.adoptServerProvider(prefs, "id", "teams")
        assertEquals("teams", SettingsStore.ownMethod(prefs, "id"))
        SettingsStore.adoptServerProvider(prefs, "id", "vk")
        assertEquals(null, SettingsStore.ownMethod(prefs, "id"))
    }

    @Test
    fun roundsToWholeGroupsWithinLimits() {
        assertEquals(10, SettingsStore.teamsWorkers(0))
        assertEquals(10, SettingsStore.teamsWorkers(19))
        assertEquals(40, SettingsStore.teamsWorkers(40))
        assertEquals(100, SettingsStore.teamsWorkers(110))
        assertEquals(100, SettingsStore.TEAMS_MAX_WORKERS)
    }
}
