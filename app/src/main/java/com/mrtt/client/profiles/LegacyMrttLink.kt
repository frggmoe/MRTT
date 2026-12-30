package com.mrtt.client

import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.SecureRandom
import java.security.MessageDigest
import java.util.Base64
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.json.JSONObject

/** Сервисы, которые ссылка называет в sa (prov). teams — VK Teams: аккаунт сервера ему не нужен. */
internal val LINK_SERVICES = listOf("vk", "max", "teams")

/** Сервис, который назван в ссылке профиля, или пусто. */
internal fun linkService(access: String): String =
    runCatching { JSONObject(access).optString("prov") }.getOrNull()?.takeIf { it in LINK_SERVICES }.orEmpty()

/** Данные sa для «Поделиться»: выбранный сейчас способ, если речь о VK Teams, иначе как в исходной ссылке. */
internal fun sharedAccess(access: String, provider: String?, ownMethod: String?): String {
    val teams = ownMethod == "teams" && provider != "max"
    if (teams == (linkService(access) == "teams")) return access
    val fields = runCatching { JSONObject(access) }.getOrNull() ?: JSONObject()
    return fields.put("prov", if (teams) "teams" else provider ?: "vk").toString()
}

internal object LegacyMrttLink {
    const val SCHEME = "mrtt://"
    const val SUBSCRIPTION_SCHEME = "mrttsub://"
    private val formatKey = SecretKeySpec(
        MessageDigest.getInstance("SHA-256").digest("mrtt-chiper-key".toByteArray(Charsets.UTF_8)),
        "AES",
    )

    fun importProfile(link: String): ConnectionProfile? {
        val text = link.trim()
        if (!text.startsWith(SCHEME, ignoreCase = true) || text.length > 16_384) return null
        return runCatching {
            val decoded = decrypt(text.drop(SCHEME.length))
            val query = decoded.removePrefix("connect?").replace("&amp;", "&")
            val fields = mutableMapOf<String, String>()
            for (field in query.split('&', ';')) {
                val separator = field.indexOf('=')
                require(separator > 0)
                val key = decode(field.substring(0, separator))
                val value = decode(field.substring(separator + 1))
                require(fields.put(key, value) == null)
            }
            val version = fields["v"]
            require(version == "2" || version == "3")
            val password = fields["password"].orEmpty()
            profile(
                name = fields["name"].orEmpty(),
                server = fields.getValue("host"),
                port = fields.getValue("peer").toInt(),
                password = password,
                workers = fields["workers"]?.toIntOrNull(),
                client = fields["client"]?.toIntOrNull(),
                diagKey = fields["dk"].orEmpty(),
                access = fields["sa"].orEmpty().take(2048).takeIf { runCatching { JSONObject(it) }.isSuccess }.orEmpty(),
                binding = if (version == "3") fields.getValue("binding") else null,
            )
        }.getOrNull()
    }

    private fun profile(name: String, server: String, port: Int, password: String, workers: Int?, client: Int?,
        diagKey: String, access: String, binding: String?): ConnectionProfile {
        val host = server.removeSurrounding("[", "]")
        val displayHost = if (':' in host) "[$host]" else host
        val address = URI("udp://$displayHost:$port")
        require(address.host != null && address.port in 1..65535 && address.rawUserInfo == null &&
            address.rawPath.isNullOrEmpty() && address.rawQuery == null && address.rawFragment == null)
        require(password.length <= 256 &&
            password.none { it.isISOControl() || it == '|' })
        if (binding != null) {
            require(password.isNotBlank() && ProfileTurnBindings.parse(binding).active.peer == "$displayHost:$port")
        }
        return ConnectionProfile(
            id = UUID.randomUUID().toString(),
            name = name.trim().take(100).ifBlank { "MRTT $host" },
            peer = "$displayHost:$port",
            vkHashes = "",
            workersPerHash = workers?.coerceIn(1, 100) ?: 9,
            listenPort = client?.takeIf { it in 1..65535 } ?: 9000,
            password = password,
            diagKey = diagKey.take(512),
            serverAccess = access,
            importedBinding = binding,
        )
    }

    /** Профиль в JSON, как его хранит и передаёт Rawline: адрес и порт отдельно, сервис в provider. */
    fun importRawlineProfile(json: JSONObject): ConnectionProfile? = runCatching {
        fun text(key: String) = (json.opt(key) as? String).orEmpty()
        val service = text("provider").ifEmpty { "vk" }
        require(service in LINK_SERVICES)
        val useServer = json.opt("use_server") as? Boolean
        val access = text("server_access").let { source ->
            val fields = runCatching { JSONObject(source) }.getOrNull() ?: JSONObject()
            // Обычную ссылку без сервиса Rawline тоже называет vk: добавлять к ней нечего.
            if (service != "vk" || fields.length() > 0) fields.put("prov", service)
            if (useServer != null && (fields.has("server_selected") || !useServer && fields.length() > 0)) {
                fields.put("server_selected", useServer)
            }
            if (fields.length() == 0) "" else fields.toString()
        }
        require(access.length <= 2048)
        val binding = text("binding").takeIf(String::isNotBlank)?.let { source ->
            val saved = ProfileTurnBindings.parse(source)
            saved.copy(selected = if (saved.grants.any { it.provider == service }) service else saved.selected,
                serverSelected = useServer ?: saved.serverSelected).encode()
        }
        profile(text("tag").ifBlank { text("name") }, text("server").trim(), json.optInt("server_port", 46000),
            text("password"), json.optInt("workers", 9), json.optInt("client_port", 9000), text("diag_key"), access, binding)
    }.getOrNull()

    fun shareProfile(name: String, password: String, binding: ProfileTurnBindings): String =
        shareProfile(ConnectionProfile("", name, binding.active.peer, "", binding.active.workers, 9000, password), binding)

    fun shareProfile(profile: ConnectionProfile, binding: ProfileTurnBindings? = null): String {
        require(binding == null || binding.active.peer == profile.peer)
        val address = URI("udp://${profile.peer}")
        val fields = linkedMapOf("v" to if (binding == null) "2" else "3", "name" to profile.name.take(100),
            "host" to requireNotNull(address.host), "peer" to address.port.toString(), "password" to profile.password,
            "client" to profile.listenPort.toString(), "workers" to profile.workersPerHash.toString())
        if (profile.diagKey.isNotBlank()) fields["dk"] = profile.diagKey
        if (profile.serverAccess.isNotBlank()) fields["sa"] = profile.serverAccess
        if (binding != null) fields["binding"] = binding.encode()
        val query = fields.entries.joinToString("&") { (key, value) -> "$key=${URLEncoder.encode(value, "UTF-8")}" }
        return (SCHEME + encrypt("connect?$query")).also { require(importProfile(it) != null) }
    }

    fun shareSubscription(name: String, links: List<Pair<String, String>>): String {
        require(links.size in 1..1000)
        val entries = org.json.JSONArray()
        links.forEach { (label, link) -> entries.put(JSONObject().put("name", label.take(100)).put("link", link)) }
        return (SUBSCRIPTION_SCHEME + encrypt(JSONObject().put("v", 1).put("name", name.take(100))
            .put("links", entries).toString())).also { require(it.length <= 512_000) }
    }

    fun importSubscription(link: String): ParsedRemoteSubscription? {
        val text = link.trim()
        if (!text.startsWith(SUBSCRIPTION_SCHEME, ignoreCase = true) || text.length > 512_000) return null
        return runCatching {
            val document = JSONObject(decrypt(text.drop(SUBSCRIPTION_SCHEME.length)))
            require(document.getInt("v") == 1)
            val entries = document.getJSONArray("links")
            require(entries.length() in 1..1000)
            val profiles = (0 until entries.length()).map { index ->
                val item = entries.getJSONObject(index)
                val profile = requireNotNull(importProfile(item.optString("link")))
                profile.copy(name = item.optString("name").take(100).ifBlank { profile.name })
            }
            require(profiles.isNotEmpty())
            ParsedRemoteSubscription(profiles = profiles, subscriptionName = document.optString("name").take(100))
        }.getOrNull()
    }

    private fun decrypt(payload: String): String {
        val envelope = runCatching { Base64.getUrlDecoder().decode(payload) }
            .getOrElse { Base64.getDecoder().decode(payload) }
        require(envelope.size >= 28)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, formatKey, GCMParameterSpec(128, envelope, 0, 12))
        return cipher.doFinal(envelope, 12, envelope.size - 12).toString(Charsets.UTF_8)
    }

    private fun encrypt(payload: String): String {
        val nonce = ByteArray(12).also(SecureRandom()::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, formatKey, GCMParameterSpec(128, nonce))
        return Base64.getUrlEncoder().withoutPadding().encodeToString(nonce + cipher.doFinal(payload.toByteArray(Charsets.UTF_8)))
    }

    private fun decode(value: String): String = URLDecoder.decode(value, Charsets.UTF_8.name())
}
