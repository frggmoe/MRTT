package com.mrtt.client

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLDecoder
import java.util.Base64
import java.util.UUID

data class ParsedRemoteSubscription(
    val profiles: List<ConnectionProfile>,
    val subscriptionName: String? = null,
    val description: String = "",
    val trafficUsedMb: Double = 0.0,
    val trafficLimitMb: Double = 0.0,
    val updatedAt: String = "",
    val version: Int = 0,
    internal val hasInvalidMrtt: Boolean = false,
)

object SubscriptionImport {
    internal fun isRemoteURL(text: String): Boolean = text.none(Char::isWhitespace) &&
        (text.startsWith("http://", true) || text.startsWith("https://", true))

    private val mrttURI = Regex("""(?i)(?<![\w./:-])(?:mrttsub://|mrtt://|rawline://add/)[^\s"',;\]})<>]*""")

    /** Ссылка приложения Rawline: base64 от JSON с профилем, массивом или целым документом. */
    private const val RAWLINE_SCHEME = "rawline://add/"
    /** Вложенность документов и ссылок друг в друга. */
    private const val MAX_DEPTH = 6
    private const val MAX_BODY_BYTES = 2 * 1024 * 1024
    private const val MAX_REDIRECTS = 5

    suspend fun fetch(url: String): Result<ParsedRemoteSubscription> =
        fetch(url, TunnelHttpConnection.route())

    internal suspend fun fetch(
        url: String,
        openConnection: (URL) -> HttpURLConnection
    ): Result<ParsedRemoteSubscription> = withContext(Dispatchers.IO) {
        try {
            var target = URL(url.trim())
            repeat(MAX_REDIRECTS + 1) { hop ->
                require(target.protocol == "https" && target.host.isNotBlank() && target.userInfo == null) {
                    "Для подписки нужен HTTPS. Обновите адрес подписки у провайдера."
                }
                val conn = openConnection(target).apply {
                    instanceFollowRedirects = false
                    connectTimeout = 20_000
                    readTimeout = 20_000
                    requestMethod = "GET"
                    setRequestProperty("Accept", "application/json, text/plain, */*")
                    setRequestProperty("User-Agent", "MRTT-Subscription/1.1")
                }
                try {
                    val code = conn.responseCode
                    if (code in listOf(301, 302, 303, 307, 308)) {
                        check(hop < MAX_REDIRECTS) { "Слишком много перенаправлений подписки" }
                        val location = checkNotNull(conn.getHeaderField("Location")) {
                            "В перенаправлении подписки нет адреса"
                        }
                        target = URL(target, location)
                    } else {
                        check(code in 200..299) { "HTTP $code" }
                        check(conn.contentLengthLong <= MAX_BODY_BYTES) { "Подписка слишком большая" }
                        val body = conn.inputStream.use { input ->
                            val buffer = ByteArray(8192)
                            val output = java.io.ByteArrayOutputStream()
                            while (true) {
                                val count = input.read(buffer)
                                if (count == -1) break
                                check(output.size() + count <= MAX_BODY_BYTES) { "Подписка слишком большая" }
                                output.write(buffer, 0, count)
                            }
                            output.toString(Charsets.UTF_8.name())
                        }
                        val parsed = requireNotNull(parsePayload(body)) { "В подписке нет совместимых профилей MRTT" }
                        check(!parsed.hasInvalidMrtt) { "В подписке есть повреждённые профили MRTT. Прежние профили сохранены." }
                        val title = conn.getHeaderField("Profile-Title")?.let { header ->
                            if (header.startsWith("base64:", ignoreCase = true)) {
                                runCatching { Base64.getDecoder().decode(header.substring(7)).toString(Charsets.UTF_8) }.getOrNull()
                            } else header
                        }?.trim()?.takeIf(String::isNotBlank)?.take(100)
                        return@withContext Result.success(parsed.copy(subscriptionName = title ?: parsed.subscriptionName))
                    }
                } finally {
                    conn.disconnect()
                }
            }
            error("Не удалось загрузить подписку")
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun parsePayload(rawText: String): ParsedRemoteSubscription? {
        val text = rawText.trim().removePrefix("\uFEFF").trim()
        parseDocument(text)?.let { return it }
        val encoded = text.filterNot(Char::isWhitespace)
        val bytes = runCatching { Base64.getDecoder().decode(encoded) }.getOrNull()
            ?: runCatching { Base64.getUrlDecoder().decode(encoded) }.getOrNull()
            ?: return null
        return parseDocument(bytes.toString(Charsets.UTF_8).trim().removePrefix("\uFEFF").trim())
    }

    /** Найденное в тексте. Чужие протоколы пропускаются молча, повреждённые профили MRTT отмечаются. */
    private class Found {
        val profiles = mutableListOf<ConnectionProfile>()
        var name: String? = null
        var invalid = false
    }

    private fun parseDocument(text: String): ParsedRemoteSubscription? {
        val found = Found()
        collect(text, found, 0)
        if (found.profiles.isEmpty()) return null
        val root = if (text.startsWith("{")) runCatching { JSONObject(text) }.getOrNull() else null
        val first = if (text.startsWith("[")) runCatching { JSONArray(text) }.getOrNull()?.optJSONObject(0) else null
        val title = root?.optString("subscriptionName", root.optString("groupName")) ?: first?.optString("groupName")
        return ParsedRemoteSubscription(
            profiles = found.profiles,
            subscriptionName = title?.ifBlank { null } ?: found.name
                ?: found.profiles.singleOrNull()?.name.takeIf { root == null && first == null },
            description = root?.optString("description", root.optString("info")).orEmpty(),
            trafficUsedMb = root?.optDouble("trafficUsedMb", root.optDouble("trafficMb", 0.0)) ?: 0.0,
            trafficLimitMb = root?.optDouble("trafficLimitMb", root.optDouble("trafficLimit", 0.0)) ?: 0.0,
            updatedAt = root?.optString("updatedAt", root.optString("updated")).orEmpty(),
            version = root?.optInt("version", 0) ?: 0,
            hasInvalidMrtt = found.invalid,
        )
    }

    private fun collect(text: String, found: Found, depth: Int) {
        if (depth > MAX_DEPTH) return
        when {
            text.startsWith("{") -> {
                val before = found.profiles.size
                runCatching { JSONObject(text) }.getOrNull()?.let { collectObject(it, false, found, depth, root = true) }
                if (found.profiles.size == before) collectLinks(text, found, depth)
            }
            text.startsWith("[") -> runCatching { JSONArray(text) }.getOrNull()?.let { collectArray(it, true, found, depth) }
            else -> collectLinks(text, found, depth)
        }
    }

    /** MRTT-профили из ссылок в тексте, в том числе в кавычках и списках. */
    private fun collectLinks(text: String, found: Found, depth: Int) {
        for (match in mrttURI.findAll(text)) {
            val token = match.value
            when {
                token.startsWith(RAWLINE_SCHEME, ignoreCase = true) -> rawlineDocument(token)?.let { collect(it, found, depth + 1) }
                token.startsWith(LegacyMrttLink.SUBSCRIPTION_SCHEME, ignoreCase = true) ->
                    LegacyMrttLink.importSubscription(token)?.let {
                        found.profiles += it.profiles
                        found.name = found.name ?: it.subscriptionName
                    } ?: run { found.invalid = true }
                else -> LegacyMrttLink.importProfile(token)?.let(found.profiles::add) ?: run { found.invalid = true }
            }
        }
    }

    /** JSON из rawline://add/<base64>. Что в повреждённой ссылке, неизвестно, поэтому она пропускается как чужая. */
    private fun rawlineDocument(link: String): String? = runCatching {
        val path = link.drop(RAWLINE_SCHEME.length).substringBefore('#').substringBefore('?')
        val encoded = if ('%' in path) URLDecoder.decode(path.replace("+", "%2B"), "UTF-8") else path
        val decoder = if ('-' in encoded || '_' in encoded) Base64.getUrlDecoder() else Base64.getDecoder()
        decoder.decode(encoded).toString(Charsets.UTF_8).trim().removePrefix("\uFEFF").trim()
    }.getOrNull()

    private fun JSONObject.protocol() = optString("protocol").ifBlank { optString("type") }

    private fun collectObject(item: JSONObject, allowLegacy: Boolean, found: Found, depth: Int, root: Boolean = false) {
        if (depth > MAX_DEPTH) return
        var linked = false
        // Ссылки в корне документа найдёт collect(), если списков в нём нет.
        if (!root) for (key in listOf("link", "uri", "url")) {
            val link = Found()
            collectLinks(item.optString(key), link, depth)
            found.invalid = found.invalid || link.invalid
            if (link.profiles.isEmpty()) continue
            val id = item.subscriptionItemId()
            found.profiles += if (id != null && link.profiles.size == 1) {
                listOf(link.profiles.single().copy(subscriptionItemId = id))
            } else link.profiles
            linked = true
            break
        }
        if (linked) return
        val protocol = item.protocol()
        val lists = listOf("profiles", "servers", "links", "connections", "outbounds").filter { item.optJSONArray(it) != null }
        when {
            protocol.equals("mrtt", ignoreCase = true) -> {
                val profile = if (!item.has("peer") && item.has("server")) {
                    LegacyMrttLink.importRawlineProfile(item)?.copy(subscriptionItemId = item.subscriptionItemId())
                } else parseProfileObject(item)
                if (profile != null && profile.password.isNotBlank()) found.profiles += profile else found.invalid = true
            }
            lists.isNotEmpty() && (root || protocol.isEmpty()) -> lists.forEach { key ->
                collectArray(item.getJSONArray(key), key == "profiles" || key == "servers", found, depth + 1)
            }
            protocol.isEmpty() && allowLegacy && !item.has("link") && !item.has("uri") && !item.has("url") ->
                parseProfileObject(item)?.let(found.profiles::add)
        }
    }

    private fun collectArray(array: JSONArray, allowLegacy: Boolean, found: Found, depth: Int) {
        for (i in 0 until array.length()) {
            when (val item = array.opt(i)) {
                is String -> collectLinks(item, found, depth)
                is JSONObject -> collectObject(item, allowLegacy, found, depth)
            }
        }
    }

    private fun parseProfileObject(jsonObj: JSONObject): ConnectionProfile? {
        val name = jsonObj.optString("name", "Imported")
        val peer = jsonObj.optString("peer", "")
        if (peer.isBlank()) return null
        val hashes = jsonObj.optString("hashes", jsonObj.optString("vkHashes", ""))
        val workers = jsonObj.optInt("workers", jsonObj.optInt("workersPerHash", 9))
        val port = jsonObj.optInt("port", jsonObj.optInt("listenPort", 9000))
        val pass = jsonObj.optString("password", jsonObj.optString("pass", ""))
        val traffic = jsonObj.optDouble("trafficMb", jsonObj.optDouble("trafficUsedMb", 0.0))
        return ConnectionProfile(
            id = UUID.randomUUID().toString(),
            name = name,
            peer = peer,
            vkHashes = hashes,
            workersPerHash = workers,
            listenPort = port,
            password = pass,
            trafficMb = traffic.coerceAtLeast(0.0),
            groupId = "",
            useGlobalHashes = hashes.isBlank(),
            diagKey = jsonObj.optString("diagKey", jsonObj.optString("dk", "")).trim(),
            goDns = jsonObj.opt("goDns") as? String,
            mdttDns = jsonObj.opt("mdttDns") as? String,
            subscriptionItemId = jsonObj.subscriptionItemId()
        )
    }

    private fun JSONObject.subscriptionItemId(): String? = when (val id = opt("id")) {
        is String -> id.takeIf(String::isNotBlank)
        is Number -> id.toString()
        else -> null
    }
}
