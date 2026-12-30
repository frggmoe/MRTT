package com.mrtt.client

import android.content.Context
import android.util.Base64
import android.webkit.CookieManager
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Encrypted transfer of VK and MAX account bindings, 100% byte-compatible with Rawline
 * (Desktop, Android, iOS):
 *   wire = "RWA1" (4B) || salt (16B) || nonce (12B) || AES-256-GCM(PBKDF2-HMAC-SHA256(pass, salt, 100000), gzip(json), aad="rawline-acc-v1")
 *   link/QR/file = "rawline-acc://v1/" + Base64URL-unpadded(wire)
 */
object AccountTransfer {
    const val SCHEME = "rawline-acc://v1/"
    const val FILE_EXTENSION = "rawacc"
    private val MAGIC = "RWA1".toByteArray(Charsets.US_ASCII)
    private val AAD = "rawline-acc-v1".toByteArray(Charsets.US_ASCII)
    private const val SALT_LEN = 16
    private const val NONCE_LEN = 12
    private const val PBKDF2_ITER = 100_000
    private val VK_HOSTS = listOf("https://vk.com", "https://vk.ru", "https://id.vk.com", "https://id.vk.ru")
    private val ESSENTIAL_VK_COOKIES = setOf(
        "remixsid", "remixnsid", "remixdsid", "remixstid", "remixstlid", "remixlang", "remixdmgr", "remixuac"
    )

    fun isTransferLink(text: String): Boolean = text.trim().startsWith(SCHEME, ignoreCase = true)

    fun exportLink(context: Context, passphrase: String): String {
        require(passphrase.length >= 4) { "Пароль должен содержать не менее 4 символов" }
        val payload = buildPayload(context)
        val accounts = payload.optJSONArray("accounts")
        require(accounts != null && accounts.length() > 0) { "Нет привязанных аккаунтов VK или MAX" }
        val gz = gzip(payload.toString().toByteArray(Charsets.UTF_8))
        val rng = SecureRandom()
        val salt = ByteArray(SALT_LEN).also(rng::nextBytes)
        val nonce = ByteArray(NONCE_LEN).also(rng::nextBytes)
        val key = deriveKey(passphrase, salt)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(AAD)
        val ct = cipher.doFinal(gz)
        val wire = ByteArray(MAGIC.size + salt.size + nonce.size + ct.size).apply {
            System.arraycopy(MAGIC, 0, this, 0, MAGIC.size)
            System.arraycopy(salt, 0, this, MAGIC.size, salt.size)
            System.arraycopy(nonce, 0, this, MAGIC.size + salt.size, nonce.size)
            System.arraycopy(ct, 0, this, MAGIC.size + salt.size + nonce.size, ct.size)
        }
        return SCHEME + Base64.encodeToString(wire, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
    }

    /** .rawacc file stores the UTF-8 "rawline-acc://v1/..." string, matching Rawline Desktop/Android/iOS. */
    fun exportWire(context: Context, passphrase: String): ByteArray =
        exportLink(context, passphrase).toByteArray(Charsets.UTF_8)

    suspend fun importWire(context: Context, raw: ByteArray, passphrase: String): Pair<Int, Int> {
        val asText = runCatching { String(raw, Charsets.UTF_8).trim() }.getOrDefault("")
        if (asText.startsWith(SCHEME, ignoreCase = true)) {
            return importLink(context, asText, passphrase)
        }
        return decryptWire(context, raw, passphrase)
    }

    suspend fun importLink(context: Context, link: String, passphrase: String): Pair<Int, Int> {
        val trimmed = link.trim()
        require(trimmed.startsWith(SCHEME, ignoreCase = true)) { "Некорректный формат файла или QR-кода привязки" }
        val encoded = trimmed.substring(SCHEME.length).trim()
        val wire = Base64.decode(encoded, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        return decryptWire(context, wire, passphrase)
    }

    private suspend fun decryptWire(context: Context, wire: ByteArray, passphrase: String): Pair<Int, Int> {
        require(passphrase.isNotEmpty()) { "Введите пароль расшифровки" }
        val minLen = MAGIC.size + SALT_LEN + NONCE_LEN + 16
        require(wire.size > minLen && wire.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) {
            "Неизвестный формат файла аккаунтов"
        }
        val salt = wire.copyOfRange(MAGIC.size, MAGIC.size + SALT_LEN)
        val nonce = wire.copyOfRange(MAGIC.size + SALT_LEN, MAGIC.size + SALT_LEN + NONCE_LEN)
        val ct = wire.copyOfRange(MAGIC.size + SALT_LEN + NONCE_LEN, wire.size)
        val key = deriveKey(passphrase, salt)
        val plain = try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(AAD)
            gunzip(cipher.doFinal(ct))
        } catch (_: Exception) {
            throw IllegalArgumentException("Неверный пароль или повреждённые данные")
        }
        val doc = JSONObject(String(plain, Charsets.UTF_8))
        return applyPayload(context, doc)
    }

    private fun buildPayload(context: Context): JSONObject {
        val accounts = JSONArray()
        val cm = CookieManager.getInstance()
        cm.setAcceptCookie(true)
        val cookiesArr = JSONArray()
        val seen = HashSet<String>()
        for (host in VK_HOSTS) {
            val domain = host.removePrefix("https://")
            val raw = cm.getCookie(host) ?: continue
            for (part in raw.split(";")) {
                val idx = part.indexOf('=')
                if (idx <= 0) continue
                val name = part.substring(0, idx).trim()
                val value = part.substring(idx + 1).trim()
                if (name.isEmpty() || value.isEmpty() || name !in ESSENTIAL_VK_COOKIES) continue
                if (!seen.add("$domain|$name")) continue
                cookiesArr.put(
                    JSONObject()
                        .put("name", name)
                        .put("value", value)
                        .put("domain", ".$domain")
                        .put("path", "/")
                        .put("secure", true)
                        .put("http_only", true)
                )
            }
        }
        if (cookiesArr.length() > 0 && VkAuthWebViewManager.hasVkSessionCookie()) {
            val vkObj = JSONObject()
                .put("provider", "vk")
                .put("cookies", cookiesArr)
            VkAuthWebViewManager.accountId()?.takeIf { it.isNotBlank() }?.let { vkObj.put("user", it) }
            accounts.put(vkObj)
        }

        val maxAcc = runCatching { PersonalMax(context).exportAccount() }.getOrNull()
        val maxToken = maxAcc?.optString("token")?.trim().orEmpty()
        val maxGroup = maxAcc?.optString("group_id")?.trim().orEmpty()
        if (maxToken.isNotEmpty() && maxGroup.isNotEmpty()) {
            val maxObj = JSONObject()
                .put("provider", "max")
                .put("token", maxToken)
                .put("group", maxGroup)
                .put("device_id", maxAcc?.optString("device_id")?.trim().orEmpty())
            maxAcc?.optJSONObject("user_agent")?.let { maxObj.put("max_ua", it) }
            accounts.put(maxObj)
        }

        return JSONObject()
            .put("v", 1)
            .put("accounts", accounts)
    }

    private suspend fun applyPayload(context: Context, doc: JSONObject): Pair<Int, Int> {
        var vkImported = 0
        var maxImported = 0
        val accounts = doc.optJSONArray("accounts") ?: return 0 to 0
        for (i in 0 until accounts.length()) {
            val item = accounts.optJSONObject(i) ?: continue
            when (item.optString("provider").trim().lowercase()) {
                "vk" -> {
                    if (vkImported > 0) continue
                    val cookies = item.optJSONArray("cookies")
                    if (cookies != null && cookies.length() > 0) {
                        val cm = CookieManager.getInstance()
                        cm.setAcceptCookie(true)
                        for (j in 0 until cookies.length()) {
                            val c = cookies.optJSONObject(j) ?: continue
                            val name = c.optString("name").trim()
                            val value = c.optString("value").trim()
                            if (name.isEmpty() || value.isEmpty()) continue
                            val domain = c.optString("domain").trim().trimStart('.').ifEmpty { "vk.com" }
                            val path = c.optString("path").ifEmpty { "/" }
                            cm.setCookie("https://$domain", "$name=$value; Domain=.$domain; Path=$path; Secure")
                        }
                        cm.flush()
                        vkImported = 1
                    }
                }
                "max" -> {
                    if (maxImported > 0) continue
                    val token = item.optString("token").trim()
                    val group = item.optString("group").trim().ifEmpty { item.optString("group_id").trim() }
                    if (token.isNotEmpty() && group.isNotEmpty()) {
                        val obj = JSONObject()
                            .put("token", token)
                            .put("device_id", item.optString("device_id").trim().ifEmpty { java.util.UUID.randomUUID().toString() })
                            .put("group_id", group)
                            .put("conversation_id", item.optString("conversation_id").trim())
                        item.optJSONObject("max_ua")?.let { obj.put("user_agent", it) }
                        PersonalMax(context).bind(obj)
                        maxImported = 1
                    }
                }
            }
        }
        return vkImported to maxImported
    }

    private fun deriveKey(passphrase: String, salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(passphrase.toCharArray(), salt, PBKDF2_ITER, 256)
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
    }

    private fun gzip(data: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        GZIPOutputStream(out).use { it.write(data) }
        return out.toByteArray()
    }

    private fun gunzip(data: ByteArray): ByteArray =
        GZIPInputStream(ByteArrayInputStream(data)).use { it.readBytes() }
}
