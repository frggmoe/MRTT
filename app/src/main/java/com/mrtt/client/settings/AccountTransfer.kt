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
 * Encrypted transfer of VK and MAX account bindings, 100% wire-compatible with Rawline
 * (Desktop, Android, iOS):
 *   wire = "RAWACC1" (7B) || salt (16B) || nonce (12B) || AES-256-GCM(PBKDF2-HMAC-SHA256(pass, salt, 120000), gzip(json))
 *   link/QR = "rawline-acc://v1/" + Base64URL-unpadded(wire)
 */
object AccountTransfer {
    const val SCHEME = "rawline-acc://v1/"
    const val FILE_EXTENSION = "rawacc"
    private val MAGIC = "RAWACC1".toByteArray(Charsets.US_ASCII)
    private const val SALT_LEN = 16
    private const val NONCE_LEN = 12
    private const val PBKDF2_ITER = 120_000
    private val VK_HOSTS = listOf("https://vk.com", "https://vk.ru", "https://id.vk.com", "https://id.vk.ru")

    fun isTransferLink(text: String): Boolean = text.trim().startsWith(SCHEME, ignoreCase = true)

    fun exportWire(context: Context, passphrase: String): ByteArray {
        require(passphrase.trim().isNotEmpty()) { "Укажите пароль для шифрования" }
        val payload = buildPayload(context)
        val vkCount = payload.optJSONArray("vk")?.length() ?: 0
        val maxCount = payload.optJSONArray("max")?.length() ?: 0
        require(vkCount + maxCount > 0) { "Нет привязанных аккаунтов VK или MAX" }
        val gz = gzip(payload.toString().toByteArray(Charsets.UTF_8))
        val rng = SecureRandom()
        val salt = ByteArray(SALT_LEN).also(rng::nextBytes)
        val nonce = ByteArray(NONCE_LEN).also(rng::nextBytes)
        val key = deriveKey(passphrase, salt)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(MAGIC)
        val ct = cipher.doFinal(gz)
        return ByteArray(MAGIC.size + salt.size + nonce.size + ct.size).apply {
            System.arraycopy(MAGIC, 0, this, 0, MAGIC.size)
            System.arraycopy(salt, 0, this, MAGIC.size, salt.size)
            System.arraycopy(nonce, 0, this, MAGIC.size + salt.size, nonce.size)
            System.arraycopy(ct, 0, this, MAGIC.size + salt.size + nonce.size, ct.size)
        }
    }

    fun exportLink(context: Context, passphrase: String): String {
        val wire = exportWire(context, passphrase)
        return SCHEME + Base64.encodeToString(wire, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
    }

    suspend fun importWire(context: Context, wire: ByteArray, passphrase: String): Pair<Int, Int> {
        require(passphrase.trim().isNotEmpty()) { "Введите пароль расшифровки" }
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
            cipher.updateAAD(MAGIC)
            gunzip(cipher.doFinal(ct))
        } catch (_: Exception) {
            throw IllegalArgumentException("Неверный пароль или повреждённые данные")
        }
        val doc = JSONObject(String(plain, Charsets.UTF_8))
        return applyPayload(context, doc)
    }

    suspend fun importLink(context: Context, link: String, passphrase: String): Pair<Int, Int> {
        val trimmed = link.trim()
        require(trimmed.startsWith(SCHEME, ignoreCase = true)) { "Некорректная ссылка переноса аккаунтов" }
        val encoded = trimmed.substring(SCHEME.length).trim()
        val wire = Base64.decode(encoded, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        return importWire(context, wire, passphrase)
    }

    private fun buildPayload(context: Context): JSONObject {
        val doc = JSONObject().put("v", 1)
        val vkArr = JSONArray()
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
                if (name.isEmpty() || value.isEmpty()) continue
                if (!seen.add("$domain|$name")) continue
                cookiesArr.put(
                    JSONObject()
                        .put("name", name)
                        .put("value", value)
                        .put("domain", ".$domain")
                        .put("path", "/")
                        .put("secure", true)
                )
            }
        }
        if (cookiesArr.length() > 0 && VkAuthWebViewManager.hasVkSessionCookie()) {
            vkArr.put(
                JSONObject()
                    .put("slot", 1)
                    .put("cookies", cookiesArr)
            )
        }
        if (vkArr.length() > 0) doc.put("vk", vkArr)

        val maxArr = JSONArray()
        val maxAcc = runCatching { PersonalMax(context).exportAccount() }.getOrNull()
        if (maxAcc != null && maxAcc.optString("token").isNotBlank() && maxAcc.optString("group_id").isNotBlank()) {
            maxArr.put(
                JSONObject()
                    .put("slot", 1)
                    .put("token", maxAcc.optString("token"))
                    .put("device_id", maxAcc.optString("device_id"))
                    .put("group_id", maxAcc.optString("group_id"))
                    .put("conversation_id", maxAcc.optString("conversation_id"))
            )
        }
        if (maxArr.length() > 0) doc.put("max", maxArr)
        return doc
    }

    private suspend fun applyPayload(context: Context, doc: JSONObject): Pair<Int, Int> {
        var vkImported = 0
        var maxImported = 0
        val vkArr = doc.optJSONArray("vk")
        if (vkArr != null && vkArr.length() > 0) {
            val first = vkArr.optJSONObject(0)
            val cookies = first?.optJSONArray("cookies")
            if (cookies != null && cookies.length() > 0) {
                val cm = CookieManager.getInstance()
                cm.setAcceptCookie(true)
                for (i in 0 until cookies.length()) {
                    val c = cookies.optJSONObject(i) ?: continue
                    val name = c.optString("name").trim()
                    val value = c.optString("value").trim()
                    if (name.isEmpty() || value.isEmpty()) continue
                    val domain = c.optString("domain").trim().trimStart('.').ifEmpty { "vk.com" }
                    val path = c.optString("path").ifEmpty { "/" }
                    val url = "https://$domain"
                    cm.setCookie(url, "$name=$value; Domain=.$domain; Path=$path; Secure")
                }
                cm.flush()
                vkImported = 1
            }
        }
        val maxArr = doc.optJSONArray("max")
        if (maxArr != null && maxArr.length() > 0) {
            val first = maxArr.optJSONObject(0)
            val token = first?.optString("token")?.trim().orEmpty()
            val groupId = first?.optString("group_id")?.trim().orEmpty()
            if (token.isNotEmpty() && groupId.isNotEmpty()) {
                val obj = JSONObject()
                    .put("token", token)
                    .put("device_id", first?.optString("device_id")?.trim().orEmpty().ifEmpty { java.util.UUID.randomUUID().toString() })
                    .put("group_id", groupId)
                    .put("conversation_id", first?.optString("conversation_id")?.trim().orEmpty())
                PersonalMax(context).bind(obj)
                maxImported = 1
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
