package com.mrtt.client

import android.webkit.CookieManager

/**
 * Очистка cookies VK-капчи. Какие из них относятся ко входу, по именам не узнать, поэтому
 * при выполненном входе в аккаунт не удаляется ничего.
 */
object VkWebViewCookies {

    private val CAPTCHA_HOSTS = listOf(
        "https://id.vk.ru",
        "https://id.vk.com",
        "https://vk.ru",
        "https://vk.com",
    )

    fun clearCaptchaCookies() {
        val cm = CookieManager.getInstance()
        cm.setAcceptCookie(true)
        if (VkAuthWebViewManager.vkRemixSid().isNotEmpty()) return
        for (host in CAPTCHA_HOSTS) {
            val cookies = cm.getCookie(host) ?: continue
            for (part in cookies.split(";")) {
                val name = part.trim().substringBefore("=").trim()
                if (name.isNotEmpty()) {
                    cm.setCookie(host, "$name=; Max-Age=0; Path=/")
                }
            }
        }
        cm.flush()
    }
}
