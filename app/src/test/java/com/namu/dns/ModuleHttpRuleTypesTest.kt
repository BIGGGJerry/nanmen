package com.namu.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** P1：模块 [Rule] 里的 HTTP 头/URL 类型必须下沉 MITM，而不是被当成路由规则丢弃。 */
class ModuleHttpRuleTypesTest {
    private val text = """
        #!name=HTTP 规则
        [Rule]
        USER-AGENT,AdBot*,REJECT
        URL-REGEX,^https://example\.com/ads/,REJECT
        GEOIP,US,DIRECT
    """.trimIndent()

    @Test
    fun userAgentAndUrlRegexBecomeMitmRewrites() {
        val p = ModuleParser.parse(text)
        assertTrue("USER-AGENT 未下沉：${p.loonRewrites}", p.loonRewrites.any { it.contains("user-agent-regex") })
        assertTrue("URL-REGEX 未下沉：${p.urlRewrites}", p.urlRewrites.any { it == "^https://example\\.com/ads/ reject" })
        assertEquals(0, p.ignored)
    }

    @Test
    fun geoipCountryCodeIsAcceptedAsRouteRule() {
        val p = ModuleParser.parse(text)
        val geo = p.routeRules.firstOrNull { it.type == "GEOIP" }
        assertEquals("US", geo?.value)
        assertEquals("direct", geo?.action)
    }
}
