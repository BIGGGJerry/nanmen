package com.namu.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RealityShareLinkTest {
    private val base = NodeInfo(
        name = "reality",
        type = "vless",
        server = "reality.example.com",
        port = 443,
        uuid = "11111111-1111-4111-8111-111111111111",
        sni = "www.microsoft.com",
        flow = "xtls-rprx-vision",
        realityPublicKey = "YAve3lZbNpDmoQniyYw_JiK5R7MIOuaax_WYK3Fh7QY",
        realityShortId = "abcd1234",
        clientFingerprint = "chrome",
    )

    @Test
    fun `vless reality share link carries pbk sid fp and flow`() {
        val link = base.shareLink()
        assertTrue(link.startsWith("vless://"))
        assertTrue(link.contains("security=reality"))
        assertTrue(link.contains("pbk=YAve3lZbNpDmoQniyYw_JiK5R7MIOuaax_WYK3Fh7QY"))
        assertTrue(link.contains("sid=abcd1234"))
        assertTrue(link.contains("fp=chrome"))
        assertTrue(link.contains("flow=xtls-rprx-vision"))
        assertTrue(link.contains("sni=www.microsoft.com"))
    }

    @Test
    fun `trojan reality share link carries pbk sid fp`() {
        val node = NodeInfo(
            name = "trojan-reality",
            type = "trojan",
            server = "reality.example.com",
            port = 443,
            password = "secret",
            sni = "www.microsoft.com",
            realityPublicKey = "YAve3lZbNpDmoQniyYw_JiK5R7MIOuaax_WYK3Fh7QY",
            realityShortId = "abcd1234",
            clientFingerprint = "chrome",
        )
        val link = node.shareLink()
        assertTrue(link.contains("security=reality"))
        assertTrue(link.contains("pbk=YAve3lZbNpDmoQniyYw_JiK5R7MIOuaax_WYK3Fh7QY"))
        assertTrue(link.contains("sid=abcd1234"))
        assertTrue(link.contains("fp=chrome"))
    }

    @Test
    fun `reality node json round trip keeps fields`() {
        val copy = NodeInfo.fromJson(base.toJson())
        assertEquals(base.realityPublicKey, copy.realityPublicKey)
        assertEquals(base.realityShortId, copy.realityShortId)
        assertEquals(base.clientFingerprint, copy.clientFingerprint)
        assertEquals(base.flow, copy.flow)
    }
}
