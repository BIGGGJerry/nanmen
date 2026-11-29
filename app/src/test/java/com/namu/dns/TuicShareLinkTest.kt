package com.namu.dns

import org.junit.Assert.assertTrue
import org.junit.Test

class TuicShareLinkTest {
    @Test
    fun `tuic share link keeps credentials and tls options`() {
        val node = NodeInfo(
            name = "TUIC 节点",
            type = "tuic",
            server = "tuic.example.com",
            port = 443,
            uuid = "11111111-1111-4111-8111-111111111111",
            password = "p@ss word",
            sni = "cdn.example.com",
            insecure = true,
        )
        val link = node.shareLink()
        assertTrue(link.startsWith("tuic://11111111-1111-4111-8111-111111111111:"))
        assertTrue(link.contains("p%40ss%20word"))
        assertTrue(link.contains("sni=cdn.example.com"))
        assertTrue(link.contains("insecure=1"))
    }
}
