package com.namu.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class Hysteria2ShareLinkTest {
    @Test
    fun `hysteria2 salamander share link keeps obfs password`() {
        val node = NodeInfo(
            name = "Salamander 节点",
            type = "hysteria2",
            server = "hy.example.com",
            port = 8443,
            method = "salamander",
            password = "secret",
            flow = "obfs pass",
            sni = "cdn.example.com",
            insecure = true,
        )
        val link = node.shareLink()
        assertTrue(link.startsWith("hysteria2://secret@hy.example.com:8443?"))
        assertTrue(link.contains("obfs=salamander"))
        assertTrue(link.contains("obfs-password=obfs%20pass"))
        assertTrue(link.contains("sni=cdn.example.com"))
        assertEquals("Hysteria2·Salamander", node.typeLabel)
    }

    @Test
    fun `hysteria2 gecko share link keeps obfs password`() {
        val node = NodeInfo(
            name = "Gecko 节点",
            type = "hysteria2",
            server = "hy.example.com",
            port = 8443,
            method = "gecko",
            password = "secret",
            flow = "gecko pass",
        )
        val link = node.shareLink()
        assertTrue(link.contains("obfs=gecko"))
        assertTrue(link.contains("obfs-password=gecko%20pass"))
        assertEquals("Hysteria2·Gecko", node.typeLabel)
    }

    @Test
    fun `plain hysteria2 share link does not add obfs`() {
        val node = NodeInfo(
            name = "Hy2",
            type = "hysteria2",
            server = "hy.example.com",
            port = 443,
            password = "secret",
        )
        val link = node.shareLink()
        assertTrue(link.startsWith("hysteria2://secret@hy.example.com:443"))
        assertTrue(!link.contains("obfs"))
        assertEquals("Hysteria2", node.typeLabel)
    }
}
