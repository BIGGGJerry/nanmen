package com.namu.dns.core

import com.namu.dns.AppConfig
import com.namu.dns.NodeInfo
import com.namu.dns.ProxyGroup
import com.namu.dns.RuleItem
import org.junit.Assert.*
import org.junit.Test

class NodeEditingTest {
    private val original = NodeInfo("old", "anytls", "node.example", 443,
        password = " secret ", source = "sub:one", nodeId = "permanent-id", sid = "fingerprint")

    @Test fun renameUpdatesReferencesAndKeepsPermanentIdentity() {
        val config = AppConfig(
            nodes = listOf(original), selected = "old",
            proxyGroups = listOf(ProxyGroup("group", members = listOf("old"))),
            groupSelections = mapOf("group" to "old"),
            rules = listOf(RuleItem("DOMAIN", "example.com", "node:old,extra")),
            finalPolicy = "old",
        )
        val edited = original.copy(name = "new", server = "changed.example", password = " updated ",
            source = "", nodeId = "", sid = "")
        val result = config.withEditedNode(original, edited)
        assertEquals("permanent-id", result.nodes.single().nodeId)
        assertEquals("fingerprint", result.nodes.single().sid)
        assertEquals("sub:one", result.nodes.single().source)
        assertEquals(" updated ", result.nodes.single().password)
        assertEquals("new", result.selected)
        assertEquals(listOf("new"), result.proxyGroups.single().members)
        assertEquals("new", result.groupSelections["group"])
        assertEquals("node:new,extra", result.rules.single().action)
        assertEquals("new", result.finalPolicy)
    }

    @Test fun conflictingOrDeletedNodeIsRejected() {
        val other = original.copy(name = "taken", nodeId = "other-id")
        val config = AppConfig(nodes = listOf(original, other))
        assertSame(config, config.withEditedNode(original, original.copy(name = "taken")))
        val deleted = AppConfig(nodes = listOf(other))
        assertSame(deleted, deleted.withEditedNode(original, original.copy(name = "new")))
    }

    @Test fun deleteCleansSelectionsAndGroupMembers() {
        val config = AppConfig(
            nodes = listOf(original), selected = "old",
            proxyGroups = listOf(ProxyGroup("group", members = listOf("old", "other"))),
            groupSelections = mapOf("group" to "old"),
            rules = listOf(
                RuleItem("DOMAIN", "example.com", "node:old,extra"),
                RuleItem("DOMAIN", "other.com", "other"),
            ),
            finalPolicy = "old",
        )
        val result = config.withoutNode(original)
        assertTrue(result.nodes.isEmpty())
        assertNull(result.selected)
        assertTrue(result.groupSelections.isEmpty())
        assertEquals(listOf("other"), result.proxyGroups.single().members)
        assertEquals("proxy,extra", result.rules[0].action)
        assertEquals("other", result.rules[1].action)
        assertEquals("proxy", result.finalPolicy)
    }

    @Test fun editingByIdentityDoesNotReplaceNodeWithSameDisplayName() {
        val other = original.copy(nodeId = "other-id", password = "other")
        val result = AppConfig(nodes = listOf(original, other))
            .withEditedNode(original, original.copy(server = "changed.example"))
        assertEquals("changed.example", result.nodes[0].server)
        assertEquals(other, result.nodes[1])
    }
}
