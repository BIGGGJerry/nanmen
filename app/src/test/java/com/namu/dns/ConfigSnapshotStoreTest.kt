package com.namu.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class ConfigSnapshotStoreTest {
    @get:Rule
    val tmp = TemporaryFolder()

    @Test
    fun `selection does not snapshot and config history is capped at ten`() {
        val configs = File(tmp.root, "configs")
        val snapshots = File(tmp.root, "snapshots")
        val name = ConfigFileStore.DEFAULT_NAME
        val base = AppConfig(
            nodes = listOf(NodeInfo(name = "A", type = "socks5", server = "127.0.0.1", port = 1080)),
            selected = "A",
        )
        assertTrue(ConfigFileStore.saveIn(configs, snapshots, name, base))
        assertTrue(ConfigFileStore.saveIn(configs, snapshots, name, base.copy(selected = "other")))
        assertEquals(0, ConfigSnapshotStore.listIn(snapshots).size)
        repeat(12) { index ->
            assertTrue(ConfigFileStore.saveIn(configs, snapshots, name, base.copy(dnsHeaderName = "X-Test-$index")))
        }
        assertEquals(ConfigSnapshotStore.MAX_SNAPSHOTS, ConfigSnapshotStore.listIn(snapshots).size)
    }
}
