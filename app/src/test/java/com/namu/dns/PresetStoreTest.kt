package com.namu.dns

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 3.9.0：规则方案的序列化兼容与「当前命中哪个方案」的判定。 */
class PresetStoreTest {
    private fun routing(
        mode: String = "rules",
        final: String = "proxy",
        local: Boolean = true,
    ) = PresetStore.Routing(mode, mode == "dns_only", final, local)

    private fun preset(name: String, vararg items: Pair<String, Boolean>, r: PresetStore.Routing? = routing()) =
        PresetStore.Preset(
            id = name,
            name = name,
            createdAt = 1L,
            items = items.map { PresetStore.Item(it.first, it.second) },
            routing = r,
        )

    private fun current(vararg items: Pair<String, Boolean>) =
        items.map { PresetStore.Item(it.first, it.second) }

    @Test
    fun routingRoundTripKeepsAllFields() {
        val r = PresetStore.Routing("global", false, "direct", localRulesEnabled = false)
        val json = preset("a", r = r).toJson()
        val back = PresetStore.Preset.fromJson(json)
        assertEquals(r, back.routing)
        assertEquals("a", back.name)
    }

    @Test
    fun legacyPresetWithoutRoutingLoadsAsNull() {
        val json = JSONObject().put("id", "old").put("name", "旧").put("items", JSONArray())
        assertNull(PresetStore.Preset.fromJson(json).routing)
        // 重新保存时不写 routing 段，旧版本读取仍然兼容。
        assertFalse(PresetStore.Preset.fromJson(json).toJson().has("routing"))
    }

    @Test
    fun activeWhenItemsAndRoutingMatch() {
        val p = preset("日常", "m1" to true, "r1" to false)
        val hit = PresetStore.activePreset(listOf(p), current("m1" to true, "r1" to false), routing())
        assertEquals(p, hit)
    }

    @Test
    fun inactiveWhenAnySwitchDiffersOrRoutingDiffers() {
        val p = preset("日常", "m1" to true, "r1" to false)
        assertNull(PresetStore.activePreset(listOf(p), current("m1" to false, "r1" to false), routing()))
        assertNull(PresetStore.activePreset(listOf(p), current("m1" to true, "r1" to false), routing(final = "direct")))
    }

    @Test
    fun newItemsNotInPresetDoNotBreakMatch() {
        val p = preset("日常", "m1" to true, "r1" to false)
        val hit = PresetStore.activePreset(
            listOf(p),
            current("m1" to true, "r1" to false, "new" to true),
            routing(),
        )
        assertEquals(p, hit)
    }

    @Test
    fun reorderedItemsBreakMatch() {
        val p = preset("日常", "m1" to true, "r1" to true)
        assertNull(PresetStore.activePreset(listOf(p), current("r1" to true, "m1" to true), routing()))
    }

    @Test
    fun deletedItemsAreIgnoredAndPruned() {
        val p = preset("日常", "m1" to true, "gone" to false)
        assertNotNull(PresetStore.activePreset(listOf(p), current("m1" to true), routing()))
        val pruned = PresetStore.prune(listOf(p), setOf("m1"))
        assertEquals(listOf("m1"), pruned.single().items.map { it.id })
    }

    @Test
    fun legacyPresetIgnoresRoutingWhenMatching() {
        val p = preset("旧", "m1" to true, r = null)
        assertTrue(PresetStore.activePreset(listOf(p), current("m1" to true), routing(final = "block")) != null)
    }

    @Test
    fun ambiguousMatchWithoutAppliedIdIsCustom() {
        val a = preset("A", "m1" to true)
        val b = preset("B", "m1" to true)
        // 4.0.5：无应用记录且多方案同时匹配 → 自定义，不再自动挑第一个（修「方案自动切换」）。
        assertNull(PresetStore.activePreset(listOf(a, b), current("m1" to true), routing()))
    }

    @Test
    fun appliedIdSticksAcrossDrift() {
        val a = preset("A", "m1" to true)
        val b = preset("B", "m1" to true)
        // 有应用记录就只认这份，即使别的方案也匹配。
        assertEquals(b, PresetStore.activePreset(listOf(a, b), current("m1" to true), routing(), appliedId = b.id))
        // 4.0.6：方案名 sticky——漂移（关了一个源）后仍显示该方案，不跳自定义、不跳别的方案；
        // 但 drifted 标出「已修改」。
        val shown = PresetStore.activePreset(listOf(a, b), current("m1" to false), routing(), appliedId = b.id)
        assertEquals(b, shown)
        assertTrue(PresetStore.drifted(b, current("m1" to false), routing()))
        assertFalse(PresetStore.drifted(b, current("m1" to true), routing()))
    }
}
