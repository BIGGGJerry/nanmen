package com.namu.dns

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * 回滚快照必须绑定规则内容：上一版 JSON 只存路径时，规则文件被新版覆盖，
 * 重放旧 JSON 实际加载的是新规则（回滚看着成功、跑的是错规则）。
 */
class RollbackSnapshotTest {
    @get:Rule
    val tmp = TemporaryFolder()

    private fun nativeJson(rule: File): String = JSONObject().apply {
        put("ads_files", JSONArray().put(rule.absolutePath))
        put("ads_file_labels", JSONObject().put(rule.absolutePath, "本地拦截"))
        put("cn_domains_file", File(tmp.root, "cn_domains.txt").absolutePath)
    }.toString()

    @Test
    fun frozenJsonKeepsOldRuleContentAfterFileOverwritten() {
        val live = File(tmp.root, "rules").apply { mkdirs() }.resolve("ads.rules")
        live.writeText("example.com\n")
        val frozenJson = ConfigStore.freezeRollbackRules(File(tmp.root, "rollback"), nativeJson(live))

        // 新版覆盖同一个规则文件路径
        live.writeText("newexample.com\n")

        val frozen = JSONObject(frozenJson).getJSONArray("ads_files").getString(0)
        assertFalse("快照不能仍指向会被覆盖的实时文件", frozen == live.absolutePath)
        assertEquals("example.com\n", File(frozen).readText())
        assertEquals(
            "本地拦截",
            JSONObject(frozenJson).getJSONObject("ads_file_labels").getString(frozen),
        )
    }

    @Test
    fun freezingTwiceReusesSnapshotWithSameContent() {
        val live = File(tmp.root, "ads.rules").apply { writeText("a.com\n") }
        val dir = File(tmp.root, "rollback")
        val first = ConfigStore.freezeRollbackRules(dir, nativeJson(live))
        val second = ConfigStore.freezeRollbackRules(dir, nativeJson(live))
        assertEquals(first, second)
        assertEquals(1, dir.listFiles { f -> f.name.endsWith(".rule") }?.size)
    }

    @Test
    fun missingRuleFileFallsBackToOriginalPath() {
        val missing = File(tmp.root, "gone.rules")
        val json = ConfigStore.freezeRollbackRules(File(tmp.root, "rollback"), nativeJson(missing))
        assertEquals(missing.absolutePath, JSONObject(json).getJSONArray("ads_files").getString(0))
        assertTrue(File(tmp.root, "rollback").isDirectory)
    }
}
