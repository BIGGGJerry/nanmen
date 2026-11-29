package com.namu.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

/**
 * 3.9.3 规则集展开缓存：正文没变不重复解析，正文变了必须换 key。
 * 缓存只存 type/value/noResolve，策略与来源由调用方每次重新绑定，
 * 避免「同一份正文被不同策略引用时读到上一条的策略」。
 */
class RuleSetExpandCacheTest {
    private fun tempDir(): File = Files.createTempDirectory("namu-expand").toFile()

    private val content = """
        # NAME: 广告拦截
        DOMAIN-SUFFIX,tracked.example
        DOMAIN-REGEX,^ads{1,3}\.example$
        IP-CIDR,10.0.0.0/8,no-resolve
        URL-REGEX,^https://x,REJECT
    """.trimIndent()

    @Test
    fun second_expand_reads_cache_and_rebinds_action() {
        val dir = tempDir()
        val first = RuleSetExpander.expandDetailed("RULE-SET", content, "block", "来源A", dir)
        assertTrue("缓存目录应写出文件", dir.listFiles()?.isNotEmpty() == true)
        val second = RuleSetExpander.expandDetailed("RULE-SET", content, "proxy", "来源B", dir)
        assertEquals(first.items.map { it.type to it.value }, second.items.map { it.type to it.value })
        assertEquals(first.skipped, second.skipped)
        assertEquals(first.format, second.format)
        // 策略与来源按本次调用重新绑定，不会沿用缓存里的旧值
        assertTrue(second.items.all { it.action == "proxy" && it.source == "来源B" })
    }

    @Test
    fun changed_content_misses_cache() {
        val dir = tempDir()
        RuleSetExpander.expandDetailed("RULE-SET", content, "block", "s", dir)
        val changed = RuleSetExpander.expandDetailed(
            "RULE-SET",
            content + "\nDOMAIN,added.example\n",
            "block",
            "s",
            dir,
        )
        assertTrue(changed.items.any { it.value == "added.example" })
    }

    @Test
    fun http_sinks_are_cached_without_changing_result() {
        val dir = tempDir()
        val first = RuleSetExpander.expandHttpSinks("RULE-SET", content, "s", dir)
        val second = RuleSetExpander.expandHttpSinks("RULE-SET", content, "s", dir)
        assertEquals(1, first.size)
        assertEquals(first.map { it.type to it.value }, second.map { it.type to it.value })
        assertEquals("URL-REGEX", first[0].type)
        // 评审 R3：动作不能丢。首次解析与命中缓存都必须带 REJECT，
        // 否则内核会以「规则缺有效动作」跳过它，表现为首次生效、重启失效。
        assertEquals("REJECT", first[0].action)
        assertEquals("REJECT", second[0].action)
    }

    @Test
    fun cache_round_trip_keeps_each_rules_action() {
        val res = RuleSetExpander.ExpandResult(
            items = listOf(
                RuleItem("URL-REGEX", "^https://x", "REJECT", "s"),
                RuleItem("USER-AGENT", "*BadBot*", "REJECT-TINYGIF", "s"),
                RuleItem("DOMAIN-SUFFIX", "a.example", "DIRECT", "s"),
            ),
            format = "http-sinks",
            skipped = 0,
            note = null,
        )
        val decoded = RuleSetExpandCache.decode(RuleSetExpandCache.encode(res))
        assertNotNull(decoded)
        assertEquals(
            listOf("REJECT", "REJECT-TINYGIF", "DIRECT"),
            decoded!!.items.map { it.action },
        )
    }

    @Test
    fun content_without_http_types_short_circuits() {
        val dir = tempDir()
        val sinks = RuleSetExpander.expandHttpSinks(
            "RULE-SET",
            "DOMAIN-SUFFIX,a.example\nDOMAIN,b.example\n",
            "s",
            dir,
        )
        assertTrue(sinks.isEmpty())
        // 预筛未命中时不该写缓存文件
        assertTrue(dir.listFiles().isNullOrEmpty())
    }

    @Test
    fun escaping_round_trip_keeps_backslashes_and_separators() {
        val res = RuleSetExpander.ExpandResult(
            items = listOf(
                RuleItem("DOMAIN-REGEX", "^a\tb\\\\c$", "", noResolve = true),
                RuleItem("DOMAIN-KEYWORD", "含,逗号|竖线", "", noResolve = false),
            ),
            format = "text",
            skipped = 3,
            note = "跳过 3 行\n换行也要保留",
        )
        val decoded = RuleSetExpandCache.decode(RuleSetExpandCache.encode(res))
        assertNotNull(decoded)
        assertEquals(res.format, decoded!!.format)
        assertEquals(res.skipped, decoded.skipped)
        assertEquals(res.note, decoded.note)
        assertEquals(res.items.map { it.type to it.value }, decoded.items.map { it.type to it.value })
        assertTrue(decoded.items[0].noResolve)
    }

    @Test
    fun corrupt_cache_is_a_miss_not_a_wrong_result() {
        val dir = tempDir()
        val id = RuleSetExpandCache.key("rules", "RULE-SET", "block", content)
        File(dir, "$id.txt").writeText("garbage\nnot-a-cache\n")
        val res = RuleSetExpander.expandDetailed("RULE-SET", content, "block", "s", dir)
        assertTrue(res.items.isNotEmpty())
        assertNull(RuleSetExpandCache.decode("garbage"))
    }

}
