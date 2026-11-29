package com.namu.dns

import com.namu.dns.core.config.REMOTE_RULE_SOURCE
import org.junit.Assert.assertEquals
import org.junit.Test

/** 3.8.4：规则源重排必须同步重排 cfg.rules 的引用行槽位，优先级才真生效。 */
class RuleSourceReorderTest {
    private fun ref(value: String) = RuleItem("RULE-SET", value, "proxy", source = REMOTE_RULE_SOURCE)
    private fun hand(value: String) = RuleItem("DOMAIN-SUFFIX", value, "direct")

    @Test
    fun referenceSlotsFollowSourceOrder() {
        val rules = listOf(hand("a.com"), ref("setB"), hand("b.com"), ref("setA"), ref("setC"))
        val order = listOf(
            RuleSource(id = "setA", url = "https://x/a"),
            RuleSource(id = "setB", url = "https://x/b"),
            RuleSource(id = "setC", url = "https://x/c"),
        )
        val out = ConfigStore.reorderRuleSetReferences(rules, order)
        assertEquals(listOf("a.com", "setA", "b.com", "setB", "setC"), out.map { it.value })
        assertEquals(listOf("DOMAIN-SUFFIX", "RULE-SET", "DOMAIN-SUFFIX", "RULE-SET", "RULE-SET"), out.map { it.type })
    }

    @Test
    fun matchesByUrlAndKeepsHandwrittenSlots() {
        val rules = listOf(ref("https://x/b"), hand("keep.com"), ref("https://x/a"))
        val order = listOf(
            RuleSource(id = "ia", url = "https://x/a"),
            RuleSource(id = "ib", url = "https://x/b"),
        )
        val out = ConfigStore.reorderRuleSetReferences(rules, order)
        assertEquals(listOf("https://x/a", "keep.com", "https://x/b"), out.map { it.value })
    }

    @Test
    fun singleReferenceAndNonRemoteUntouched() {
        val rules = listOf(ref("setA"), hand("a.com"))
        assertEquals(rules, ConfigStore.reorderRuleSetReferences(rules, listOf(RuleSource(id = "setA", url = "u"))))
        val local = listOf(RuleItem("RULE-SET", "setB", "proxy", source = "Clash 导入"), ref("setA"))
        val order = listOf(RuleSource(id = "setA", url = "ua"), RuleSource(id = "setB", url = "ub"))
        assertEquals(local, ConfigStore.reorderRuleSetReferences(local, order))
    }

    @Test
    fun domainSetReferencesReorderToo() {
        val rules = listOf(
            RuleItem("DOMAIN-SET", "setB", "direct", source = REMOTE_RULE_SOURCE),
            RuleItem("DOMAIN-SET", "setA", "direct", source = REMOTE_RULE_SOURCE),
        )
        val order = listOf(RuleSource(id = "setA", url = "ua"), RuleSource(id = "setB", url = "ub"))
        assertEquals(listOf("setA", "setB"), ConfigStore.reorderRuleSetReferences(rules, order).map { it.value })
    }
}