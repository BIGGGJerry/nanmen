package com.namu.dns

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RuleContentGuardTest {

    @Test
    fun `http 200 error json is rejected instead of parsed as a domain`() {
        // 评审 R4：错误正文能过「非空 + 行数」，还能被 expander 回落到文本解析成
        // 一条 DOMAIN，导致 items 非空、旧缓存被覆盖。守卫必须判 0 条。
        assertEquals(0, RuleContentGuard.count("""{"error":"upstream 500"}"""))
        assertEquals(0, RuleContentGuard.count("""{"code":-1,"message":"Rate limited"}"""))
        assertEquals(0, RuleContentGuard.count("""{"rules":[]}"""))
        // 带非域名条件整条跳过，也不计数。
        assertEquals(0, RuleContentGuard.count("""{"rules":[{"ip_cidr":["1.1.1.1/32"]}]}"""))
    }

    @Test
    fun `valid sing-box source json counts domain entries`() {
        val text = """{"rules":[{"domain_suffix":[".example.com",".foo.org"]},{"domain":["bar.com"]}]}"""
        assertEquals(3, RuleContentGuard.count(text))
    }

    @Test
    fun `html error page is rejected`() {
        assertEquals(0, RuleContentGuard.count("<html><body>502 Bad Gateway</body></html>"))
        assertEquals(0, RuleContentGuard.count("<!DOCTYPE html><html><head><title>404</title></head></html>"))
    }

    @Test
    fun `domain set and adguard text are accepted`() {
        // DOMAIN-SET 纯域名集（真实订阅格式：前导点后缀 + 裸域名 + 注释头）。
        val domainSet = """
            #!name=直连域名集
            .0.zone
            .00.net
            example.com
        """.trimIndent()
        assertEquals(3, RuleContentGuard.count(domainSet, "DOMAIN-SET"))

        // AdGuard 语法：|| 锚点、@@ 例外、$ 条件、元素隐藏。
        val adguard = """
            ||ads.example.com^
            @@||good.example.com^
            ||track.example.org^${'$'}third-party
            example.net##.banner
        """.trimIndent()
        val n = RuleContentGuard.count(adguard)
        assertTrue("AdGuard 规则应被识别，实际 $n", n >= 3)
    }

    @Test
    fun `surge style rule lines are accepted`() {
        val text = """
            DOMAIN-SUFFIX,google.com,PROXY
            DOMAIN,api.example.com,DIRECT
            IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
            GEOIP,CN,DIRECT
        """.trimIndent()
        assertEquals(4, RuleContentGuard.count(text))
    }

    @Test
    fun `hosts style list is accepted`() {
        // 内核 add_line 认这三个黑洞地址；同步校验不能把纯 hosts 列表拒掉。
        val hosts = """
            0.0.0.0 ads.example.com
            127.0.0.1 tracker.example.org
            ::1 metrics.example.net
        """.trimIndent()
        assertEquals(3, RuleContentGuard.count(hosts))
    }

    @Test
    fun `prose is not mistaken for rules`() {
        assertEquals(0, RuleContentGuard.count("Service Unavailable"))
        assertEquals(0, RuleContentGuard.count("{\"data\": null}"))
    }

    @Test
    fun `pure hosts rule set counts by dns filter not routing expander`() {
        // 评审：`0.0.0.0 ads.example` 能过分流守卫（hosts 行），却被分流解析器跳过，
        // 同步时报零条。DNS 侧必须按内核 add_line 口径计数。
        val hosts = """
            0.0.0.0 ads.example.com
            127.0.0.1 tracker.foo.net
            ::1 metrics.bar.org
        """.trimIndent()
        assertEquals(3, DnsRuleContent.count(hosts))
        assertEquals(0, RuleSetExpander.expandDetailed("RULE-SET", hosts, "REJECT", "hosts", null).items.size)
    }

    @Test
    fun `dns rule count skips what the kernel skips`() {
        val text = """
            # 注释
            ! adblock 注释
            [Adblock Plus 2.0]
            ||ads.example.com^
            @@||allow.example.com^
            0.0.0.0 ads.example.com
            /banner/
            *.wildcard.com
            ad-banner
            example.com
        """.trimIndent()
        // 计数：||ads、@@allow、hosts、裸域名 = 4；正则/通配/纯关键词跳过。
        assertEquals(4, DnsRuleContent.count(text))
    }

    @Test
    fun `dns rule count accepts loon rule lines`() {
        // 4.0.6：广告 MITM 补充表是 Loon 规则行格式，域名类计数、IP/URL 类跳过。
        val text = """
            # NAME: 广告拦截（MITM 补充）
            DOMAIN-KEYWORD,-logging.nextmedia.com
            DOMAIN-KEYWORD,adserv
            DOMAIN-SUFFIX,.tracker.net
            DOMAIN,exact.example.com
            DOMAIN-SUFFIX,policy.example.com,REJECT
            IP-CIDR,192.0.2.0/24,no-resolve
            URL-REGEX,^https://example\.com/ads/
        """.trimIndent()
        // 2 KEYWORD + 2 SUFFIX + 1 DOMAIN = 5；IP-CIDR/URL-REGEX 不计。
        assertEquals(5, DnsRuleContent.count(text))
    }

    @Test
    fun `dns rule count strips loon policy and keeps regex dollar`() {
        // 4.0.7：真实 Loon 行几乎都带第三段策略，必须剥掉再取值；
        // 正则里的 `$` 是行尾锚，不能被当成 adblock 修饰符截断；
        // DIRECT/PROXY 是白名单——域名类仍算可识别规则，keyword/regex 白名单不计拦截条数。
        val text = """
            #!name=广告拦截（MITM 补充）
            DOMAIN-KEYWORD,adserv,REJECT
            DOMAIN-SUFFIX,.tracker.net,REJECT
            DOMAIN,white.example.com,DIRECT
            DOMAIN-REGEX,^ad{1,3}s\.foo\.com$,REJECT
            DOMAIN-REGEX,^allow\.foo\.com$,DIRECT
            DOMAIN-KEYWORD,allowme,DIRECT
            IP-CIDR,192.0.2.0/24,no-resolve
            DOMAIN-SUFFIX,tail.example.com,REJECT,no-resolve
        """.trimIndent()
        // KEYWORD(adserv) + SUFFIX(tracker) + DOMAIN(white) + REGEX(ad{1,3}s) + SUFFIX(tail) = 5
        assertEquals(5, DnsRuleContent.count(text))
    }
}
