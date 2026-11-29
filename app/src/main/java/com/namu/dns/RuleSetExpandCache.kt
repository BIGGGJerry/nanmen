package com.namu.dns

import java.io.File
import java.security.MessageDigest

/**
 * 规则集展开结果的落盘缓存（3.9.3）。
 *
 * 分流规则集已改为内核直读文件，壳层不再为下发而展开；但同步计数、
 * 模块诊断和 MITM 下沉（URL-REGEX/USER-AGENT）仍要扫正文。十万条正文
 * 每次重新解析仍然可观，所以按「格式版本 + 类型 + 策略 + 正文哈希」缓存：
 * 正文没变直接读缓存，变了自然换 key，不会读到旧结果。
 *
 * 缓存文件是纯文本，值里的反斜杠/制表/换行都转义过，解析失败按未命中处理，
 * 绝不让坏缓存改变规则语义。
 */
object RuleSetExpandCache {
    /** 解析口径变化时必须提升；旧文件会因 key 变化自然失效。 */
    private const val FORMAT_VERSION = "3.9.6-r1"

    /** 目录里最多保留的缓存条目数，超出按最后修改时间淘汰。 */
    private const val MAX_ENTRIES = 48

    /** 进程内一级缓存：同一次应用里同一个规则集可能被多处读取。 */
    private const val MEMO_ENTRIES = 8

    fun directory(context: android.content.Context): File =
        File(context.filesDir, "ruleset_expand")

    fun key(tag: String, kind: String, action: String, content: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$FORMAT_VERSION\u0000$tag\u0000$kind\u0000$action\u0000$content".toByteArray())
        return digest.joinToString("") { "%02x".format(it) }.take(32)
    }

    private val memo = object : LinkedHashMap<String, RuleSetExpander.ExpandResult>(MEMO_ENTRIES, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, RuleSetExpander.ExpandResult>) =
            size > MEMO_ENTRIES
    }

    /// 进程内键带上目录：同一份正文落到两个缓存目录时，两边都要真的写出去。
    private fun memoKey(id: String, dir: File?) = id + "@" + (dir?.absolutePath ?: "")

    fun lookup(dir: File?, tag: String, kind: String, action: String, content: String): RuleSetExpander.ExpandResult? {
        val id = key(tag, kind, action, content)
        synchronized(memo) { memo[memoKey(id, dir)]?.let { return it } }
        if (dir == null) return null
        val file = File(dir, "$id.txt")
        if (!file.exists() || file.length() == 0L) return null
        val parsed = runCatching { decode(file.readText()) }.getOrNull() ?: return null
        synchronized(memo) { memo[memoKey(id, dir)] = parsed }
        return parsed
    }

    fun store(
        dir: File?,
        tag: String,
        kind: String,
        action: String,
        content: String,
        result: RuleSetExpander.ExpandResult,
    ) {
        val id = key(tag, kind, action, content)
        synchronized(memo) { memo[memoKey(id, dir)] = result }
        if (dir == null) return
        runCatching {
            dir.mkdirs()
            val text = encode(result)
            val temporary = File.createTempFile(".$id-", ".tmp", dir)
            temporary.writeText(text)
            if (!temporary.renameTo(File(dir, "$id.txt"))) {
                File(dir, "$id.txt").delete()
                temporary.renameTo(File(dir, "$id.txt"))
            }
            prune(dir)
        }.onFailure {
            android.util.Log.w("NamuRules", "规则集展开缓存写入失败：${it.message}")
        }
    }

    private fun prune(dir: File) {
        val files = dir.listFiles { f -> f.isFile && f.name.endsWith(".txt") } ?: return
        if (files.size <= MAX_ENTRIES) return
        files.sortedBy { it.lastModified() }
            .take(files.size - MAX_ENTRIES)
            .forEach { it.delete() }
    }

    internal fun encode(result: RuleSetExpander.ExpandResult): String = buildString {
        append("NAMU-EXPAND\t").append(FORMAT_VERSION).append('\n')
        append("format\t").append(escape(result.format)).append('\n')
        append("skipped\t").append(result.skipped).append('\n')
        append("note\t").append(escape(result.note ?: "")).append('\n')
        result.items.forEach { item ->
            append("rule\t")
            append(escape(item.type)).append('\t')
            append(escape(item.value)).append('\t')
            // 动作必须落盘：HTTP 两类（URL-REGEX / USER-AGENT）的 REJECT 是靠这条
            // 动作生效的，读回来变空串内核会直接跳过，表现为「首次生效、重启失效」。
            append(escape(item.action)).append('\t')
            append(if (item.noResolve) "1" else "0").append('\n')
        }
    }

    internal fun decode(text: String): RuleSetExpander.ExpandResult? {
        val lines = text.lineSequence().toList()
        if (lines.size < 5 || !lines[0].startsWith("NAMU-EXPAND\t")) return null
        var format = ""
        var skipped = 0
        var note: String? = null
        val items = mutableListOf<RuleItem>()
        for (line in lines.drop(1)) {
            val parts = line.split('\t')
            when (parts[0]) {
                "format" -> format = unescape(parts.getOrElse(1) { "" })
                "skipped" -> skipped = parts.getOrElse(1) { "0" }.toIntOrNull() ?: 0
                "note" -> note = unescape(parts.getOrElse(1) { "" }).ifEmpty { null }
                "rule" -> {
                    // 新格式 5 列（带 action），旧格式 4 列按空动作读（key 含版本号，正常不会命中）。
                    if (parts.size < 4) return null
                    val hasAction = parts.size >= 5
                    items.add(
                        RuleItem(
                            type = unescape(parts[1]),
                            value = unescape(parts[2]),
                            action = if (hasAction) unescape(parts[3]) else "",
                            noResolve = (if (hasAction) parts[4] else parts[3]) == "1",
                        ),
                    )
                }
            }
        }
        return RuleSetExpander.ExpandResult(items, format, skipped, note)
    }

    private fun escape(text: String): String = buildString {
        text.forEach { c ->
            when (c) {
                '\\' -> append("\\\\")
                '\t' -> append("\\t")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                else -> append(c)
            }
        }
    }

    private fun unescape(text: String): String = buildString {
        var i = 0
        while (i < text.length) {
            val c = text[i]
            if (c == '\\' && i + 1 < text.length) {
                when (text[i + 1]) {
                    '\\' -> { append('\\'); i += 2 }
                    't' -> { append('\t'); i += 2 }
                    'n' -> { append('\n'); i += 2 }
                    'r' -> { append('\r'); i += 2 }
                    else -> { append(c); i += 1 }
                }
            } else {
                append(c)
                i += 1
            }
        }
    }
}
