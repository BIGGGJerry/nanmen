package com.namu.dns

import android.content.Context
import java.io.File

/** 单配置安全网：只保存配置文本，不触碰全局节点库或选择槽。 */
object ConfigSnapshotStore {
    const val MAX_SNAPSHOTS = 10

    data class Snapshot(val file: File, val profile: String, val createdAt: Long)

    private fun dir(context: Context): File = File(context.filesDir, "config-snapshots")

    fun capture(context: Context, profile: String, text: String): Boolean =
        captureIn(dir(context), profile, text)

    internal fun captureIn(directory: File, profile: String, text: String): Boolean {
        if (text.isBlank()) return false
        if (!directory.exists()) directory.mkdirs()
        val safeProfile = ConfigFileStore.sanitize(profile).removeSuffix(".conf")
        val now = System.currentTimeMillis()
        val target = File(directory, "$safeProfile-$now-${System.nanoTime()}.snapshot")
        ConfigStore.writeAtomicPublic(target, text)
        val saved = runCatching { target.isFile && target.readText() == text }.getOrDefault(false)
        if (saved) prune(directory)
        return saved
    }

    fun list(context: Context): List<Snapshot> = listIn(dir(context))

    internal fun listIn(directory: File): List<Snapshot> =
        directory.listFiles { file -> file.isFile && file.name.endsWith(".snapshot") }
            .orEmpty()
            .sortedByDescending { it.lastModified() }
            .map { Snapshot(it, it.name.substringBefore('-'), it.lastModified()) }

    fun read(snapshot: Snapshot): String? = runCatching {
        if (snapshot.file.isFile) snapshot.file.readText() else null
    }.getOrNull()

    private fun prune(directory: File) {
        listIn(directory).drop(MAX_SNAPSHOTS).forEach { it.file.delete() }
    }
}
