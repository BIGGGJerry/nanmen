package com.namu.dns.core

import android.content.Context
import androidx.compose.runtime.staticCompositionLocalOf
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import com.namu.dns.Actions
import com.namu.dns.ConfigFileStore
import com.namu.dns.ApplyCoordinator
import com.namu.dns.ConfigStore
import com.namu.dns.GlobalRuleStore
import com.namu.dns.DnsDefaultsMigration
import com.namu.dns.MigrationReportStore
import com.namu.dns.NamuVpnService
import com.namu.dns.RuleSource
import com.namu.dns.core.config.ConfigPlugin
import com.namu.dns.core.repository.AndroidConfigFileGateway
import com.namu.dns.core.repository.ConfigRepository
import com.namu.dns.core.repository.DataStoreSettingsRepository
import com.namu.dns.core.repository.DefaultConfigRepository
import com.namu.dns.core.repository.DefaultLogRepository
import com.namu.dns.core.repository.DefaultNodeRepository
import com.namu.dns.core.repository.DefaultRuleRepository
import com.namu.dns.core.repository.DefaultHitRepository
import com.namu.dns.core.repository.ProfileMigration
import com.namu.dns.core.repository.DefaultStatsRepository
import com.namu.dns.core.repository.HitRepository
import com.namu.dns.core.repository.LogRepository
import com.namu.dns.core.repository.NodeRepository
import com.namu.dns.core.repository.RuleRepository
import com.namu.dns.core.repository.SettingsRepository
import com.namu.dns.core.repository.StatsRepository
import com.namu.dns.core.runtime.DefaultMessageRepository
import com.namu.dns.core.runtime.DefaultRuntimeRepository
import com.namu.dns.core.runtime.MessageRepository
import com.namu.dns.core.runtime.RuntimeRepository

/**
 * 手动 DI 容器：App 只保留 context + 这个入口。
 * config/settings 来自 DataStore；runtime/stats/logs 全部是 StateFlow。
 */
class AppContainer(val context: Context) {
    private val ioScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    val settings: SettingsRepository = DataStoreSettingsRepository(context)
    val config: ConfigRepository = DefaultConfigRepository(
        settings = settings,
        files = AndroidConfigFileGateway(context),
        onApplied = { cfg ->
            ConfigStore.rebuildModules(context, cfg)
            ApplyCoordinator.requestApply(context, "配置保存")
        },
        onAssetsImported = ::registerImportedAssets,
    )
    val nodes: NodeRepository = DefaultNodeRepository(settings)
    val rules: RuleRepository = DefaultRuleRepository(settings)
    val runtime: RuntimeRepository = DefaultRuntimeRepository()
    val messages: MessageRepository = DefaultMessageRepository()
    val stats: StatsRepository = DefaultStatsRepository(runtime)
    val hits: HitRepository = DefaultHitRepository(runtime)
    val logs: LogRepository = DefaultLogRepository(runtime)

    init {
        // 规则源 UI 条数绑内核实际加载数：每帧 stats 带回 per-source 计数，
        // 有变化才写 GlobalRuleStore，避免每秒落盘。
        ioScope.launch {
            stats.state.collect { ui -> bindKernelRuleCounts(ui.stats) }
        }
    }

    private fun bindKernelRuleCounts(s: com.namu.dns.StatsData) {
        if (s.ruleSources.isEmpty() && s.adsSources.isEmpty()) return
        val sources = GlobalRuleStore.state.ruleSets
        if (sources.isEmpty()) return
        var changed = false
        val next = sources.map { src ->
            val kernel = if (src.routingOnly) {
                s.ruleSources[src.id]
            } else {
                s.adsSources[ConfigStore.globalRuleSetFile(context, src.url).absolutePath]
            }
            if (kernel != null && kernel.toInt() != src.lines) {
                changed = true
                src.copy(lines = kernel.toInt())
            } else {
                src
            }
        }
        if (changed) {
            GlobalRuleStore.update(context) { it.copy(ruleSets = next) }
            // P2 分流页读 settings.config.ruleSources：内核实际条数同步回写 cfg，
            // update 内部无变化不落盘，可安全每帧调用。
            val byId = next.associateBy { it.id }
            settings.update { cur ->
                var cfgChanged = false
                val rs = cur.ruleSources.map { s ->
                    val k = byId[s.id]?.lines
                    if (k != null && k != s.lines) {
                        cfgChanged = true
                        s.copy(lines = k)
                    } else {
                        s
                    }
                }
                if (cfgChanged) cur.copy(ruleSources = rs) else cur
            }
        }
    }

    internal fun registerImportedAssets(plugins: List<ConfigPlugin>, ruleSets: List<RuleSource>): Boolean {
        val assets = Actions.registerConfigAssets(context, plugins, ruleSets) ?: return false
        if (assets.moduleIds.isNotEmpty() || assets.ruleSets.isNotEmpty()) {
            ioScope.launch {
                val modules = assets.moduleIds.takeIf { it.isNotEmpty() }?.let { Actions.syncConfigPlugins(it) }
                val rules = assets.ruleSets.takeIf { it.isNotEmpty() }?.let { Actions.syncRuleSources(it) }
                val updated = (modules?.updated ?: 0) + (rules?.updated ?: 0)
                val failures = modules?.errors.orEmpty().size + rules?.errors.orEmpty().size
                if (failures == 0) messages.show("已下载 $updated 个插件或规则集")
                else messages.show("已下载 $updated 个，$failures 个失败，可在模块页同步重试")
            }
        }
        return true
    }

    init {
        // 2.2：先迁移旧 .conf，再跑 ensureAssets。ensureAssets 里的 settings.update 会
        // 异步把当前配置写回 active .conf；若顺序反了，旧扁平文件可能先被整体覆盖。
        val migration = ConfigFileStore.migrateLegacy(context, settings.current())
        MigrationReportStore.record(context, migration)
        // 旧 Profile 中的组选择字段只作迁移输入；全局选择槽已建立后从文件中剔除。
        val profileMigration = runCatching { ProfileMigration.apply(context, settings.current()) }.getOrNull()
        // 迁移/恢复完成后，重新把 active .conf 套回内存，避免继续使用迁移前的 DataStore 快照。
        val profileChanged = profileMigration?.changedCount?.let { it > 0 } == true
        if (migration.migrated > 0 || migration.restored > 0 || migration.recovered > 0 || profileChanged) {
            val active = settings.activeConfigName()
            ConfigFileStore.loadInto(context, active, settings.current())?.let { settings.set(it) }
        }
        DnsDefaultsMigration.apply(context, settings)
        ConfigStore.ensureAssets(context, settings, config)
    }

    /** 服务状态切换后立即补一帧；JNI/JSON 解析始终在 IO，调用方可以在主线程安全触发。 */
    fun refreshRuntime() {
        ioScope.launch {
            stats.poll()
            hits.poll()
            logs.poll()
        }
    }

    fun nodeLabel(): String {
        val cfg = settings.current()
        return cfg.nodes.firstOrNull { it.name == cfg.selected }?.name
            ?: cfg.nodes.firstOrNull()?.name
            ?: "未选择节点"
    }
}

val LocalAppContainer = staticCompositionLocalOf<AppContainer> {
    error("AppContainer 未初始化：应在 NamuApp 中通过 CompositionLocalProvider 提供")
}
