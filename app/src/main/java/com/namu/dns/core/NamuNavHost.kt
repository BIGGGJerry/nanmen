package com.namu.dns.core

import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.runtime.compositionLocalOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.animation.core.tween
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material3.Icon
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.layer.drawLayer
import androidx.compose.ui.graphics.rememberGraphicsLayer
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInRoot
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.navigation.NavBackStackEntry
import androidx.navigation.NavDestination
import androidx.navigation.NavGraphBuilder
import androidx.navigation.NavHostController
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.toRoute
import com.namu.dns.AppConfig
import com.namu.dns.NodeInfo
import com.namu.dns.UiPrefs
import com.namu.dns.core.ConfigSection
import com.namu.dns.ui.OnboardingScreen
import com.namu.dns.ui.AdvancedSettingsScreen
import com.namu.dns.ui.ConfigDetailScreen
import com.namu.dns.ui.ConfigScreen
import com.namu.dns.ui.ConfigSectionScreen
import com.namu.dns.ui.DataAnalyticsScreen
import com.namu.dns.ui.DataScreen
import com.namu.dns.ui.DetailChrome
import com.namu.dns.ui.DiagnosticsScreen
import com.namu.dns.ui.DnsLogsScreen
import com.namu.dns.ui.FirstRunVpnGuide
import com.namu.dns.ui.HomeScreen
import com.namu.dns.ui.LogsScreen
import com.namu.dns.ui.MitmScreen
import com.namu.dns.ui.ModuleDetailScreen
import com.namu.dns.ui.ModulesScreen
import com.namu.dns.ui.NodeEditScreen
import com.namu.dns.ui.NamuColors
import com.namu.dns.ui.NamuTokens
import com.namu.dns.ui.RoutingScreen
import com.namu.dns.ui.ScanScreen
import com.namu.dns.ui.SettingsScreen
import com.namu.dns.ui.QuickEditScreen
import com.namu.dns.ui.ShadowTopBar
import com.namu.dns.ui.SyncRuleSourcesAction

internal val LocalDockClearance = compositionLocalOf { 0.dp }

/** 外壳入口：Scaffold + NavHost；顶栏/底栏跟随当前类型安全路由联动。 */
@Composable
fun NamuAppShell(
    onToggle: () -> Unit,
    onRestart: () -> Unit,
    openNodes: Boolean = false,
    onNodesConsumed: () -> Unit = {},
) {
    val vm: AppViewModel = viewModel()
    CompositionLocalProvider(LocalAppContainer provides vm.container) {
        // B4 首启引导：未完成时先显示三页引导，完成/跳过后进入主界面。
        if (!UiPrefs.onboardingDone) {
            OnboardingScreen(onFinish = { UiPrefs.setOnboardingDone(true) })
            return@CompositionLocalProvider
        }
        val container = vm.container
        val runtimeState by container.runtime.state.collectAsStateWithLifecycle()
        // U4：首次 VPN 全屏引导只出现一次；授权/稍后都记为已读，之后用首页空态入口再次启动。
        if (!UiPrefs.vpnGuideDone && !runtimeState.connected) {
            FirstRunVpnGuide(
                onStart = {
                    UiPrefs.setVpnGuideDone(true)
                    onToggle()
                },
                onLater = { UiPrefs.setVpnGuideDone(true) },
            )
            return@CompositionLocalProvider
        }
        val navController = rememberNavController()
        // B1 通知「切换节点」入口：3.8.4 节点已并入首页，带 open_nodes extra 时直达首页。
        LaunchedEffect(openNodes) {
            if (openNodes) {
                navController.openMainTab(MainTab.Home)
                onNodesConsumed()
            }
        }
        val snackbar = remember { SnackbarHostState() }
        val entry by navController.currentBackStackEntryAsState()
        val destination = entry?.destination
        val tabs = MainTab.entries
        val currentTab = tabs.firstOrNull { destination.matches(it.route::class) }

        LaunchedEffect(Unit) {
            container.messages.messages.collect { snackbar.showSnackbar(it) }
        }
        val pageLayer = rememberGraphicsLayer()
        var pageOrigin by remember { mutableStateOf(Offset.Zero) }

        Scaffold(
            containerColor = NamuColors.Bg,
            snackbarHost = {
                SnackbarHost(snackbar) { data ->
                    Box(
                        Modifier.fillMaxWidth().padding(horizontal = 28.dp, vertical = 8.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        val snackbarShape = RoundedCornerShape(NamuTokens.RadiusMenu)
                        Surface(
                            shape = snackbarShape,
                            color = NamuColors.Floating,
                            shadowElevation = 4.dp,
                            modifier = Modifier.border(.5.dp, NamuColors.GlassRim.copy(alpha = .38f), snackbarShape),
                        ) {
                            Text(
                                data.visuals.message,
                                color = NamuColors.TextMain,
                                fontSize = 13.sp,
                                lineHeight = 17.sp,
                                modifier = Modifier.padding(horizontal = 18.dp, vertical = 11.dp),
                            )
                        }
                    }
                }
            },
            bottomBar = {
                if (currentTab != null) {
                    GlassDock(
                        tabs = tabs,
                        selected = currentTab,
                        pageLayer = pageLayer,
                        pageOrigin = { pageOrigin },
                        onSelect = navController::openMainTab,
                    )
                }
            },
        ) { padding ->
            val direction = LocalLayoutDirection.current
            val hasDock = currentTab != null
            Box(
                Modifier.fillMaxSize().padding(
                    start = padding.calculateStartPadding(direction),
                    end = padding.calculateEndPadding(direction),
                    top = padding.calculateTopPadding(),
                    bottom = if (hasDock) 0.dp else padding.calculateBottomPadding(),
                ).consumeWindowInsets(PaddingValues(top = padding.calculateTopPadding())),
                contentAlignment = Alignment.TopCenter,
            ) {
                val capture = if (hasDock) {
                    Modifier
                        .onGloballyPositioned { pageOrigin = it.positionInRoot() }
                        .drawWithContent {
                            pageLayer.record { this@drawWithContent.drawContent() }
                            drawLayer(pageLayer)
                        }
                } else {
                    Modifier
                }
                CompositionLocalProvider(LocalDockClearance provides
                    (if (hasDock) padding.calculateBottomPadding() else 0.dp)) {
                    NamuNavHost(
                        navController = navController,
                        onToggle = onToggle,
                        onRestart = onRestart,
                        modifier = Modifier.fillMaxHeight().widthIn(max = 640.dp).fillMaxWidth().then(capture),
                    )
                }
            }
        }
    }
}

/** 所有页面只在这里注册；屏幕内部不感知 NavController，回调由外壳映射成路由跳转。 */
@Composable
fun NamuNavHost(
    navController: NavHostController,
    onToggle: () -> Unit,
    onRestart: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val direction = if (LocalLayoutDirection.current == androidx.compose.ui.unit.LayoutDirection.Ltr) 1 else -1
    val container = LocalAppContainer.current
    NavHost(
        navController = navController,
        startDestination = HomeRoute,
        modifier = modifier.clipToBounds(),
        enterTransition = {
            val mainTransition = initialState.destination.isMainTab() && targetState.destination.isMainTab()
            if (mainTransition) {
                fadeIn(tween(140))
            } else {
                slideInHorizontally(tween(300)) { direction * it }
            }
        },
        exitTransition = {
            val mainTransition = initialState.destination.isMainTab() && targetState.destination.isMainTab()
            if (mainTransition) {
                fadeOut(tween(120))
            } else {
                slideOutHorizontally(tween(300)) { -direction * it / 4 }
            }
        },
        popEnterTransition = {
            val mainTransition = initialState.destination.isMainTab() && targetState.destination.isMainTab()
            if (mainTransition) {
                fadeIn(tween(140))
            } else {
                slideInHorizontally(tween(280)) { -direction * it / 4 }
            }
        },
        popExitTransition = {
            val mainTransition = initialState.destination.isMainTab() && targetState.destination.isMainTab()
            if (mainTransition) {
                fadeOut(tween(120))
            } else {
                slideOutHorizontally(tween(280)) { direction * it }
            }
        },
    ) {
        composable<HomeRoute> {
            HomeScreen(
                onToggle = onToggle,
                onRestart = onRestart,
                onOpenScan = { navController.navigate(ScanRoute) },
                onEditNode = { node ->
                    navController.navigate(NodeEditRoute(node.nodeId.ifBlank { node.name }))
                },
            )
        }
        composable<RoutingRoute> {
            RoutingScreen(
                onRestart = onRestart,
                onOpenSection = { section, name -> navController.navigate(ConfigSectionRoute(section, name)) },
                onOpenRaw = { name -> navController.navigate(QuickEditRoute(name)) },
            )
        }
        detail<DataRoute>(navController) {
            DataScreen(
                embedded = true,
                onOpenAnalytics = { navController.navigate(DataAnalyticsRoute(it)) },
                onOpenDiagnostics = { navController.navigate(DiagnosticsRoute) },
                onOpenMitmDetails = { navController.navigate(MitmRuntimeRoute) },
            )
        }
        detail<DataAnalyticsRoute>(navController) { entry ->
            DataAnalyticsScreen(
                section = entry.toRoute<DataAnalyticsRoute>().section,
                onRestart = onRestart,
                onStartVpn = onToggle,
            )
        }
        composable<SettingsRoute> {
            SettingsScreen(
                onOpenMitm = { navController.navigate(MitmRoute) },
                onOpenAdvanced = { navController.navigate(AdvancedSettingsRoute) },
                onOpenData = { navController.navigate(DataRoute) },
                onOpenConfig = {
                    navController.navigate(ConfigDetailRoute(container.settings.activeProfile.value))
                },
            )
        }
        detail<DiagnosticsRoute>(navController) {
            DiagnosticsScreen(
                onOpenRuntimeLogs = { navController.navigate(LogsRoute(LogKind.Runtime)) },
                onOpenDnsLogs = { navController.navigate(LogsRoute(LogKind.Dns)) },
            )
        }
        detail<AdvancedSettingsRoute>(navController) {
            AdvancedSettingsScreen(onRestart = onRestart)
        }
        detail<LogsRoute>(navController) { logsEntry ->
            when (logsEntry.toRoute<LogsRoute>().kind) {
                LogKind.Runtime -> LogsScreen()
                LogKind.Dns -> DnsLogsScreen()
            }
        }
        detail<ConfigDetailRoute>(navController) { entry ->
            val name = entry.toRoute<ConfigDetailRoute>().name
            ConfigDetailScreen(
                name = name,
                onOpenSection = { navController.navigate(ConfigSectionRoute(it, name)) },
                onOpenRaw = { navController.navigate(QuickEditRoute(name)) },
                onDeleted = { navController.popBackStack() },
            )
        }
        detail<NodeEditRoute>(navController) { entry ->
            val route = entry.toRoute<NodeEditRoute>()
            val config by container.settings.config.collectAsStateWithLifecycle()
            val node = config.nodes.firstOrNull { it.nodeId == route.nodeId }
                ?: config.nodes.firstOrNull { it.name == route.nodeId }
            if (node == null) {
                com.namu.dns.ui.DetailMissing("节点不存在或已被删除")
            } else {
                NodeEditScreen(
                    node = node,
                    existingNames = (config.nodes.filter { it.nodeId != node.nodeId || it.name != node.name }.map { it.name } +
                        config.proxyGroups.map { it.name }).toSet(),
                    selected = config.selected == node.name,
                    onSelect = {
                        container.nodes.select(node.name)
                        container.messages.show("已选择 ${node.name}")
                    },
                    onBack = { navController.popBackStack() },
                    onSave = { edited ->
                        var accepted = false
                        container.settings.update { current ->
                            current.withEditedNode(node, edited).also { accepted = it !== current }
                        }
                        if (accepted) {
                            container.messages.show("已保存 ${edited.name}")
                            if (container.runtime.current().connected) onRestart()
                            navController.popBackStack()
                        } else {
                            container.messages.show("保存失败：节点已删除或名称已被占用")
                        }
                    },
                    onDelete = {
                        val oldName = node.name
                        container.settings.update { current -> current.withoutNode(node) }
                        container.messages.show("已删除 $oldName")
                        if (container.runtime.current().connected) onRestart()
                        navController.popBackStack()
                    },
                )
            }
        }
        composable<QuickEditRoute> { entry ->
            DetailChrome {
                QuickEditScreen(name = entry.toRoute<QuickEditRoute>().name, onBack = { navController.popBackStack() })
            }
        }
        composable<ConfigSectionRoute> { entry ->
            val route = entry.toRoute<ConfigSectionRoute>()
            val content: @Composable () -> Unit = {
                ConfigSectionScreen(
                    route.section,
                    route.name,
                    onOpenCertificate = { navController.navigate(MitmRoute) },
                    onBack = { navController.popBackStack() },
                )
            }
            if (route.section == ConfigSection.General) {
                DetailChrome(content)
            } else {
                DetailDestination(
                    entry,
                    navController,
                    right = if (route.section == ConfigSection.Sources) {
                        { SyncRuleSourcesAction() }
                    } else {
                        null
                    },
                    content = content,
                )
            }
        }
        composable<ModulesRoute> {
            ModulesScreen(
                onRestart = onRestart,
                onOpenDetail = { navController.navigate(ModuleDetailRoute(it)) },
                onBack = null,
            )
        }
        detail<ModuleDetailRoute>(navController) { detailEntry ->
            ModuleDetailScreen(
                moduleId = detailEntry.toRoute<ModuleDetailRoute>().moduleId,
                onBack = { navController.popBackStack() },
            )
        }
        detail<MitmRoute>(navController) { MitmScreen(certificateOnly = true) }
        detail<MitmRuntimeRoute>(navController) { MitmScreen(certificateOnly = false) }
        detail<ScanRoute>(navController) {
            ScanScreen(onDone = { navController.popBackStack() })
        }
    }
}

private fun NavDestination.mainTabIndex(): Int = MainTab.entries.indexOfFirst { matches(it.route::class) }

private fun NavDestination.isMainTab(): Boolean = mainTabIndex() >= 0

private inline fun <reified T : Any> NavGraphBuilder.detail(
    navController: NavHostController,
    crossinline content: @Composable (NavBackStackEntry) -> Unit,
) {
    composable<T> { entry ->
        DetailDestination(entry, navController) { content(entry) }
    }
}

@Composable
private fun DetailDestination(
    entry: NavBackStackEntry,
    navController: NavHostController,
    right: (@Composable () -> Unit)? = null,
    content: @Composable () -> Unit,
) {
    DetailChrome {
        Column(Modifier.fillMaxSize()) {
            ShadowTopBar(
                title = titleFor(entry.destination, entry),
                left = {
                    NavIcon(Icons.AutoMirrored.Rounded.ArrowBack, "返回") {
                        navController.popBackStack()
                    }
                },
                right = right ?: {},
            )
            Box(Modifier.weight(1f).fillMaxWidth()) { content() }
        }
    }
}

private fun NavHostController.openMainTab(tab: MainTab) {
    navigate(tab.route) {
        popUpTo(graph.findStartDestination().id) { saveState = true }
        launchSingleTop = true
        restoreState = true
    }
}

private fun titleFor(destination: NavDestination?, entry: androidx.navigation.NavBackStackEntry?): String = when {
    destination.matches(HomeRoute::class) -> "南门 DNS"
    destination.matches(RoutingRoute::class) -> "配置"
    destination.matches(DataRoute::class) -> "数据"
    destination.matches(DataAnalyticsRoute::class) -> entry?.toRoute<DataAnalyticsRoute>()?.section?.title ?: "数据详情"
    destination.matches(ModulesRoute::class) -> "模块"
    destination.matches(ModuleDetailRoute::class) -> "模块详情"
    destination.matches(SettingsRoute::class) -> "设置"
    destination.matches(AdvancedSettingsRoute::class) -> "高级设置"
    destination.matches(DiagnosticsRoute::class) -> "日志与诊断"
    destination.matches(LogsRoute::class) ->
        if (entry?.toRoute<LogsRoute>()?.kind == LogKind.Dns) "DNS 查询" else "运行日志"
    destination.matches(ConfigDetailRoute::class) -> entry?.toRoute<ConfigDetailRoute>()?.name ?: "配置"
    destination.matches(QuickEditRoute::class) -> "快速编辑"
    destination.matches(NodeEditRoute::class) -> "编辑节点"
    destination.matches(ConfigSectionRoute::class) -> entry?.toRoute<ConfigSectionRoute>()
        ?.let {
            // 规则/规则集全局共享，标题不带方案名。
            if (it.section == ConfigSection.Rules || it.section == ConfigSection.Sources) it.section.title
            else "${it.section.title} · ${it.name}"
        } ?: "配置"
    destination.matches(MitmRoute::class) -> "MITM 管理"
    destination.matches(MitmRuntimeRoute::class) -> "MITM 运行详情"
    destination.matches(ScanRoute::class) -> "扫码导入"
    else -> "南门 DNS"
}

@Composable
private fun NavIcon(
    icon: ImageVector,
    desc: String,
    onClick: () -> Unit,
) {
    val interaction = remember { MutableInteractionSource() }
    Box(
        Modifier
            .size(44.dp)
            .clip(CircleShape)
            .clickable(interactionSource = interaction, indication = null) { onClick() },
        contentAlignment = Alignment.Center,
    ) {
        Icon(
            icon,
            contentDescription = desc,
            tint = NamuColors.TextMain,
            modifier = Modifier.size(23.dp),
        )
    }
}

/** Keep persistent identity and every name-based reference together when editing a node. */
internal fun AppConfig.withEditedNode(original: NodeInfo, edited: NodeInfo): AppConfig {
    fun matches(candidate: NodeInfo): Boolean = if (original.nodeId.isNotBlank()) {
        candidate.nodeId == original.nodeId
    } else candidate.name == original.name
    if (nodes.none(::matches)) return this
    // A concurrent import may introduce a conflicting name while the editor is open.
    if (edited.name != original.name &&
        (nodes.any { !matches(it) && it.name == edited.name } || proxyGroups.any { it.name == edited.name })) return this
    val renamed = edited.name != original.name
    fun rename(value: String): String = if (renamed && value == original.name) edited.name else value
    fun renameAction(value: String): String =
        if (renamed) replaceNodeActionTarget(value, original.name, edited.name) else value
    return copy(
        nodes = nodes.map { old ->
            if (!matches(old)) old else edited.copy(source = old.source, nodeId = old.nodeId, sid = old.sid)
        },
        selected = selected?.let(::rename),
        groupSelections = groupSelections.mapValues { (_, value) -> rename(value) },
        proxyGroups = proxyGroups.map { it.copy(members = it.members.map(::rename)) },
        rules = rules.map { it.copy(action = renameAction(it.action)) },
        finalPolicy = renameAction(finalPolicy),
    )
}

/** Remove a node and references to its display name from every persisted selection. */
internal fun AppConfig.withoutNode(original: NodeInfo): AppConfig {
    fun matches(candidate: NodeInfo): Boolean = if (original.nodeId.isNotBlank()) {
        candidate.nodeId == original.nodeId
    } else candidate.name == original.name
    if (nodes.none(::matches)) return this
    val oldName = original.name
    val remaining = nodes.filterNot(::matches)
    val fallback = remaining.firstOrNull()?.name
    return copy(
        nodes = remaining,
        selected = if (selected == oldName) fallback else selected,
        groupSelections = groupSelections.filterValues { it != oldName },
        proxyGroups = proxyGroups.map { group -> group.copy(members = group.members.filter { it != oldName }) },
        rules = rules.map { it.copy(action = replaceNodeActionTarget(it.action, oldName, null)) },
        finalPolicy = replaceNodeActionTarget(finalPolicy, oldName, null),
    )
}

/** Preserve action options; deleting a target returns to the configured default proxy policy. */
private fun replaceNodeActionTarget(value: String, oldName: String, newName: String?): String {
    val parts = value.split(',', limit = 2)
    val target = parts[0].trim()
    val builtins = setOf("direct", "dir", "proxy", "proxies", "block", "reject", "deny")
    val replacement = when {
        target == "node:$oldName" -> newName?.let { "node:$it" } ?: "proxy"
        target == oldName && target.lowercase() !in builtins -> newName ?: "proxy"
        else -> return value
    }
    return if (parts.size == 1) replacement else "$replacement,${parts[1]}"
}
