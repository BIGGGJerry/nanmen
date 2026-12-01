package com.namu.dns.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.namu.dns.NodeInfo

/**
 * Node editor shown as a normal detail page (rather than the old information dialog).
 * The editor deliberately keeps the node identity/source fields untouched so editing a
 * subscription node does not create a duplicate entry in the global node library.
 */
@Composable
fun NodeEditScreen(
    node: NodeInfo,
    onBack: () -> Unit,
    onSave: (NodeInfo) -> Unit,
    onDelete: () -> Unit = {},
    existingNames: Set<String> = emptySet(),
    selected: Boolean = false,
    onSelect: () -> Unit = {},
) {
    var name by remember(node.nodeId, node.name) { mutableStateOf(node.name) }
    var server by remember(node.nodeId, node.server) { mutableStateOf(node.server) }
    var port by remember(node.nodeId, node.port) { mutableStateOf(node.port.toString()) }
    var method by remember(node.nodeId, node.method) { mutableStateOf(node.method.orEmpty()) }
    var password by remember(node.nodeId, node.password) { mutableStateOf(node.password.orEmpty()) }
    var uuid by remember(node.nodeId, node.uuid) { mutableStateOf(node.uuid.orEmpty()) }
    var sni by remember(node.nodeId, node.sni) { mutableStateOf(node.sni.orEmpty()) }
    var tls by remember(node.nodeId, node.tls) { mutableStateOf(node.tls) }
    var insecure by remember(node.nodeId, node.insecure) { mutableStateOf(node.insecure) }
    var wsPath by remember(node.nodeId, node.wsPath) { mutableStateOf(node.wsPath.orEmpty()) }
    var wsHost by remember(node.nodeId, node.wsHost) { mutableStateOf(node.wsHost.orEmpty()) }
    var flow by remember(node.nodeId, node.flow) { mutableStateOf(node.flow.orEmpty()) }
    var realityPublicKey by remember(node.nodeId, node.realityPublicKey) { mutableStateOf(node.realityPublicKey.orEmpty()) }
    var realityShortId by remember(node.nodeId, node.realityShortId) { mutableStateOf(node.realityShortId.orEmpty()) }
    var fingerprint by remember(node.nodeId, node.clientFingerprint) { mutableStateOf(node.clientFingerprint.orEmpty()) }
    var transport by remember(node.nodeId, node.transport) { mutableStateOf(node.transport.orEmpty()) }
    var grpcServiceName by remember(node.nodeId, node.grpcServiceName) { mutableStateOf(node.grpcServiceName.orEmpty()) }
    var grpcMultiMode by remember(node.nodeId, node.grpcMultiMode) { mutableStateOf(node.grpcMultiMode == true) }
    var mtu by remember(node.nodeId, node.mtu) { mutableStateOf(node.mtu?.toString().orEmpty()) }
    var presharedKey by remember(node.nodeId, node.presharedKey) { mutableStateOf(node.presharedKey.orEmpty()) }
    var allowedIps by remember(node.nodeId, node.allowedIps) { mutableStateOf(node.allowedIps.orEmpty()) }
    var portHop by remember(node.nodeId, node.portHop) { mutableStateOf(node.portHop.orEmpty()) }
    var group by remember(node.nodeId, node.group) { mutableStateOf(node.group) }
    var error by remember { mutableStateOf<String?>(null) }
    var confirmDelete by remember { mutableStateOf(false) }
    var udp by remember(node.nodeId, node.udp) { mutableStateOf(node.udp) }
    val isWireGuard = node.type in setOf("wireguard", "wg")
    val fixedTls = node.type in setOf("anytls", "hysteria2", "tuic")
    val supportsTransport = node.type in setOf("trojan", "vless", "vmess")
    val duplicateName = name.trim() != node.name && name.trim() in existingNames
    val invalidMtu = isWireGuard && mtu.isNotBlank() && (mtu.toIntOrNull() ?: 0) !in 576..1500
    val invalidObfs = node.type == "hysteria2" &&
        (method.isNotBlank() && (method.trim().lowercase() !in setOf("salamander", "gecko") || flow.isEmpty()))

    val valid = !duplicateName && !invalidMtu && !invalidObfs && name.isNotBlank() && server.isNotBlank() &&
        (port.toIntOrNull() ?: 0) in 1..65535 && when (node.type) {
            "ss", "trojan", "hysteria2", "anytls", "snell" -> password.isNotEmpty()
            "vless", "vmess" -> uuid.isNotBlank()
            "tuic" -> uuid.isNotBlank() && password.isNotEmpty()
            "wireguard", "wg" -> password.isNotBlank() && realityPublicKey.isNotBlank() && wsHost.isNotBlank()
            else -> true
        }

    fun save() {
        if (!valid) {
            error = "请补全必填项"
            return
        }
        val edited = node.copy(
            name = name.trim(),
            server = server.trim(),
            port = port.toInt(),
            method = method.trim().ifBlank { null },
            password = password.ifEmpty { null },
            uuid = if (node.type in setOf("socks5", "http")) uuid.ifEmpty { null } else uuid.trim().ifBlank { null },
            sni = sni.trim().ifBlank { null },
            tls = if (isWireGuard) false else fixedTls || tls,
            insecure = insecure,
            wsPath = wsPath.trim().ifBlank { null },
            wsHost = wsHost.trim().ifBlank { null },
            flow = if (node.type == "hysteria2") {
                if (method.isBlank()) null else flow.ifEmpty { null }
            } else flow.trim().ifBlank { null },
            realityPublicKey = realityPublicKey.trim().ifBlank { null },
            realityShortId = realityShortId.trim().ifBlank { null },
            clientFingerprint = fingerprint.trim().ifBlank { null },
            transport = transport.trim().ifBlank { null },
            grpcServiceName = grpcServiceName.trim().ifBlank { null },
            grpcMultiMode = if (transport.trim().equals("grpc", true)) grpcMultiMode else null,
            mtu = mtu.trim().toIntOrNull(),
            presharedKey = presharedKey.trim().ifBlank { null },
            allowedIps = allowedIps.trim().ifBlank { null },
            portHop = portHop.trim().ifBlank { null },
            group = group.trim(),
            udp = udp,
            latency = null,
            testing = false,
        )
        onSave(edited)
    }

    BackHandler { onBack() }
    DetailList {
        GroupCard {
            SettingsRow(
                title = if (selected) "当前正在使用" else "使用此节点",
                subtitle = if (selected) "此节点已设为默认出口" else "将此节点设为默认出口",
                showDivider = false,
                onClick = onSelect,
            )
        }
        SectionHeader("节点信息")
        GroupCard {
            NamuTextField(name, { name = it; error = null }, "节点名称", singleLine = true)
            Text("协议：${node.typeLabel}", color = NamuColors.TextSub, fontSize = 13.sp, modifier = Modifier.padding(vertical = 10.dp))
            NamuTextField(server, { server = it; error = null }, "服务器地址 / IP", singleLine = true)
            NamuTextField(port, { port = it; error = null }, "端口", singleLine = true)
            NamuTextField(group, { group = it }, "分组", singleLine = true)
        }

        SectionHeader("认证与传输")
        GroupCard {
            when (node.type) {
                "ss", "vmess" -> NamuTextField(method, { method = it }, "加密方法", singleLine = true)
                "snell" -> NamuTextField(method, { method = it }, "协议版本（1–6）", singleLine = true)
                "hysteria2" -> NamuTextField(method, { method = it; error = null }, "混淆类型（salamander/gecko，可空）", singleLine = true)
                "wireguard", "wg" -> NamuTextField(password, { password = it; error = null }, "本机私钥", singleLine = true)
            }
            if (node.type in setOf("vless", "vmess", "tuic")) {
                NamuTextField(uuid, { uuid = it; error = null }, "UUID", singleLine = true)
            }
            if (node.type in setOf("ss", "trojan", "hysteria2", "anytls", "tuic", "snell")) {
                NamuTextField(password, { password = it; error = null }, "认证密码", singleLine = true)
            }
            if (node.type in setOf("socks5", "http")) {
                NamuTextField(uuid, { uuid = it }, "用户名", singleLine = true)
                NamuTextField(password, { password = it }, "密码", singleLine = true)
            }
            if (!isWireGuard) {
                NamuTextField(sni, { sni = it }, "SNI（可空）", singleLine = true)
                if (supportsTransport) {
                    NamuTextField(transport, { transport = it }, "传输方式（tcp/ws/grpc/h2/httpupgrade，可空）", singleLine = true)
                    NamuTextField(wsPath, { wsPath = it }, "路径（可空）", singleLine = true)
                    NamuTextField(wsHost, { wsHost = it }, "Host（可空）", singleLine = true)
                    if (node.type == "vless") {
                        NamuTextField(flow, { flow = it }, "Flow（可空）", singleLine = true)
                    }
                    if (node.type in setOf("vless", "trojan")) {
                        NamuTextField(realityPublicKey, { realityPublicKey = it }, "Reality 公钥（可空）", singleLine = true)
                        NamuTextField(realityShortId, { realityShortId = it }, "Reality short id（可空）", singleLine = true)
                        NamuTextField(fingerprint, { fingerprint = it }, "uTLS 指纹（可空）", singleLine = true)
                    }
                }
            } else {
                NamuTextField(realityPublicKey, { realityPublicKey = it; error = null }, "对端公钥", singleLine = true)
                NamuTextField(wsHost, { wsHost = it; error = null }, "隧道地址", singleLine = true)
                NamuTextField(presharedKey, { presharedKey = it }, "预共享密钥（可空）", singleLine = true)
                NamuTextField(mtu, { mtu = it }, "MTU（可空）", singleLine = true)
                NamuTextField(allowedIps, { allowedIps = it }, "AllowedIPs（可空）", singleLine = true)
            }
            if (node.type == "hysteria2") {
                if (method.isNotBlank()) NamuTextField(flow, { flow = it; error = null }, "混淆密码", singleLine = true)
                NamuTextField(portHop, { portHop = it }, "端口跳跃（可空）", singleLine = true)
            }
            if (supportsTransport && transport.trim().equals("grpc", true)) {
                NamuTextField(grpcServiceName, { grpcServiceName = it }, "gRPC service name", singleLine = true)
                ToggleLine("gRPC multi mode", grpcMultiMode) { grpcMultiMode = it }
            }
            if (supportsTransport && !fixedTls) {
                ToggleLine("TLS", tls) { tls = it }
            }
            if (!isWireGuard && node.type != "ss" && node.type != "snell") {
                ToggleLine("允许不安全证书", insecure) { insecure = it }
            }
            if (node.type in setOf("ss", "trojan", "vless", "vmess", "socks5", "hysteria2", "tuic")) {
                ToggleLine("UDP 转发", udp != false) { udp = it }
            }
        }

        val validationMessage = when {
            duplicateName -> "节点名称已存在，请使用其他名称"
            invalidMtu -> "MTU 应为 576–1500 的整数"
            invalidObfs -> "混淆类型仅支持 salamander/gecko，并需填写混淆密码"
            else -> error
        }
        if (validationMessage != null) {
            Text(validationMessage, color = NamuColors.Red, fontSize = 12.sp, modifier = Modifier.padding(horizontal = 16.dp))
        }
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 18.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            OutlinedButton(onClick = onBack, modifier = Modifier.weight(1f)) { Text("取消") }
            Button(onClick = ::save, enabled = valid, modifier = Modifier.weight(1f)) { Text("保存") }
        }
        OutlinedButton(onClick = { confirmDelete = true }, modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
            Text("删除节点", color = NamuColors.Red)
        }
        Spacer(Modifier.height(24.dp))
    }
    if (confirmDelete) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("删除节点") },
            text = { Text("确定删除 ${node.name}？") },
            confirmButton = { TextButton(onClick = onDelete) { Text("删除", color = NamuColors.Red) } },
            dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("取消") } },
        )
    }
}

@Composable
private fun ToggleLine(label: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().height(48.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(label, fontSize = 13.sp, color = NamuColors.TextMain, modifier = Modifier.weight(1f))
        IosSwitch(checked = checked, onCheckedChange = onChange)
    }
}
