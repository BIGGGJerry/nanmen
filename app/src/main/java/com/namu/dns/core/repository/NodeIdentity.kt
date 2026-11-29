package com.namu.dns.core.repository

import com.namu.dns.NodeInfo
import java.security.MessageDigest
import java.util.UUID

/**
 * 节点库身份规则。nodeId 只在本机生成一次；SID 仅用于订阅刷新时寻找继承关系。
 * 节点显示名、列表顺序、延迟和订阅流量信息均不参与身份计算。
 */
object NodeIdentity {
    const val DEFAULT_GROUP = "PROXY"

    fun ensure(node: NodeInfo): NodeInfo {
        val sid = sid(node)
        return node.copy(
            nodeId = node.nodeId.trim().ifEmpty { UUID.randomUUID().toString() },
            sid = sid,
        )
    }

    fun sid(node: NodeInfo): String {
        val secret = listOfNotNull(
            node.uuid?.trim()?.takeIf { it.isNotEmpty() },
            node.password?.trim()?.takeIf { it.isNotEmpty() },
        ).joinToString(":")
        val host = node.wsHost?.trim()?.lowercase().orEmpty()
        val sni = node.sni?.trim()?.lowercase().orEmpty()
        // path 是协议语义的一部分，不做 trim/lowercase，避免把不同 WS 路由合并。
        val path = node.wsPath ?: ""
        val transport = if (!node.wsPath.isNullOrBlank() || !node.wsHost.isNullOrBlank()) {
            "ws|host=$host|path=$path"
        } else {
            "tcp"
        } + "|tls=${node.tls == true}|sni=$sni"
        val canonical = listOf(
            node.type.trim().lowercase(),
            node.server.trim().lowercase(),
            node.port.toString(),
            secret,
            transport,
        ).joinToString("|")
        val digest = MessageDigest.getInstance("SHA-256").digest(canonical.toByteArray(Charsets.UTF_8))
        return digest.take(8).joinToString("") { "%02x".format(it) }
    }

    fun endpoint(node: NodeInfo): Triple<String, String, Int> =
        Triple(node.type.trim().lowercase(), node.server.trim().lowercase(), node.port)

    /** ref 可来自新 nodeId，也可来自旧版本保存的显示名。 */
    fun idForReference(nodes: List<NodeInfo>, ref: String?): String? {
        val value = ref?.trim().orEmpty()
        if (value.isEmpty()) return null
        nodes.firstOrNull { it.nodeId == value }?.let { return it.nodeId }
        val named = nodes.filter { it.name == value }
        return named.singleOrNull()?.nodeId
    }

    fun nameForId(nodes: List<NodeInfo>, id: String?): String? =
        id?.let { wanted -> nodes.firstOrNull { it.nodeId == wanted }?.name }

    fun merge(oldNodes: List<NodeInfo>, incoming: List<NodeInfo>): NodeMergeResult {
        val old = oldNodes.map(::ensure)
        val incomingSidCounts = incoming.groupingBy { sid(it) }.eachCount()
        val oldBySid = old.groupBy { it.sid }
        val oldByEndpoint = old.groupBy(::endpoint)
        // 轮换兜底按订阅源计数：跨源同 server:port 不算唯一对应。
        val incomingEndpointCounts = incoming.groupingBy { it.source to endpoint(it) }.eachCount()
        val usedIds = mutableSetOf<String>()
        val ambiguous = mutableSetOf<String>()
        val merged = incoming.map { raw ->
            val sid = sid(raw)
            var id = raw.nodeId.trim().takeIf { it.isNotEmpty() && it !in usedIds }
            if (id == null) {
                val exact = oldBySid[sid].orEmpty().filter { it.nodeId !in usedIds }
                if (exact.size == 1 && incomingSidCounts[sid] == 1) {
                    id = exact.single().nodeId
                } else {
                    if (oldBySid[sid].orEmpty().size > 1 || incomingSidCounts.getOrDefault(sid, 0) > 1) {
                        ambiguous += sid
                    }
                    // 凭证或 transport 轮换：只有三元组在刷新前后都唯一、
                    // 且限定同一订阅源时才继承，避免把组选择切到别源线路。
                    val endpoint = endpoint(raw)
                    val candidates = oldByEndpoint[endpoint].orEmpty()
                        .filter { it.nodeId !in usedIds && it.source == raw.source }
                    if (candidates.size == 1 && incomingEndpointCounts[raw.source to endpoint] == 1) {
                        id = candidates.single().nodeId
                    }
                }
            }
            val finalId = id ?: UUID.randomUUID().toString()
            usedIds += finalId
            raw.copy(nodeId = finalId, sid = sid)
        }
        return NodeMergeResult(merged, ambiguous.toSet())
    }
}

data class NodeMergeResult(
    val nodes: List<NodeInfo>,
    val ambiguousSids: Set<String>,
)
