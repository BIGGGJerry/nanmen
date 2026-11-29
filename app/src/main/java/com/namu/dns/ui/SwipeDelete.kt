package com.namu.dns.ui

import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animate
import androidx.compose.animation.core.spring
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/** 左滑露出删除块的宽度；与下面 RowDivider 内缩、图标尺度同一档。 */
private val RevealWidth = 88.dp

/**
 * 列表行左滑删除（iOS 邮件同款两段式：左滑露出红块，再点红块才真删）。
 *
 * 竖向长按留给列表排序，横向滑动专门给删除：两个手势由 Compose 的方向 slop 自行分流。
 * 同一时刻只允许一行展开，展开状态由调用方用 `openId` 持有，展开别的行会顶掉前一行。
 */
@Composable
fun SwipeToDeleteRow(
    rowId: String,
    openId: String?,
    onOpenChange: (String?) -> Unit,
    onDelete: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    topRadius: Dp = 0.dp,
    bottomRadius: Dp = 0.dp,
    background: Color = NamuColors.Card,
    content: @Composable () -> Unit,
) {
    val density = LocalDensity.current
    val revealPx = with(density) { RevealWidth.toPx() }
    val haptic = LocalHapticFeedback.current
    val expanded = enabled && openId == rowId
    val interaction = remember(rowId) { MutableInteractionSource() }
    var offset by remember(rowId) { mutableFloatStateOf(0f) }
    // 展开状态没变时（展开后小幅拖动又松手）也要回弹，靠这个计数把动画重新拉起来。
    var settleTick by remember(rowId) { mutableIntStateOf(0) }

    LaunchedEffect(expanded, settleTick) {
        animate(
            initialValue = offset,
            targetValue = if (expanded) -revealPx else 0f,
            animationSpec = spring(dampingRatio = 0.86f, stiffness = 420f),
        ) { value, _ -> offset = value }
    }

    Box(modifier.fillMaxWidth()) {
        Row(
            Modifier.matchParentSize(),
            horizontalArrangement = Arrangement.End,
        ) {
            Box(
                Modifier
                    .fillMaxHeight()
                    .width(RevealWidth)
                    .background(NamuColors.Red)
                    .clickable(
                        interactionSource = interaction,
                        indication = null,
                        enabled = expanded,
                        onClickLabel = "删除",
                        onClick = onDelete,
                    ),
                contentAlignment = Alignment.Center,
            ) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Icon(
                        Icons.Rounded.DeleteOutline,
                        contentDescription = null,
                        tint = Color.White,
                        modifier = Modifier.size(20.dp),
                    )
                    Spacer(Modifier.height(2.dp))
                    Text("删除", color = Color.White, fontSize = 12.sp, lineHeight = 14.sp)
                }
            }
        }
        Box(
            Modifier
                .fillMaxWidth()
                .graphicsLayer { translationX = offset }
                .clip(
                    RoundedCornerShape(
                        topStart = topRadius,
                        topEnd = topRadius,
                        bottomStart = bottomRadius,
                        bottomEnd = bottomRadius,
                    ),
                )
                .background(background)
                .pointerInput(rowId, enabled) {
                    if (!enabled) return@pointerInput
                    detectHorizontalDragGestures(
                        onDragEnd = {
                            val keepOpen = offset <= -revealPx * 0.5f
                            if (keepOpen) {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            }
                            onOpenChange(if (keepOpen) rowId else null)
                            settleTick++
                        },
                        onDragCancel = {
                            onOpenChange(null)
                            settleTick++
                        },
                        onHorizontalDrag = { change, dragAmount ->
                            change.consume()
                            offset = (offset + dragAmount).coerceIn(-revealPx, 0f)
                        },
                    )
                },
        ) {
            content()
            // 展开后点行体任意处收起；盖在内容上，避免误开详情。
            if (expanded) {
                Box(
                    Modifier
                        .matchParentSize()
                        .clickable(
                            interactionSource = interaction,
                            indication = null,
                            onClickLabel = "收起",
                        ) {
                            onOpenChange(null)
                            settleTick++
                        },
                )
            }
        }
    }
}

/** 圆角取值统一走这里，首尾行才需要切圆角，中间行保持直角避免接缝。 */
internal fun rowCornerRadius(first: Boolean, last: Boolean): Pair<Dp, Dp> =
    (if (first) NamuTokens.RadiusCard else 0.dp) to (if (last) NamuTokens.RadiusCard else 0.dp)
