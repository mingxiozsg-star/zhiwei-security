package com.zhiwei.security.ui

import android.content.Context
import android.content.Intent
import android.graphics.drawable.Drawable
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.graphics.drawable.toBitmap
import com.zhiwei.security.core.KillWatch
import com.zhiwei.security.core.Prefs
import com.zhiwei.security.core.Privilege
import com.zhiwei.security.core.SecurityJournal
import com.zhiwei.security.core.ThreatResponder
import com.zhiwei.security.ui.theme.ZhiweiSecurityTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * 三连击斩杀后的「是它干的吗？」确认弹窗（v1.11.0）
 *
 * 设计意图：
 * 音量键三连击只负责**紧急止血**（斩杀当前前台应用），不负责定罪。
 * 止血之后必须让用户当面确认一次，避免把无辜应用当病毒删掉。
 *
 * 交互铁律：
 * - 弹窗内**锁定**斩杀瞬间的包名与应用名，不随后台前台切换而变化
 * - 两个按钮：
 *   ①「一键删除」→ 用户明确同意后才执行卸载（含设备管理员撤销、解冻、拉黑、留痕）
 *   ②「不是该应用」→ 跳转应用选择器，由用户自己在完整应用列表里点出真正的病毒应用
 * - 任何路径都不自动删除，删除只发生在用户点「一键删除」之后
 */
class KillConfirmActivity : ComponentActivity() {

    /** 本轮观察窗会话序号（0 = 未武装），onDestroy 用它精确解除 */
    private var watchSeq: Long = 0L

    companion object {
        const val EXTRA_PKG = "pkg"
        const val EXTRA_NAME = "app_name"
        const val EXTRA_KILLED = "killed"
        const val EXTRA_REASON = "reason"
        const val EXTRA_SEQ = "watch_seq"
        private const val EXTRA_TS = "locked_at"

        /** 构造弹窗意图（服务侧统一入口） */
        fun intent(
            context: Context,
            pkg: String,
            appName: String,
            killed: Boolean,
            reason: String = "",
            watchSeq: Long = 0L
        ): Intent = Intent(context, KillConfirmActivity::class.java).apply {
            putExtra(EXTRA_PKG, pkg)
            putExtra(EXTRA_NAME, appName)
            putExtra(EXTRA_KILLED, killed)
            putExtra(EXTRA_REASON, reason)
            putExtra(EXTRA_SEQ, watchSeq)
            putExtra(EXTRA_TS, System.currentTimeMillis())
            // CLEAR_TASK：上一轮确认窗（可能仍停在前台）被清掉，
            // 保证每次三连击都是一次干净的新实例，不会读到旧包名。
            addFlags(
                Intent.FLAG_ACTIVITY_NEW_TASK or
                    Intent.FLAG_ACTIVITY_CLEAR_TASK or
                    Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS
            )
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Prefs.init(this)

        // 锁定快照：只取一次，后续重组不重新读取
        val lockedPkg = intent.getStringExtra(EXTRA_PKG)?.takeIf { it.isNotEmpty() } ?: ""
        val lockedName = intent.getStringExtra(EXTRA_NAME)?.takeIf { it.isNotEmpty() }
            ?: lockedPkg.ifEmpty { "未知应用" }
        val killed = intent.getBooleanExtra(EXTRA_KILLED, false)
        val reason = intent.getStringExtra(EXTRA_REASON) ?: ""
        val noTarget = lockedPkg.isEmpty()
        // 会话序号仅在「确实武装过观察窗」时才持有；否则 onDestroy 不应解除别人的窗
        watchSeq = if (noTarget || !killed) 0L else intent.getLongExtra(EXTRA_SEQ, 0L)

        setContent {
            ZhiweiSecurityTheme {
                val scope = rememberCoroutineScope()
                var processing by remember { mutableStateOf(false) }
                var statusMsg by remember { mutableStateOf<String?>(null) }
                var icon by remember { mutableStateOf<Drawable?>(null) }

                // 图标后台加载，不阻塞首帧
                LaunchedEffect(lockedPkg) {
                    if (lockedPkg.isEmpty()) return@LaunchedEffect
                    icon = withContext(Dispatchers.IO) {
                        try { packageManager.getApplicationIcon(lockedPkg) } catch (e: Throwable) { null }
                    }
                }

                Surface(modifier = Modifier.fillMaxSize(), color = Color(0xE6000000)) {
                    Box(
                        modifier = Modifier.fillMaxSize().padding(20.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Card(
                            shape = RoundedCornerShape(24.dp),
                            colors = CardDefaults.cardColors(containerColor = Color(0xFF1A1A2E)),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(22.dp),
                                horizontalAlignment = Alignment.CenterHorizontally
                            ) {
                                Text(if (noTarget) "🔍" else "⚡", fontSize = 42.sp)
                                Spacer(Modifier.height(8.dp))
                                Text(
                                    if (noTarget) "没有锁定到前台应用" else "已紧急斩杀前台应用",
                                    fontSize = 18.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = if (noTarget) Color(0xFFFFB347) else Color(0xFF7EC8E3)
                                )
                                Spacer(Modifier.height(6.dp))
                                Text(
                                    if (noTarget) "当前前台是桌面或系统界面，无法自动定位嫌疑应用"
                                    else if (killed) "已强制停止，未删除任何数据"
                                    else "已清理其后台进程（完整强杀需激活提权通道）",
                                    fontSize = 12.sp,
                                    color = Color(0xFF8E8EA0),
                                    textAlign = TextAlign.Center
                                )

                                if (!noTarget) {
                                    Spacer(Modifier.height(16.dp))

                                    // ==== 锁定目标卡片：包名 + 名称固定展示 ====
                                    Surface(
                                        shape = RoundedCornerShape(14.dp),
                                        color = Color(0xFF12121F),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Row(
                                            modifier = Modifier.padding(14.dp),
                                            verticalAlignment = Alignment.CenterVertically
                                        ) {
                                            icon?.let { d ->
                                                val bmp = remember(d) { d.toBitmap(96, 96) }
                                                Image(
                                                    bitmap = bmp.asImageBitmap(),
                                                    contentDescription = null,
                                                    modifier = Modifier
                                                        .size(48.dp)
                                                        .clip(RoundedCornerShape(12.dp))
                                                )
                                            } ?: Box(
                                                modifier = Modifier
                                                    .size(48.dp)
                                                    .clip(RoundedCornerShape(12.dp))
                                                    .background(Color(0xFFFF6B9D).copy(alpha = 0.18f)),
                                                contentAlignment = Alignment.Center
                                            ) { Text("📱", fontSize = 22.sp) }

                                            Spacer(Modifier.width(12.dp))

                                            Column(modifier = Modifier.weight(1f)) {
                                                Text(
                                                    lockedName,
                                                    fontSize = 16.sp,
                                                    fontWeight = FontWeight.Medium,
                                                    color = Color.White,
                                                    maxLines = 1
                                                )
                                                Spacer(Modifier.height(2.dp))
                                                Text(
                                                    lockedPkg,
                                                    fontSize = 11.sp,
                                                    fontFamily = FontFamily.Monospace,
                                                    color = Color(0xFF9090A0),
                                                    maxLines = 2
                                                )
                                            }
                                        }
                                    }

                                    if (reason.isNotEmpty()) {
                                        Spacer(Modifier.height(10.dp))
                                        Text(
                                            reason,
                                            fontSize = 12.sp,
                                            color = Color(0xFFFFB347),
                                            textAlign = TextAlign.Center
                                        )
                                    }

                                    Spacer(Modifier.height(16.dp))
                                    Text(
                                        "是它干的吗？",
                                        fontSize = 16.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = Color.White
                                    )
                                    Spacer(Modifier.height(4.dp))
                                    Text(
                                        "选「一键删除」将永久卸载该应用",
                                        fontSize = 11.sp,
                                        color = Color(0xFF707080)
                                    )
                                }

                                statusMsg?.let {
                                    Spacer(Modifier.height(10.dp))
                                    Text(
                                        it,
                                        fontSize = 13.sp,
                                        color = Color(0xFFFFD54F),
                                        textAlign = TextAlign.Center
                                    )
                                }

                                if (processing) {
                                    Spacer(Modifier.height(12.dp))
                                    CircularProgressIndicator(
                                        color = Color(0xFFF44336),
                                        modifier = Modifier.size(24.dp),
                                        strokeWidth = 3.dp
                                    )
                                }

                                Spacer(Modifier.height(18.dp))

                                // ① 一键删除（唯一会删除应用的按钮）
                                if (!noTarget) {
                                    Button(
                                        onClick = {
                                            scope.launch {
                                                processing = true
                                                statusMsg = null
                                                if (!Privilege.isReady) {
                                                    statusMsg = "无提权通道，正在跳转系统卸载页…"
                                                    processing = false
                                                    jumpToSystemUninstall(lockedPkg)
                                                    return@launch
                                                }
                                                val ok = withContext(Dispatchers.IO) {
                                                    ThreatResponder.confirmUninstall(
                                                        this@KillConfirmActivity, lockedPkg, lockedName
                                                    )
                                                }
                                                processing = false
                                                if (ok) {
                                                    Toast.makeText(
                                                        this@KillConfirmActivity,
                                                        "已删除 $lockedName",
                                                        Toast.LENGTH_SHORT
                                                    ).show()
                                                    finish()
                                                } else {
                                                    statusMsg = "自动卸载失败，已跳系统卸载页"
                                                    jumpToSystemUninstall(lockedPkg)
                                                }
                                            }
                                        },
                                        enabled = !processing,
                                        modifier = Modifier.fillMaxWidth().height(50.dp),
                                        shape = RoundedCornerShape(25.dp),
                                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFF44336))
                                    ) {
                                        Text(
                                            "🗑 一键删除",
                                            fontSize = 15.sp,
                                            fontWeight = FontWeight.Bold
                                        )
                                    }
                                    Spacer(Modifier.height(10.dp))
                                }

                                // ② 不是该应用 → 应用选择器
                                OutlinedButton(
                                    onClick = {
                                        SecurityJournal.log(
                                            "紧急斩杀",
                                            if (noTarget) "未锁定前台，转入手动选择"
                                            else "用户判定 $lockedPkg 非目标，转入手动选择"
                                        )
                                        try {
                                            startActivity(
                                                VirusPickerActivity.intent(
                                                    this@KillConfirmActivity,
                                                    excludePkg = lockedPkg
                                                )
                                            )
                                        } catch (e: Throwable) { }
                                        finish()
                                    },
                                    enabled = !processing,
                                    modifier = Modifier.fillMaxWidth().height(50.dp),
                                    shape = RoundedCornerShape(25.dp),
                                    colors = ButtonDefaults.outlinedButtonColors(contentColor = Color(0xFF7EC8E3))
                                ) {
                                    Text(
                                        if (noTarget) "手动选择应用 →" else "不是该应用 →",
                                        fontSize = 15.sp
                                    )
                                }

                                Spacer(Modifier.height(10.dp))
                                Text(
                                    "误杀请直接返回，应用数据完好无损",
                                    fontSize = 10.sp,
                                    color = Color(0xFF5A5A6A),
                                    textAlign = TextAlign.Center
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    /** 无提权时的兜底：跳系统应用详情页让用户手动卸载 */
    private fun jumpToSystemUninstall(pkg: String) {
        try {
            val i = Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
            i.data = android.net.Uri.parse("package:$pkg")
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            startActivity(i)
        } catch (e: Throwable) { }
        finish()
    }

    override fun onDestroy() {
        // 无论用户是删了、改选了还是直接返回，观察窗都必须解除：
        // 否则用户明明放弃了处置，后台还在反复斩同一个应用。
        // 用会话序号精确解除：若期间又发生一次三连击，本轮解除被忽略。
        KillWatch.disarmIfOwner(this, watchSeq)
        super.onDestroy()
    }
}
