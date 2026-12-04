package com.zhiwei.security.ui

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.graphics.drawable.toBitmap
import com.zhiwei.security.core.Prefs
import com.zhiwei.security.core.Privilege
import com.zhiwei.security.core.SecurityJournal
import com.zhiwei.security.core.ThreatResponder
import com.zhiwei.security.ui.theme.ZhiweiSecurityTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * 病毒应用手动选择器（v1.11.0）
 *
 * 场景：三连击斩杀后用户点「不是该应用」，说明斩错了对象，
 * 需要用户自己在完整应用列表里点出真正的病毒应用。
 *
 * 设计要点：
 * - 默认隐藏系统应用（系统应用不可卸载，混进列表只会干扰判断）
 * - 搜索按名称 + 包名双字段模糊匹配
 * - 每个条目显示包名（等宽字体，方便核对）与风险标记
 * - 点选后进入二次确认弹窗，绝不一点即删
 */
class VirusPickerActivity : ComponentActivity() {

    companion object {
        private const val EXTRA_EXCLUDE = "exclude_pkg"

        fun intent(context: Context, excludePkg: String = ""): Intent =
            Intent(context, VirusPickerActivity::class.java).apply {
                putExtra(EXTRA_EXCLUDE, excludePkg)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        Prefs.init(this)
        val excludePkg = intent.getStringExtra(EXTRA_EXCLUDE) ?: ""

        setContent {
            ZhiweiSecurityTheme {
                VirusPickerScreen(
                    excludePkg = excludePkg,
                    onDismiss = { finish() }
                )
            }
        }
    }
}

private data class PickItem(
    val pkg: String,
    val label: String,
    val icon: Drawable?,
    val isSystem: Boolean,
    val flagged: Boolean
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun VirusPickerScreen(excludePkg: String, onDismiss: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var all by remember { mutableStateOf<List<PickItem>>(emptyList()) }
    var loading by remember { mutableStateOf(true) }
    var query by remember { mutableStateOf("") }
    var showSystem by remember { mutableStateOf(false) }
    var pending by remember { mutableStateOf<PickItem?>(null) }
    var processing by remember { mutableStateOf(false) }

    // 内置恶意名单命中集合（避免列表逐项重算）
    val flaggedSet = remember {
        try { com.zhiwei.security.core.VirusDb.maliciousPackages.toSet() }
        catch (e: Throwable) { emptySet<String>() }
    }

    LaunchedEffect(Unit) {
        all = withContext(Dispatchers.IO) { loadPickItems(context, excludePkg, flaggedSet) }
        loading = false
    }

    val filtered = remember(all, query, showSystem) {
        all.filter { item ->
            val okSearch = query.isEmpty() ||
                item.label.contains(query, true) ||
                item.pkg.contains(query, true)
            val okSystem = showSystem || !item.isSystem
            okSearch && okSystem
        }.sortedWith(compareBy({ !it.flagged }, { it.label }))
    }

    Scaffold(
        containerColor = Color(0xFF0F0F1A),
        topBar = {
            TopAppBar(
                title = { Text("选择病毒应用", fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    TextButton(onClick = onDismiss) { Text("取消", color = Color(0xFF9090A0)) }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = Color(0xFF0F0F1A),
                    titleContentColor = Color.White
                )
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 14.dp)
        ) {
            Text(
                "刚才斩杀的不是它？在下面点出真正的病毒应用",
                fontSize = 12.sp,
                color = Color(0xFF9090A0)
            )
            Spacer(Modifier.height(10.dp))

            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                modifier = Modifier.fillMaxWidth(),
                placeholder = { Text("搜索名称或包名…") },
                leadingIcon = { Icon(Icons.Default.Search, null) },
                singleLine = true,
                shape = RoundedCornerShape(12.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedContainerColor = Color(0xFF1A1A2E),
                    unfocusedContainerColor = Color(0xFF1A1A2E),
                    focusedTextColor = Color.White,
                    unfocusedTextColor = Color.White,
                    focusedBorderColor = Color(0xFF7EC8E3),
                    unfocusedBorderColor = Color(0xFF2A2A3E)
                )
            )

            Spacer(Modifier.height(8.dp))

            Row(verticalAlignment = Alignment.CenterVertically) {
                FilterChip(
                    selected = showSystem,
                    onClick = { showSystem = !showSystem },
                    label = { Text(if (showSystem) "含系统应用" else "仅第三方") }
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    "${filtered.size} 个",
                    fontSize = 12.sp,
                    color = Color(0xFF707080)
                )
            }

            Spacer(Modifier.height(8.dp))

            if (loading) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = Color(0xFF7EC8E3))
                }
            } else if (filtered.isEmpty()) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Text("没有匹配的应用", color = Color(0xFF707080), fontSize = 13.sp)
                }
            } else {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(filtered, key = { it.pkg }) { item ->
                        PickRow(item) { pending = item }
                    }
                    item { Spacer(Modifier.height(20.dp)) }
                }
            }
        }

        // 二次确认：绝不一点即删
        pending?.let { target ->
            AlertDialog(
                onDismissRequest = { if (!processing) pending = null },
                containerColor = Color(0xFF1A1A2E),
                title = {
                    Text("删除 ${target.label}？", color = Color.White, fontSize = 17.sp)
                },
                text = {
                    Column {
                        Text(
                            target.pkg,
                            color = Color(0xFF9090A0),
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            "该应用将被永久卸载，数据一并删除且无法恢复。",
                            color = Color(0xFFB0B0B0),
                            fontSize = 13.sp
                        )
                    }
                },
                confirmButton = {
                    TextButton(
                        enabled = !processing,
                        onClick = {
                            scope.launch {
                                processing = true
                                val app = target
                                // 先解冻（若之前被 suspend 过，pm uninstall 会失败）
                                withContext(Dispatchers.IO) {
                                    try {
                                        Privilege.exec("am unsuspend --user 0 ${app.pkg}")
                                        Privilege.exec("pm enable ${app.pkg}")
                                    } catch (e: Throwable) { }
                                }
                                SecurityJournal.log(
                                    "紧急斩杀",
                                    "用户在应用选择器中标定 ${app.pkg}（${app.label}）为病毒"
                                )
                                val ok = withContext(Dispatchers.IO) {
                                    ThreatResponder.confirmUninstall(context, app.pkg, app.label)
                                }
                                processing = false
                                pending = null
                                if (ok) {
                                    Toast.makeText(context, "已删除 ${app.label}", Toast.LENGTH_SHORT).show()
                                    all = all.filterNot { it.pkg == app.pkg }
                                } else {
                                    Toast.makeText(
                                        context,
                                        "自动卸载失败，请到系统设置手动卸载",
                                        Toast.LENGTH_LONG
                                    ).show()
                                    try {
                                        context.startActivity(
                                            Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
                                                data = android.net.Uri.parse("package:${app.pkg}")
                                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                            }
                                        )
                                    } catch (e: Throwable) { }
                                }
                            }
                        }
                    ) {
                        Text(
                            if (processing) "处理中…" else "确认删除",
                            color = Color(0xFFF44336),
                            fontWeight = FontWeight.Bold
                        )
                    }
                },
                dismissButton = {
                    TextButton(enabled = !processing, onClick = { pending = null }) {
                        Text("取消", color = Color(0xFF9090A0))
                    }
                }
            )
        }
    }
}

@Composable
private fun PickRow(item: PickItem, onClick: () -> Unit) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(10.dp),
        colors = CardDefaults.cardColors(
            containerColor = if (item.flagged) Color(0xFFF44336).copy(alpha = 0.12f)
            else Color(0xFF1A1A2E)
        )
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            item.icon?.let { d ->
                val bmp = remember(d) { d.toBitmap(48, 48) }
                Image(
                    bitmap = bmp.asImageBitmap(),
                    contentDescription = null,
                    modifier = Modifier.size(40.dp).clip(RoundedCornerShape(9.dp))
                )
            } ?: Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(9.dp))
                    .background(Color(0xFFFF6B9D).copy(alpha = 0.18f)),
                contentAlignment = Alignment.Center
            ) { Text("📱", fontSize = 18.sp) }

            Spacer(Modifier.width(10.dp))

            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        item.label,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Medium,
                        color = Color.White,
                        maxLines = 1
                    )
                    if (item.flagged) {
                        Spacer(Modifier.width(6.dp))
                        Text("☠️", fontSize = 11.sp)
                    }
                    if (item.isSystem) {
                        Spacer(Modifier.width(4.dp))
                        Text("系统", fontSize = 10.sp, color = Color(0xFF707080))
                    }
                }
                Text(
                    item.pkg,
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    color = Color(0xFF9090A0),
                    maxLines = 1
                )
            }

            Text("选择", fontSize = 12.sp, color = Color(0xFF7EC8E3))
        }
    }
}

private fun loadPickItems(
    context: Context,
    excludePkg: String,
    flaggedSet: Set<String>
): List<PickItem> {
    val pm = context.packageManager
    val pkgs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
    } else {
        @Suppress("DEPRECATION")
        pm.getInstalledApplications(0)
    }
    val self = context.packageName
    return pkgs.asSequence()
        .filter { it.packageName != self && it.packageName != excludePkg }
        .map { ai ->
            val isSystem = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            PickItem(
                pkg = ai.packageName,
                label = try { ai.loadLabel(pm).toString() } catch (e: Throwable) { ai.packageName },
                icon = try { ai.loadIcon(pm) } catch (e: Throwable) { null },
                isSystem = isSystem,
                flagged = ai.packageName in flaggedSet
            )
        }
        .toList()
}