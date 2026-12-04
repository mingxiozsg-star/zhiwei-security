package com.zhiwei.security.service

import android.app.AppOpsManager
import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.os.Process
import androidx.core.app.NotificationCompat
import com.zhiwei.security.MainActivity
import com.zhiwei.security.R
import com.zhiwei.security.ZhiweiApp
import com.zhiwei.security.core.AppScanner
import com.zhiwei.security.core.NotifHelper
import com.zhiwei.security.core.BehaviorGuard
import com.zhiwei.security.core.ForegroundProbe
import com.zhiwei.security.core.PermissionRevoker
import android.util.Log
import kotlin.concurrent.thread
import com.zhiwei.security.core.Prefs
import com.zhiwei.security.core.Privilege
import com.zhiwei.security.core.SecurityJournal
import com.zhiwei.security.core.VirusDb
import com.zhiwei.security.core.KnownSafeApps
import com.zhiwei.security.core.ThreatResponder
import com.zhiwei.security.ui.ShieldWarnActivity

/**
 * 防锁机守护前台服务
 * 真实拦截逻辑：
 * 1. UsageStats 每 2 秒轮询前台应用，命中黑名单/恶意应用立即强杀（Shizuku）+ 全屏警告
 * 2. 监听新装应用，命中锁机权限组合立即警告 + 提供一键卸载
 * 3. 屏幕点亮时检查前台是否有黑名单应用
 * 4. 无 UsageStats 权限时降级为屏幕事件检测
 */
class ProtectService : Service() {
private var wakeLock: PowerManager.WakeLock? = null
    private val handler = Handler(Looper.getMainLooper())
    private var screenReceiver: BroadcastReceiver? = null
    private var packageReceiver: BroadcastReceiver? = null
    private lateinit var scanner: AppScanner

    // ===== 音量兜底监控（不依赖无障碍，任何 ROM 生效） =====
    // 狂按斩杀判定：2 秒内变化 ≥5 次且「上下方向交替」才算狂按——
    // 长按音量键的自动连发是同向连变，不误触发。
    // 无障碍服务已启用时本通道让位（三连击由无障碍通道精确判定，避免双重斩杀）。
    private var audioManager: android.media.AudioManager? = null
    private var lastVolValue = -1
    private var volChangeTimes = LongArray(0)
    private var volChangeDirs = IntArray(0) // +1 升 / -1 降
    private var volAttackCooldownAt = 0L

    /** 无障碍守护是否已启用（启用则按键三连击由无障碍通道负责） */
    private fun isA11yEnabled(): Boolean {
        return try {
            val enabled = android.provider.Settings.Secure.getString(
                contentResolver, android.provider.Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
            ) ?: return false
            enabled.contains("$packageName/")
        } catch (e: Throwable) { false }
    }

    private val volumeWatcher = object : Runnable {
        override fun run() {
            try {
                if (Prefs.volumeGuardEnabled) {
                    val am = audioManager
                        ?: (getSystemService(Context.AUDIO_SERVICE) as android.media.AudioManager).also { audioManager = it }
                    val v = am.getStreamVolume(android.media.AudioManager.STREAM_MUSIC)
                    if (lastVolValue >= 0 && v != lastVolValue) {
                        val now = System.currentTimeMillis()
                        val dir = if (v > lastVolValue) 1 else -1

                        // --- D7 兜底：软件音量攻击（一跳拉满 ≥3 格且到顶，非人类按键节奏） ---
                        if (v == am.getStreamMaxVolume(android.media.AudioManager.STREAM_MUSIC) &&
                            v - lastVolValue >= 3 && now - volAttackCooldownAt > 15_000L) {
                            volAttackCooldownAt = now
                            handleSoftwareVolumeAttack(am)
                        }

                        // --- D1 狂按判定：次数 + 方向交替双条件 ---
                        volChangeTimes = (volChangeTimes + now).filter { now - it <= 2_000L }.toLongArray()
                        volChangeDirs = (volChangeDirs + dir).takeLast(volChangeTimes.size).toIntArray()
                        val hasBothDirs = volChangeDirs.any { it > 0 } && volChangeDirs.any { it < 0 }
                        if (volChangeTimes.size >= 5 && hasBothDirs && !isA11yEnabled()) {
                            volChangeTimes = LongArray(0)
                            volChangeDirs = IntArray(0)
                            android.widget.Toast.makeText(this@ProtectService,
                                "⚡ 知微安全：正在斩杀当前前台应用", android.widget.Toast.LENGTH_SHORT).show()
                            // 兜底通道同样只点杀前台一个，并弹确认窗（与无障碍通道行为一致）
                            panicKillForeground()
                        }
                    }
                    lastVolValue = v
                }
            } catch (e: Throwable) { }
            handler.postDelayed(this, 300L)
        }
    }

    /**
     * 兜底通道的紧急斩杀：只点杀当前前台一个应用，然后弹「是它吗」确认窗。
     * 行为必须与无障碍通道（ZhiweiAccessibilityService.triggerPanicKill）完全一致，
     * 避免两条通道给出不同的处置语义。
     */
    private fun panicKillForeground() {
        // 必须先取前台包再杀：杀完 UsageStats 立刻变成桌面
        val target = getForegroundPackage()
        val lockedPkg = if (target != null && ForegroundProbe.isKillable(this, target)) target else ""
        val lockedName = if (lockedPkg.isEmpty()) "" else ForegroundProbe.labelOf(this, lockedPkg)

        thread {
            var killed = false
            var watchSeq = 0L
            if (lockedPkg.isNotEmpty()) {
                killed = com.zhiwei.security.core.PanicKill.killOne(this, lockedPkg)
                // 武装自愈压制：与该包名共享观察窗（文件级状态，跨进程可见）
                if (killed) watchSeq = com.zhiwei.security.core.KillWatch.arm(this, lockedPkg)
                SecurityJournal.log(
                    "紧急斩杀",
                    "兜底通道狂按 → 点杀前台 $lockedPkg（$lockedName），强杀${if (killed) "成功" else "失败"}"
                )
            } else {
                SecurityJournal.log("紧急斩杀", "兜底通道狂按 → 未锁定到可斩杀的前台应用")
            }

            try {
                startActivity(Intent(Intent.ACTION_MAIN).apply {
                    addCategory(Intent.CATEGORY_HOME)
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                })
            } catch (e: Throwable) { }

            val confirm = com.zhiwei.security.ui.KillConfirmActivity.intent(
                this, lockedPkg, lockedName, killed, watchSeq = watchSeq
            )
            try {
                startActivity(confirm)
            } catch (e: Throwable) {
                NotifHelper.alert(
                    this,
                    if (lockedPkg.isNotEmpty()) "⚡ 已斩杀 $lockedName" else "⚡ 未锁定到目标",
                    "点击确认是否删除该应用，或改选其他应用",
                    confirm
                )
            }
        }
    }

    /** 软件音量攻击处置：恢复音量 + 斩杀前台第三方嫌疑应用 */
    private fun handleSoftwareVolumeAttack(am: android.media.AudioManager) {
        val max = am.getStreamMaxVolume(android.media.AudioManager.STREAM_MUSIC)
        am.setStreamVolume(android.media.AudioManager.STREAM_MUSIC, max / 2, 0)
        val suspect = getForegroundPackage() ?: return
        if (suspect == packageName || suspect in Prefs.whitelist) return
        if (com.zhiwei.security.core.PanicKill.isSystemApp(this, suspect)) return
        thread {
            val ok = com.zhiwei.security.core.PanicKill.killOne(this, suspect)
            val msg = if (ok) "⚠️ $suspect 恶意拉满音量，已处置" else "⚠️ 检测到软件拉满音量（$suspect 嫌疑，需提权才能强杀）"
            handler.post {
                android.widget.Toast.makeText(this, msg, android.widget.Toast.LENGTH_LONG).show()
            }
            NotifHelper.alert(this, "🔊 音量攻击拦截", msg)
        }
    }


    // 记录最近一次拦截的包名+时间，避免对同一应用 1 秒内重复弹窗
    private var lastBlockedPkg = ""
    private var lastBlockedAt = 0L

    private val foregroundWatcher = object : Runnable {
        override fun run() {
            renewWakeLockIfNeeded()
            checkForegroundApp()
            checkAbuseTick++
            if (checkAbuseTick >= ABUSE_CHECK_EVERY_TICKS) {
                checkAbuseTick = 0
                runAbuseCheck()
            }
            fileFloodTick++
            if (fileFloodTick >= 30) { // 60 秒一轮
                fileFloodTick = 0
                runFileFloodCheck()
            }
            handler.postDelayed(this, WATCH_INTERVAL)
        }
    }
// ========== 越权行为检测 ==========

    private var checkAbuseTick = 0

    // ========== F2 文件洪泛检测（持续创建垃圾文件撑爆存储） ==========
    // 每 60 秒统计公共目录文件数，单轮暴增超阈值 → 告警 + 锁定前台嫌疑 + 提权斩杀
    private var fileFloodTick = 0
    private var lastFileCounts: Map<String, Int> = emptyMap()
    private var floodCooldownAt = 0L

    private val floodWatchDirs = listOf("Download", "DCIM", "Pictures", "Documents", "")

    private fun countPublicFiles(): Map<String, Int> {
        val root = android.os.Environment.getExternalStorageDirectory()
        val counts = mutableMapOf<String, Int>()
        for (sub in floodWatchDirs) {
            val dir = if (sub.isEmpty()) root else java.io.File(root, sub)
            counts[sub.ifEmpty { "/" }] = try { dir.list()?.size ?: -1 } catch (e: Throwable) { -1 }
        }
        return counts
    }

    private fun runFileFloodCheck() {
        if (!Prefs.fileFloodEnabled) return
        thread {
            try {
                val now = System.currentTimeMillis()
                val current = countPublicFiles()
                val prev = lastFileCounts
                lastFileCounts = current
                if (prev.isEmpty()) return@thread // 首轮只建基线
                if (now - floodCooldownAt < 120_000L) return@thread

                // 任一监控目录单轮暴增 ≥100 个文件判定洪泛
                val hit = current.entries.firstOrNull { (dir, count) ->
                    val old = prev[dir] ?: -1
                    count >= 0 && old >= 0 && count - old >= 100
                } ?: return@thread

                floodCooldownAt = now
                val suspect = getForegroundPackage()?.takeIf {
                    it != packageName && it !in Prefs.whitelist &&
                        !KnownSafeApps.isTrusted(it) &&
                        !com.zhiwei.security.core.PanicKill.isSystemApp(this, it)
                }
                val msg = "目录 ${hit.key} 1 分钟内新增 ${hit.value - (prev[hit.key] ?: 0)} 个文件" +
                    (suspect?.let { "；嫌疑应用：$it" } ?: "")
                NotifHelper.alert(this, "📁 检测到文件洪泛攻击", msg)
                showThreatWarning(suspect ?: "未知应用", "持续创建垃圾文件撑爆存储：$msg")
                if (suspect != null && Privilege.isReady) {
                    com.zhiwei.security.core.PanicKill.killOne(this, suspect)
                }
            } catch (e: Throwable) { }
        }
    }


    private fun runAbuseCheck() {
        if (!Prefs.abuseDetectEnabled) return
        thread {
            try {
                BehaviorGuard.check(this, getForegroundPackage()) { violation, suspect ->
                    val restoredTip = if (violation.restored) "，已自动恢复" else "，恢复失败（无提权通道）"
                    val suspectTip = suspect?.let { "；嫌疑应用：$it" } ?: ""
                    showThreatWarning(
                        suspect ?: violation.pkg,
                        "越权行为：系统组件 ${violation.pkg} ${violation.type.label}$restoredTip$suspectTip"
                    )
                    // 嫌疑应用只做冻结隔离，且可信库应用一律放过（防止游戏被误杀）
                    if (suspect != null && Privilege.isReady &&
                        suspect !in Prefs.whitelist && !KnownSafeApps.isTrusted(suspect)
                    ) {
                        Privilege.forceStop(suspect)
                    }
                }
            } catch (e: Throwable) { }
        }
    }

    companion object {
        private const val WATCH_INTERVAL = 2_000L // 2 秒轮询前台
        private const val BLOCK_COOLDOWN = 8_000L // 同一应用 8 秒内不重复警告
        private const val ABUSE_CHECK_EVERY_TICKS = 15 // 每 30 秒做一次系统完整性检查
        private const val NOTIFICATION_ID = 1001
        var isRunning = false
            private set

        /** 检查是否有「使用情况访问」权限 */
        fun hasUsageAccess(context: Context): Boolean {
            val appOps = context.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                appOps.unsafeCheckOpNoThrow(
                    AppOpsManager.OPSTR_GET_USAGE_STATS,
                    Process.myUid(), context.packageName
                )
            } else {
                @Suppress("DEPRECATION")
                appOps.checkOpNoThrow(
                    AppOpsManager.OPSTR_GET_USAGE_STATS,
                    Process.myUid(), context.packageName
                )
            }
            return mode == AppOpsManager.MODE_ALLOWED
        }
    }

    override fun onCreate() {
        super.onCreate()
        isRunning = true
        Prefs.init(this)
        scanner = AppScanner(this)
        acquireWakeLock()
        registerScreenReceiver()
        registerPackageReceiver()
        handler.post(foregroundWatcher)
        handler.post(volumeWatcher)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForeground(NOTIFICATION_ID, buildNotification())
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        isRunning = false
        handler.removeCallbacks(foregroundWatcher)
        handler.removeCallbacks(volumeWatcher)
        unregisterReceivers()
        releaseWakeLock()
        super.onDestroy()
    }

    private fun buildNotification(): Notification {
        val pi = PendingIntent.getActivity(
            this, 0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val shizukuState = Privilege.statusText
        return NotificationCompat.Builder(this, ZhiweiApp.CHANNEL_PROTECT)
            .setContentTitle("知微安全守护中")
            .setContentText("前台监控运行中 · $shizukuState")
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentIntent(pi)
            .setOngoing(true)
            .setSilent(true)
            .build()
    }

    private fun acquireWakeLock() {
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "zhiwei:protect").apply {
            acquire(10 * 60 * 1000L)
        }
    }

    private fun releaseWakeLock() {
        wakeLock?.let { if (it.isHeld) it.release() }
    }

    /** WakeLock 10 分钟会过期，轮询时发现失效就续期，防止 CPU 休眠导致监控停摆 */
    private fun renewWakeLockIfNeeded() {
        try {
            if (wakeLock?.isHeld != true) acquireWakeLock()
        } catch (e: Exception) { }
    }

    // ========== 核心：前台应用监控 ==========

    /** 通过 UsageStats 拿当前前台应用包名 */
    private fun getForegroundPackage(): String? {
        if (!hasUsageAccess(this)) return null
        val usm = getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
        val now = System.currentTimeMillis()
        val events = usm.queryEvents(now - 15_000, now)
        val event = UsageEvents.Event()
        var foreground: String? = null
        while (events.hasNextEvent()) {
            events.getNextEvent(event)
            when (event.eventType) {
                UsageEvents.Event.MOVE_TO_FOREGROUND,
                UsageEvents.Event.ACTIVITY_RESUMED -> foreground = event.packageName
                UsageEvents.Event.MOVE_TO_BACKGROUND,
                UsageEvents.Event.ACTIVITY_PAUSED -> {
                    if (event.packageName == foreground) foreground = null
                }
            }
        }
        return foreground
    }

    /**
     * 自愈重启压制补斩：被斩应用在观察窗内重回前台时立即静默再杀。
     * 不弹确认窗（上一轮已经弹过）、不播报，只把界面拉回桌面并记审计日志。
     */
    private fun reKillForeground(pkg: String) {
        thread {
            try {
                val ok = com.zhiwei.security.core.PanicKill.killOne(this, pkg)
                SecurityJournal.log(
                    "紧急斩杀",
                    "$pkg 斩杀后自愈重启被压制（第 2 次强杀${if (ok) "成功" else "失败"}）"
                )
                startActivity(Intent(Intent.ACTION_MAIN).apply {
                    addCategory(Intent.CATEGORY_HOME)
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                })
            } catch (e: Throwable) { }
        }
    }

    private fun checkForegroundApp() {
        // 屏幕熄灭时不检查，省电
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        if (!pm.isInteractive) return

        // ---- 自愈重启压制（优先于黑名单拦截，且独立于 interceptEnabled 开关）----
        // 无障碍通道已在跑时让位：它 1 秒一轮、取的是无障碍实时前台，比这里更准，
        // 两边同时补斩只会重复 force-stop 并把同一次压制记成两条日志。
        // 先看观察窗是否武装：未武装时完全不调用 UsageStats，避免无谓开销。
        if (!isA11yEnabled()) {
            val armed = com.zhiwei.security.core.KillWatch.armedPkg(this)
            if (armed.isNotEmpty()) {
                val fg = getForegroundPackage()
                if (fg != null && fg == armed &&
                    com.zhiwei.security.core.KillWatch.shouldReKill(this, fg)) {
                    reKillForeground(fg)
                    return
                }
            }
        }

        if (!Prefs.interceptEnabled) return

        val foreground = getForegroundPackage() ?: return
        if (foreground == packageName) return // 自己不管

        val shouldBlock = foreground !in Prefs.whitelist &&
                !KnownSafeApps.isTrusted(foreground) &&
                (foreground in Prefs.blacklist || foreground in VirusDb.maliciousPackages ||
                        VirusDb.maliciousPackagePrefixes.any { foreground.startsWith(it) })
        if (!shouldBlock) return

        // 冷却时间内不重复处理
        val now = System.currentTimeMillis()
        if (foreground == lastBlockedPkg && now - lastBlockedAt < BLOCK_COOLDOWN) return
        lastBlockedPkg = foreground
        lastBlockedAt = now

        // 1. 立刻强杀（提权通道）——必须后台线程执行，主线程 waitFor 会 ANR
        thread {
            val killed = if (Privilege.isReady) {
                try { Privilege.forceStop(foreground) } catch (e: Throwable) { false }
            } else false
            // 2. 弹出全屏警告（盖住恶意应用界面）
            showThreatWarning(
                foreground,
                if (killed) "黑名单应用已被强制停止" else "检测到黑名单应用进入前台（开启 Root/Shizuku 可自动强杀）"
            )
        }
    }

    // ========== 屏幕事件 ==========

    private fun registerScreenReceiver() {
        screenReceiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                if (intent.action == Intent.ACTION_SCREEN_ON) {
                    // 点亮屏幕立即查一次前台
                    handler.postDelayed({ checkForegroundApp() }, 300)
                }
            }
        }
        val filter = IntentFilter(Intent.ACTION_SCREEN_ON)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(screenReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(screenReceiver, filter)
        }
    }

    // ========== 新装应用拦截 ==========

    private fun registerPackageReceiver() {
        packageReceiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context, intent: Intent) {
                val pkg = intent.data?.schemeSpecificPart ?: return
                if (pkg == packageName) return
                when (intent.action) {
                    Intent.ACTION_PACKAGE_ADDED -> checkNewApp(pkg)
                    Intent.ACTION_PACKAGE_REMOVED -> {
                        Prefs.removeFromBlacklist(pkg)
                        Prefs.removeFromWhitelist(pkg)
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_PACKAGE_ADDED)
            addAction(Intent.ACTION_PACKAGE_REMOVED)
            addDataScheme("package")
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(packageReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            registerReceiver(packageReceiver, filter)
        }
    }

    private fun checkNewApp(pkg: String) {
        if (!Prefs.installScanEnabled) return
        if (pkg in Prefs.whitelist) return
        // 内置知名应用/游戏白名单：不扫描、不告警、不隔离，仅记一笔日志
        if (KnownSafeApps.isTrusted(pkg)) {
            SecurityJournal.log("安装监控", "$pkg 命中内置可信库，跳过检测")
            return
        }

        // ===== 静默安装检测：读取安装来源 =====
        val installer = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                packageManager.getInstallSourceInfo(pkg).installingPackageName
            } else {
                @Suppress("DEPRECATION") packageManager.getInstallerPackageName(pkg)
            }
        } catch (e: Throwable) { null }
        val appLabel = try {
            packageManager.getApplicationLabel(packageManager.getApplicationInfo(pkg, 0)).toString()
        } catch (e: Throwable) { pkg }
        // installer 为空或 com.android.shell = 未经应用商店的静默/ADB 侧载安装
        val silent = installer == null || installer == "com.android.shell"
        NotifHelper.alert(
            this,
            if (silent) "⚠️ 检测到静默安装" else "📦 检测到新应用安装",
            "应用：$appLabel（$pkg）\n安装来源：" + (installer ?: "未知/ADB 侧载") +
                if (silent) "\n该应用未经应用商店安装，请确认是否为你本人操作" else "",
            packageManager.getLaunchIntentForPackage(packageName)
        )

        // 系统权限自动收回（新装应用）
        thread {
            try {
                val n = PermissionRevoker.autoRevokeForNewApp(this, pkg)
                if (n > 0) Log.i("ProtectService", "已自动收回 $pkg 的 $n 项危险权限")
            } catch (e: Throwable) { }
        }
        val result = scanner.analyzePackageName(pkg) ?: return

        // ===== 威胁判定：绝不自动卸载，统一交给 ThreatResponder 弹三按钮窗 =====
        if (result.level == VirusDb.ThreatLevel.VIRUS ||
            result.level == VirusDb.ThreatLevel.HIGH) {
            val shown = ThreatResponder.handle(this, result, "新装拦截")
            if (!shown) {
                // 冷却窗口内已弹过，不重复骚扰
                SecurityJournal.log("安装监控", "$pkg 命中 ${result.level.label}，弹窗冷却中")
            }
        }
    }

    private fun unregisterReceivers() {
        try { screenReceiver?.let { unregisterReceiver(it) } } catch (e: Exception) { }
        try { packageReceiver?.let { unregisterReceiver(it) } } catch (e: Exception) { }
    }

    // ========== 警告 ==========

    /**
     * 弹三按钮确认窗（ProtectService 内所有告警的唯一出口）。
     * 语义：仅提示 + 等用户选择，绝不自动卸载。
     */
    private fun showThreatWarning(pkg: String, reason: String) {
        if (pkg in Prefs.whitelist) return
        // 内置可信库免打扰：正常应用/游戏不弹任何告警
        if (KnownSafeApps.isTrusted(pkg)) return
        val appName = try {
            val pm = packageManager
            val appInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getApplicationInfo(pkg, 0)
            }
            appInfo.loadLabel(pm).toString()
        } catch (e: Exception) { pkg }
        val warnIntent = Intent(this, ShieldWarnActivity::class.java).apply {
            putExtra("pkg", pkg)
            putExtra("app_name", appName)
            putExtra("reason", reason)
            // 只有明确命中恶意名单/特征的才算 virus 语气，其余按高风险提示
            putExtra("is_virus", pkg in VirusDb.maliciousPackages ||
                pkg in Prefs.blacklist ||
                VirusDb.maliciousPackagePrefixes.any { pkg.startsWith(it) })
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        }

        val pi = PendingIntent.getActivity(
            this, pkg.hashCode(), warnIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val notification = NotificationCompat.Builder(this, ZhiweiApp.CHANNEL_WARN)
            .setContentTitle("⚠️ 安全警告")
            .setContentText("$appName: $reason")
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentIntent(pi)
            // Android 10+ 后台 startActivity 受限，全屏意图通知是合规的弹出方式
            .setFullScreenIntent(pi, true)
            .setAutoCancel(true)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .build()

        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as android.app.NotificationManager
        nm.notify(pkg.hashCode(), notification)

        // 兜底：能弹就直接弹（被系统限制时静默失败，全屏通知已覆盖）
        try { startActivity(warnIntent) } catch (e: Exception) { }
    }
}