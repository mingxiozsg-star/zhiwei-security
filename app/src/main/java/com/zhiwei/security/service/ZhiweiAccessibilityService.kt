package com.zhiwei.security.service

import android.accessibilityservice.AccessibilityService
import android.content.Context
import android.content.Intent
import android.media.AudioManager
import android.os.Handler
import android.os.Looper
import android.view.KeyEvent
import android.view.accessibility.AccessibilityEvent
import android.widget.Toast
import com.zhiwei.security.core.AppScanner
import com.zhiwei.security.core.ForegroundProbe
import com.zhiwei.security.core.KillWatch
import com.zhiwei.security.core.KnownSafeApps
import com.zhiwei.security.core.NotifHelper
import com.zhiwei.security.core.PanicKill
import com.zhiwei.security.core.Prefs
import com.zhiwei.security.core.Privilege
import com.zhiwei.security.core.SecurityJournal
import com.zhiwei.security.ui.KillConfirmActivity
import kotlin.concurrent.thread

/**
 * 知微无障碍守护服务
 * 运行在独立 :volguard 进程，由系统绑定托管——主进程被杀也会自动拉起
 *
 * 三大职责：
 * 1. 音量键三连击（2 秒内）→ 点杀当前前台应用 → 弹出「是它吗」确认窗
 * 2. 软件音量攻击检测：前台第三方应用无按键操作却把音量拉满 → 斩杀该应用
 * 3. 无障碍霸占检测：危险应用通过无障碍霸屏导致用户无法操作 → 斩杀+吊销其无障碍
 *
 * v1.11.0 拦截机制加固：斩杀命中后武装 KillWatch 观察窗，
 * 被斩应用在 90 秒内自愈重启重回前台 → 静默二次斩杀（不弹窗、不播报）。
 */
class ZhiweiAccessibilityService : AccessibilityService() {

    private val handler = Handler(Looper.getMainLooper())
    private lateinit var audioManager: AudioManager

    // 音量键狂按计数（上/下键都算，2 秒内 ≥3 次触发）
    private var volKeyCount = 0
    private var lastVolKeyAt = 0L

    // 音量监控
    private var lastMusicVolume = -1
    private var lastKeyEventAt = 0L   // 最近一次音量键按下时间（区分用户/软件操作）
    private var volumeAbuseCount = 0

    // 无障碍霸占检测
    private var foregroundPkg = ""
    private var foregroundSince = 0L
    private var lastUserInteractionAt = 0L

    private val volumeWatcher = object : Runnable {
        override fun run() {
            checkVolumeAbuse()
            checkScreenHijack()
            checkKillWatch()
            handler.postDelayed(this, 1_000L)
        }
    }

    companion object {
        private const val RAPID_PRESS_WINDOW = 2_000L  // 狂按窗口：2 秒
        private const val RAPID_PRESS_COUNT = 3        // 按 3 次及以上触发
        private const val KEY_EVENT_GRACE = 2_000L      // 按键后 2 秒内的音量变化算用户操作
        private const val HIJACK_NO_INPUT_TIMEOUT = 15_000L // 15 秒无任何用户输入
    }

    override fun onServiceConnected() {
        super.onServiceConnected()
        Prefs.init(this)
        audioManager = getSystemService(Context.AUDIO_SERVICE) as AudioManager
        lastMusicVolume = audioManager.getStreamVolume(AudioManager.STREAM_MUSIC)
        lastUserInteractionAt = System.currentTimeMillis()
        handler.post(volumeWatcher)
    }

    override fun onDestroy() {
        handler.removeCallbacks(volumeWatcher)
        super.onDestroy()
    }

    // ========== 1. 音量键监听（狂按 3 次以上斩杀，上/下键都算） ==========

    override fun onKeyEvent(event: KeyEvent): Boolean {
        if (!Prefs.volumeGuardEnabled && !Prefs.a11yGuardEnabled) return super.onKeyEvent(event)

        // F1 悬浮窗霸屏检测：返回键连按 ≥3 次且前台纹丝不动 → 疑似被悬浮窗盖住
        if (event.keyCode == KeyEvent.KEYCODE_BACK && event.action == KeyEvent.ACTION_DOWN
            && event.repeatCount == 0 && Prefs.a11yGuardEnabled) {
            trackBackForOverlayHijack()
            return super.onKeyEvent(event)
        }

        if (!Prefs.volumeGuardEnabled) return super.onKeyEvent(event)

        if (event.keyCode == KeyEvent.KEYCODE_VOLUME_UP ||
            event.keyCode == KeyEvent.KEYCODE_VOLUME_DOWN) {
            // 长按自动连发（repeatCount>0）不计数——否则长按调音量就误触发斩杀
            if (event.action == KeyEvent.ACTION_DOWN && event.repeatCount == 0) {
                val now = System.currentTimeMillis()
                lastKeyEventAt = now
                lastUserInteractionAt = now

                // 超出狂按窗口重新计数
                if (now - lastVolKeyAt > RAPID_PRESS_WINDOW) volKeyCount = 0
                lastVolKeyAt = now
                volKeyCount++

                if (volKeyCount >= RAPID_PRESS_COUNT) {
                    volKeyCount = 0
                    triggerPanicKill()
                    return true // 吞掉这次按键，防止音量变化
                }
            }
        } else {
            // 其他键按下会打断狂按节奏
            if (event.action == KeyEvent.ACTION_DOWN) volKeyCount = 0
        }
        // 不拦截正常音量键功能
        return super.onKeyEvent(event)
    }

    private fun triggerPanicKill() {
        Toast.makeText(this, "⚡ 知微安全：正在斩杀当前前台应用", Toast.LENGTH_SHORT).show()
        // 触觉反馈：确认斩杀已触发
        try {
            val vib = getSystemService(VIBRATOR_SERVICE) as android.os.Vibrator
            vib.vibrate(android.os.VibrationEffect.createOneShot(400, android.os.VibrationEffect.DEFAULT_AMPLITUDE))
        } catch (e: Throwable) { }

        // 锁定斩杀瞬间的前台包名（关键：必须在异步之前取，杀完就查不到了）
        val target = foregroundPkg.takeIf { it.isNotEmpty() }
            ?: ForegroundProbe.fromUsageStats(this)
        val lockedPkg = if (target != null && ForegroundProbe.isKillable(this, target)) target else ""
        val lockedName = if (lockedPkg.isEmpty()) "" else ForegroundProbe.labelOf(this, lockedPkg)

        thread {
            var killed = false
            var watchSeq = 0L
            if (lockedPkg.isNotEmpty()) {
                // 只斩杀当前前台这一个应用，而非全量第三方
                killed = PanicKill.killOne(this, lockedPkg)
                // 补一刀解冻，防止之前被 suspend 残留导致用户点不开
                if (killed && Privilege.isReady) {
                    try { Privilege.exec("am unsuspend --user 0 $lockedPkg") } catch (e: Throwable) { }
                }
                // 武装自愈压制：90 秒内它再敢回前台就继续静默斩杀
                if (killed) watchSeq = KillWatch.arm(this, lockedPkg)
                SecurityJournal.log(
                    "紧急斩杀",
                    "三连击 → 点杀前台 $lockedPkg（$lockedName），强杀${if (killed) "成功" else "失败"}"
                )
            } else {
                SecurityJournal.log("紧急斩杀", "三连击 → 未锁定到可斩杀的前台应用（桌面/系统/自身）")
            }

            // 回桌面：确保恶意应用界面已不在用户眼前
            try {
                startActivity(Intent(Intent.ACTION_MAIN).apply {
                    addCategory(Intent.CATEGORY_HOME)
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                })
            } catch (e: Throwable) { }

            // 弹确认窗：锁定包名+名称，让用户判断是不是它
            val confirm = KillConfirmActivity.intent(
                this, lockedPkg, lockedName, killed, watchSeq = watchSeq
            )
            try {
                startActivity(confirm)
            } catch (e: Throwable) {
                // Activity 被系统拦截 → 退回通知栏兜底，绝不静默吞掉
                NotifHelper.alert(
                    this@ZhiweiAccessibilityService,
                    if (lockedPkg.isNotEmpty()) "⚡ 已斩杀 $lockedName" else "⚡ 未锁定到目标",
                    if (lockedPkg.isNotEmpty()) "点击确认是否删除该应用，或改选其他应用"
                    else "点击手动选择真正的病毒应用",
                    confirm
                )
            }
        }
    }

    // ========== 2. 软件音量攻击检测 ==========

    private fun checkVolumeAbuse() {
        if (!Prefs.volumeGuardEnabled) return
        val current = audioManager.getStreamVolume(AudioManager.STREAM_MUSIC)
        val max = audioManager.getStreamMaxVolume(AudioManager.STREAM_MUSIC)
        val now = System.currentTimeMillis()

        if (lastMusicVolume >= 0 && current > lastMusicVolume) {
            // 音量上升，且 2 秒内没有用户按音量键 → 软件行为
            val isSoftwareAction = now - lastKeyEventAt > KEY_EVENT_GRACE
            if (isSoftwareAction && current >= max) {
                volumeAbuseCount++
                // 连续 2 次秒级检测到被拉满 → 判定恶意
                if (volumeAbuseCount >= 2) {
                    volumeAbuseCount = 0
                    val suspect = foregroundPkg
                    if (suspect.isNotEmpty() && suspect != packageName &&
                        !PanicKill.isSystemApp(this, suspect) && suspect !in Prefs.whitelist) {
                        thread {
                            val ok = PanicKill.killOne(this, suspect)
                            val strong = ok && Privilege.isReady
                            handler.post {
                                Toast.makeText(this,
                                    if (strong) "⚠️ $suspect 恶意拉满音量，已斩杀"
                                    else if (ok) "⚠️ $suspect 恶意拉满音量，已清理其后台（强杀需提权）"
                                    else "⚠️ $suspect 恶意拉满音量（需提权才能处置）",
                                    Toast.LENGTH_LONG).show()
                            }
                        }
                        // 恢复音量
                        audioManager.setStreamVolume(AudioManager.STREAM_MUSIC, max / 2, 0)
                    }
                }
            }
        }
        lastMusicVolume = current
    }
// ========== 3. 无障碍霸占检测 ==========

    /**
     * 自愈重启压制：斩杀后 90 秒观察窗内，若被斩应用再次爬回前台，
     * 静默二次斩杀（不弹窗、不播报），把拉活链扼住在第一轮。
     */
    private fun checkKillWatch() {
        val armed = KillWatch.armedPkg(this)
        if (armed.isEmpty()) return
        val fg = foregroundPkg
        if (fg.isEmpty() || fg != armed) return
        if (!KillWatch.shouldReKill(this, fg)) return
        thread {
            val ok = PanicKill.killOne(this, fg)
            SecurityJournal.log(
                "紧急斩杀",
                "$fg 斩杀后自愈重启被压制（第 2 次强杀${if (ok) "成功" else "失败"}）"
            )
            // 拉回桌面，不让它继续占屏
            try {
                startActivity(Intent(Intent.ACTION_MAIN).apply {
                    addCategory(Intent.CATEGORY_HOME)
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                })
            } catch (e: Throwable) { }
        }
    }

    // F1 悬浮窗霸屏：返回键连按记录
    private var backPressTimes = LongArray(0)
    private var overlayHijackCooldownAt = 0L

    /**
     * 悬浮窗霸屏判定：返回键 3 秒内连按 ≥3 次，前台包却纹丝不动，
     * 且该应用持有悬浮窗权限（SYSTEM_ALERT_WINDOW）→ 悬浮窗盖住真界面，返回键被吞。
     * 处置：提权 appops 吊销其悬浮窗权限 + 斩杀。
     */
    private fun trackBackForOverlayHijack() {
        val now = System.currentTimeMillis()
        lastUserInteractionAt = now
        backPressTimes = (backPressTimes + now).filter { now - it <= 3_000L }.toLongArray()
        if (backPressTimes.size < 3) return
        if (now - overlayHijackCooldownAt < 30_000L) return

        val pkg = foregroundPkg
        if (pkg.isEmpty() || pkg == packageName) return
        if (pkg in Prefs.whitelist || PanicKill.isSystemApp(this, pkg)) return
        if (!hasOverlayPermission(pkg)) return

        overlayHijackCooldownAt = now
        backPressTimes = LongArray(0)
        thread {
            // 吊销悬浮窗权限（真正解除霸屏）+ 斩杀
            if (Privilege.isReady) {
                Privilege.exec("appops set $pkg SYSTEM_ALERT_WINDOW deny")
            }
            val ok = PanicKill.killOne(this, pkg)
            val msg = if (ok) "⚠️ $pkg 悬浮窗霸屏（返回键失效），已吊销悬浮窗并斩杀"
                else "⚠️ $pkg 疑似悬浮窗霸屏，已吊销其悬浮窗权限（强杀需提权）"
            handler.post { Toast.makeText(this, msg, Toast.LENGTH_LONG).show() }
            com.zhiwei.security.core.NotifHelper.alert(this, "🪟 悬浮窗霸屏拦截", msg)
        }
    }

    /** 检查应用当前是否实际持有悬浮窗权限（AppOps 判定，非仅声明） */
    private fun hasOverlayPermission(pkg: String): Boolean {
        return try {
            val appOps = getSystemService(Context.APP_OPS_SERVICE) as android.app.AppOpsManager
            val ai = packageManager.getApplicationInfo(pkg, 0)
            val mode = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.Q) {
                appOps.unsafeCheckOpNoThrow(
                    android.app.AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, ai.uid, pkg)
            } else {
                @Suppress("DEPRECATION")
                appOps.checkOpNoThrow(
                    android.app.AppOpsManager.OPSTR_SYSTEM_ALERT_WINDOW, ai.uid, pkg)
            }
            mode == android.app.AppOpsManager.MODE_ALLOWED
        } catch (e: Throwable) { false }
    }


    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        event ?: return
        when (event.eventType) {
            AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED -> {
                val pkg = event.packageName?.toString() ?: return
                if (pkg != foregroundPkg) {
                    foregroundPkg = pkg
                    foregroundSince = System.currentTimeMillis()
                    // 切换应用视为用户操作的证据
                    lastUserInteractionAt = System.currentTimeMillis()
                }
                // 同步到全局前台取证器（其他进程/服务可零延迟读取）
                ForegroundProbe.a11yForeground = pkg
            }
            AccessibilityEvent.TYPE_VIEW_CLICKED,
            AccessibilityEvent.TYPE_VIEW_SCROLLED,
            AccessibilityEvent.TYPE_VIEW_TEXT_CHANGED -> {
                lastUserInteractionAt = System.currentTimeMillis()
            }
        }
    }

    /**
     * 霸占判定：一个带锁机/无障碍高危特征的第三方应用占前台超过 15 秒，
     * 期间用户没有任何有效输入（点击/滚动/按键）→ 判定霸屏，斩杀
     */
    private fun checkScreenHijack() {
        if (!Prefs.a11yGuardEnabled) return
        val pkg = foregroundPkg
        if (pkg.isEmpty() || pkg == packageName) return
        if (pkg in Prefs.whitelist || PanicKill.isSystemApp(this, pkg)) return

        val now = System.currentTimeMillis()
        val noInput = now - lastUserInteractionAt > HIJACK_NO_INPUT_TIMEOUT
        val longForeground = now - foregroundSince > HIJACK_NO_INPUT_TIMEOUT

        if (noInput && longForeground) {
            // 内置可信库直接豁免：大型游戏看剧情/挂机不动 15 秒是常态，
            // 若按霸屏规则处理会把正常游戏当锁机斩杀，必须提前放行。
            if (KnownSafeApps.isTrusted(pkg)) {
                foregroundSince = now
                lastUserInteractionAt = now
                return
            }
            // 检查该应用是否有锁机高危特征
            val risk = AppScanner(this).analyzePackageName(pkg) ?: return
            // 只对 **确认病毒**（恶意名单/特征命中）执行霸屏斩杀；
            // 权限评分得出的 HIGH 不再作为斩杀依据，避免误杀正常应用。
            if (risk.level == com.zhiwei.security.core.VirusDb.ThreatLevel.VIRUS) {
                thread {
                    // 吊销其无障碍权限
                    if (Privilege.isReady) {
                        revokeA11yFor(pkg)
                    }
                    val ok = PanicKill.killOne(this, pkg)
                    handler.post {
                        Toast.makeText(this,
                            if (ok) "⚠️ $pkg 疑似霸屏锁机，已斩杀并吊销无障碍"
                            else "⚠️ $pkg 疑似霸屏锁机（需 Shizuku 才能处置）",
                            Toast.LENGTH_LONG).show()
                    }
                }
                // 重置计时避免连杀
                foregroundSince = now
                lastUserInteractionAt = now
            }
        }
    }

    /** 从系统已启用的无障碍服务列表中移除指定应用的服务 */
    private fun revokeA11yFor(pkg: String) {
        val enabled = android.provider.Settings.Secure.getString(
            contentResolver, android.provider.Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES
        ) ?: return
        val kept = enabled.split(":").filter { !it.startsWith("$pkg/") }
        val newValue = kept.joinToString(":")
        Privilege.exec(
            "settings put secure enabled_accessibility_services '$newValue'"
        )
    }

    override fun onInterrupt() { }
}