package com.zhiwei.security.core

import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.Context
import android.content.pm.PackageManager

/**
 * 前台应用定位（紧急斩杀 / 悬窗霸屏 / 音量攻击等场景共用）
 *
 * 三级取证链条，按可靠性从高到低：
 * 1. 无障碍服务实时上报的前台包（最准，来自 TYPE_WINDOW_STATE_CHANGED）
 * 2. UsageStats 最近事件（需「使用情况访问」权限，滞后几秒但可用）
 * 3. 全部失败返回 null —— 宁可不动，也不盲杀
 *
 * 注意：[a11yForeground] 是**进程内**静态字段，只有 :volguard 进程
 * （无障碍服务与它自己发起的调用）能读到实时值；主进程一律走 UsageStats。
 */
object ForegroundProbe {

    /** 无障碍服务上报的实时前台包（进程内共享，仅 :volguard 有效） */
    @Volatile
    var a11yForeground: String = ""

    /**
     * 取当前前台应用包名。
     * @param context 任意 Context
     * @param maxAgeMs UsageStats 回看窗口，默认 15 秒
     */
    fun current(context: Context, maxAgeMs: Long = 15_000L): String? {
        // 第一优先：无障碍实时值（零延迟）
        val a11y = a11yForeground
        if (a11y.isNotEmpty()) return a11y
        return fromUsageStats(context, maxAgeMs)
    }

    /** 纯 UsageStats 取证（无权限时返回 null） */
    fun fromUsageStats(context: Context, maxAgeMs: Long = 15_000L): String? {
        return try {
            val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as UsageStatsManager
            val now = System.currentTimeMillis()
            val events = usm.queryEvents(now - maxAgeMs, now)
            val ev = UsageEvents.Event()
            var fg: String? = null
            while (events.hasNextEvent()) {
                events.getNextEvent(ev)
                when (ev.eventType) {
                    UsageEvents.Event.MOVE_TO_FOREGROUND,
                    UsageEvents.Event.ACTIVITY_RESUMED -> fg = ev.packageName
                    UsageEvents.Event.MOVE_TO_BACKGROUND,
                    UsageEvents.Event.ACTIVITY_PAUSED -> if (ev.packageName == fg) fg = null
                }
            }
            fg
        } catch (e: Throwable) { null }
    }

    /** 是否是可斩杀目标：非自身、非系统、非白名单、非提权桥梁、非桌面 */
    fun isKillable(context: Context, pkg: String): Boolean {
        if (pkg.isEmpty()) return false
        if (pkg == context.packageName) return false
        if (pkg in Prefs.whitelist) return false
        if (pkg in PanicKill.bridgePackages()) return false
        if (pkg.contains("launcher") || pkg == "android" ||
            pkg == "com.android.systemui" || pkg.endsWith(".launcher")) return false
        return !PanicKill.isSystemApp(context, pkg)
    }

    /** 读应用名（失败回落包名） */
    fun labelOf(context: Context, pkg: String): String = try {
        val ai = if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU) {
            context.packageManager.getApplicationInfo(pkg, PackageManager.ApplicationInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION")
            context.packageManager.getApplicationInfo(pkg, 0)
        }
        ai.loadLabel(context.packageManager).toString()
    } catch (e: Throwable) { pkg }
}