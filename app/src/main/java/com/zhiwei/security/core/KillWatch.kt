package com.zhiwei.security.core

import android.content.Context
import java.io.File

/**
 * 斩杀后自愈重启压制（v1.11.0）
 *
 * 真实威胁行为：恶意应用被 force-stop 后由自身服务 / JobScheduler / 拉活链
 * 在 1~10 秒内重新爬回前台，用户还没点确认弹窗，它又占满屏幕。
 *
 * 机制：紧急斩杀命中后「武装」该包名，在 [WINDOW_MS] 观察窗内，
 * 一旦它再次成为前台就**静默二次斩杀**（不再弹窗、不再播报），
 * 直到用户完成处置（删除 / 改选 / 直接返回）或观察窗自然到期。
 *
 * === 跨进程设计（关键） ===
 * 武装方在 :volguard（无障碍服务）或主进程（ProtectService 兜底通道），
 * 而解除方 KillConfirmActivity 在主进程——两者不一定是同一个进程。
 * 静态字段无法跨进程生效；SharedPreferences 各进程有独立缓存同样不可靠。
 * 因此用**应用私有目录下的状态文件**作为唯一权威源：
 * 文件小、同 uid 可读写、跨进程立即可见，且不需要任何 IPC 通道。
 *
 * === 会话序号（防误解除） ===
 * 用户连续两次三连击时，第一个确认窗会被 CLEAR_TASK 销毁并触发 onDestroy。
 * 若无条件解除，就会把刚武装的新观察窗立刻解除。因此每次 arm 生成一个
 * 单调递增的 [seq] 作为「这一轮」的标识，确认窗只在自身 seq 仍是当前 seq
 * 时才允许解除。
 */
object KillWatch {

    /**
     * 观察窗时长：足够覆盖绝大多数拉活链的首轮重试节奏。
     *
     * 刻意为固定窗口、不随每次再杀而续期：
     * 续期需要跨进程写文件，会让「窗口何时结束」在多进程间不一致；
     * 而且恶意应用若无限拉活，续期会把「临时压制」变成「永久围剿」。
     * 90 秒足够覆盖首轮拉活，之后交由用户处置或常规黑名单拦截。
     */
    const val WINDOW_MS = 90_000L

    /** 二次斩杀之间的最小间隔，避免每 1 秒轮询都把同一应用杀一遍 */
    private const val REKILL_GAP_MS = 3_000L

    private const val FILE_NAME = "kill_watch.state"

    /** 本进程读到的状态镜像（避免每次判活都解析文件） */
    @Volatile private var pkg: String = ""
    @Volatile private var until: Long = 0L
    @Volatile private var seq: Long = 0L
    @Volatile private var lastKillAt: Long = 0L

    private fun file(context: Context): File =
        File(context.applicationContext.filesDir, FILE_NAME)

    /**
     * 斩杀命中后武装观察窗（写入文件，其他进程立即可见）。
     * @return 本轮会话序号，调用方应透传给确认窗，用于精确解除
     */
    fun arm(context: Context, target: String): Long {
        if (target.isEmpty()) return 0L
        sync(context)
        val now = System.currentTimeMillis()
        val next = seq + 1
        pkg = target
        until = now + WINDOW_MS
        seq = next
        lastKillAt = 0L
        write(context, target, next, armed = true, at = now)
        return next
    }

    /** 解除观察（用户已处置 / 明确放行），跨进程生效 */
    fun disarm(context: Context) {
        sync(context)
        pkg = ""
        until = 0L
        seq += 1
        lastKillAt = 0L
        write(context, "", seq, armed = false, at = 0L)
    }

    /**
     * 仅当「本确认窗对应的那一轮」仍是当前武装轮次时才解除。
     * 若期间又发生了一次三连击（seq 已前进），本次解除被忽略，
     * 不会误伤新一轮的观察窗。
     * @param sessionSeq 确认窗持有的会话序号；<=0 表示本窗未武装过，不做任何解除
     */
    fun disarmIfOwner(context: Context, sessionSeq: Long) {
        if (sessionSeq <= 0L) return
        sync(context)
        if (seq != sessionSeq) return
        disarm(context)
    }

    /** 当前被压制观察的包名（空串表示无） */
    fun armedPkg(context: Context): String {
        sync(context)
        return if (System.currentTimeMillis() < until) pkg else ""
    }

    /**
     * 该前台包是否触发了自愈重启压制。
     * @return true 表示调用方应立即静默斩杀它
     */
    fun shouldReKill(context: Context, foreground: String): Boolean {
        if (foreground.isEmpty()) return false
        sync(context)
        val now = System.currentTimeMillis()
        if (now >= until) return false
        if (foreground != pkg) return false
        if (now - lastKillAt < REKILL_GAP_MS) return false
        lastKillAt = now
        return true
    }

    /** 从文件同步权威状态到本进程镜像 */
    private fun sync(context: Context) {
        try {
            val f = file(context)
            if (!f.exists()) {
                if (pkg.isNotEmpty()) { pkg = ""; until = 0L }
                return
            }
            val parts = f.readText().split('\n')
            if (parts.size < 4) return
            val fPkg = parts[0]
            val fSeq = parts[1].toLongOrNull() ?: return
            val fArmed = parts[2].trim() == "1"
            val fAt = parts[3].toLongOrNull() ?: 0L
            // 文件序号更靠前 → 说明别的进程写过，采纳文件内容
            if (fSeq > seq) {
                seq = fSeq
                if (fArmed) {
                    pkg = fPkg
                    // 用武装时刻（而非采纳时刻）计算窗口终点，跨进程不虚增时长
                    val start = if (fAt > 0L) fAt else System.currentTimeMillis()
                    until = start + WINDOW_MS
                } else {
                    pkg = ""
                    until = 0L
                }
                lastKillAt = 0L
            }
        } catch (e: Throwable) { }
    }

    private fun write(context: Context, target: String, s: Long, armed: Boolean, at: Long) {
        try {
            file(context).writeText("$target\n$s\n${if (armed) "1" else "0"}\n$at")
        } catch (e: Throwable) { }
    }
}
