# 更新日志
## v1.11.0（2026-12-04）
### 第十六轮（音量键三连击重构：从「一刀切全杀」到「精准点杀 + 用户定罪」）

**问题：三连击原来的行为过于粗暴**
v1.10.0 及以前，音量键三连击会直接 `PanicKill.killAllThirdParty()`——把所有第三方应用一次性冻结 10 秒。
这在真遇到锁机勒索时确实能立刻脱身，但代价是：微信、支付、导航全被打断，而用户根本没有机会说明「刚才那个才是病毒」。
更糟的是它**只止血不定罪**：杀完之后没有任何后续，用户还是不知道该删谁。

**改造 1：只点杀当前前台一个应用**
- 新增 `core/ForegroundProbe.kt`：三级取证链——无障碍实时上报（零延迟）→ UsageStats 回看 15 秒 → 全部失败返回 null（宁可不动，也不盲杀）
- 新增 `isKillable()` 豁免判定：排除自身、白名单、提权桥梁（Shizuku / Dhizuku / 权限狗）、桌面类（`*launcher*`）、`android`、`com.android.systemui`、系统应用
- 两条触发通道行为完全对齐：无障碍三连击（2 秒内 ≥3 次）与兜底通道（2 秒内音量变化 ≥5 次且上下交替）都改为 `PanicKill.killOne()` 单杀
- 击杀后补 `am unsuspend --user 0 <pkg>`，消除历史 suspend 残留导致用户点不开应用的问题

**改造 2：斩杀后弹出「是它干的吗」确认窗（`ui/KillConfirmActivity.kt`）**
- 斩杀瞬间**锁定**包名与应用名快照，不随后台切换而变化
- 卡片式展示：应用图标 + 名称 + 等宽字体包名，让用户能核对清楚
- 两个按钮：
  - 「🗑 一键删除」→ 走 `ThreatResponder.confirmUninstall()`（先 force-stop 再 `pm uninstall --user 0`，失败回落 `pm uninstall`，成功后写黑名单与已确认卸载记录）
  - 「不是该应用 →」→ 跳转应用选择器，由用户自己点出真正的病毒
- 无提权时「一键删除」自动降级为跳系统应用详情页手动卸载，不假装成功
- 无目标时（前台是桌面/系统界面）降级为「没有锁定到前台应用」，只给「手动选择应用 →」
- Manifest 刻意**不设 launchMode**：若设 `singleInstance`/`singleTask`，第二次三连击会复用旧实例走 `onNewIntent`，而界面在 `onCreate` 里锁包名 → 会显示上一次的目标。改用独立 `taskAffinity` + `FLAG_ACTIVITY_CLEAR_TASK` 实现「同屏只有一个确认窗且每次都读新意图」

**改造 3：应用选择器（`ui/VirusPickerActivity.kt`）**
- 完整应用列表 + 名称/包名双字段模糊搜索
- 默认仅第三方，`FilterChip` 可切「含系统应用」（系统应用不可卸载，混进来只干扰判断）
- 内置恶意名单命中的条目高亮 + ☠️ 标记，排在列表最前
- 点选后**二次确认弹窗**，确认前先 `am unsuspend` + `pm enable` 解冻，绝不一点即删

**加固 4：斩杀后自愈重启压制（`core/KillWatch.kt`）**
- 真实威胁：恶意应用被 force-stop 后由自身服务 / JobScheduler / 拉活链在 1~10 秒内重新爬回前台，用户还没点确认，它又占满屏幕
- 斩杀命中后武装 90 秒观察窗，窗口内它一旦重回前台就**静默二次斩杀**（不弹窗、不播报，只记审计日志）
- 二次斩杀最小间隔 3 秒，避免每轮轮询都重复 force-stop
- **跨进程权威源是应用私有目录下的状态文件**（`files/kill_watch.state`）：武装方可能在 `:volguard`，解除方在主进程，静态字段与 SharedPreferences 都不可靠
- **会话序号防误解锁**：每次 arm 生成单调递增 `seq`，确认窗只在自身 `seq` 仍是当前值时才解除——避免「连续两次三连击时，第一个确认窗被 CLEAR_TASK 销毁的同时把新一轮观察窗也解除」
- 兜底通道接入同一观察窗；无障碍通道已启用时让位，避免两条通道重复补斩

**其他**
- 版本号：versionCode 22 → **23**，versionName 1.10.0 → **1.11.0**；`BuiltinPrivilege.CORE_VERSION` 同步为 1.11.0
- 设置页与无障碍服务描述文案同步为「只斩杀当前前台应用，随后弹窗确认」
- 包名 `com.zhiwei.security` 与签名证书保持不变，可直接覆盖安装

## v1.10.0（2026-11-26）
### 第十五轮（内置特权纠偏：权限真正握在知微自己手里）
**问题：v1.9.0 把「内置特权」做成了「等别人来申请」**
v1.9.0 花了一整轮做对外授权服务端（Provider / AIDL / 授权弹窗 / 审计），但底层执行仍然依赖外部 Shizuku / Dhizuku / ADB。这意味着：**别人根本不来找我们申请，而外部授权一关，知微自己的特权也没了**。这不是内置，这是寄生。
**修正 1：真正的内置内核 —— `app_process` 自起常驻守护进程**
- 新增 `daemon/ZhiweiDaemon.kt`：独立进程入口，用 `CLASSPATH=<自身APK> app_process /system/bin --nice-name=zhiwei_daemon` 拉起，**以 shell（uid 2000）或 root（uid 0）身份常驻**
- 新增 `core/BuiltinEngine.kt`：负责拉起、探活、通信、停止。拉起只需一次已有通道（Root / uid.system / 本机 ADB / Shizuku），**拉起之后权限就在知微手里，外部通道关闭甚至卸载都不影响 daemon 继续执行**
- 通信走 `127.0.0.1` 本地 TCP，私有 token 鉴权 + token 派生签名校验，同机其他应用即使抢占端口伪造回包也过不了签名
- 端口在 38271–38278 区间自动回退，避免被恶意占用后直接 DoS
- APK 加载两轮尝试：先读安装目录，失败则复制副本到 `/data/local/tmp` 再用副本拉起（绕开部分机型 shell 读不到 `/data/app` 的限制）
- 拉起时用 `setsid` 脱离父会话，`su` / `adb shell` 退出不会连带杀掉 daemon
**修正 2：执行链重排 —— daemon 第一优先，且失败不偷偷降级**
- `Privilege.exec()` 优先级改为：**内置 daemon → Root → uid.system → 本机 ADB → Shizuku**
- daemon 在线时结果即为准：命令失败就是真失败，不再拿外部通道「补救」掩盖问题
- `Privilege.Level` 新增 `BUILTIN` 等级，daemon 常驻时状态显示「内置守护进程（常驻）」，不再误报为 Shizuku/ADB
**修正 3：控制台状态机与真实行为对齐**
- `BuiltinPrivilege.activate()` 变成真的「拉起进程」；拉起失败立即回滚开关与持久化状态，**绝不留下「开着但其实没权限」的假象**
- 新增 `NO_DAEMON` 状态：通道就绪但 daemon 掉线时，主卡直接给「重新拉起守护进程」按钮，不用重新配对
- 守护进程日志改由 daemon 自己读取并回传（宿主 uid 受 SELinux 限制读不了 `/data/local/tmp`，以前 UI 那行日志永远显示不可读）
- 控制台所有探活/日志读取移到 IO 线程 + 3 秒轮询，不再在 Composable 里阻塞 UI
**修正 4：冷启动自动恢复**
- 开启「开机自动恢复」且 daemon 已掉线时，应用启动后会在后台线程重新拉起一次；失败则保留用户意图并标记「已开启·等待通道」
**诚实的边界（不夸大）**
- 拉起 daemon **必须有一次提权通道**，这是 Android 的硬限制，任何非系统应用都一样，Stellar 也一样
- 设备重启或 daemon 被杀后需要重新拉起（有通道时自动重试）
- 对第三方开放的是 daemon 实际持有的身份（shell 或 root），不做无根据的宣传
**其他**
- 版本号：versionCode 21 → **22**，versionName 1.9.0 → **1.10.0**
- 包名 `com.zhiwei.security` 与签名证书保持不变，可直接覆盖安装
## v1.9.0（2026-11-25）
### 第十四轮（内置特权：知微成为对外授权宿主）

**核心变化：内置特权从「自己用」变成「给别人用」**

前几版的提权中心解决的是「知微自己怎么拿到 shell」；本版解决的是另一件事——**知微作为特权宿主，向其他应用开放这套能力**。这和参考样本 Stellar 的定位一致：不只自己提权，还能对外授权、接受对方申请。

**新增 1：`IZhiweiService` 协议升级 v1 → v2**
- 新增 `requestPermissionWithReason(reason, callback)`：第三方申请时可自报理由，理由直接显示在知微授权弹窗上，用户看得懂对方要什么
- 新增 `releasePermission()`：第三方可主动放弃授权，不必逼用户进设置撤销
- 新增 `getCoreVersion()` / `getRunMode()` / `getGrantedCount()`：第三方可先探知内核版本与通道状态，据此做兼容与降级（`getGrantedCount` 只给数字，不泄露其他应用包名）
- `requestPermission(callback)` 保留，内部转调新方法，老接入方零改动

**新增 2：`ZhiweiProvider` 双入口——发现 + 探测**
- `getStatus`：一次拿到「是否开启 / 通道是否就绪 / 运行方式 / 内核版本 / 协议版本」，第三方可先探测再决定要不要弹申请，避免用户被无意义弹窗轰炸
- `getBinder`：**对外总开关关闭时直接不下发 Binder**，第三方拿不到服务，已授权的应用也拿不到命令通道——关闸是真的关闸，不是 UI 上的假开关
- `query()` 也支持以 MatrixCursor 形式返回同样的状态字段，供懒得解 Bundle 的接入方使用

**新增 3：授权可追溯（这是对外授权能被信任的前提）**
- `AuthDb` 新增授权档案：授权时间、申请理由、累计调用次数、最近调用时间
- 新增审计日志（最多 120 条）：谁在什么时候申请过、用户允许还是拒绝、执行了什么、是否被拦截、是否加入白名单
- 普通命令只记短审计，危险命令单独逐条记账（避免普通命令刷屏挤掉关键记录）
- 新增 `revokeAll()` 一键撤销全部授权，撤销时同步清空对应的命令白名单与档案

**新增 4：`BuiltinPrivilege` 服务层（Stellar 对标层）**
- 三层结构明确分工：**内核**（Root / uid.system / 本机 ADB / Shizuku 四条真实通道）、**服务端**（`ZhiweiApiService` + `ZhiweiProvider`）、**授权**（`AuthDb` + 弹窗 + 审计）
- 服务状态机：`STOPPED` / `STARTING` / `RUNNING` / `NO_PRIVILEGE`（开启了服务但没有提权通道时明确区分，不谎报「运行中」）
- 45 秒守护线程：ADB 无线调试息屏/切网掉线后自动重连，避免服务变空壳
- `restoreIfEnabled()`：进程冷启动时按持久化开关恢复，无需用户重新点开
- 运行时长统计、能力自检报告、给第三方的接入代码片段（可直接复制）

**新增 5：`BuiltinPrivilegeScreen` 独立控制台（Home 页 + 设置页双入口）**
- 主状态卡：运行状态、运行方式、提权等级、运行时长、内核/协议版本、已授权数、总开关
- 激活与配对：无线调试（mDNS 自动发现 + 6 位配对码）、有线 ADB（127.0.0.1:5555 / 记忆地址）、Root 与系统签名通道状态
- 对外授权管理：已授权应用逐个展示（名称 + 包名 + 调用次数）、单个撤销、一键撤销全部、跳转完整授权管理
- 调用审计：最近记录按时间倒序，绿色勾 = 放行、红色叉 = 拦截，可清空
- 开发者接入：完整接口说明 + 可复制的 Kotlin 接入代码
- `AuthGrantActivity` 弹窗新增申请理由展示区；`AuthManageScreen` 列表项在已授权时显示调用次数与理由

**安全边界（写进代码注释与 UI，不糊弄）**
- 调用方身份一律用 `Binder.getCallingUid()` 反查包名，绝不采信参数里自报的包名
- 知微自身 uid 调用直接拒绝，避免内部越权
- 对第三方开放的是 **shell 级**能力（ADB/Root 通道的实际等级），不是无条件 root
- 危险命令拦截（22 类）对所有第三方调用方生效，加入白名单需用户逐条确认

**其他**
- `Prefs` 新增 `builtinPrivilegeEnabled` / `builtinAutoStart` / `authShowReason` / `authDefaultDeny` / `builtinStartedAt`
- Home 页宫格重排为 2 列 × 5 行加入「内置特权」入口
- 修复 `tools/gh_sync.py` 无重试机制导致网络抖动即中断的问题（新增 5 次退避重试 + `Connection: close`）
- 版本号：versionCode 20 → **21**，versionName 1.8.1 → **1.9.0**
- 对双渠道产物无影响，包名与签名证书保持不变，可直接覆盖安装


## v1.8.1（2026-11-25）
### 第十三轮（设备管理员反制 + 白名单大扩容 + 规则库升级）

**新增 1：设备管理员反制引擎（锁机勒索的正面解药）**
- 新增 `core/DeviceAdminCounter.kt`：枚举全机已激活的设备管理员（`dpm list-active-admins`），自动分三类标注 —— **知微自身** / **可信应用** / **未知第三方**
- 锁机木马的典型链路：诱导用户点「激活设备管理器」→ `set-password` 偷改锁屏密码 → 锁死前台 → 用户既解不了锁也卸载不掉。本版直接斩断这条链
- 反制动作 `counter()`：执行 `dpm remove-active-admin`；若恶意软件在前台霸屏对抗导致失败，先 `am force-stop` 压制宿主进程，300ms 后重试剥离
- **安全红线**：知微自身的 `.dhizuku.ZhiweiDAReceiver` 与全部可信应用永久豁免，绝不自残、绝不误伤正规应用；本类**绝不卸载任何应用**，卸载权仍锁在三按钮确认窗内
- **性能**：`dpm` 命令有 30 秒进程内缓存快照，全盘扫描数百应用不会因逐包探测而卡顿；反制触发时自动 `invalidateCache()`
- 新增 `ui/DeviceAdminScreen.kt` 独立页面（Home 页 → 设备管理员）：概览「已激活 / 可疑」计数、逐个标注归属、单个撤销 + 一键撤销全部可疑管理员，操作前均有确认弹窗并明确「应用不会被删除」
- `AppScanner` 接入管理员锁机能力评分（+25 分，标注「已激活设备管理器（可修改锁屏密码 / 锁死界面，锁机勒索典型特征）」），仅请求未激活的也单独提示「可能诱导激活中」
- `ShieldWarnActivity` 新增第四个动作「仅撤销设备管理员（保留应用）」——只拔掉高危能力，数据和应用都留着
- `BehaviorGuard` 嫌疑定位接入可信库短路，避免对白名单应用做越权行为判定

**新增 2：可信应用白名单 280+ → 434 个**
- 吸收 340+ 条国内外常见应用与热门游戏包名清单，去重后新增 174 个，总量达 **434 个**
- 新增覆盖：国内外主流社交、金融支付、电商、办公套件，以及 Roblox、Minecraft、原神海外版、Garena Free Fire、Dragon Ball Z Dokkan Battle 等热门网游与单机
- 白名单豁免链路保持不变：扫描跳过 / 外部引擎短路 / 云端复核不提交 / 新装监控不告警 / 权限收回不执行 / 霸屏检测豁免

**新增 3：网络拦截规则库升级（约 150 → 277+ 条）**
- 国内：友盟、极光、TalkingData、GrowingIO、神策、腾讯 GDT、字节穿山甲 / 巨量 / Pangle、阿里 Tanx、百度联盟、小米 / 华为 / OPPO / vivo / 荣耀 / 三星各厂广告与统计域名
- 海外：AppLovin MAX 全生态、AdColony、Vungle、Chartboost、Tapjoy、IronSource、InMobi、Mintegral、Fyber、Smaato、Ogury、Criteo、AppNexus、PubMatic、OpenX、Amazon Ads、TikTok 归因等
- 安全类：Interactsh / OAST / DNSLog / Ceye 反连平台，RequestBin / Webhook.site / Beeceptor 回连接收，ngrok / localtunnel / serveo / Cloudflare Tunnel 隧道外连
- **规则包导入**：设置页新增「导入规则包」，可直接吃下 **AdGuard / ABP / hosts** 三种格式，自动识别 `||domain^`、`@@` 例外、`0.0.0.0 domain`、`*.domain` 语法，不支持的 `$third-party` 选项与正则规则自动跳过
- 匹配引擎从线性数组扫描改为 `HashSet` + 父域链查询，规则数量翻倍后热路径性能反而更好；多次导入采用追加而非覆盖，不丢历史规则

**其他**
- 修复 `tools/gh_sync.py` 只推白名单内新文件导致新增源码漏同步的问题，改为自动收录 `app/src/` 下全部新文件
- 版本号：versionCode 19 → **20**，versionName 1.8.0 → **1.8.1**

## v1.8.0（2026-11-25）

### 第十二轮（误杀熔断 + 三按钮确认窗 + 域名过滤补齐）

**修 1：检测到病毒后静默卸载用户应用（严重缺陷）**
- 根因：`AppScanner` / `LocalAvScannerManager` / `CloudHashVerifier` 三处在判定 VIRUS 且 `autoKillOnVirus` 为真时，直接调 `Privilege.uninstall()` 执行 `pm uninstall`，全程无用户确认，只事后发通知
- 三处卸载调用全部移除，新增 `core/ThreatResponder.kt` 作为**唯一处置出口**：自动处置上限降为「冻结隔离」（`am force-stop` + 可选 `am suspend`，可逆、不删数据），卸载权完全交回用户
- 新增 `ui/ShieldWarnActivity.kt` 重写为系统级三按钮确认窗：**「卸载该应用」「本次忽略」「加入白名单（永久信任）」**
  - 卸载：用户点击才执行 `pm uninstall`（先前先撤销设备管理器），无提权则跳系统应用详情页
  - 本次忽略：`am unsuspend` 解除隔离，放行本次，不写白名单，下次仍提示
  - 加入白名单：同时写入 `whitelist` 与 `permWhitelist`，此后豁免扫描/告警/隔离/收权限
  - 返回键或触摸外部 = 本次忽略，绝不暗中等价于卸载
- 弹窗串行 + 冷却：同一包名 60 秒内只提示一次，全局同一时刻只弹一个窗（带 120 秒 TTL 防锁死），批量扫描不再弹窗风暴；排队的进通知栏
- 新增 `NotifHelper.alertPopup()`：全屏意图 + `startActivity` 双通道强制拉起三按钮窗，不再"只发一条通知、用户没点就被当成已处理"；无通知权限时直接走 Activity 通道
- 权限评分**再也无法判 VIRUS**：纯权限评分最高只到 HIGH。VIRUS 只能由精确黑名单、恶意包名前缀、恶意落地文件名、恶意签名、恶意名称关键词产生
- `ProtectService` 剩余两处运行期强杀（文件洪泛、越权行为）补上可信库校验，并统一改为仅冻结隔离

**修 2：正常游戏/大型应用被误判误杀**
- 新增 `core/KnownSafeApps.kt`，内置 **280+ 个可信包名** + 18 个厂商命名空间前缀，覆盖腾讯/网易/米哈游/鹰角/库洛/叠纸/字节/阿里/百度/京东/美团等国内主流，以及国际常用应用与大型游戏
- 白名单为**多层短路**，不只是跳过扫描：
  - 全盘扫描跳过 → 免评分
  - `ScanEngineHub` 对外部引擎同样短路（避免本地特征串命中大型游戏资源）
  - 云端哈希复核不提交
  - 新装监控不告警不隔离
  - 前台拦截不判定
  - 权限自动收回不执行（避免游戏缺权限闪退）
  - 无障碍霸屏检测豁免（游戏中看剧情/挂机不动 15 秒属常态）
  - 应用名关键词判定豁免（防止「攻略」「助手」类名称被误伤）
- 恶意名单优先级**高于**内置白名单：真样本冒用正规包名时仍会告警，只是依然只弹窗不卸载
- 故意不收录 `com.android.` 这类通用命名空间前缀——恶意包最常伪装该前缀（`com.android.system.v5` 即黑名单实例），系统应用本身由 `FLAG_SYSTEM` 判定
- 设置页新增「内置知名应用白名单」开关，可关闭回归纯特征判定

**修 3：网络拦截域名过滤补齐**
- 修复 `NetGuardService.restart()` 条件写反（`if (Prefs.netGuardEnabled) return` → `if (!enabled) return`），此前 VPN 运行中修改名单或切换开关永远不生效
- 新增 `core/DnsPacket.kt`：IPv4/UDP 53 端口 DNS 报文解析、`A=0.0.0.0` 伪造应答、UDP 响应组包
- 新增 `core/BlockAdsRules.kt`：广告联盟 / 统计 SDK / 隧道域名后缀规则库，支持动态扩展与白名单
- 重构 `NetGuardService`：仅将公网 DNS 服务器 IP 的 `/32` 路由引入 tun（不再整机劫持），未命中查询经 `protect()` 专用 socket 异步代发，防止普通网络瘫痪；拦截计数内存累加、停服落盘，规避频繁磁盘 I/O
- 设置页新增「域名过滤」开关与累计拦截计数

**其它**：版本号 18/1.7.0 → 19/1.8.0；设置页「扫描病毒自动斩杀」更名为「扫描命中自动隔离」，措辞同步纠正为不卸载语义

## v1.7.0（2026-11-18）
### 第十一轮（三大核心缺陷修复 + 自防护 + 图标重制）

**修 1：VPN（网络拦截）开了关不掉**
- 根因：`onStartCommand` 返回 `START_STICKY`，`stopService` 之后系统无条件重建服务；读包线程阻塞在 `read()` 上，`onDestroy` 里 close fd 无法唤醒它，旧实例残留继续持有 VPN
- 改为 `START_NOT_STICKY`，是否重启交由守护服务按用户开关判断
- 读线程持有独立 `FileInputStream` 引用，`shutdown()` 先 close 流让阻塞 read 立即抛错退出，再 `interrupt()` 兜底
- 新增静态 `stopRequested` 标记跨实例生效，杜绝 restart 竞态下旧实例复活
- 服务启动即自检 `Prefs.netGuardEnabled`，配置为关闭则自杀清理，杜绝"幽灵 VPN"
- `onRevoke()` 完整清理（用户在系统设置撤销或被他方 VPN 抢占）
- 通知栏内置「关闭拦截」按钮，不用回应用也能停
- 统一 `shutdown()` 收敛：关流 → 关 fd → 断线程 → `stopForeground(true)` → `NotificationManager.cancel` → `stopSelf`

**修 2：狂按音量键斩杀后后台应用仍然存活**
- 根因一：用 `pidof <包名>` 验尸。Android 的 pidof 只匹配进程名（且被内核截断至 15 字符），传包名几乎永远返回空 → 永远判定"已死"，实际全活着
- 根因二：只 `am force-stop`，国产 ROM 保活链立刻互拉
- 验尸改用 `ps -A -o PID,NAME` 全量解析 + 包名前缀/`:remote` 后缀匹配
- 压制改为三轮：`am force-stop` 全量 → `am suspend --user 0`（系统级冻结）→ `am kill-all` → 按 PID `kill -9` 补刀两遍
- 新增**紧急封锁窗口**：冻结后维持 10 秒禁止运行（`PanicKill.LOCKDOWN_MS`），期满自动 `am unsuspend` + `pm enable` 恢复
- 冻结开关独立可控（设置页「急救时冻结应用」），关闭则仅强杀
- 单杀 `killOne` 同样加 PID 补刀

**新增 3：自我防护（防卸载 + 被删回装）**
- 新增 `core/SelfGuard.kt`，三层防线逐级降级
- ① `DevicePolicyManager.setUninstallBlocked`（设备所有者硬拦截，卸载按钮置灰）
- ② 内置 Dhizuku 通道：取 `device_policy` 原始 binder → `Dhizuku.binderWrapper` 换设备所有者身份 → 反射调用，与 `setAppFrozen` 同一套做法
- ③ 哨兵模式：无提权时写哨兵标记，重装后 `checkReinstallTrace` 感知并引导恢复防护
- 设置页「自我防护」新增三项：「防卸载（系统级）」「被卸载后自动回装」「急救时冻结应用」，并实时显示当前自防护状态
- 明确不通用的路：Android 不允许应用在被卸载后自行拉起（进程随包消失），故回装采用"哨兵留痕 + 重装引导"，不做虚假承诺

**图标重制**：紧凑蓝色盾牌（占画布约 56%，自适应图标安全区内），三段蓝渐变 + 顶部玻璃高光 + 细笔圆头对勾 + 底部短基线，替换旧版过大占比与厚重描边

**其它**：版本号 17/1.6.2 → 18/1.7.0；`NetGuardService.stop()` 先落盘开关再停止，避免关掉后又被自检拉回

## v1.6.2（2026-10-29）

### 第十轮（Shizuku API 原封内置 + 更新下载提速）
- **Shizuku 客户端 API 原封搬入**：`RikkaApps/Shizuku-API` 的 api 模块（rikka.shizuku.* 7 类）+ shared（ShizukuApiConstants）+ provider（ShizukuProvider + moe.shizuku.api.BinderContainer）+ rikka.sui.Sui + 4 个官方 AIDL（moe.shizuku.server.*）全部原封拷入，源码级内置，零改写。Manifest 注册 `rikka.shizuku.ShizukuProvider`（官方协议，接收 server 下发的 Binder），可接收内嵌 Shizuku server / Sui 注入的 binder
- **内置更新下载提速**：镜像顺序按实测重排（ghfast.top 优先，GitHub 直连降为兜底）；新增**慢速自动切换**（单镜像 6 秒均速 < 20KB/s 即放弃并保留已下部分换源）；断点续传跨镜像保留；缓冲区 64KB→256KB
- 实测下载速度：直连 40KB/s → ghfast.top 258KB/s（提速 ~6 倍）
- **线程安全修复（3 处）**：扫描进度（ScanScreen）、更新下载进度（AboutScreen）、权限收回结果（SettingsScreen）此前均在后台线程直写 Compose 状态，改为主线程 Handler 回投，消除跨线程写 SnapshotState 的偶发崩溃风险

## v1.6.1（2026-10-28）

### 第九轮（游龙式内置方案对齐：开源合规三件套）
- **服务日志页（JournalScreen）**：提权中心新增「服务日志」入口，展示 SecurityJournal 全部安全事件流水（本地 AV 命中/云端复核/斩杀联动/提权部署），支持一键清空与导出到文件
- **开源许可页（LicenseScreen）**：新增「开源许可」入口，内置 Apache-2.0 全文（202 行 assets/licenses/apache-2.0.txt）+ 项目声明（assets/licenses/notice.txt：Shizuku 官方 v13.6.0 二进制原样未修改、本机 ADB 通道自研、其余代码原创）
- **开源合规闭环**：内嵌 Shizuku 服务端二进制随包分发，Apache-2.0 全文随包可查，与游龙工具「项目声明+许可全文+修改清单」方案对齐
- **主页防护状态环整合**：原独立大圆环收进蓝色 Hero 卡片右侧（开启=满圈粉环 / 未开启=1/4 圈灰白环，带呼吸脉冲），主页更紧凑
- 新增路由：journal（服务日志）、licenses（开源许可）

## v1.6.0（2026-10-27）

### 第八轮（扫描自动斩杀 + 内嵌 Shizuku 服务端）
- **扫描病毒自动斩杀**：扫描确认病毒（黑名单/本地引擎/云端复核）后自动冻结、回收权限并卸载，默认开启（设置页可关，白名单豁免），警报通知
- **内嵌 Shizuku 服务端**：官方 RikkaApps/Shizuku v13.6.0 服务端（shizuku_server.dex 1.75MB + libshizuku.so 启动器）已搬入 assets/shizuku/，提权中心一键部署并启动。Root 设备启动后第三方 Shizuku 客户端可直接发现使用（与 Magisk 模块 Sui 同原理）；ADB(shell) 设备本应用可用（第三方授权受官方 manager 包名校验限制，这是 rikka 架构边界，非实现缺陷）

## v1.5.4（2026-10-27）

### 第七轮（图标正规化 + UI 现代化 + 内置病毒库）
- **图标重绘为正规安全应用风格**：蓝色立体盾牌 + 白色对勾 + 浅色底（替换上一版猫耳风格）
- **主页现代化**：新增蓝色渐变 Hero 横幅（实时时钟 + 防护状态 + 提权通道状态）；整页入场动画（淡入+上移 500ms）
- **内置本地病毒库**：assets/avdb/ 内置自定义规则库 7 条（锁机勒索话术/锁屏霸屏组合/设备管理员滥用/恶意无障碍/短信窃取/远控C2指令/木马家族残留），首启自动播种到特征库目录；哈希库文件就位随版本补充真实样本

### 关于「搬 Shizuku/Dhizuku 源码」的技术结论（已实测官方包）
- 已下载 Shizuku v13.6.0 官方包并提取其服务端（shizuku_server.dex + libshizuku.so 启动器）：其服务端校验 manager 身份（包名 moe.shizuku.manager 绑定），离开官方管理器后**无法给任何应用授权**，嵌入是死路，不做假功能
- Dhizuku：iamr0s/Dhizuku 的服务端能力（设备所有者 + Dhizuku-API 供第三方调用）我们已完整实现并内嵌，不依赖外部 App

## v1.5.3（2026-10-27）

### 主页授权卡就地反馈重写（不再跳提权中心）
- **Shizuku 卡**：已授权点击不再跳转，提示"已授权无需操作"；未运行点击就地显示说明（独立特权进程架构上无法内嵌，本机 ADB 通道能力等价）
- **Dhizuku 卡**：已激活点击不跳转；未激活且有提权时点击**就地执行** dpm 激活并实时显示"激活中…/成功/失败原因"，不再静默无反馈（原实现点击后无任何提示，表现为"打不开"）
- 卡片下方新增状态文字区，所有操作结果就地呈现

## v1.5.2（2026-10-27）

### 第六轮循环审查修复（图标重绘 + 授权入口收编应用内）
- **全新图标**：原盾牌+对勾重绘为「猫耳竖瞳盾牌」（顶部双尖耳+粉/冰蓝双色竖瞳猫眼+猫嘴弧线+星芒点缀），贴合知微品牌形象
- **修复主页授权卡"点不开"**：Shizuku/Dhizuku 卡片在未就绪态点击仅导航且导航异常被静默吞掉 → 导航调用全部加异常保护，任何状态下点击必有响应
- **收编外部跳转**：PrivilegeScreen「Dhizuku（外部，兼容）」卡的"打开"按钮曾跳外部 Dhizuku App → 已删除，改为纯状态展示+未授权时才出现"授权"按钮（应用内弹窗）；`DhizukuManager.openDhizuku` 死代码连带清除。澄清：Dhizuku 服务端本就内嵌在本应用（第三方客户端连我们），Shizuku 服务端架构上为独立特权进程无法内嵌，但本机 ADB 通道（shell uid 2000）能力与之等价且纯应用内完成
- **停用旧首启授权引导页**：PermissionScreen 不再作为 startDestination 自动弹出（通知权限已由 MainActivity 启动时系统弹窗申请，提权授权在主页卡片/提权页完成），冷启动直进主页

## v1.5.1（2026-10-26）

### 第五轮循环审查修复（新模块线程安全 + 内存安全）
- **修复 Compose SnapshotState 后台线程直写崩溃风险**：SecurityJournal.entries / LocalAvScannerManager.lastMatches / CloudHashVerifier.verdicts / Privilege.levelState 四个状态曾被扫描/告警后台协程直接写入，密集触发时随机崩溃 → 全部改 SecurityJournal.runOnMain 主线程投递
- **修复 extractStrings 内存上限缺陷**：原只限单个 ZIP entry 大小，恶意构造多 entry 包可耗尽内存 → 改为全包 8MB 总量预算

## v1.5.0（2026-10-26）

### 全量代码审计修复
- **修复 uid.system 渠道提权失效**：SYSTEM 分支改用 sh -c 执行（原 Runtime.exec(String) 不走 shell，分号/重定向/引号复合命令全部失效——这是 system 版杀不干净的根因）
- **修复前台拦截卡死**：黑名单强杀从主线程移入后台线程，不再 ANR
- **修复音量兜底通道误触发**：长按音量键自动连发同向连变不再触发斩杀（改为 2 秒内 ≥5 次且上下方向交替才判定狂按）；无障碍已启用时兜底通道自动让位，双通道不再双重斩杀；无障碍通道忽略长按连发（repeatCount>0 不计数）
- **斩杀验尸提速**：逐包 pidof（N 次进程调用）改为单次批量验尸脚本
- **更新下载重写**：GitHub 直连 + ghfast.top / gh-proxy.com / mirror.ghproxy.com 三镜像回退、每镜像 2 次重试、Range 断点续传、416 自动从头、失败显示具体原因；安装前检查「安装未知应用」权限并引导授权
- **网络拦截热更新**：黑/白名单变化自动重建 VPN，新名单立即生效
- 斩杀文案修正：无提权时不再误报"已斩杀"

### 新增防护
- **悬浮窗霸屏检测**：返回键 3 秒连按 ≥3 次且前台纹丝不动 + 该应用持有悬浮窗权限 → 提权吊销其悬浮窗（appops deny）+ 斩杀 + 通知
- **文件洪泛检测**：每 60 秒统计 Download/DCIM/Pictures/Documents/根目录文件数，单轮暴增 ≥100 → 告警 + 锁定前台嫌疑应用 + 提权斩杀（设置可关）
- **C2 服务器封堵**：病毒库失陷指标 IP 自动做 /32 黑洞路由，切断远控木马回连（设置可关）
- **软件音量攻击兜底**：无无障碍时也能防——音量一跳拉满 ≥3 格判定软件行为，恢复音量 + 处置前台嫌疑

### 第二轮审查修复（UI/弹窗/服务端）
- **Dhizuku 服务端 remoteProcess 补危险命令拦截**：此前已授权应用可通过 Dhizuku remoteProcess 执行 rm/dpm 等危险命令而不弹窗，与知微特权服务的拦截不对等 → 现走同一套 DangerousCommands + 60 秒弹窗确认 + 命令白名单逻辑
- **威胁警告页接入统一提权层**：原先「强制停止并卸载」只走 Shizuku，只有 Root/ADB/system 通道的用户被误判为无提权只能手动卸载 → 改用 Privilege.exec 全通道（含撤设备管理员、Success 校验）
- **授权弹窗竞态**：AuthGrantActivity 的 showing 原先在弹窗 onCreate 才置位，弹窗启动窗口期内的第二个请求会覆盖 pending 导致先到的回调永久丢失 → 改为入队即置位 + startActivity 失败回滚
- **命令拦截超时语义**：CommandConfirmActivity 的 TIMEOUT 枚举原先永远不会返回（超时与拒绝混淆）→ 超时现正确返回 TIMEOUT
- **文案与行为对齐**：主页/设置页音量键触发条件描述更新为实际逻辑（无障碍 3 连击 / 兜底 2 秒内上下交替 5 次）
- **主页扫描信息去缓存**：上次扫描结果原先 remember 缓存，扫完返回主页不刷新
- **设置页去重**：删除重复的「权限设置 →」卡片
- **杂项**：ShieldWarnActivity 重复 removePrefix 死代码、ProtectScreen 未使用的 guardOn 变量清理

### 第三轮循环审查修复 + 告警提示音
- **威胁告警专属提示音**：新增「威胁告警」通知渠道（zhiwei_alert），内置双音警报音（res/raw/zhiwei_alert.wav）+ 震动节奏 + 高重要性抬头；病毒斩杀/紧急斩杀/霸屏处置/音量攻击/文件洪泛/C2 告警全部走此渠道；安全警告全屏通知（CHANNEL_WARN）同步挂警报音。注：通知渠道属性创建后系统锁定，老设备上原有渠道的声音需到系统通知设置里重新选择或重装生效
- **通知权限闭环**：POST_NOTIFICATIONS 此前只在 Manifest 声明、从未运行时申请（Android 13+ 默认拒绝，告警根本发不出来）→ 现在启动时弹系统授权框 + 权限引导页改为系统弹窗优先（拒绝过才跳设置页）+ NotifHelper 无权限时安全跳过不崩溃
- **更新下载补完整性校验**：连接中途断开 read 返回 -1 会被误判下载完成，装到半截 APK 报解析错误 → 现在校验实际字节数，不足即抛错进入重试/换镜像
- **斩杀数防谎报**：批量强杀脚本未回 BATCH_DONE（通道断连）时验尸输出为空会谎报"全部斩杀" → 现在无回执计 0 并如实提示
- **VPN 热重建竞态**：restart() 的 stopService 异步，立刻 start 会新旧实例并存、新实例 establish 失败自杀导致 VPN 消失 → 延迟 400ms 再拉 + onStartCommand 改按 vpnInterface 判空重建
- 无障碍斩杀完成通知同步走警报渠道

### 第四轮循环审查修复（提权状态一致性 + 引擎抽象层）
- **修复提权状态跳变**：原 root/adb/shizuku 三个缓存异步翻转 + UI 直读普通 getter 不订阅刷新 → 显示"一会儿未激活一会儿已激活"。现改为单一 Compose 可观察状态（levelState），后台检测完一次性原子发布；新增 DETECTING「检测中」态，未出结果前不误报无提权；30 秒后台定期重检（ADB 掉线/Shizuku 启停自动跟上）；Shizuku 授权回调、ADB 连接成败、ADB 命令进程级失败均触发即时重检
- **病毒引擎抽象层**：新增 ScanEngine 接口 + ScanEngineHub 注册中心，多引擎结果取最高威胁等级合并；全量扫描与新装应用监控自动叠加外部引擎判定；内置安天 AVL 引擎占位实现（商业授权后填入 SDK 调用即接入，主流程零改动）

### 新增：三级扫描链路（本地黑名单 → LovelaceAV 本地引擎 → 云端哈希复核）
- **LovelaceAV 本地离线引擎（LocalAvScannerManager）**：主包零特征库（包体不膨胀），特征库外置 filesDir/avdb/（sha256.lst 哈希特征 + rules.txt 自定义 YARA 风格规则，锁机/C2/恶意无障碍标记）；初始化失败/库缺失自动降级只留黑名单；SUPER 级命中直接联动斩杀状态机（冻结→回收无障碍→卸载）+ zhiwei_alert 警报；设置页总开关 + 特征库更新/清空
- **云端哈希复核（CloudHashVerifier）**：只对本地判可疑（中/高风险）的样本触发，干净应用零云端调用；只提交 SHA256 禁止上传样本；引擎调度 MalwareBazaar ① → 国家协同平台（预留，无公开 API 静默跳过）→ VirusTotal v3 ③（4次/分+500次/日硬限流，用户自备 key）；1 小时本地哈希缓存池；429/超时/无网静默降级不弹窗不阻塞；超级高危（锁机/远控/窃密/无障碍木马标签）自动触发斩杀 + 警报
- **琐记日志（SecurityJournal）**：500 条环形缓冲 + 文件持久化，记录哈希/平台/结论/是否斩杀/时间
- **UI**：病毒详情卡片新增「本地 AV 引擎核验」「云端核验」区块（引擎来源/标签/查询时间/斩杀标记）；设置页新增两个总开关与 AV 特征库管理卡

## v1.4.4（2026-10-26）

### 紧急斩杀彻底重写（修复自毁+杀不干净）
- **自毁根因①**：斩杀后无条件回桌面，在知微界面里测试就像"把自己杀了" → 改为仅当被困在第三方界面（锁机/霸屏）时才回桌面，在知微或桌面里绝不动
- **杀不干净根因**：逐包强杀名单包含 Shizuku/Dhizuku 本体，杀掉自家提权桥后后续命令全灭 → 桥梁包名永久豁免
- 自身包名 + 自身 uid 双重豁免，防双开/共享 uid 误伤
- 批量单会话执行：一条 shell 脚本跑完全部 force-stop，速度翻倍、不中断
- 杀完验尸：sleep 1 后 pidof 逐个检查，国产 ROM 拉活的残留进程用 am kill + kill -9 补刀
- 斩杀数量按真实验尸结果统计，不再虚报

## v1.4.3（2026-10-26）

### 主页提权授权快捷卡
- 主页新增「提权授权」卡：🔐 Shizuku（在运行则一键弹授权）+ 👑 Dhizuku（提权就绪则一键激活设备所有者）
- 状态实时显示：已授权/点击授权/未运行点查看，激活结果自动刷新

### 全新图标
- 重绘启动图标：深色径向渐变底 + 粉→冰蓝渐变描边盾牌 + 白→冰蓝安全勾 + 四角星芒点缀 + 底部粉色氛围光
- 告别默认感，品牌辨识度拉满

## v1.4.2（2026-10-26）

### 静默安装监控 + 病毒自动清除
- 监听新装应用（PACKAGE_ADDED），读取安装来源：应用商店/ADB 侧载/未知来源全部弹通知
- installer 为空或 com.android.shell 判定为静默安装，高优先级告警提示确认是否本人操作
- 命中病毒库的应用：提权通道就绪时直接 `pm uninstall` 自动删除并通知；无提权时通知点击一键跳卸载

### 操作结果通知化
- 新增 NotifHelper 通知中心（独立「安全操作结果」渠道）
- 紧急斩杀完成、扫描完成（威胁数/最高危项）、病毒清除全部发通知，不再只依赖 Toast

### 斩杀加固
- 无障碍斩杀通道触发时增加 400ms 震动反馈，确认斩杀已执行
- 斩杀结果通知区分「全杀光」与「仅清后台」

### 软件更新弹窗
- 检查更新发现新版本后先弹窗：显示新版本号、当前版本、完整更新说明
- 用户确认「立即更新」才下载，不再自动下载

### 提权中心全机型指南
- 新增「全机型激活指南」卡：小米/华为/OPPO/vivo/三星等厂商账号移除路径 + 无线调试配对指引
- Shizuku 授权按钮 + Dhizuku 一键激活 + 外部 Dhizuku 兼容，任一通道就绪即可强杀

### UI 全面统一
- 病毒扫描/应用管理/防护设置三屏统一深色品牌主题（0F0F1A 底 + 1A1A2E 卡片 + 粉色主按钮）
- 全部六屏视觉风格一致

## v1.4.1（2026-10-26）

### 紧急斩杀修复（重要）
- 修复「斩杀把自己杀了」：自身包名双重豁免（列表过滤 + 逐包执行时再校验），绝不自毁
- 修复「杀不干净」：提权就绪时逐包 force-stop（前台+后台进程全部杀光），不再一批命令失败即整体放弃；结果 Toast 明确区分「全部杀光」和「仅清理后台（需先激活提权通道）」

### 授权管理独立页
- 新增「授权管理」页：全部第三方应用列表（图标+应用名+包名），开关即授予/撤销知微特权；支持搜索、「只看已授权」过滤
- 页面内含危险命令拦截总开关 + 命令白名单管理（删除）
- 主页宫格和设置页均可进入

### 关于页修复
- 修复点击「关于我们」闪退：品牌图标改用矢量前景+品牌色圆底（adaptive-icon XML 不能被 painterResource 解析）
- 致谢链接改为点击复制（不再直接唤起浏览器）

### UI 改版
- 主页全面重设计：深色品牌底 + 粉×冰蓝渐变状态环 + 胶囊防护开关 + 2x3 功能宫格（病毒扫描/应用管理/防护设置/授权管理/提权中心/关于我们）

## v1.4.0（2026-10-26）

### 内置 Dhizuku 服务端（完整官方协议）
- 新增 `dhizuku/` 包：`DhizukuServer`（官方 IDhizuku 协议完整实现：remote binder 转发、remoteProcess 全双工进程、bindUserService 反射加载客户端类、delegatedScopes、LockTaskMode 事件转发，SERVER_VERSION_CODE=8）
- `ZhiweiDhizukuProvider`（authority=com.zhiwei.security.dhizuku_server.provider，官方发现机制，任何 Dhizuku-API 应用自动识别）
- `DhizukuGrantActivity`（官方授权申请页，允许/拒绝回调 IDhizukuRequestPermissionListener）
- `ZhiweiDAReceiver` 设备所有者锚点 + zhiwei_device_admin.xml（9 项策略）
- 与 v1.3.0 知微特权服务共用同一授权库 AuthDb

### 音量键斩杀兜底通道
- ProtectService 新增音量监听（300ms 轮询媒体音量，2 秒内变化 3 次以上触发斩杀），不依赖无障碍，任何 ROM 生效
- 与无障碍通道（狂按 3 次）双通道并存

### 关于我们 + 软件更新
- 新增「关于我们」页（ROAM 风格：品牌头部 + 软件更新胶囊按钮 + 版本信息卡 + 开源致谢）
- 软件更新走 GitHub Releases API，应用内流式下载 + FileProvider 调起安装

### 提权中心独立页
- uid.system / 本机 ADB 一键配对 / Dhizuku 服务端一键激活（dpm set-device-owner）/ Shizuku / Dhizuku 外部兼容，一页管完
- 设置页「提权通道」改为入口跳转；新增「关于我们」入口

## v1.3.0（2026-10-25）

### 知微特权服务（Shizuku 式完整授权架构）
- 新增对外特权服务：`ZhiweiProvider`（content://com.zhiwei.security.provider，Shizuku 式 Provider 发现机制）+ `ZhiweiApiService`（Binder 服务）
- 第三方应用可申请授权：弹「授权申请」窗口（允许/拒绝），已授权应用通过知微提权通道（Root/系统 uid/ADB/Shizuku）执行命令
- 设置页新增「授权管理」：查看/撤销已授权应用、管理命令白名单

### 危险命令拦截
- 已授权应用执行危险命令时弹「命令拦截」窗口：**允许一次 / 不允许 / 加入白名单**
- 只拦危险命令（22 类：删文件、写磁盘、格式化、重启关机、卸载/停用应用、强杀、改无障碍、改系统设置、改权限、设备管理器、chattr 文件锁、重挂载、改锁屏密码、模拟触摸等），普通只读命令直接放行不打扰
- 白名单按「应用+命令前缀」粒度存储，加入后同类命令不再拦截；撤销授权自动清空其白名单
- 设置内提供「危险命令拦截」总开关

### 音量键修复
- 修复紧急斩杀触发逻辑：改为**狂按音量键 3 次以上**（音量上/下皆可，2 秒窗口内，其他按键打断计数）

## v1.2.0（2026-10-25）

### ADB 提权内置一键激活
- 新增 mDNS 自动发现（Shizuku 同款方案）：App 自动搜索 `_adb-tls-pairing`/`_adb-tls-connect` 服务，IP 和端口不用手抄
- 激活流程简化为：开无线调试 → 打开配对弹窗 → 回 App 填 6 位配对码 → 点「一键激活」
- 保留手动模式兜底（自动发现失败时可手填 IP/端口）

### 病毒库（第三批：实采样本解包入库）
- 恶意包名 +4：`com.bangbangtang.lock`（无权限锁机）、`com.xielunyan.xlynb`（腾龙十层锁机生成器）、`jamesxu.biuedittext`（初凉锁机生成器）、`com.automsg.qqxqg`（自动扣字）
- 风险名单 +3：`io.shencha.gj`、`com.Tong.nb`、`com.Mixo.XiaoBao`（同壳多马甲灰色工具，判高风险不误杀）
- 名称关键词 +6：格机 / 短信轰炸 / 电话轰炸 / 短信测压 / 自动扣字 / 轰炸神器
- 非 APK 威胁（压缩炸弹、PC 端脚本）已甄别，不入移动端病毒库

## v1.1.0（2026-10-25）

### 病毒库
- 新增社区实采恶意样本 18 条（包名完整显示才收录，宁缺毋滥）：
  - 锁机类：`com.com.xiaoshannb.lock`、`com.com.TSLtrHFJNAkxw`、`com.com.wuyu.lock`、`com.lxh.com`、`com.n.v.m`、`com.9178`（龙卷锁机生成器/Runaway）
  - 伪装系统类：`com.com.system.update`、`com.system.update`、`com.com.system.service`、`com.com.servers.ozzbzk`
  - 其他高危：`com.C000000`（黑屏+杀安全软件）、`com.uxklwljtx.xsoldp.sjjid`「谷」浏览器病毒、`com.klshijie.cs`（广告木马）、`com.com.sssp`（陌阳外挂）、`com.com.synb666`（寻光公益容器）、`com.agssjaajahsjsjj`（一键root）、`com.ghrsak`（AK注入器）、`com.kskbl`（黑客开户）
- 新增落地文件名特征：`My horror Android 13-1.0-1.apk`、`My horror Android 000.apk`

### 品牌
- 应用名称：知微安全
- 全新品牌图标：深色底 + 樱粉盾牌 + 冰蓝安全勾 + 呆毛点缀

### 构建
- 正式版签名（release.keystore，normal 渠道）
- CI 从 assembleDebug 切换为 assembleRelease
- versionCode 2 / versionName 1.1.0
