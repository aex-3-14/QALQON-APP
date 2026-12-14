package uz.qalqon.app.vpn

import android.app.ActivityManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import androidx.core.content.ContextCompat
import android.database.ContentObserver
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.Process
import android.provider.Settings
import android.system.OsConstants
import uz.qalqon.app.R
import uz.qalqon.app.core.History
import uz.qalqon.app.core.DebugLog
import uz.qalqon.app.core.Prefs
import uz.qalqon.app.core.LocalText
import uz.qalqon.app.ui.MainActivity
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicInteger
import uz.qalqon.app.ai.AiPhishingStore
import uz.qalqon.app.security.Notifier
import uz.qalqon.app.security.PackageMonitor
import uz.qalqon.app.updates.AllowlistUpdater
import uz.qalqon.app.updates.AppAllowlistUpdater
import uz.qalqon.app.updates.ThreatUpdater

/** Regular uses DNS host routes. Advanced also relays selected apps' TCP/UDP
 * locally and applies extra rules to attributable browser connections. */
class Quad9VpnService : VpnService() {
    companion object {
        const val ACTION_STOP = "uz.qalqon.security.vpn.STOP"
        const val ACTION_PAUSE = "uz.qalqon.security.vpn.PAUSE"
        const val ACTION_START = "uz.qalqon.security.vpn.START"
        const val ACTION_RECONFIGURE = "uz.qalqon.security.vpn.RECONFIGURE"
        const val ACTION_STATE_CHANGED = "uz.qalqon.security.vpn.STATE_CHANGED"
        private const val CHANNEL = "qalqon_dns_service"
        private const val NOTIFICATION = 731
        @Volatile var isRunning = false
            private set
        @Volatile var advancedActive = false
            private set
        @Volatile var isStarting = false
            private set
    }
    @Volatile private var alive = false
    @Volatile private var starting = false
    private var startup: Thread? = null
    private var startupClient: Quad9Tls? = null
    private var foreground = false
    private val probe = byteArrayOf(
        0x41, 0x27, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
        0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x01, 0x00, 0x01)

    @Volatile private var tun: ParcelFileDescriptor? = null
    @Volatile private var advanced: AdvancedTunnel? = null
    private var thread: Thread? = null
    private fun executor(): ThreadPoolExecutor {
        val weak = getSystemService(ActivityManager::class.java).isLowRamDevice ||
            Runtime.getRuntime().availableProcessors() <= 4
        val n = if (weak) 2 else 4
        val workerSeq = AtomicInteger(1)
        val factory = ThreadFactory { runnable ->
            Thread({ runnable.run() }, "qalqon-dns-worker-${workerSeq.getAndIncrement()}").apply { isDaemon = true }
        }
        // Never execute a DNS network request on the TUN reader when saturated.
        return ThreadPoolExecutor(n, n, 20L, TimeUnit.SECONDS,
            ArrayBlockingQueue<Runnable>(if (weak) 64 else 96), factory, ThreadPoolExecutor.AbortPolicy()).apply {
            allowCoreThreadTimeOut(true)
        }
    }
    private lateinit var workers: ThreadPoolExecutor
    private var sharedDoh: Quad9Doh? = null
    @Volatile private var systemDnsResolver: SystemDnsResolver? = null
    @Volatile private var dnsCacheRef: DnsResponseCache? = null
    @Volatile private var systemDnsCacheRef: DnsResponseCache? = null
    @Volatile private var messengerPackagesByUid: Map<Int, Set<String>> = emptyMap()
    private var connectivityManager: ConnectivityManager? = null
    private var packageReceiver: BroadcastReceiver? = null
    private var screenOffReceiver: BroadcastReceiver? = null
    override fun onCreate() {
        super.onCreate()
        workers = executor()
        connectivityManager = getSystemService(ConnectivityManager::class.java)
        packageReceiver = PackageMonitor.registerDynamic(this)
    }
    private val sharedDotIdleTtlNs = AtomicLong(Quad9Tls.DEFAULT_IDLE_TTL_NS)
    private val sharedDotLastAdjustNs = AtomicLong(0L)
    @Volatile private var tlsPool: Quad9TlsPool? = null
    private val sendLock = Any()
    private val lastErrorEvent = AtomicLong(0L)
    private val consecutiveFailures = AtomicInteger(0)
    private val dnsObserved = AtomicLong(0L)
    private val dnsAllowlistDenied = AtomicLong(0L)
    private val dnsSessionBlocked = AtomicLong(0L)
    private val dnsBlockedAi = AtomicLong(0L)
    private val dnsBlockedCname = AtomicLong(0L)
    private val dnsQuad9Blocked = AtomicLong(0L)
    private val dnsUpstreamError = AtomicLong(0L)
    private val dnsUpstreamBackoff = AtomicLong(0L)
    private val dnsBusy = AtomicLong(0L)
    private val dnsPermitted = AtomicLong(0L)
    private val dnsUnattributed = AtomicLong(0L)
    private val dnsInvalid = AtomicLong(0L)
    private val bypassAttempted = AtomicLong(0L)
    private val lastStatsAt = AtomicLong(0L)
    private val denialLogger = VpnDenialLogger()
    private val lastAiAlertAt = AtomicLong(0L)
    private val generation = AtomicLong(0L)
    private val upstreamBackoffUntil = AtomicLong(0L)
    @Volatile private var upstreamEpoch = 0L
    private val privateDnsHandled = AtomicBoolean(false)
    private var privateDnsObserver: ContentObserver? = null
    private var privateDnsNetworkCallback: ConnectivityManager.NetworkCallback? = null


    private fun promoteForeground(reconfiguring: Boolean) {
        if (reconfiguring) {
            getSystemService(NotificationManager::class.java).notify(NOTIFICATION, notification())
        } else if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            foreground = true
        } else {
            startForeground(NOTIFICATION, notification())
            foreground = true
        }
    }

    @Synchronized override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val action = intent?.action
        if (action == ACTION_PAUSE) {
            // Pause releases the TUN immediately without clearing the user's
            // choice to enable VPN again after the pause expires.
            DebugLog.info(this, "VPN", "Pause requested; releasing tunnel")
            shutdownTunnel()
            stopSelf()
            return START_NOT_STICKY
        }
        if (action == ACTION_STOP) {
            DebugLog.info(this, "VPN", "Stop requested")
            Prefs.setVpnAllowed(this, false)
            shutdownTunnel()
            stopSelf()
            return START_NOT_STICKY
        }
        if (action == ACTION_RECONFIGURE && !alive && !starting) {
            return START_NOT_STICKY
        }
        val reconfiguring = action == ACTION_RECONFIGURE && (alive || starting)
        val startedAsForeground = action == ACTION_START || intent == null
        // Android 8+ requires startForeground() within 5s for every startForegroundService() call,
        // even if we immediately decide to stopSelf() or ignore a duplicate START.
        if (startedAsForeground) {
            try {
                promoteForeground(reconfiguring = false)
            } catch (e: Exception) {
                DebugLog.error(this, "VPN", "Foreground VPN startup failed", e)
                Prefs.setVpnAllowed(this, false)
                History.append(this, "Quad9 DNS VPN", "ERROR", "VPN startup: ${e.javaClass.simpleName}: ${e.message}")
                shutdownTunnel()
                stopSelf()
                return START_NOT_STICKY
            }
        }
        if (reconfiguring) {
            DebugLog.info(this, "VPN", "Changing DNS routing policy while preserving foreground state")
            shutdownTunnel(keepForeground = true)
        }
        if (!Prefs.accepted(this) || !Prefs.vpnAllowed(this) || Prefs.isPaused(this)) {
            shutdownTunnel()
            stopSelf()
            return START_NOT_STICKY
        }
        if (alive || starting) return START_STICKY
        if (workers.isShutdown) workers = executor()
        val doh = Quad9Doh(this)
        sharedDoh = doh
        consecutiveFailures.set(0)
        upstreamBackoffUntil.set(0L)
        dnsObserved.set(0); dnsPermitted.set(0); dnsBlockedAi.set(0); dnsBlockedCname.set(0)
        dnsAllowlistDenied.set(0); dnsSessionBlocked.set(0); dnsQuad9Blocked.set(0)
        dnsUpstreamError.set(0); dnsUpstreamBackoff.set(0); dnsBusy.set(0)
        dnsUnattributed.set(0); dnsInvalid.set(0); bypassAttempted.set(0)
        sharedDotIdleTtlNs.set(Quad9Tls.DEFAULT_IDLE_TTL_NS)
        sharedDotLastAdjustNs.set(0L)
        denialLogger.reset()
        lastStatsAt.set(System.currentTimeMillis())
        val ticket = generation.incrementAndGet()
        privateDnsHandled.set(false)
        DebugLog.info(this, "VPN", "Starting encrypted DNS preflight")
        try {
            if (!startedAsForeground) {
                promoteForeground(reconfiguring = reconfiguring)
            }
            PrivateDnsStatus.strictHostname(this)?.let { host ->
                handleStrictPrivateDns(host)
                return START_NOT_STICKY
            }
            if (prepare(this) != null) error("Android VPN permission was revoked")
            starting = true
            isStarting = true
            // Check reachability BEFORE establishing a TUN. The physical connection stays
            // usable throughout handshake failure, so QALQON cannot cut off browsing.
            val client = Quad9Tls(this, doh, sharedDotIdleTtlNs, sharedDotLastAdjustNs)
            startupClient = client
            startup = Thread({
                var handedOff = false
                try {
                    val hasIpv6 = UnderlyingNetwork.hasRoutableIpv6(this)
                    synchronized(this) {
                        if (ticket != generation.get() || !starting) return@Thread
                        Quad9Endpoints.setNetworkIpv6Available(hasIpv6)
                    }
                    // Only bootstrap missing allowlists over the network when auto-updates
                    // are enabled and not in cooldown, respecting user preference and rate limits.
                    if (Prefs.autoUpdates(this)) {
                        if (Prefs.browserAllowlist(this) && !AllowlistUpdater.hasValidSnapshot(this) &&
                            !ThreatUpdater.isDnsInCooldown(this)) {
                            val outcome = AllowlistUpdater.checkNow(this)
                            DebugLog.info(this, "VPN", "Initial website-list check: ${outcome.take(110)}")
                        }
                        if (!AppAllowlistUpdater.hasValidSnapshot(this)) {
                            val appOutcome = AppAllowlistUpdater.checkNow(this)
                            DebugLog.info(this, "VPN", "Initial app-list check: ${appOutcome}")
                        }
                    }
                    if (ticket != generation.get() || !starting || Prefs.isPaused(this))
                        return@Thread
                    // Query PackageManager outside synchronized(this) so main-thread shutdown cannot stall.
                    @Suppress("DEPRECATION")
                    val installedApps = packageManager.getInstalledApplications(0)
                    val installedNames = installedApps.map { it.packageName }
                    val canAttributePerUid = Build.VERSION.SDK_INT >= 29
                    val excluded = Prefs.vpnExcludedApps(this)
                    val includedMessengers = Prefs.vpnIncludedMessengers(this)
                    val quad9ForAllMessengers = Prefs.quad9ForMessengers(this)
                    val catalog = AppAllowlistUpdater.active(this)
                    val selected = catalog.effective(
                        installedNames,
                        excluded,
                        packageName,
                        includedMessengers,
                        quad9ForAllMessengers,
                        canAttributePerUid
                    )
                    val uidToPackages = installedApps
                        .groupBy({ it.uid }, { it.packageName })
                        .mapValues { it.value.toSet() }
                    val resolvedMessengerPackagesByUid = if (canAttributePerUid) {
                        TrustedMessengerDns.buildVerifiedUidMap(uidToPackages, excluded, catalog)
                    } else emptyMap()
                    val needsQuad9 = selected.any {
                        catalog.category(it) == AppCategory.BROWSER ||
                            quad9ForAllMessengers || packageKey(it) in includedMessengers
                    }
                    val reachable = if (selected.isNotEmpty() && needsQuad9) {
                        client.request(probe) != null
                    } else {
                        false
                    }
                    synchronized(this) {
                        if (ticket != generation.get() || !starting) return@Thread
                        if (selected.isNotEmpty() && needsQuad9 && !reachable &&
                            !(Prefs.browserAllowlist(this) && AllowlistUpdater.count(this) > 0)
                        ) {
                            error("Quad9 unreachable and no local allowlist available")
                        }
                        if (selected.isNotEmpty() && needsQuad9 && !reachable) {
                            DebugLog.info(this, "VPN", "Quad9 unavailable; local allowlist will remain enforced")
                            upstreamBackoffUntil.set(System.currentTimeMillis() + 10_000L)
                            Notifier.show(this,
                                LocalText.of(this, "QALQON • DNS vaqtincha mavjud emas", "QALQON • DNS вақтинча мавжуд эмас",
                                    "QALQON • DNS временно недоступен", "QALQON • DNS temporarily unavailable"),
                                LocalText.of(this, "Tasdiqlangan saytlar filtri faol. Quad9 qaytguncha ruxsat etilgan saytlar ochilmasligi mumkin.",
                                    "Тасдиқланган сайтлар фильтри фаол. Quad9 қайтгунча сайтлар очилмаслиги мумкин.",
                                    "Фильтр одобренных сайтов активен. Разрешённые сайты могут не открываться, пока Quad9 недоступен.",
                                    "The approved-site filter remains active. Approved sites may not open until Quad9 returns."),
                                Notifier.THREAT_ID, destination = "dns")
                        } else if (needsQuad9 && reachable) {
                            DebugLog.info(this, "VPN", "Encrypted DNS preflight succeeded")
                        } else if (selected.isNotEmpty()) {
                            DebugLog.info(this, "VPN", "Messenger-only Offline AI DNS protection active (Quad9 disabled for messengers)")
                        }
                    }
                    if (Prefs.aiPhishingProtection(this)) {
                        AiPhishingStore.ensureReady(this)
                    }
                    if (ticket != generation.get() || !starting || Prefs.isPaused(this))
                        return@Thread
                    synchronized(this) {
                        if (ticket != generation.get() || !starting || !Prefs.vpnAllowed(this) ||
                            Prefs.isPaused(this) || prepare(this) != null) return@synchronized
                        val strictHost = PrivateDnsStatus.strictHostname(this)
                        if (strictHost != null) {
                            handleStrictPrivateDns(strictHost)
                            return@synchronized
                        }
                        val adopted = establishTunnel(
                            selected = selected,
                            browserUids = BrowserFlowPolicy.browserUids(uidToPackages, selected, catalog),
                            resolvedMessengerPackagesByUid = resolvedMessengerPackagesByUid,
                            preflightClient = if (reachable) client else null
                        )
                        if (adopted) {
                            handedOff = true
                            if (startupClient === client) startupClient = null
                        }
                    }
                } catch (e: Exception) {
                    synchronized(this) {
                        if (ticket != generation.get()) return@Thread
                        DebugLog.error(this, "VPN", "Preflight or tunnel establishment failed", e)
                        Prefs.setVpnAllowed(this, false)
                        History.append(this, "Quad9 DNS VPN", "DNS_DISABLED",
                            "Preflight failed: ${e.javaClass.simpleName}: ${e.message.orEmpty().take(90)}")
                        Notifier.show(this, LocalText.of(this, "QALQON DNS ishlamadi", "QALQON DNS ишламади", "DNS QALQON недоступен", "QALQON DNS unavailable"),
                            LocalText.of(this, "Quad9 bilan aloqa yo‘q. Oddiy internet saqlandi.",
                                "Quad9 билан алоқа йўқ. Оддий интернет сақланди.",
                                "Quad9 недоступен. Обычное подключение к интернету сохранено.",
                                "Quad9 could not be reached. Your normal internet connection was kept active."), Notifier.THREAT_ID)
                        shutdownTunnel()
                        stopSelf()
                    }
                } finally {
                    if (!handedOff) client.close()
                    synchronized(this) {
                        if (startupClient === client) {
                            startupClient = null
                        }
                        if (startup === Thread.currentThread()) {
                            startup = null
                        }
                    }
                }
            }, "qalqon-dns-preflight").also { it.start() }
        } catch (e: Exception) {
            DebugLog.error(this, "VPN", "Foreground VPN startup failed", e)
            Prefs.setVpnAllowed(this, false)
            History.append(this, "Quad9 DNS VPN", "ERROR", "VPN startup: ${e.javaClass.simpleName}: ${e.message}")
            shutdownTunnel()
            stopSelf()
        }
        return START_STICKY
    }

    private fun createInterface(selected: Set<String>, full: Boolean): ParcelFileDescriptor {
        val builder = Builder()
            .setSession(if (full) "QALQON Advanced" else "QALQON Quad9 DNS")
            .setMtu(1500)
            .setBlocking(true)
            .addAddress("10.88.0.2", 32)
            .addDnsServer("10.88.0.1")
            .addRoute("10.88.0.1", 32)
            .addAddress("fd88::2", 128)
            .addDnsServer("fd88::1")
            .addRoute("fd88::1", 128)
        // QALQON v0.6.0: ONLY supported browsers + messengers enter the VPN.
        // Guard per-package addAllowedApplication so a concurrent uninstall cannot abort tunnel setup.
        var addedCount = 0
        for (pkg in selected) {
            try {
                builder.addAllowedApplication(pkg)
                addedCount++
            } catch (e: Exception) {
                DebugLog.error(this, "VPN", "Skipped app $pkg in VPN setup", e)
            }
        }
        check(addedCount > 0) { "No selected apps remain installed" }
        if (full) {
            builder.addRoute("0.0.0.0", 0).addRoute("::", 0)
        } else {
            ResolverBypassRoutes.ipv4.forEach { builder.addRoute(it, 32) }
            ResolverBypassRoutes.ipv6.forEach { builder.addRoute(it, 128) }
        }
        return builder.establish() ?: error("Android refused VPN setup")
    }

    private fun selectRegularAfterFailure() {
        Prefs.setAdvancedVpn(this, false)
        History.append(this, "Quad9 DNS VPN", "ERROR", "Advanced VPN unavailable. Trying Regular mode.")
        Notifier.show(this,
            LocalText.of(this, "Kengaytirilgan rejim ishlamadi", "Кенгайтирилган режим ишламади",
                "Продвинутый режим недоступен", "Advanced mode unavailable"),
            LocalText.of(this, "Oddiy rejimga qaytilmoqda. Himoya holatini tekshiring.",
                "Оддий режимга қайтилмоқда. Ҳимоя ҳолатини текширинг.",
                "Возвращаемся в обычный режим. Проверьте состояние защиты.",
                "Switching back to Regular. Check protection status."),
            Notifier.THREAT_ID, destination = "dns")
    }

    private fun relayFailed(failed: AdvancedTunnel) {
        Handler(Looper.getMainLooper()).post {
            synchronized(this) {
                if (advanced !== failed || !alive) return@synchronized
                selectRegularAfterFailure()
                // Use the same guarded reconfiguration path as a change in Settings.
                try {
                    checkNotNull(startService(Intent(this, Quad9VpnService::class.java).setAction(ACTION_RECONFIGURE)))
                } catch (_: Exception) {
                    Prefs.setVpnAllowed(this, false)
                    shutdownTunnel()
                    stopSelf()
                }
            }
        }
    }

    private fun establishTunnel(
        selected: Set<String>,
        browserUids: Set<Int>,
        resolvedMessengerPackagesByUid: Map<Int, Set<String>>,
        preflightClient: Quad9Tls? = null
    ): Boolean {
        val previousTun = tun
        tun = null
        runCatching { previousTun?.close() }
        if (selected.isEmpty()) {
            DebugLog.info(this, "VPN", "No active protected browsers or messengers to route; stopping tunnel")
            Prefs.setVpnAllowed(this, false)
            History.append(this, "Quad9 DNS VPN", "DNS_DISABLED",
                "No supported protected browsers or messengers remaining to route")
            shutdownTunnel()
            stopSelf()
            return false
        }
        val established = if (Prefs.advancedVpn(this)) {
            try {
                check(Build.VERSION.SDK_INT >= 29 && browserUids.isNotEmpty())
                advanced = AdvancedTunnel(this, checkNotNull(connectivityManager), browserUids, ::relayFailed)
                createInterface(selected, full = true)
            } catch (failure: Throwable) {
                if (failure !is Exception && failure !is LinkageError) throw failure
                advanced?.close()
                advanced = null
                selectRegularAfterFailure()
                createInterface(selected, full = false)
            }
        } else {
            createInterface(selected, full = false)
        }
        val relay = advanced
        advancedActive = relay != null
        messengerPackagesByUid = resolvedMessengerPackagesByUid
        tun = established
        starting = false
        isStarting = false
        alive = true
        isRunning = true
        val pool = Quad9TlsPool(maxTotal = 2, maxIdle = 2) {
            synchronized(this) {
                if (!alive || tun !== established) null
                else Quad9Tls(this, checkNotNull(sharedDoh), sharedDotIdleTtlNs, sharedDotLastAdjustNs)
            }
        }
        tlsPool = pool
        val sysResolver = SystemDnsResolver(this, connectivityManager)
        systemDnsResolver = sysResolver
        val adopted = if (preflightClient != null) pool.adopt(preflightClient) else false
        registerScreenOffReceiver()
        registerPrivateDnsMonitors()
        val mode = if (advancedActive) "Advanced" else "Regular"
        DebugLog.info(this, "VPN", "$mode per-app VPN established")
        getSystemService(NotificationManager::class.java).notify(NOTIFICATION, notification())
        sendBroadcast(Intent(ACTION_STATE_CHANGED).setPackage(packageName))
        Notifier.updateStatus(this)
        History.append(this, "Quad9 DNS VPN", "STARTED",
            "$mode per-app VPN started")
        val packetWorkers = workers
        thread = Thread({ handlePackets(established, packetWorkers, pool, sysResolver, relay) }, "qalqon-dns-tun").also { it.start() }
        return adopted
    }

    /** Fail-closed caller resolution: returns verified messenger package(s) for the socket UID,
     * or emptySet() when the caller is unknown, unattributed, or on pre-API 29 devices. */
    private fun resolveCallingMessengerPackages(packet: PacketCodec.Request): Set<String> {
        if (Build.VERSION.SDK_INT < 29) {
            dnsUnattributed.incrementAndGet()
            return emptySet()
        }
        val uidMap = messengerPackagesByUid
        if (uidMap.isEmpty()) return emptySet()
        val cm = connectivityManager ?: run {
            dnsUnattributed.incrementAndGet()
            return emptySet()
        }
        val uid = runCatching {
            val local = InetSocketAddress(InetAddress.getByAddress(packet.source), packet.sourcePort)
            val remote = InetSocketAddress(InetAddress.getByAddress(packet.destination), 53)
            val direct = cm.getConnectionOwnerUid(OsConstants.IPPROTO_UDP, local, remote)
            if (direct != Process.INVALID_UID) {
                direct
            } else {
                val anyAddr = InetAddress.getByAddress(if (packet.ipv6) ByteArray(16) else ByteArray(4))
                cm.getConnectionOwnerUid(OsConstants.IPPROTO_UDP, local, InetSocketAddress(anyAddr, 0))
            }
        }.getOrDefault(Process.INVALID_UID)
        if (uid == Process.INVALID_UID) {
            dnsUnattributed.incrementAndGet()
            return emptySet()
        }
        return TrustedMessengerDns.verifiedPackagesForUid(uid, uidMap)
    }

    private fun recordAllowlistBlock(packet: PacketCodec.Request) {
        val deniedCount = dnsAllowlistDenied.incrementAndGet()
        denialLogger.logAllowlistBlock(this, packet, deniedCount)
    }

    private fun recordAiBlock(
        packet: PacketCodec.Request,
        fromCname: Boolean = false,
        matchedCname: String? = null
    ) {
        val categoryCount = if (fromCname) {
            dnsBlockedCname.incrementAndGet()
        } else {
            dnsBlockedAi.incrementAndGet()
        }
        val now = System.currentTimeMillis()
        val reason = if (fromCname) "Blocked DNS response by CNAME policy for query"
            else "Blocked DNS name by offline phishing policy"
        denialLogger.logAiBlock(this, packet, fromCname, matchedCname, reason, categoryCount)
        val prevAlert = lastAiAlertAt.get()
        if (now - prevAlert >= 60_000L &&
            lastAiAlertAt.compareAndSet(prevAlert, now)) {
            History.append(this, "AI Phishing Shield", "AI_BLOCKED",
                "Blocked suspected phishing website locally on-device")
        }
    }

    private fun forwardToQuad9(
        descriptor: ParcelFileDescriptor,
        output: FileOutputStream,
        packet: PacketCodec.Request,
        callingMessengerPackages: Set<String>,
        dnsCache: DnsResponseCache,
        pool: Quad9TlsPool
    ) {
        if (!alive || tun !== descriptor) return
        val epoch = upstreamEpoch
        val ready = System.currentTimeMillis() >= upstreamBackoffUntil.get()
        val rawAnswer = if (!ready) null else runCatching {
            val client = pool.acquire() ?: run {
                if (alive && tun === descriptor) dnsBusy.incrementAndGet()
                return
            }
            try {
                client.request(packet.request)
            } finally {
                pool.release(client)
            }
        }.onFailure { DebugLog.error(this, "VPN", "Worker DNS request failed", it) }.getOrNull()
        val failures = synchronized(this) {
            if (!alive || tun !== descriptor) return
            when {
                epoch != upstreamEpoch -> 0
                rawAnswer != null -> {
                    consecutiveFailures.set(0)
                    upstreamBackoffUntil.set(0L)
                    0
                }
                ready -> consecutiveFailures.incrementAndGet().also { count ->
                    if (count >= 3) {
                        val delay = minOf(30_000L, 4_000L * count.coerceAtMost(8))
                        upstreamBackoffUntil.set(System.currentTimeMillis() + delay)
                    }
                }
                else -> 0
            }
        }
        val fittedAnswer = when {
            rawAnswer == null -> null
            rawAnswer.size <= 1400 -> rawAnswer
            else -> PacketCodec.stripAdditional(rawAnswer, 1400)
        }
        val oversized = rawAnswer != null && fittedAnswer == null
        val quad9Blocked = fittedAnswer != null && PacketCodec.isQuad9BlockedResponse(fittedAnswer)
        val dns = when {
            quad9Blocked -> PacketCodec.nxdomain(packet.request)
            fittedAnswer != null -> fittedAnswer
            oversized -> PacketCodec.truncated(packet.request)
            else -> PacketCodec.servfail(packet.request)
        }
        val code = PacketCodec.rcode(dns)
        if (rawAnswer != null) {
            if (fittedAnswer != null) {
                if (quad9Blocked) {
                    PacketCodec.domain(packet.request)?.let(DomainSessionPolicy::recordQuad9Block)
                }
                val effectiveMessengerPackages = if (
                    callingMessengerPackages.isEmpty() &&
                    messengerPackagesByUid.isNotEmpty() &&
                    PacketCodec.cnameTargets(fittedAnswer).any { TrustedMessengerDns.allowed(it) }
                ) {
                    resolveCallingMessengerPackages(packet)
                } else {
                    callingMessengerPackages
                }
                val responseDecision = BrowserDnsPolicy.decideResponseDetailed(
                    this, packet, fittedAnswer, effectiveMessengerPackages, allowBlockingAi = true
                )
                if (responseDecision.decision == BrowserDnsPolicy.Decision.BLOCKED_AI) {
                    if (!alive || tun !== descriptor) return
                    recordAiBlock(packet, fromCname = true, matchedCname = responseDecision.matchedCname)
                    val denied = PacketCodec.reply(packet, PacketCodec.nxdomain(packet.request))
                    if (alive && tun === descriptor) synchronized(sendLock) {
                        if (tun === descriptor) runCatching { output.write(denied) }
                    }
                    return
                }
            }
            if (fittedAnswer != null) dnsCache.put(packet.request, fittedAnswer)
        } else if (failures >= 3 && epoch == upstreamEpoch) {
            val now = System.currentTimeMillis()
            val previous = lastErrorEvent.get()
            if (now - previous > 120_000L && lastErrorEvent.compareAndSet(previous, now)) {
                History.append(this, "Quad9 DNS VPN", "DNS_ERROR",
                    "Quad9 temporarily unreachable; retrying automatically without plaintext fallback")
                Notifier.show(this,
                    LocalText.of(this, "QALQON • DNS ulanish muammosi", "QALQON • DNS уланиш муаммоси",
                        "QALQON • Проблема подключения к DNS", "QALQON • DNS connection problem"),
                    LocalText.of(this, "Quad9 vaqtincha mavjud emas. Tarmoq tiklanganda ulanish avtomatik davom etadi.",
                        "Quad9 вақтинча мавжуд эмас. Тармоқ тикланганда уланиш автоматик давом этади.",
                        "Quad9 временно недоступен. Подключение восстановится автоматически при возврате сети.",
                        "Quad9 is temporarily unavailable. Protection will reconnect automatically when network access returns."),
                    Notifier.THREAT_ID, destination = "dns")
            }
        }
        if (code == 2 && epoch == upstreamEpoch) {
            val now = System.currentTimeMillis()
            val prevErr = lastErrorEvent.get()
            if (now - prevErr > 120_000L && lastErrorEvent.compareAndSet(prevErr, now)) {
                History.append(this, "Quad9 DNS VPN", "DNS_ERROR",
                    "Encrypted DNS lookup failed; no plaintext fallback was used")
            }
        }
        if (!alive || tun !== descriptor) return
        when {
            quad9Blocked -> dnsQuad9Blocked.incrementAndGet()
            !ready -> dnsUpstreamBackoff.incrementAndGet()
            code == 2 || code == 5 -> dnsUpstreamError.incrementAndGet()
        }
        dnsPermitted.incrementAndGet()
        val reply = PacketCodec.reply(packet, dns)
        if (alive && tun === descriptor) synchronized(sendLock) {
            val activeRelay = advanced
            if (tun === descriptor) {
                if (activeRelay != null && callingMessengerPackages.isEmpty() && epoch == upstreamEpoch) {
                    activeRelay.addresses.remember(packet.request, dns)
                }
                runCatching { output.write(reply) }
            }
        }
    }

    private fun forwardToSystemDns(
        descriptor: ParcelFileDescriptor,
        output: FileOutputStream,
        packet: PacketCodec.Request,
        callingMessengerPackages: Set<String>,
        systemDnsCache: DnsResponseCache,
        sysResolver: SystemDnsResolver
    ) {
        if (!alive || tun !== descriptor) return
        val rawAnswer = runCatching { sysResolver.request(packet.request) }
            .onFailure { DebugLog.error(this, "SystemDNS", "Worker system DNS request failed", it) }
            .getOrNull()
        val fittedAnswer = when {
            rawAnswer == null -> null
            rawAnswer.size <= 1400 -> rawAnswer
            else -> PacketCodec.stripAdditional(rawAnswer, 1400)
        }
        val oversized = rawAnswer != null && fittedAnswer == null
        val dns = when {
            fittedAnswer != null -> fittedAnswer
            oversized -> PacketCodec.truncated(packet.request)
            else -> PacketCodec.servfail(packet.request)
        }
        if (rawAnswer != null && fittedAnswer != null) {
            val responseDecision = BrowserDnsPolicy.decideResponseDetailed(
                this, packet, fittedAnswer, callingMessengerPackages, allowBlockingAi = true
            )
            if (responseDecision.decision == BrowserDnsPolicy.Decision.BLOCKED_AI) {
                if (!alive || tun !== descriptor) return
                recordAiBlock(packet, fromCname = true, matchedCname = responseDecision.matchedCname)
                val denied = PacketCodec.reply(packet, PacketCodec.nxdomain(packet.request))
                if (alive && tun === descriptor) synchronized(sendLock) {
                    if (tun === descriptor) runCatching { output.write(denied) }
                }
                return
            }
            systemDnsCache.put(packet.request, fittedAnswer)
        }
        if (!alive || tun !== descriptor) return
        when (PacketCodec.rcode(dns)) {
            2, 5 -> dnsUpstreamError.incrementAndGet()
        }
        dnsPermitted.incrementAndGet()
        val reply = PacketCodec.reply(packet, dns)
        if (alive && tun === descriptor) synchronized(sendLock) {
            if (tun === descriptor) runCatching { output.write(reply) }
        }
    }

    private fun replyFromCache(
        descriptor: ParcelFileDescriptor,
        output: FileOutputStream,
        packet: PacketCodec.Request,
        callingMessengerPackages: Set<String>,
        cached: ByteArray,
        allowBlockingAi: Boolean
    ): Boolean {
        val effectiveMessengerPackages = if (
            callingMessengerPackages.isEmpty() &&
            messengerPackagesByUid.isNotEmpty() &&
            PacketCodec.cnameTargets(cached).any { TrustedMessengerDns.allowed(it) }
        ) {
            resolveCallingMessengerPackages(packet)
        } else {
            callingMessengerPackages
        }
        val responseDecision = BrowserDnsPolicy.decideResponseDetailed(
            this, packet, cached, effectiveMessengerPackages, allowBlockingAi
        )
        if (!alive || tun !== descriptor) return true
        if (responseDecision.decision == BrowserDnsPolicy.Decision.NEEDS_AI_LOAD) return false
        val payload = if (responseDecision.decision == BrowserDnsPolicy.Decision.BLOCKED_AI) {
            recordAiBlock(packet, fromCname = true, matchedCname = responseDecision.matchedCname)
            PacketCodec.nxdomain(packet.request)
        } else {
            dnsPermitted.incrementAndGet()
            cached
        }
        synchronized(sendLock) {
            val activeRelay = advanced
            if (tun === descriptor) {
                if (effectiveMessengerPackages.isEmpty()) activeRelay?.addresses?.remember(packet.request, payload)
                runCatching { output.write(PacketCodec.reply(packet, payload)) }
            }
        }
        return true
    }

    private fun handlePackets(
        descriptor: ParcelFileDescriptor,
        packetWorkers: ThreadPoolExecutor,
        pool: Quad9TlsPool,
        sysResolver: SystemDnsResolver,
        relay: AdvancedTunnel?
    ) {
        if (!alive || tun !== descriptor) return
        val dnsCache = DnsResponseCache()
        val systemDnsCache = DnsResponseCache()
        dnsCacheRef = dnsCache
        systemDnsCacheRef = systemDnsCache
        val cacheEvictor: (String) -> Unit = { domain ->
            dnsCache.evictDomain(domain)
            systemDnsCache.evictDomain(domain)
        }
        DomainSessionPolicy.registerDnsCacheEvictor(cacheEvictor)
        var lastAllowlistRestricted = Prefs.browserAllowlist(this) && AllowlistUpdater.count(this) > 0
        var lastAiEnabled = Prefs.aiPhishingProtection(this)
        var lastProfile = Prefs.aiSensitivityProfile(this)
        val input = FileInputStream(descriptor.fileDescriptor)
        val output = FileOutputStream(descriptor.fileDescriptor)
        val buf = ByteArray(1600)
        var readerFailure: Exception? = null
        try {
            relay?.start { reply ->
                synchronized(sendLock) {
                    if (alive && tun === descriptor) output.write(reply)
                }
            }
            while (alive && tun === descriptor && !Thread.currentThread().isInterrupted) {
                val n = input.read(buf)
                if (n < 0) break
                if (n == 0) continue
                if (ResolverBypassRoutes.isBlockedDestination(buf, n)) {
                    bypassAttempted.incrementAndGet()
                    val reject = TcpResetPacket.reset(buf, n) ?: TcpResetPacket.udpReject(buf, n)
                    if (reject != null && tun === descriptor) synchronized(sendLock) {
                        if (tun === descriptor) runCatching { output.write(reject) }
                    }
                    denialLogger.logBypassReject(this, buf, n)
                    // UDP/TCP to these exact resolver IPs is intentionally rejected.
                    // Never forward DNS to alternate resolvers outside the allowlist.
                    maybeLogStats()
                    continue
                }
                if (PacketCodec.isVirtualDnsDestination(buf, n)) {
                    val rst = TcpResetPacket.reset(buf, n)
                    if (rst != null && tun === descriptor) synchronized(sendLock) {
                        if (tun === descriptor) runCatching { output.write(rst) }
                    }
                    if (rst != null) continue
                } else if (relay != null) {
                    relay.inject(buf, n)
                    continue
                }
                val packet = PacketCodec.parse(buf, n) ?: continue
                val queryDomain = PacketCodec.domain(packet.request)
                if (ResolverBypassRoutes.isBypassCanaryDomain(queryDomain)) {
                    bypassAttempted.incrementAndGet()
                    val canaryDenied = PacketCodec.reply(packet, PacketCodec.nxdomain(packet.request))
                    if (alive && tun === descriptor) synchronized(sendLock) {
                        if (tun === descriptor) runCatching { output.write(canaryDenied) }
                    }
                    maybeLogStats()
                    continue
                }
                val callingMessengerPackages = if (messengerPackagesByUid.isNotEmpty()) {
                    resolveCallingMessengerPackages(packet)
                } else {
                    emptySet()
                }
                val quad9ForAllMessengers = Prefs.quad9ForMessengers(this)
                val quad9EnabledMessengers = if (callingMessengerPackages.isNotEmpty() && !quad9ForAllMessengers) {
                    Prefs.vpnIncludedMessengers(this)
                } else {
                    emptySet()
                }
                val upstreamMode = BrowserDnsPolicy.selectUpstream(
                    callingMessengerPackages = callingMessengerPackages,
                    quad9ForAllMessengers = quad9ForAllMessengers,
                    quad9EnabledMessengers = quad9EnabledMessengers
                )
                val activeCache = if (upstreamMode == BrowserDnsPolicy.UpstreamMode.SYSTEM_DNS) {
                    systemDnsCache
                } else {
                    dnsCache
                }
                val allowlistRestricted = Prefs.browserAllowlist(this) && AllowlistUpdater.count(this) > 0
                val aiEnabled = Prefs.aiPhishingProtection(this)
                val profileKey = Prefs.aiSensitivityProfile(this)
                if ((allowlistRestricted && !lastAllowlistRestricted) ||
                    (aiEnabled && !lastAiEnabled) ||
                    profileKey != lastProfile
                ) {
                    dnsCache.clear()
                    systemDnsCache.clear()
                    relay?.addresses?.clear()
                }
                lastAllowlistRestricted = allowlistRestricted
                lastAiEnabled = aiEnabled
                lastProfile = profileKey

                // VPN check order: Cache -> Allowlist -> Local/Session Blocklist -> Extreme FUSION-3 (>= 0.76) -> Quad9.
                val sessionBlocked = DomainSessionPolicy.isSessionBlocked(queryDomain)
                val hotCacheCandidate = if (!allowlistRestricted && !sessionBlocked && queryDomain != null) {
                    activeCache.get(packet.request)
                } else null
                if (hotCacheCandidate != null) {
                    if (replyFromCache(descriptor, output, packet, callingMessengerPackages, hotCacheCandidate,
                            allowBlockingAi = false)) {
                        dnsObserved.incrementAndGet()
                        maybeLogStats()
                        continue
                    }
                }
                val decision = BrowserDnsPolicy.decide(this, packet, callingMessengerPackages)
                dnsObserved.incrementAndGet()
                when (decision) {
                    BrowserDnsPolicy.Decision.BLOCKED -> recordAllowlistBlock(packet)
                    BrowserDnsPolicy.Decision.BLOCKED_AI -> recordAiBlock(packet)
                    BrowserDnsPolicy.Decision.BLOCKED_SESSION -> dnsSessionBlocked.incrementAndGet()
                    BrowserDnsPolicy.Decision.INVALID -> dnsInvalid.incrementAndGet()
                    else -> Unit
                }
                maybeLogStats()
                if (decision == BrowserDnsPolicy.Decision.BLOCKED ||
                    decision == BrowserDnsPolicy.Decision.BLOCKED_AI ||
                    decision == BrowserDnsPolicy.Decision.BLOCKED_SESSION) {
                    val denied = PacketCodec.reply(packet, PacketCodec.nxdomain(packet.request))
                    if (alive && tun === descriptor) synchronized(sendLock) {
                        if (tun === descriptor) runCatching { output.write(denied) }
                    }
                    continue
                }
                if (decision == BrowserDnsPolicy.Decision.INVALID) {
                    // Never forward malformed/oversized query names past local allowlist policy.
                    val invalidReply = PacketCodec.reply(packet, PacketCodec.servfail(packet.request))
                    if (alive && tun === descriptor) synchronized(sendLock) {
                        if (tun === descriptor) runCatching { output.write(invalidReply) }
                    }
                    continue
                }
                val cacheCandidate = hotCacheCandidate
                try { packetWorkers.execute {
                    if (!alive || tun !== descriptor) return@execute
                    if (decision == BrowserDnsPolicy.Decision.NEEDS_AI_LOAD || cacheCandidate != null) {
                        val deferred = BrowserDnsPolicy.decideBlocking(this, packet, callingMessengerPackages)
                        if (!alive || tun !== descriptor) return@execute
                        when (deferred) {
                            BrowserDnsPolicy.Decision.BLOCKED_AI -> {
                                recordAiBlock(packet)
                                val denied = PacketCodec.reply(packet, PacketCodec.nxdomain(packet.request))
                                if (alive && tun === descriptor) synchronized(sendLock) {
                                    if (tun === descriptor) runCatching { output.write(denied) }
                                }
                                return@execute
                            }
                            BrowserDnsPolicy.Decision.BLOCKED -> {
                                recordAllowlistBlock(packet)
                                val denied = PacketCodec.reply(packet, PacketCodec.nxdomain(packet.request))
                                if (alive && tun === descriptor) synchronized(sendLock) {
                                    if (tun === descriptor) runCatching { output.write(denied) }
                                }
                                return@execute
                            }
                            BrowserDnsPolicy.Decision.BLOCKED_SESSION -> {
                                dnsSessionBlocked.incrementAndGet()
                                val denied = PacketCodec.reply(packet, PacketCodec.nxdomain(packet.request))
                                if (alive && tun === descriptor) synchronized(sendLock) {
                                    if (tun === descriptor) runCatching { output.write(denied) }
                                }
                                return@execute
                            }
                            BrowserDnsPolicy.Decision.INVALID -> {
                                dnsInvalid.incrementAndGet()
                                val invalidReply = PacketCodec.reply(packet, PacketCodec.servfail(packet.request))
                                if (alive && tun === descriptor) synchronized(sendLock) {
                                    if (tun === descriptor) runCatching { output.write(invalidReply) }
                                }
                                return@execute
                            }
                            else -> Unit
                        }
                    }
                    if (cacheCandidate != null || decision == BrowserDnsPolicy.Decision.NEEDS_AI_LOAD) {
                        val cached = activeCache.get(packet.request)
                        if (cached != null &&
                            replyFromCache(descriptor, output, packet, callingMessengerPackages, cached,
                                allowBlockingAi = true)) return@execute
                    }
                    if (upstreamMode == BrowserDnsPolicy.UpstreamMode.SYSTEM_DNS) {
                        forwardToSystemDns(descriptor, output, packet, callingMessengerPackages, systemDnsCache, sysResolver)
                    } else {
                        forwardToQuad9(descriptor, output, packet, callingMessengerPackages, dnsCache, pool)
                    }
                } } catch (_: RejectedExecutionException) {
                    // Bounded queue overloaded: immediate SERVFAIL avoids indefinitely
                    // waiting with a swallowed packet. Security policy is not bypassed.
                    if (alive && tun === descriptor) dnsBusy.incrementAndGet()
                    val reply = PacketCodec.reply(packet, PacketCodec.servfail(packet.request))
                    if (alive && tun === descriptor) synchronized(sendLock) {
                        if (tun === descriptor) runCatching { output.write(reply) }
                    }
                }
            }
        } catch (e: Exception) {
            readerFailure = e
        } finally {
            DomainSessionPolicy.unregisterDnsCacheEvictor(cacheEvictor)
            if (relay != null) {
                relayFailed(relay)
            } else if (alive && tun === descriptor) {
                Handler(Looper.getMainLooper()).post {
                    synchronized(this) {
                        if (!alive || tun !== descriptor) return@synchronized
                        readerFailure?.let { error ->
                            DebugLog.error(this, "VPN", "Packet reader crashed", error)
                            History.append(this, "Quad9 DNS VPN", "DNS_DISABLED",
                                "VPN packet reader stopped: ${error.javaClass.simpleName}")
                        }
                        Prefs.setVpnAllowed(this, false)
                        shutdownTunnel()
                        stopSelf()
                    }
                }
            }
        }
    }

    // "denied" counts local policy decisions. Upstream outcomes describe locally allowed queries.
    private fun dnsStats(): String {
        val ai = dnsBlockedAi.get()
        val cname = dnsBlockedCname.get()
        val allowlist = dnsAllowlistDenied.get()
        val session = dnsSessionBlocked.get()
        return "intercepted=${dnsObserved.get()} allowed=${dnsPermitted.get()} " +
            "denied=${ai + cname + allowlist + session} aiBlocked=$ai cnameBlocked=$cname " +
            "allowlistDenied=$allowlist sessionBlocked=$session quad9Blocked=${dnsQuad9Blocked.get()} " +
            "upstreamError=${dnsUpstreamError.get()} upstreamBackoff=${dnsUpstreamBackoff.get()} busy=${dnsBusy.get()} " +
            "unknownOwner=${dnsUnattributed.get()} invalidQuestion=${dnsInvalid.get()} " +
            "dedicatedResolverBypass=${bypassAttempted.get()}"
    }

    private fun maybeLogStats() {
        val now = System.currentTimeMillis()
        val previous = lastStatsAt.get()
        if (now - previous < 120_000L || !lastStatsAt.compareAndSet(previous, now)) return
        DebugLog.info(this, "DNSPolicy", "2-minute cumulative counters: ${dnsStats()} advanced=$advancedActive")
    }

    private fun notification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, LocalText.of(this,
            "QALQON shifrlangan DNS", "QALQON шифрланган DNS", "QALQON шифрованный DNS", "QALQON encrypted DNS"), NotificationManager.IMPORTANCE_LOW))
        val open = PendingIntent.getActivity(this, 71, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val settings = PendingIntent.getActivity(this, 72, Intent(this, MainActivity::class.java)
            .putExtra("qalqon_destination", "dns")
            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(if (advancedActive) "QALQON • VPN" else "QALQON • Quad9 DNS")
            .setContentText(if (isRunning && advancedActive) {
                LocalText.of(this, "Kengaytirilgan rejim · DNS va TCP/UDP",
                    "Кенгайтирилган режим · DNS ва TCP/UDP", "Продвинутый режим · DNS и TCP/UDP",
                    "Advanced · DNS and local TCP/UDP relay")
            } else if (isRunning) {
                LocalText.of(this,
                    "Brauzer DNS filtri ishlayapti · qolgan ilovalar VPNSiz",
                    "Браузер DNS фильтри · бошқа иловалар VPNSиз",
                    "DNS-фильтр браузеров · другие приложения вне VPN",
                    "Browser and messenger DNS filtering · other apps outside VPN")
            } else LocalText.of(this, "DNS tekshirilmoqda", "DNS текширилмоқда",
                "Проверка защищённого DNS", "Checking encrypted DNS reachability"))
            .setContentIntent(open)
            .addAction(Notification.Action.Builder(null, LocalText.of(this,
                "VPN sozlamalari", "VPN созламалари", "Настройки VPN", "VPN settings"), settings).build())
            .setOngoing(true).build()
    }

    @Synchronized override fun onRevoke() {
        DebugLog.info(this, "VPN", "Android revoked VPN permission")
        Prefs.setVpnAllowed(this, false)
        shutdownTunnel()
        Notifier.show(this,
            LocalText.of(this, "Saytlar himoyasi o‘chirildi", "Сайтлар ҳимояси ўчирилди",
                "Защита сайтов отключена", "Website protection is off"),
            LocalText.of(this, "Android VPN ruxsatini bekor qildi. Saytlar himoyasini qayta yoqish uchun bosing.",
                "Android VPN рухсатини бекор қилди. Сайтлар ҳимоясини қайта ёқиш учун босинг.",
                "Android отозвал разрешение VPN. Нажмите, чтобы снова включить защиту сайтов.",
                "Android revoked VPN permission. Tap to turn website protection back on."),
            Notifier.THREAT_ID, destination = "dns")
        super.onRevoke()
    }
    @Synchronized private fun handleStrictPrivateDns(host: String) {
        if (!privateDnsHandled.compareAndSet(false, true)) return
        Prefs.setVpnAllowed(this, false)
        DebugLog.info(this, "VPN", "Strict Private DNS active ($host); stopping DNS VPN to keep browsing working")
        History.append(this, "Quad9 DNS VPN", "DNS_DISABLED",
            "Android Private DNS ($host) conflicts with QALQON DNS VPN; set Private DNS to Off or Automatic")
        Notifier.show(this,
            LocalText.of(this, "QALQON • Private DNS mos kelmadi", "QALQON • Private DNS мос келмади",
                "QALQON • Конфликт Private DNS", "QALQON • Private DNS conflict"),
            LocalText.of(this,
                "Android Private DNS ($host) yoqilgan. Saytlar ochilishi uchun uni O‘chirish yoki Avtomatik holatiga o‘tkazing.",
                "Android Private DNS ($host) ёқилган. Сайтлар очилиши учун уни Ўчириш ёки Автоматик ҳолатига ўтказинг.",
                "Включён Private DNS Android ($host). Чтобы сайты открывались, выберите «Отключено» или «Автоматически».",
                "Android Private DNS ($host) is enabled and conflicts with Website Protection. Set Private DNS to Off or Automatic."),
            Notifier.THREAT_ID, destination = "dns")
        shutdownTunnel()
        stopSelf()
    }

    @Synchronized private fun registerPrivateDnsMonitors() {
        unregisterPrivateDnsMonitors()
        val handler = Handler(Looper.getMainLooper())
        val observer = object : ContentObserver(handler) {
            override fun onChange(selfChange: Boolean) {
                val host = PrivateDnsStatus.strictHostname(this@Quad9VpnService) ?: return
                synchronized(this@Quad9VpnService) {
                    if (privateDnsObserver === this && (alive || starting)) handleStrictPrivateDns(host)
                }
            }
        }
        runCatching {
            contentResolver.registerContentObserver(
                Settings.Global.getUriFor("private_dns_mode"), false, observer)
            privateDnsObserver = observer
            contentResolver.registerContentObserver(
                Settings.Global.getUriFor("private_dns_specifier"), false, observer)
        }
        val callback = object : ConnectivityManager.NetworkCallback() {
            private var physical = connectivityManager?.let(UnderlyingNetwork::selectedNetwork)

            private fun refreshUpstreams(changedLinks: Network? = null) {
                synchronized(this@Quad9VpnService) {
                    if (privateDnsNetworkCallback !== this || !alive) return
                    val cm = connectivityManager ?: return
                    val selected = UnderlyingNetwork.selectedNetwork(cm)
                    if (selected == physical) {
                        if (changedLinks != null && changedLinks == selected) {
                            Quad9Endpoints.setNetworkIpv6Available(UnderlyingNetwork.hasRoutableIpv6(cm, selected))
                        }
                        return
                    }
                    physical = selected
                    upstreamEpoch++
                    consecutiveFailures.set(0)
                    upstreamBackoffUntil.set(0L)
                    sharedDotIdleTtlNs.set(Quad9Tls.DEFAULT_IDLE_TTL_NS)
                    sharedDotLastAdjustNs.set(0L)
                    tlsPool?.resetAll()
                    sharedDoh?.reset()
                    systemDnsResolver?.reset()
                    systemDnsCacheRef?.clear()
                    advanced?.let { relay ->
                        dnsCacheRef?.clear()
                        relay.networkChanged()
                    }
                    Quad9Endpoints.onNetworkChanged(UnderlyingNetwork.hasRoutableIpv6(cm, selected))
                }
            }

            override fun onAvailable(network: Network) = refreshUpstreams()
            override fun onLost(network: Network) = refreshUpstreams()
            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                refreshUpstreams(network)
                if (Build.VERSION.SDK_INT >= 28) {
                    val host = PrivateDnsStatus.strictHostname(this@Quad9VpnService) ?: return
                    synchronized(this@Quad9VpnService) {
                        if (privateDnsNetworkCallback === this && alive) handleStrictPrivateDns(host)
                    }
                }
            }
        }
        runCatching {
            val cm = connectivityManager ?: getSystemService(ConnectivityManager::class.java)
            cm?.registerNetworkCallback(NetworkRequest.Builder().build(), callback)
            privateDnsNetworkCallback = callback
        }
    }

    @Synchronized private fun unregisterPrivateDnsMonitors() {
        privateDnsObserver?.let { observer ->
            runCatching { contentResolver.unregisterContentObserver(observer) }
        }
        privateDnsObserver = null
        privateDnsNetworkCallback?.let { callback ->
            runCatching {
                getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(callback)
            }
        }
        privateDnsNetworkCallback = null
    }

    @Synchronized private fun registerScreenOffReceiver() {
        unregisterScreenOffReceiver()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: android.content.Context?, intent: Intent?) {
                when (intent?.action) {
                    Intent.ACTION_SCREEN_OFF -> {
                        tlsPool?.evictIdle()
                        AiPhishingStore.scheduleScreenOffOffload(this@Quad9VpnService)
                    }
                    Intent.ACTION_SCREEN_ON -> {
                        AiPhishingStore.cancelScreenOffOffload()
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
        }
        runCatching {
            ContextCompat.registerReceiver(
                this,
                receiver,
                filter,
                ContextCompat.RECEIVER_NOT_EXPORTED
            )
            screenOffReceiver = receiver
        }
    }

    @Synchronized private fun unregisterScreenOffReceiver() {
        screenOffReceiver?.let { receiver ->
            runCatching { unregisterReceiver(receiver) }
        }
        screenOffReceiver = null
        AiPhishingStore.cancelScreenOffOffload()
    }

    @Synchronized private fun shutdownTunnel(keepForeground: Boolean = false) {
        if (workers.isShutdown && sharedDoh == null && !foreground) return
        if (alive || starting) DebugLog.info(this, "VPN", "Tunnel shutdown requested")
        if (alive) DebugLog.info(this, "DNSPolicy", "Final counters: ${dnsStats()}")
        runCatching { unregisterScreenOffReceiver() }
        runCatching { unregisterPrivateDnsMonitors() }
        generation.incrementAndGet() // Invalidates previous preflight and packet readers.
        alive = false
        starting = false
        isStarting = false
        isRunning = false
        advancedActive = false
        advanced?.close()
        advanced = null
        messengerPackagesByUid = emptyMap()
        startup?.interrupt()
        startup = null
        // Closing the descriptor removes the VPN DNS route immediately, even if workers hang.
        val previousTun = tun
        tun = null
        runCatching { previousTun?.close() }
        thread?.interrupt()
        thread = null
        workers.shutdownNow()
        startupClient?.close()
        startupClient = null
        tlsPool?.closeAll()
        tlsPool = null
        sharedDotIdleTtlNs.set(Quad9Tls.DEFAULT_IDLE_TTL_NS)
        sharedDotLastAdjustNs.set(0L)
        denialLogger.reset()
        sharedDoh?.let { runCatching { it.close() } }
        sharedDoh = null
        systemDnsResolver?.let { runCatching { it.close() } }
        systemDnsResolver = null
        dnsCacheRef?.clear()
        dnsCacheRef = null
        systemDnsCacheRef?.clear()
        systemDnsCacheRef = null
        sendBroadcast(Intent(ACTION_STATE_CHANGED).setPackage(packageName))
        Notifier.updateStatus(this)
        if (!keepForeground) {
            AiPhishingStore.offload(this, "vpn_stopped")
            foreground = false
            runCatching {
                if (Build.VERSION.SDK_INT >= 24) stopForeground(STOP_FOREGROUND_REMOVE)
                else { @Suppress("DEPRECATION") stopForeground(true) }
            }
            runCatching { getSystemService(NotificationManager::class.java).cancel(NOTIFICATION) }
        }
    }
    override fun onTrimMemory(level: Int) {
        super.onTrimMemory(level)
        AiPhishingStore.onTrimMemory(this, level, vpnActive = alive)
    }
    @Synchronized override fun onDestroy() {
        PackageMonitor.unregisterDynamic(this, packageReceiver)
        packageReceiver = null
        shutdownTunnel()
        super.onDestroy()
    }
}
