package net.nekomo.nekoshield.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import net.nekomo.nekoshield.R
import net.nekomo.nekoshield.data.Blocklists
import net.nekomo.nekoshield.data.Prefs
import net.nekomo.nekoshield.data.Providers
import net.nekomo.nekoshield.data.QueryLog
import net.nekomo.nekoshield.dns.DnsMessage
import net.nekomo.nekoshield.dns.DnsResolver
import net.nekomo.nekoshield.dns.FilterEngine
import net.nekomo.nekoshield.ui.MainActivity
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * DNS-only VPN: the tunnel routes just the virtual DNS IPs, so every packet
 * arriving here is a DNS query to answer (or drop). All other device traffic
 * never touches the app — that's what keeps this cheap on battery and keeps
 * streaming/playback fast.
 */
class ShieldVpnService : VpnService() {

    companion object {
        const val ACTION_START = "net.nekomo.nekoshield.START"
        const val ACTION_STOP = "net.nekomo.nekoshield.STOP"
        const val ACTION_STATE = "net.nekomo.nekoshield.STATE"
        const val EXTRA_ON = "on"

        const val NOTIF_ID = 42
        const val CHANNEL = "shield"

        // Virtual DNS IPs — the only things routed into the tunnel. The
        // system resolver sends its queries here; we answer them ourselves.
        private const val TUN_ADDR = "10.55.66.1"
        private const val DNS1 = "10.55.66.2"
        private const val DNS2 = "10.55.66.3"

        @Volatile var running = false
            private set
        @Volatile var upstreamLabel = ""
            private set
    }

    private var tun: ParcelFileDescriptor? = null
    private var thread: Thread? = null
    private val quit = AtomicBoolean(false)
    // Fresh pool per tunnel — a shut-down executor stays dead, so a restart
    // would otherwise leave the read thread throwing RejectedExecutionException.
    private var pool = Executors.newFixedThreadPool(8)
    private val counterLock = Any()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        android.util.Log.i("NekoShield", "onStartCommand action=${intent?.action}")
        when (intent?.action) {
            ACTION_STOP -> { shutdown(); return START_NOT_STICKY }
            // A null-intent sticky restart must not resurrect a tunnel the
            // user turned off — only explicit START/refresh intents do.
            else -> {
                if (intent == null && !Prefs.get(this).enabled) {
                    stopSelf(); return START_NOT_STICKY
                }
                start()
            }
        }
        return START_STICKY
    }

    private fun start() {
        if (running) { refresh(); return }
        val prefs = Prefs.get(this)

        val builder = Builder()
            .setSession("NekoShield")
            .setMtu(1500)
            // Without this the tun fd is non-blocking: read() returns 0 on
            // EAGAIN and the loop below would spin a full core while idle.
            .setBlocking(true)
            .addAddress(TUN_ADDR, 32)
            .addDnsServer(DNS1)
            .addDnsServer(DNS2)
            .addRoute(DNS1, 32)
            .addRoute(DNS2, 32)

        // Per-app opt-outs — excluded apps keep their normal DNS path.
        for (pkg in prefs.excludedApps) {
            runCatching { builder.addDisallowedApplication(pkg) }
        }
        runCatching { builder.addDisallowedApplication(packageName) }

        tun = builder.establish()
        android.util.Log.i("NekoShield", "establish -> ${if (tun == null) "null (DENIED)" else "ok"}")
        // Even the failure path must call startForeground within the ~5s
        // window — the service was launched via startForegroundService, so a
        // bare stopSelf() crashes with ForegroundServiceDidNotStartInTime.
        if (tun == null) { foregroundNotify(); stopSelf(); return }

        // startForeground within the ~5s window: blocklists can take seconds
        // to load, so notify first and build the filter on the read thread.
        foregroundNotify()

        // Resolve which upstream answers queries.
        val upstream = upstreamFor(prefs)
        upstreamLabel = upstream.label.ifEmpty { upstream.host }

        quit.set(false)
        pool = Executors.newFixedThreadPool(8)
        thread = Thread { loop(upstream, buildFilter(prefs)) }.apply {
            name = "ns-tun"
            isDaemon = true
            start()
        }
        running = true
        broadcast()
    }

    private fun upstreamFor(prefs: Prefs): DnsResolver.Upstream {
        if (prefs.useCustom) {
            Providers.parseCustom(prefs.customUpstream)?.let { return it }
        }
        return Providers.byId(prefs.providerId)?.upstream
            ?: Providers.PRESETS[1].upstream // Cloudflare fallback
    }

    private fun buildFilter(prefs: Prefs): FilterEngine {
        val blocked = HashSet<String>()
        if (prefs.blocklistsEnabled) {
            blocked += Blocklists.load(this, prefs.enabledLists)
            fetchMissingLists(prefs)
        }
        blocked += prefs.userBlock
        return FilterEngine(blocked, prefs.userAllow)
    }

    @Volatile private var missingFetched = false

    /** Enabled lists with no file on disk get fetched once, then the tunnel refreshes. */
    private fun fetchMissingLists(prefs: Prefs) {
        if (missingFetched) return
        val missing = Blocklists.allLists(prefs).filter {
            prefs.enabledLists.contains(it.id) && Blocklists.sizeOnDisk(this, it.id) == 0L
        }
        if (missing.isEmpty()) return
        missingFetched = true
        Thread {
            var ok = false
            for (r in missing) {
                try {
                    kotlinx.coroutines.runBlocking { Blocklists.update(this@ShieldVpnService, r) }
                    ok = true
                } catch (_: Exception) {}
            }
            // Clear the once-flag before refreshing: a failed download must
            // not permanently disable an enabled list — the next start or
            // refresh gets another shot.
            missingFetched = false
            if (ok && running)
                android.os.Handler(android.os.Looper.getMainLooper()).post { refresh() }
        }.apply { isDaemon = true; name = "ns-list-fetch" }.start()
    }

    private fun loop(upstream: DnsResolver.Upstream, filter: FilterEngine) {
        val prefs = Prefs.get(this)
        val fd = tun?.fileDescriptor ?: return
        val input = FileInputStream(fd)
        val output = FileOutputStream(fd)
        val packet = ByteArray(32767)
        val workers = pool // this tunnel's executor — dies with it, never reused

        while (!quit.get()) {
            val len = try { input.read(packet) } catch (_: Exception) { break }
            if (len <= 0) continue

            val udp = Packet.parseUdp(packet, len) ?: continue
            if (udp.dstPort != 53 && udp.srcPort != 53) continue // only DNS lives here

            if (udp.payloadLen < 12) continue
            val parsed = DnsMessage.parseQuery(java.nio.ByteBuffer.wrap(udp.payload, 0, udp.payloadLen))
            if (parsed == null) continue // don't forward garbage upstream
            if (parsed.firstName.isEmpty()) continue // no question to filter or resolve
            val qname = parsed.firstName
            val qcopy = udp.payload.copyOf(udp.payloadLen)

            // Resolve off the read thread so a slow upstream can't back up
            // the tunnel — netd retries anyway.
            try {
                workers.execute {
                    val blocked = filter.isBlocked(qname)
                    val answer: ByteArray? = when {
                        blocked -> DnsMessage.nxdomain(qcopy, qcopy.size)
                        upstream.proto == DnsResolver.Proto.UDP && upstream.host.isEmpty() ->
                            systemResolve(qcopy)
                        else -> DnsResolver.resolve(this@ShieldVpnService, upstream, qcopy, qcopy.size)
                    }
                    val wire = answer ?: DnsMessage.servfail(qcopy, qcopy.size)

                    // Batch counter writes — one SharedPreferences transaction
                    // per DNS query would mean a disk write for every lookup
                    // on the device.
                    synchronized(counterLock) {
                        pendingQueries += 1
                        if (blocked) pendingBlocked += 1
                        if (pendingQueries >= 32) flushCounters(prefs)
                    }
                    if (prefs.logQueries && qname.isNotEmpty())
                        QueryLog.add(QueryLog.Entry(qname, blocked, upstreamLabel))

                    synchronized(output) {
                        runCatching { output.write(Packet.buildUdpResponse(udp, wire)) }
                    }
                }
            } catch (_: java.util.concurrent.RejectedExecutionException) { break }
        }
        synchronized(counterLock) { flushCounters(prefs) }
        workers.shutdownNow()
    }

    private var pendingQueries = 0
    private var pendingBlocked = 0

    /** Caller holds counterLock. */
    private fun flushCounters(prefs: Prefs) {
        if (pendingQueries == 0) return
        prefs.queryCount += pendingQueries
        prefs.blockedCount += pendingBlocked
        pendingQueries = 0
        pendingBlocked = 0
    }

    /** "System" upstream = the device's real DNS before the VPN (DHCP servers). */
    private fun systemResolve(query: ByteArray): ByteArray? {
        val cm = getSystemService(CONNECTIVITY_SERVICE) as android.net.ConnectivityManager
        val net = cm.activeNetwork ?: return null
        val lp = cm.getLinkProperties(net) ?: return null
        val dns = lp.dnsServers.firstOrNull { it is java.net.Inet4Address } ?: lp.dnsServers.firstOrNull()
            ?: return null
        val up = DnsResolver.Upstream(DnsResolver.Proto.UDP, dns.hostAddress ?: return null, 53, label = "System")
        return DnsResolver.resolve(this, up, query, query.size)
    }

    private fun refresh() {
        // Settings changed while running — restart the tunnel with them.
        shutdown(restart = true)
    }

    private fun shutdown(restart: Boolean = false) {
        quit.set(true)
        running = false
        runCatching { DnsResolver.closePersistent() }
        runCatching { tun?.close() }
        tun = null
        // Wait for the read thread to die before a restart can establish()
        // the next tunnel: the kernel recycles the fd number, and a stale
        // reader would slurp packets out of the NEW tun interface.
        val old = thread
        thread = null
        runCatching { old?.join(500) }
        // This generation's worker pool dies with its tunnel (a new pool is
        // built in start()); the loop's own shutdownNow is a second safety net.
        pool.shutdownNow()
        if (!restart) Prefs.get(this).enabled = false
        stopForeground(STOP_FOREGROUND_REMOVE)
        broadcast()
        if (restart) start() else stopSelf()
    }

    private fun broadcast() {
        sendBroadcast(Intent(ACTION_STATE).putExtra(EXTRA_ON, running).setPackage(packageName))
    }

    private fun foregroundNotify() {
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= 26)
            nm.createNotificationChannel(NotificationChannel(CHANNEL, "NekoShield", NotificationManager.IMPORTANCE_LOW))
        val pi = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 1, Intent(this, ShieldVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE)
        val n: Notification = NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("NekoShield active")
            .setContentText("DNS protection on — tap to open")
            .setContentIntent(pi)
            .addAction(0, "Stop", stop)
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= 34)
            startForeground(NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(NOTIF_ID, n)
    }

    /** System revoked the tunnel (always-on off, another VPN took over). */
    override fun onRevoke() {
        shutdown()
    }

    override fun onDestroy() {
        quit.set(true)
        running = false
        runCatching { tun?.close() }
        pool.shutdownNow()
        super.onDestroy()
    }
}
