package uz.qalqon.app.vpn

import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Process
import android.os.SystemClock
import android.system.OsConstants
import androidx.annotation.RequiresApi
import relay.Policy
import relay.Relay
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicBoolean

/** One relay per established TUN. Android applies the same routes to all selected UIDs. */
internal class AdvancedTunnel(
    private val vpn: VpnService,
    private val connectivity: ConnectivityManager,
    private val browserUids: Set<Int>,
    private val onFailure: (AdvancedTunnel) -> Unit
) : AutoCloseable {
    val addresses = BrowserFlowPolicy(SystemClock::elapsedRealtime)
    private val closed = AtomicBoolean()
    private val failed = AtomicBoolean()

    private fun fail() {
        if (!closed.get() && failed.compareAndSet(false, true)) onFailure(this)
    }

    private val engine = Relay.newEngine(object : Policy {
        override fun protectSocket(fd: Long): Boolean {
            if (closed.get()) return false
            val protected = runCatching { vpn.protect(fd.toInt()) }.getOrDefault(false)
            if (!protected) fail()
            return protected
        }

        @RequiresApi(29)
        override fun allowFlow(
            protocol: Long, source: ByteArray, sourcePort: Long, destination: ByteArray, port: Long
        ): Boolean {
            if (closed.get()) return false
            return try {
                val local = InetSocketAddress(InetAddress.getByAddress(source), sourcePort.toInt())
                val remote = InetSocketAddress(InetAddress.getByAddress(destination), port.toInt())
                val proto = protocol.toInt()
                var uid = connectivity.getConnectionOwnerUid(proto, local, remote)
                if (uid == Process.INVALID_UID && proto == OsConstants.IPPROTO_UDP) {
                    // Unconnected UDP sockets can have an unspecified remote endpoint.
                    val any = InetAddress.getByAddress(ByteArray(source.size))
                    uid = connectivity.getConnectionOwnerUid(proto, local, InetSocketAddress(any, 0))
                }
                addresses.allowsForUid(uid, remote.address, remote.port, browserUids, Process.INVALID_UID)
            } catch (_: Exception) {
                // Do not propagate exceptions through the native callback.
                fail()
                false
            }
        }
    })

    fun start(write: (ByteArray) -> Unit) {
        Thread({
            try {
                while (!closed.get()) {
                    val response = engine.readPacket() ?: break
                    if (!closed.get()) write(response)
                }
            } catch (_: Exception) {
                // Closing the TUN also wakes a blocked writer.
            } finally {
                fail()
            }
        }, "qalqon-vpn-return").start()
    }

    fun inject(packet: ByteArray, length: Int) {
        if (closed.get() || length < 20 || length > packet.size || length > 1500) return
        // gomobile copies the entire Java array across JNI; trim small control packets so
        // 40-byte ACKs do not copy a full 1600-byte read buffer into native memory.
        val wire = if (length <= packet.size / 2) packet.copyOf(length) else packet
        engine.inject(wire, length.toLong())
    }

    fun revokeDomain(domain: String) {
        val revoked = addresses.revokeDomain(domain)
        if (closed.get() || revoked.isEmpty()) return
        for (address in revoked) {
            if (closed.get()) return
            runCatching { engine.closeDestination(address.address) }
        }
    }

    fun networkChanged() {
        addresses.clear()
        engine.reset()
    }

    override fun close() {
        if (closed.compareAndSet(false, true)) {
            engine.close()
            addresses.clear()
        }
    }
}
