package simplifiedbytes.sluice

import android.util.Log
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

private val TAG = formatTag("simplifiedbytes.sluice.FakeIpDns")

object FakeIpDns {
    private const val BASE = -0x39EDFFFF // 198.18.0.1
    private const val LAST = -0x39EC0002 // 198.19.255.254
    private val next = AtomicInteger(BASE)
    private val hostToIp = ConcurrentHashMap<String, Int>()
    private val ipToHost = ConcurrentHashMap<Int, String>()

    fun isFakeIp(ip: Int): Boolean = ipToHost.containsKey(ip)

    fun hostForIp(ip: Int): String? = ipToHost[ip]

    fun resolveReal(host: String): String? = try {
        InetAddress.getAllByName(host).firstOrNull { it.address.size == 4 }?.hostAddress
    } catch (e: Exception) {
        Log.w(TAG, "Could not resolve $host", e)
        null
    }

    /** Returns a DNS reply when this query should be answered locally, or null to forward it. */
    fun answer(query: ByteArray): ByteArray? {
        val parsed = parseQuestion(query) ?: return null
        val (name, type, end) = parsed
        DomainRules.rememberHost(name)
        if (!DomainRules.shouldIntercept(name)) return null
        return when (type) {
            1 -> reply(query, end, ipFor(name), 0)
            28, 64, 65 -> reply(query, end, null, 0) // AAAA/SVCB/HTTPS: empty, so clients use A
            else -> null
        }
    }

    private fun ipFor(host: String): Int {
        hostToIp[host]?.let { return it }
        val ip = next.getAndUpdate { current ->
            val unsigned = current.toLong() and 0xffffffffL
            val last = LAST.toLong() and 0xffffffffL
            if (unsigned >= last) BASE else current + 1
        }
        hostToIp[host] = ip
        ipToHost[ip] = host
        Log.i(TAG, "Fake IP ${ipString(ip)} for $host")
        return ip
    }

    private fun parseQuestion(query: ByteArray): Triple<String, Int, Int>? {
        if (query.size < 12) return null
        if (query[2].toInt() and 0xF8 != 0) return null
        if (u16(query, 4) != 1) return null
        var i = 12
        val labels = mutableListOf<String>()
        while (true) {
            if (i >= query.size) return null
            val n = query[i].toInt() and 0xff
            i += 1
            if (n == 0) break
            if (n > 63 || i + n > query.size) return null
            labels.add(query.copyOfRange(i, i + n).toString(Charsets.US_ASCII).lowercase())
            i += n
        }
        if (i + 4 > query.size) return null
        return Triple(labels.joinToString("."), u16(query, i), i + 4)
    }

    private fun reply(query: ByteArray, end: Int, ip: Int?, rcode: Int): ByteArray {
        val answers = if (ip == null) 0 else 1
        val out = ByteArray(end + if (ip == null) 0 else 16)
        System.arraycopy(query, 0, out, 0, end)
        out[2] = (0x80 or (query[2].toInt() and 0x01)).toByte()
        out[3] = (0x80 or rcode).toByte()
        out[6] = 0
        out[7] = answers.toByte()
        out[8] = 0
        out[9] = 0
        out[10] = 0
        out[11] = 0
        if (ip != null) {
            var i = end
            out[i++] = 0xC0.toByte()
            out[i++] = 0x0C
            out[i++] = 0
            out[i++] = 1
            out[i++] = 0
            out[i++] = 1
            out[i++] = 0
            out[i++] = 0
            out[i++] = 0
            out[i++] = 10
            out[i++] = 0
            out[i++] = 4
            out[i++] = (ip ushr 24).toByte()
            out[i++] = (ip ushr 16).toByte()
            out[i++] = (ip ushr 8).toByte()
            out[i] = ip.toByte()
        }
        return out
    }

    private fun u16(bytes: ByteArray, i: Int) =
        ((bytes[i].toInt() and 0xff) shl 8) or (bytes[i + 1].toInt() and 0xff)

    private fun ipString(ip: Int) =
        "${ip ushr 24}.${(ip ushr 16) and 255}.${(ip ushr 8) and 255}.${ip and 255}"
}
