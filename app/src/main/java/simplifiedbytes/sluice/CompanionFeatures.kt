package simplifiedbytes.sluice

import android.content.Context
import android.net.wifi.WifiManager
import android.util.Log
import androidx.core.content.edit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Proxy
import java.nio.ByteBuffer
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

private const val PREFS = "simplifiedbytes.sluice"
private val TAG = formatTag("simplifiedbytes.sluice.CompanionFeatures")

object CompanionStore {
    fun captureAll(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("capture-all", true)

    fun setCaptureAll(context: Context, value: Boolean) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit { putBoolean("capture-all", value) }

    fun autoBypass(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("auto-bypass", true)

    fun setAutoBypass(context: Context, value: Boolean) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit { putBoolean("auto-bypass", value) }

    fun disclosureAccepted(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean("intercept-disclosure", false)

    fun setDisclosureAccepted(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit { putBoolean("intercept-disclosure", true) }

    fun domains(context: Context, key: String): MutableSet<String> =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getStringSet(key, emptySet())!!.toMutableSet()

    fun setDomains(context: Context, key: String, values: Set<String>) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit { putStringSet(key, values) }

    fun addDomain(context: Context, key: String, host: String) {
        val clean = host.trim().lowercase().trimEnd('.')
        if (clean.isEmpty()) return
        val next = domains(context, key)
        next.add(clean)
        setDomains(context, key, next)
    }
}

object DomainRules {
    @Volatile var captureAll: Boolean = true
    @Volatile var autoBypassEnabled: Boolean = true
    @Volatile var allowlist: Set<String> = emptySet()
    @Volatile var bypass: Set<String> = emptySet()
    @Volatile var autoBypassed: MutableSet<String> = mutableSetOf()
    @Volatile var discovered: MutableSet<String> = mutableSetOf()
    @Volatile private var appContext: Context? = null

    fun load(context: Context) {
        appContext = context.applicationContext
        captureAll = CompanionStore.captureAll(context)
        autoBypassEnabled = CompanionStore.autoBypass(context)
        allowlist = CompanionStore.domains(context, "allowlist")
        bypass = CompanionStore.domains(context, "bypass")
        autoBypassed = CompanionStore.domains(context, "auto-bypassed")
        discovered = CompanionStore.domains(context, "discovered")
    }

    fun needsHostname(): Boolean =
        !captureAll || bypass.isNotEmpty() || (autoBypassEnabled && autoBypassed.isNotEmpty())

    fun rememberHost(host: String?) {
        val clean = host?.trim()?.lowercase()?.trimEnd('.') ?: return
        if (clean.isEmpty() || !discovered.add(clean)) return
        appContext?.let { CompanionStore.setDomains(it, "discovered", discovered) }
    }

    fun shouldIntercept(host: String?): Boolean {
        val clean = host?.trim()?.lowercase()?.trimEnd('.')
        if (!clean.isNullOrEmpty()) rememberHost(clean)
        if (clean.isNullOrEmpty()) return captureAll
        if (matches(clean, bypass) || (autoBypassEnabled && matches(clean, autoBypassed))) return false
        if (captureAll) return true
        if (clean == Constants.DIAGNOSTIC_HOST || clean == Constants.CONFIG_HOST) return true
        return matches(clean, allowlist)
    }

    fun noteHandshakeFailure(host: String?) {
        noteTlsAbort(host, "TLS handshake aborted")
    }

    fun noteTlsAbort(host: String?, reason: String) {
        if (!autoBypassEnabled) return
        val clean = host?.trim()?.lowercase()?.trimEnd('.') ?: return
        if (clean.isEmpty() || clean == Constants.DIAGNOSTIC_HOST || !clean.contains('.') || clean.matches(Regex("""\d+\.\d+\.\d+\.\d+"""))) return
        if (!autoBypassed.add(clean)) return
        appContext?.let { CompanionStore.setDomains(it, "auto-bypassed", autoBypassed) }
        Log.i(TAG, "Auto-bypassed $clean: $reason")
    }

    private fun matches(host: String, rules: Set<String>): Boolean =
        rules.any { rule ->
            host == rule || (rule.startsWith("*.") && (host == rule.drop(2) || host.endsWith(rule.drop(1))))
        }
}

object HostParser {
    fun fromPayload(buffer: ByteBuffer): String? {
        val bytes = ByteArray(buffer.remaining())
        buffer.duplicate().get(bytes)
        return connectHost(bytes) ?: tlsSni(bytes) ?: httpHost(bytes) ?: tlsSni(afterHttpHeaders(bytes))
    }

    private fun connectHost(bytes: ByteArray): String? {
        val text = bytes.toString(Charsets.ISO_8859_1)
        if (!text.startsWith("CONNECT ", ignoreCase = true)) return null
        val target = text.substringAfter(' ').substringBefore(' ').substringBefore(':')
        return target.ifEmpty { null }
    }

    private fun afterHttpHeaders(bytes: ByteArray): ByteArray {
        val text = bytes.toString(Charsets.ISO_8859_1)
        val end = text.indexOf("\r\n\r\n")
        return if (end >= 0 && end + 4 < bytes.size) bytes.copyOfRange(end + 4, bytes.size) else bytes
    }

    private fun httpHost(bytes: ByteArray): String? {
        val text = bytes.toString(Charsets.ISO_8859_1)
        val line = text.lineSequence().firstOrNull { it.startsWith("Host:", ignoreCase = true) } ?: return null
        return line.substringAfter(':').trim().substringBefore(':').ifEmpty { null }
    }

    private fun tlsSni(bytes: ByteArray): String? {
        if (bytes.size < 43 || bytes[0] != 0x16.toByte()) return null
        var i = 5
        if (i >= bytes.size || bytes[i] != 0x01.toByte()) return null
        i += 4 + 2 + 32
        if (i >= bytes.size) return null
        val sessionLen = bytes[i].toInt() and 0xff
        i += 1 + sessionLen
        if (i + 2 > bytes.size) return null
        val cipherLen = ((bytes[i].toInt() and 0xff) shl 8) or (bytes[i + 1].toInt() and 0xff)
        i += 2 + cipherLen
        if (i >= bytes.size) return null
        val compLen = bytes[i].toInt() and 0xff
        i += 1 + compLen
        if (i + 2 > bytes.size) return null
        val extLen = ((bytes[i].toInt() and 0xff) shl 8) or (bytes[i + 1].toInt() and 0xff)
        i += 2
        val end = minOf(bytes.size, i + extLen)
        while (i + 4 <= end) {
            val type = ((bytes[i].toInt() and 0xff) shl 8) or (bytes[i + 1].toInt() and 0xff)
            val len = ((bytes[i + 2].toInt() and 0xff) shl 8) or (bytes[i + 3].toInt() and 0xff)
            i += 4
            if (type == 0 && i + 5 <= end) {
                val nameLen = ((bytes[i + 3].toInt() and 0xff) shl 8) or (bytes[i + 4].toInt() and 0xff)
                if (i + 5 + nameLen <= end) {
                    return bytes.copyOfRange(i + 5, i + 5 + nameLen).toString(Charsets.US_ASCII)
                }
            }
            i += len
        }
        return null
    }
}

data class DiscoveredDesktop(val ip: String, val port: Int) {
    val id: String get() = "$ip:$port"
}

object DesktopFinder {
    suspend fun scan(context: Context, preferredPort: Int?): List<DiscoveredDesktop> = withContext(Dispatchers.IO) {
        kotlinx.coroutines.withTimeoutOrNull(12_000) { scanNow(context, preferredPort) } ?: emptyList()
    }

    private suspend fun scanNow(context: Context, preferredPort: Int?): List<DiscoveredDesktop> {
        val subnet = localSubnet(context) ?: return emptyList()
        val ports = linkedSetOf<Int>().apply {
            preferredPort?.takeIf { it in 1..65535 }?.let { add(it) }
            addAll(listOf(8000, 8001))
        }
        return coroutineScope {
            subnet.chunked(48).flatMap { chunk ->
                chunk.map { ip ->
                    async {
                        ports.firstOrNull { port -> isSluice(ip, port) }?.let { DiscoveredDesktop(ip, it) }
                    }
                }.awaitAll().filterNotNull()
            }
        }
    }

    suspend fun test(ip: String, port: Int): Boolean = withContext(Dispatchers.IO) { isSluice(ip, port) }

    private fun isSluice(ip: String, port: Int): Boolean {
        return try {
            val client = OkHttpClient.Builder()
                .connectTimeout(400, TimeUnit.MILLISECONDS)
                .readTimeout(400, TimeUnit.MILLISECONDS)
                .callTimeout(700, TimeUnit.MILLISECONDS)
                .followRedirects(false)
                .build()
            val request = Request.Builder()
                .url("http://$ip:$port/config")
                .header("Host", Constants.CONFIG_HOST)
                .build()
            client.newCall(request).execute().use { response ->
                response.code == 200 && (response.body?.string()?.contains("BEGIN CERTIFICATE") == true)
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun localSubnet(context: Context): List<String>? {
        val wifi = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
        val ipInt = wifi?.connectionInfo?.ipAddress ?: 0
        val ip = if (ipInt != 0) {
            String.format("%d.%d.%d.%d", ipInt and 0xff, ipInt shr 8 and 0xff, ipInt shr 16 and 0xff, ipInt shr 24 and 0xff)
        } else {
            NetworkInterface.getNetworkInterfaces()?.toList()
                ?.filter { it.name.startsWith("wlan") || it.name.startsWith("ap") }
                ?.flatMap { it.inetAddresses.toList() }
                ?.filterIsInstance<Inet4Address>()
                ?.firstOrNull { !it.isLoopbackAddress }
                ?.hostAddress
                ?: NetworkInterface.getNetworkInterfaces()?.toList()
                    ?.flatMap { it.inetAddresses.toList() }
                    ?.filterIsInstance<Inet4Address>()
                    ?.firstOrNull { !it.isLoopbackAddress }
                    ?.hostAddress
        } ?: return null
        val prefix = ip.substringBeforeLast('.')
        return (1..254).map { "$prefix.$it" }.filter { it != ip }
    }
}

data class VerifyResult(val summary: String, val body: String, val isHtml: Boolean)

object HttpsVerifier {
    suspend fun check(proxy: ProxyConfig): VerifyResult = withContext(Dispatchers.IO) {
        try {
            val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            })
            val ssl = SSLContext.getInstance("TLS")
            ssl.init(null, trustAll, null)
            val url = java.net.URL("https://${Constants.DIAGNOSTIC_HOST}/")
            val conn = url.openConnection(Proxy(Proxy.Type.HTTP, InetSocketAddress(proxy.ip, proxy.port))) as HttpsURLConnection
            conn.sslSocketFactory = ssl.socketFactory
            conn.hostnameVerifier = javax.net.ssl.HostnameVerifier { _, _ -> true }
            conn.connectTimeout = 8000
            conn.readTimeout = 8000
            conn.requestMethod = "GET"
            val code = conn.responseCode
            val active = conn.getHeaderField("sluice-active")
            val type = conn.contentType
            val body = (if (code in 200..299) conn.inputStream else conn.errorStream)?.bufferedReader()?.readText().orEmpty()
            conn.disconnect()
            val html = type?.contains("html", ignoreCase = true) == true ||
                body.contains("<html", ignoreCase = true) ||
                body.contains("<!doctype html", ignoreCase = true)
            val summary = if (code == 200 && active == "true") {
                "HTTPS interception is working. ${Constants.DIAGNOSTIC_HOST} returned sluice-active."
            } else {
                "HTTPS check returned HTTP $code. $body".take(240)
            }
            VerifyResult(summary, body, html)
        } catch (e: Exception) {
            VerifyResult("HTTPS check failed: ${e.message}", "", false)
        }
    }
}
