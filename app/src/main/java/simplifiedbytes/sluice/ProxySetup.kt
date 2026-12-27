package simplifiedbytes.sluice

import android.app.KeyguardManager
import android.content.Context
import android.net.Uri
import android.os.Build
import android.util.Base64
import android.util.Log
import androidx.core.content.ContextCompat.getSystemService
import io.sentry.Sentry
import kotlinx.coroutines.*
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.net.ConnectException
import java.net.InetSocketAddress
import java.net.Proxy
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit

private val TAG = formatTag("simplifiedbytes.sluice.ProxySetup")

class ResponseException(message: String) : ConnectException(message)

fun parseConnectUri(uri: Uri): ProxyInfo {
    return parseConnectUrl(uri.toString())
}

fun parseConnectUrl(raw: String): ProxyInfo {
    val text = raw.trim()
    val dataBase64 = queryData(text)
        ?: throw IllegalArgumentException("This is not a Sluice connection code.")

    val decoded = decodeBase64(dataBase64)
        ?: throw IllegalArgumentException("The connection code could not be decoded.")
    val data = String(decoded, StandardCharsets.UTF_8)
    Log.d(TAG, "URL data is $data")
    return parsePairingJson(data)
}

private fun queryData(text: String): String? {
    val q = text.indexOf('?')
    if (q < 0) return null
    var query = text.substring(q + 1)
    val hash = query.indexOf('#')
    if (hash >= 0) query = query.substring(0, hash)
    for (pair in query.split('&')) {
        val parts = pair.split('=', limit = 2)
        if (parts.size != 2) continue
        if (Uri.decode(parts[0]).equals("data", ignoreCase = true)) {
            return Uri.decode(parts[1]) ?: parts[1]
        }
    }
    return null
}

private fun decodeBase64(text: String): ByteArray? {
    var s = text.trim()
        .replace(' ', '+')
        .replace('-', '+')
        .replace('_', '/')
        .replace("\n", "")
        .replace("\r", "")
    val remainder = s.length % 4
    if (remainder == 1) return null
    if (remainder > 0) s += "=".repeat(4 - remainder)
    return try {
        Base64.decode(s, Base64.DEFAULT)
    } catch (_: IllegalArgumentException) {
        null
    }
}

private fun parsePairingJson(data: String): ProxyInfo {
    val obj = JSONObject(data)
    val addresses = mutableListOf<String>()
    when (val raw = obj.opt("addresses")) {
        is JSONArray -> {
            for (i in 0 until raw.length()) {
                val address = raw.optString(i).trim()
                if (address.isNotEmpty()) addresses.add(address)
            }
        }
        is String -> if (raw.trim().isNotEmpty()) addresses.add(raw.trim())
    }
    if (addresses.isEmpty()) {
        throw IllegalArgumentException("The connection code does not contain a desktop address.")
    }
    val port = when (val raw = obj.opt("port")) {
        is Number -> raw.toInt()
        is String -> raw.toIntOrNull()
        else -> null
    } ?: throw IllegalArgumentException("The connection code does not contain a valid port.")
    if (port !in 1..65535) {
        throw IllegalArgumentException("The connection code does not contain a valid port.")
    }
    val fingerprint = obj.optString("certFingerprint").trim()
    if (fingerprint.isEmpty()) {
        throw IllegalArgumentException("The connection code does not contain a certificate fingerprint.")
    }
    val localTunnelPort = if (obj.has("localTunnelPort") && !obj.isNull("localTunnelPort")) {
        obj.optInt("localTunnelPort").takeIf { it in 1..65535 }
    } else {
        null
    }
    return ProxyInfo(addresses, port, localTunnelPort, fingerprint)
}

suspend fun getProxyConfig(proxyInfo: ProxyInfo): ProxyConfig {
    return withContext(Dispatchers.IO) {
        return@withContext supervisorScope {
            Log.v(TAG, "Validating proxy info $proxyInfo")
            val proxyTests = proxyInfo.addresses.map { address ->
                async {
                    testProxyAddress(
                        address,
                        proxyInfo.port,
                        proxyInfo.certFingerprint
                    )
                }
            }

            Log.v(TAG, "Proxy tests started")

            try {
                return@supervisorScope proxyTests.awaitFirst()
            } catch (e: Exception) {
                if (proxyInfo.localTunnelPort == null) throw e

                return@supervisorScope testProxyAddress(
                    "127.0.0.1",
                    proxyInfo.localTunnelPort,
                    proxyInfo.certFingerprint
                )
            }
        }
    }
}

private suspend fun testProxyAddress(
    address: String,
    port: Int,
    expectedFingerprint: String
): ProxyConfig {
    return withContext(Dispatchers.IO) {
        Log.i(TAG, "Testing proxy $address:$port")

        try {
            val foundCert = fetchCaCertificate(address, port)
            val foundCertFingerprint = getCertificateFingerprint(foundCert)

            if (expectedFingerprint.isBlank() || fingerprintsMatch(foundCertFingerprint, expectedFingerprint)) {
                ProxyConfig(
                    address,
                    port,
                    foundCert
                )
            } else {
                throw CertificateException(
                    "Proxy returned mismatched certificate: '${
                    expectedFingerprint
                    }' != '$foundCertFingerprint' ($address)"
                )
            }
        } catch (e: Exception) {
            Log.i(TAG, "Error testing proxy address $address: $e")
            throw e
        }
    }
}

private fun fetchCaCertificate(address: String, port: Int): X509Certificate {
    val directClient = OkHttpClient.Builder()
        .connectTimeout(2, TimeUnit.SECONDS)
        .readTimeout(2, TimeUnit.SECONDS)
        .followRedirects(false)
        .build()
    val proxyClient = OkHttpClient.Builder()
        .proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress(address, port)))
        .connectTimeout(2, TimeUnit.SECONDS)
        .readTimeout(2, TimeUnit.SECONDS)
        .followRedirects(false)
        .build()

    val attempts = listOf(
        { requestBytes(directClient, "http://$address:$port/config", Constants.CONFIG_HOST) },
        { requestBytes(proxyClient, "http://${Constants.CONFIG_HOST}/config", null) },
        { requestBytes(directClient, "http://$address:$port/config", Constants.LEGACY_CONFIG_HOST) },
        { requestBytes(proxyClient, "http://${Constants.LEGACY_CONFIG_HOST}/config", null) },
        { requestBytes(proxyClient, "http://${Constants.DIAGNOSTIC_HOST}/certificate", null) },
        { requestBytes(proxyClient, "http://${Constants.LEGACY_DIAGNOSTIC_HOST}/certificate", null) },
    )

    var lastError: Exception? = null
    for (attempt in attempts) {
        try {
            return parseCaCertificate(attempt())
        } catch (e: Exception) {
            lastError = e
        }
    }
    throw lastError ?: ResponseException("Could not fetch the Sluice CA certificate")
}

private fun requestBytes(httpClient: OkHttpClient, url: String, host: String?): ByteArray {
    val builder = Request.Builder().url(url)
    if (host != null) builder.header("Host", host)
    httpClient.newCall(builder.build()).execute().use { response ->
        if (response.code != 200) {
            throw ResponseException("Proxy responded with non-200: ${response.code}")
        }
        return response.body!!.bytes()
    }
}

suspend fun request(httpClient: OkHttpClient, url: String): String {
    return withContext(Dispatchers.IO) {
        String(requestBytes(httpClient, url, null), StandardCharsets.UTF_8)
    }
}

fun parseCaCertificate(body: ByteArray): X509Certificate {
    val certFactory = CertificateFactory.getInstance("X.509")
    val text = body.toString(StandardCharsets.UTF_8).trim()
    val pem = when {
        text.startsWith("{") -> JSONObject(text).optString("certificate")
        else -> text
    }
    val bytes = if (pem.contains("BEGIN CERTIFICATE")) {
        pem.toByteArray(StandardCharsets.UTF_8)
    } else {
        body
    }
    return certFactory.generateCertificate(ByteArrayInputStream(bytes)) as X509Certificate
}

fun getCertificateFingerprint(cert: X509Certificate): String {
    val md = MessageDigest.getInstance("SHA-256")
    md.update(cert.publicKey.encoded)
    val fingerprint = md.digest()
    return Base64.encodeToString(fingerprint, Base64.NO_WRAP)
}

fun fingerprintsMatch(found: String, expected: String): Boolean {
    return normalizeFingerprint(found) == normalizeFingerprint(expected)
}

private fun normalizeFingerprint(value: String): String {
    return value.trim()
        .replace('-', '+')
        .replace('_', '/')
        .replace("=", "")
}

fun subjectHashOld(cert: X509Certificate): String {
    val md5 = MessageDigest.getInstance("MD5").digest(cert.subjectX500Principal.encoded)
    val le = (md5[0].toInt() and 0xff) or
        ((md5[1].toInt() and 0xff) shl 8) or
        ((md5[2].toInt() and 0xff) shl 16) or
        ((md5[3].toInt() and 0xff) shl 24)
    return String.format("%08x", le)
}

/**
 * Does the device have a PIN/pattern/password set? Relevant because if not, the cert
 * setup will require the user to add one. This is best guess - not 100% accurate.
 */
fun isDeviceSecured(context: Context): Boolean {
    val keyguardManager = getSystemService(context, KeyguardManager::class.java)

    return when {
        keyguardManager == null -> false
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.M -> keyguardManager.isDeviceSecure
        else -> keyguardManager.isKeyguardSecure
    }
}

/**
 * Returns the name of the cert store (if the cert is trusted) or null (if not)
 */
fun whereIsCertTrusted(proxyConfig: ProxyConfig): String? {
    val keyStore = KeyStore.getInstance("AndroidCAStore")
    keyStore.load(null, null)

    val proxyCertData = proxyConfig.certificate.encoded

    val aliases = keyStore.aliases()

    val proxyCertAliases = aliases.toList().filter { alias ->
        val storedCert = keyStore.getCertificate(alias)
        val certData = storedCert?.encoded
        return@filter certData != null && certData.contentEquals(proxyCertData)
    }

    Log.i(TAG, "Proxy cert aliases: $proxyCertAliases")

    return when {
        proxyCertAliases.isEmpty() -> null
        proxyCertAliases.any { alias -> alias.startsWith("system:") } -> "system"
        proxyCertAliases.any { alias -> alias.startsWith("user:") } -> "user"
        else -> {
            Sentry.captureMessage("Cert has no recognizable aliases")
            return "unknown-store"
        }
    }
}

/** Chrome on Android trusts locally added CAs from the user store only. */
fun isUserCertTrusted(proxyConfig: ProxyConfig): Boolean {
    val keyStore = KeyStore.getInstance("AndroidCAStore")
    keyStore.load(null, null)
    val proxyCertData = proxyConfig.certificate.encoded
    return keyStore.aliases().toList().any { alias ->
        alias.startsWith("user:") && keyStore.getCertificate(alias)?.encoded?.contentEquals(proxyCertData) == true
    }
}
