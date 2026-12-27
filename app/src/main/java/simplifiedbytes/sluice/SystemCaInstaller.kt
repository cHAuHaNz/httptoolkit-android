package simplifiedbytes.sluice

import android.util.Log
import java.io.File
import java.security.cert.X509Certificate

private val TAG = formatTag("simplifiedbytes.sluice.SystemCaInstaller")

/**
 * Installs the Sluice CA into the system trust store until reboot, using the same
 * subject_hash_old path that Sluice Desktop uses over adb.
 */
fun installSystemCaIfRooted(certificate: X509Certificate, cacheDir: File): Boolean {
    val hash = subjectHashOld(certificate)
    if (hash.isEmpty() || !hash.all { it.isDigit() || it in 'a'..'f' }) {
        return false
    }
    if (!isRootAvailable()) {
        Log.i(TAG, "Root is not available; skipping system CA install")
        return false
    }

    val pemFile = File(cacheDir, "sluice-ca.pem")
    pemFile.writeText(certificateToPem(certificate))
    val scriptFile = File(cacheDir, "sluice-install-ca.sh")
    scriptFile.writeText(systemCaInstallScript(hash, pemFile.absolutePath))

    return try {
        val result = runSu("sh ${scriptFile.absolutePath}")
        Log.i(TAG, if (result) "CA install script finished for $hash.0" else "CA install did not stick")
        result
    } catch (e: Exception) {
        Log.w(TAG, "System CA install failed", e)
        false
    }
}

private fun isRootAvailable(): Boolean {
    return try {
        val process = Runtime.getRuntime().exec(arrayOf("su", "-c", "id"))
        val output = process.inputStream.bufferedReader().readText()
        process.waitFor()
        output.contains("uid=0")
    } catch (_: Exception) {
        false
    }
}

private fun runSu(command: String): Boolean {
    val process = Runtime.getRuntime().exec(arrayOf("su", "-c", command))
    val stderr = process.errorStream.bufferedReader().readText()
    val code = process.waitFor()
    if (code != 0) {
        Log.w(TAG, "su command failed ($code): $stderr")
    }
    return code == 0
}

private fun certificateToPem(certificate: X509Certificate): String {
    val encoded = android.util.Base64.encodeToString(certificate.encoded, android.util.Base64.DEFAULT)
    return "-----BEGIN CERTIFICATE-----\n$encoded-----END CERTIFICATE-----\n"
}

private fun systemCaInstallScript(hash: String, pemPath: String): String {
    return """
        HASH=$hash
        SRC=/system/etc/security/cacerts
        APEX=/apex/com.android.conscrypt/cacerts
        STAGE=/data/local/tmp/sluice-cacerts
        rm -rf "${'$'}STAGE"
        mkdir -p "${'$'}STAGE"
        if [ -d "${'$'}SRC" ]; then cp "${'$'}SRC"/. "${'$'}STAGE"/ 2>/dev/null || cp "${'$'}SRC"/* "${'$'}STAGE"/ || true; fi
        cp "$pemPath" "${'$'}STAGE/${'$'}HASH.0"
        chmod 644 "${'$'}STAGE"/* || true
        if ! mount | grep -q " ${'$'}SRC "; then mount -t tmpfs tmpfs "${'$'}SRC"; fi
        cp "${'$'}STAGE"/* "${'$'}SRC"/
        chmod 644 "${'$'}SRC"/* || true
        chown root:root "${'$'}SRC"/* 2>/dev/null || true
        chcon u:object_r:system_file:s0 "${'$'}SRC"/* 2>/dev/null || true
        if [ -d "${'$'}APEX" ]; then
          if ! mount | grep -q " ${'$'}APEX "; then
            mkdir -p /data/local/tmp/sluice-apex-cacerts
            cp "${'$'}APEX"/. /data/local/tmp/sluice-apex-cacerts/ 2>/dev/null || true
            cp "${'$'}STAGE/${'$'}HASH.0" /data/local/tmp/sluice-apex-cacerts/
            mount -t tmpfs tmpfs "${'$'}APEX"
            cp /data/local/tmp/sluice-apex-cacerts/* "${'$'}APEX"/
          else
            cp "${'$'}STAGE/${'$'}HASH.0" "${'$'}APEX"/
          fi
          chmod 644 "${'$'}APEX"/* || true
          chown root:root "${'$'}APEX"/* 2>/dev/null || true
          chcon u:object_r:system_file:s0 "${'$'}APEX"/* 2>/dev/null || true
        fi
        USERDIR=/data/misc/user/0/cacerts-added
        mkdir -p "${'$'}USERDIR"
        cp "${'$'}STAGE/${'$'}HASH.0" "${'$'}USERDIR/${'$'}HASH.0"
        chmod 644 "${'$'}USERDIR/${'$'}HASH.0" || true
        chown system:system "${'$'}USERDIR/${'$'}HASH.0" 2>/dev/null || true
        chcon u:object_r:misc_user_data_file:s0 "${'$'}USERDIR/${'$'}HASH.0" 2>/dev/null || true
        test -f "${'$'}USERDIR/${'$'}HASH.0"
    """.trimIndent()
}
