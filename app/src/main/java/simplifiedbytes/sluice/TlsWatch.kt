package simplifiedbytes.sluice

import simplifiedbytes.sluice.vpn.Session
import java.nio.ByteBuffer

object TlsWatch {
    private val rejectAlerts = setOf(40, 42, 43, 44, 45, 46, 48, 49, 50, 70, 80)

    fun fromClient(session: Session, buffer: ByteBuffer) {
        val bytes = ByteArray(buffer.remaining())
        buffer.duplicate().get(bytes)
        for ((type, body) in records(tlsBytes(bytes))) {
            when {
                type == 0x16 && body.firstOrNull() == 1.toByte() -> session.tlsClientHello = true
                type == 0x17 -> session.tlsClientAppData = true
                type == 0x15 && !session.tlsClientAppData && session.tlsServerHello -> {
                    val explicit = body.size >= 2 && body[0] == 2.toByte() && rejectAlerts.contains(body[1].toInt() and 0xff)
                    session.tlsAbortReason = if (explicit) "TLS certificate rejected" else "TLS handshake aborted"
                    DomainRules.noteTlsAbort(session.interceptedHost, session.tlsAbortReason!!)
                }
            }
        }
    }

    fun fromServer(session: Session, data: ByteArray) {
        for ((type, body) in records(tlsBytes(data))) {
            if (type == 0x16 && body.firstOrNull() == 2.toByte() && !session.tlsServerHello) {
                session.tlsServerHello = true
                session.tlsServerHelloAt = System.currentTimeMillis()
            }
        }
    }

    fun clientClosed(session: Session) {
        if (!session.proxied) return
        val reason = session.tlsAbortReason ?: run {
            val recent = session.tlsServerHelloAt != 0L && System.currentTimeMillis() - session.tlsServerHelloAt <= 5_000
            if (session.tlsClientHello && session.tlsServerHello && !session.tlsClientAppData && recent) {
                "TLS handshake aborted"
            } else null
        }
        if (reason != null) DomainRules.noteTlsAbort(session.interceptedHost, reason)
    }

    private fun tlsBytes(data: ByteArray): ByteArray {
        val text = data.toString(Charsets.ISO_8859_1)
        val end = text.indexOf("\r\n\r\n")
        val start = if (end >= 0) end + 4 else 0
        if (start < data.size && (data[start].toInt() and 0xff) in 0x14..0x17) {
            return data.copyOfRange(start, data.size)
        }
        val marker = data.indices.firstOrNull { i ->
            i + 1 < data.size && (data[i].toInt() and 0xff) in 0x14..0x17 && data[i + 1] == 0x03.toByte()
        } ?: return data
        return data.copyOfRange(marker, data.size)
    }

    private fun records(data: ByteArray): List<Pair<Int, ByteArray>> {
        val out = mutableListOf<Pair<Int, ByteArray>>()
        var i = 0
        while (i + 5 <= data.size) {
            val type = data[i].toInt() and 0xff
            val major = data[i + 1].toInt() and 0xff
            if (type !in 0x14..0x17 || major != 0x03) break
            val len = ((data[i + 3].toInt() and 0xff) shl 8) or (data[i + 4].toInt() and 0xff)
            if (i + 5 + len > data.size) break
            out.add(type to data.copyOfRange(i + 5, i + 5 + minOf(len, 8)))
            i += 5 + len
        }
        return out
    }
}
