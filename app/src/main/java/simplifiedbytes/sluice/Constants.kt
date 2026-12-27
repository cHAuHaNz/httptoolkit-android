package simplifiedbytes.sluice

object IntentExtras {
    const val SCANNED_URL_EXTRA = "simplifiedbytes.sluice.SCANNED_URL"
    const val SELECTED_PORTS_EXTRA = "simplifiedbytes.sluice.SELECTED_PORTS_EXTRA"
    const val UNSELECTED_APPS_EXTRA = "simplifiedbytes.sluice.UNSELECTED_APPS_EXTRA"
    const val PROXY_CONFIG_EXTRA = "simplifiedbytes.sluice.PROXY_CONFIG"
    const val UNINTERCEPTED_APPS_EXTRA = "simplifiedbytes.sluice.UNINTERCEPTED_APPS"
    const val INTERCEPTED_PORTS_EXTRA = "simplifiedbytes.sluice.INTERCEPTED_PORTS"
}

object Constants {
    const val QR_CODE_URL_PREFIX = "https://android.sluice.page/connect/"
    const val CONFIG_HOST = "android.sluice.page"
    const val DIAGNOSTIC_HOST = "amiusing.sluice.page"
    const val PAIRING_SCHEME = "sluice"

    // Hidden compatibility fallbacks for older desktop builds. Never shown in the UI.
    const val LEGACY_QR_CODE_URL_PREFIX = "https://android.httptoolkit.tech/connect/"
    const val LEGACY_CONFIG_HOST = "android.httptoolkit.tech"
    const val LEGACY_DIAGNOSTIC_HOST = "amiusing.httptoolkit.tech"
    const val LEGACY_PAIRING_SCHEME = "httptoolkit"

    fun isPairingUrl(text: String): Boolean {
        val value = text.trim()
        return value.startsWith(QR_CODE_URL_PREFIX) ||
            value.startsWith("http://android.sluice.page/connect/") ||
            value.startsWith("sluice://") ||
            value.startsWith(LEGACY_QR_CODE_URL_PREFIX) ||
            value.startsWith("http://android.httptoolkit.tech/connect/") ||
            value.startsWith("httptoolkit://")
    }
}
