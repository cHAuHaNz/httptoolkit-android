package simplifiedbytes.sluice.qrscan

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import simplifiedbytes.sluice.IntentExtras
import simplifiedbytes.sluice.ui.SluiceTheme

class QRScanActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        setContent {
            SluiceTheme {
                QRScanScreen(
                    onQRCodeScanned = { scannedUrl ->
                        setResult(RESULT_OK, Intent().putExtra(
                            IntentExtras.SCANNED_URL_EXTRA,
                            scannedUrl
                        ))
                        finish()
                    }
                )
            }
        }
    }
}
