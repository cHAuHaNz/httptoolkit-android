package simplifiedbytes.sluice.portfilter

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.*
import simplifiedbytes.sluice.IntentExtras
import simplifiedbytes.sluice.ui.SluiceTheme

class PortListActivity : ComponentActivity() {

    private var currentPorts: Set<Int> = emptySet()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        val initialPorts = intent.getIntArrayExtra(IntentExtras.SELECTED_PORTS_EXTRA)!!
            .toSet()

        currentPorts = initialPorts

        setContent {
            SluiceTheme {
                PortListScreen(
                    initialPorts = initialPorts,
                    onPortsChanged = { newPorts ->
                        currentPorts = newPorts
                    },
                    defaultPorts = DEFAULT_PORTS
                )
            }
        }

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                setResult(RESULT_OK, Intent().putExtra(
                    IntentExtras.SELECTED_PORTS_EXTRA,
                    currentPorts.toIntArray()
                ))
                finish()
            }
        })
    }
}
