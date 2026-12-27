package simplifiedbytes.sluice.main

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import simplifiedbytes.sluice.CompanionStore
import simplifiedbytes.sluice.DomainRules
import simplifiedbytes.sluice.ui.SluiceTheme

class DomainsActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        DomainRules.load(this)
        setContent {
            SluiceTheme {
                var captureAll by remember { mutableStateOf(DomainRules.captureAll) }
                var autoBypass by remember { mutableStateOf(DomainRules.autoBypassEnabled) }
                var draft by remember { mutableStateOf("") }
                var domains by remember {
                    mutableStateOf(
                        if (captureAll) CompanionStore.domains(this, "bypass")
                        else CompanionStore.domains(this, "allowlist")
                    )
                }
                Column(
                    Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text("Domains")
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                        Text(if (captureAll) "Capture all" else "Allowlist")
                        Switch(checked = captureAll, onCheckedChange = {
                            captureAll = it
                            CompanionStore.setCaptureAll(this@DomainsActivity, it)
                            DomainRules.load(this@DomainsActivity)
                            domains = if (it) CompanionStore.domains(this@DomainsActivity, "bypass")
                            else CompanionStore.domains(this@DomainsActivity, "allowlist")
                        })
                    }
                    Text(if (captureAll) "Bypass these domains." else "Capture only these domains.")
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                        Text("Auto-bypass pinned domains")
                        Switch(checked = autoBypass, onCheckedChange = {
                            autoBypass = it
                            CompanionStore.setAutoBypass(this@DomainsActivity, it)
                            DomainRules.load(this@DomainsActivity)
                        })
                    }
                    OutlinedTextField(value = draft, onValueChange = { draft = it }, label = { Text("Domain") }, modifier = Modifier.fillMaxWidth())
                    Button(onClick = {
                        val key = if (captureAll) "bypass" else "allowlist"
                        CompanionStore.addDomain(this@DomainsActivity, key, draft)
                        DomainRules.load(this@DomainsActivity)
                        domains = CompanionStore.domains(this@DomainsActivity, key)
                        draft = ""
                    }) { Text("Add domain") }
                    domains.sorted().forEach { host ->
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(host)
                            Button(onClick = {
                                val key = if (captureAll) "bypass" else "allowlist"
                                val next = CompanionStore.domains(this@DomainsActivity, key).also { it.remove(host) }
                                CompanionStore.setDomains(this@DomainsActivity, key, next)
                                DomainRules.load(this@DomainsActivity)
                                domains = next
                            }) { Text("Remove") }
                        }
                    }
                    Text("Auto-bypassed")
                    DomainRules.autoBypassed.sorted().forEach { Text(it) }
                    Text("Discovered hosts")
                    DomainRules.discovered.sorted().forEach { host ->
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(host)
                            Button(onClick = {
                                val key = if (captureAll) "bypass" else "allowlist"
                                CompanionStore.addDomain(this@DomainsActivity, key, host)
                                DomainRules.load(this@DomainsActivity)
                                domains = CompanionStore.domains(this@DomainsActivity, key)
                            }) { Text("Add") }
                        }
                    }
                }
            }
        }
    }
}

class HtmlPreviewActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val html = intent.getStringExtra("html").orEmpty()
        val webView = android.webkit.WebView(this)
        webView.settings.javaScriptEnabled = false
        webView.loadDataWithBaseURL("https://amiusing.sluice.page/", html, "text/html", "utf-8", null)
        setContentView(webView)
    }
}

class PrivacyPolicyActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            SluiceTheme {
                Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Privacy Policy")
                    Text("Sluice intercepts HTTP and HTTPS from this device while the tunnel is on.")
                    Text("Traffic is sent to your own Mac running Sluice. The app does not operate a remote VPN server.")
                    Text("Captured data stays on your devices unless you export it.")
                    Text("You can stop interception by disconnecting the tunnel and removing trust for the Sluice CA.")
                    Text("Sluice is a local debugging tunnel to your own computer. It is not a public VPN service.")
                }
            }
        }
    }
}
