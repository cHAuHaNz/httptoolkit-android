package simplifiedbytes.sluice.main

import android.content.res.Configuration
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.Shape
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import simplifiedbytes.sluice.ProxyConfig
import simplifiedbytes.sluice.R
import simplifiedbytes.sluice.connection.ConnectionStatusScreen
import simplifiedbytes.sluice.main.ConnectionState.*
import simplifiedbytes.sluice.ui.AppConstants
import simplifiedbytes.sluice.ui.DmSansFontFamily

// MainScreen-specific layout constants
private const val SCREEN_HEIGHT_SMALL = 680
private const val SCREEN_HEIGHT_TINY = 380
private val POST_STATUS_SPACER = 50.dp
private val BACKGROUND_IMAGE_PADDING = 120.dp
private const val BACKGROUND_IMAGE_ALPHA = 0.1f
private val LETTER_SPACING_TIGHT = (-0.05).sp

private fun getLogoGuidelinePercent(screenHeightDp: Int): Float = when {
    screenHeightDp >= SCREEN_HEIGHT_SMALL -> 0.16f
    screenHeightDp >= SCREEN_HEIGHT_TINY -> 0.08f
    else -> 0.18f
}

private fun getStatusGuidelinePercent(screenHeightDp: Int, smallScreen: Boolean): Float {
    val basePercent = getLogoGuidelinePercent(screenHeightDp)
    return if (!smallScreen) 0.32f else basePercent + 0.08f
}

data class MainScreenState(
    val connectionState: ConnectionState,
    val proxyConfig: ProxyConfig?,
    val hasCamera: Boolean,
    val lastProxy: ProxyConfig?,
    val totalAppCount: Int,
    val interceptedAppCount: Int,
    val interceptedPorts: Set<Int>
)

data class MainScreenActions(
    val onScanQRCode: () -> Unit,
    val onReconnect: () -> Unit,
    val onDisconnect: () -> Unit,
    val onRecoverAfterFailure: () -> Unit,
    val onTestInterception: () -> Unit,
    val onOpenDocs: () -> Unit,
    val onChooseApps: () -> Unit,
    val onChoosePorts: () -> Unit,
    val onConnectManual: (String, String) -> Unit,
    val onFindDesktop: () -> Unit,
    val onTestConnection: (String, String) -> Unit,
    val onOpenDomains: () -> Unit,
    val onOpenPrivacy: () -> Unit,
    val onVerifyHttps: () -> Unit,
    val onApplyRules: () -> Unit,
    val desktopIp: String,
    val desktopPort: String,
    val statusMessage: String?
)

@Composable
fun MainScreen(
    screenState: MainScreenState,
    actions: MainScreenActions,
    modifier: Modifier = Modifier
) {
    val configuration = LocalConfiguration.current
    val isLandscape = configuration.orientation == Configuration.ORIENTATION_LANDSCAPE

    if (isLandscape) {
        LandscapeMainScreen(
            screenState = screenState,
            actions = actions,
            modifier = modifier
        )
    } else {
        PortraitMainScreen(
            screenState = screenState,
            actions = actions,
            modifier = modifier
        )
    }
}

@Composable
private fun PortraitMainScreen(
    screenState: MainScreenState,
    actions: MainScreenActions,
    modifier: Modifier = Modifier
) {
    val configuration = LocalConfiguration.current
    val screenHeightDp = configuration.screenHeightDp

    // Determine layout mode based on screen height
    val smallScreen = screenHeightDp < SCREEN_HEIGHT_SMALL
    val guidelinePercent = getLogoGuidelinePercent(screenHeightDp)
    val statusGuidelinePercent = getStatusGuidelinePercent(screenHeightDp, smallScreen)

    Box(modifier = modifier.fillMaxSize()) {
        if (smallScreen) { // On small screens, we move the logo to the background
            Image(
                painter = painterResource(id = R.drawable.ic_sluice_logo),
                contentDescription = null,
                modifier = Modifier
                    .fillMaxSize()
                    .padding(bottom = BACKGROUND_IMAGE_PADDING),
                alpha = BACKGROUND_IMAGE_ALPHA
            )
        }

        Box(modifier = Modifier.fillMaxSize()) {
            Column(modifier = Modifier.fillMaxSize()) {
                // Reserve space for the logo and status text positioned absolutely
                Spacer(modifier = Modifier.height((screenHeightDp * statusGuidelinePercent).dp + POST_STATUS_SPACER))

                // Scrollable detail container
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .verticalScroll(rememberScrollState())
                            .padding(start = AppConstants.spacingNormal, end = AppConstants.spacingNormal, bottom = AppConstants.spacingTiny)
                    ) {
                        DetailContent(
                            screenState = screenState,
                            onChooseApps = actions.onChooseApps,
                            onChoosePorts = actions.onChoosePorts
                        )
                    }
                }

                // Button container - only visible when not transitioning
                if (screenState.connectionState != CONNECTING && screenState.connectionState != DISCONNECTING) {
                    ButtonCard(
                        isLandscape = false,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        ActionButtons(screenState = screenState, actions = actions)
                    }
                }
            }

            if (!smallScreen) {
                Image(
                    painter = painterResource(id = R.drawable.ic_sluice_logo),
                    contentDescription = "The Sluice Logo",
                    modifier = Modifier
                        .align(Alignment.TopCenter)
                        .offset(y = (screenHeightDp * guidelinePercent).dp)
                )
            }

            StatusText(
                connectionState = screenState.connectionState,
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .offset(y = (screenHeightDp * statusGuidelinePercent).dp)
            )
        }
    }
}

@Composable
private fun LandscapeMainScreen(
    screenState: MainScreenState,
    actions: MainScreenActions,
    modifier: Modifier = Modifier
) {
    Row(
        modifier = modifier.fillMaxSize()
    ) {
        // Left side: Status and details
        Column(
            modifier = Modifier
                .weight(1.1f)
                .fillMaxHeight()
                .windowInsetsPadding(WindowInsets.systemBars.only(WindowInsetsSides.Start + WindowInsetsSides.Top + WindowInsetsSides.Bottom)),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            // Status text
            StatusText(connectionState = screenState.connectionState)

            // Detail container
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(start = AppConstants.spacingLarge, end = AppConstants.spacingLarge, bottom = AppConstants.spacingTiny)
            ) {
                DetailContent(
                    screenState = screenState,
                    onChooseApps = actions.onChooseApps,
                    onChoosePorts = actions.onChoosePorts
                )
            }
        }

        Column(
            modifier = Modifier
                .weight(1.1f)
                .fillMaxHeight()
                .windowInsetsPadding(WindowInsets.systemBars.only(WindowInsetsSides.End + WindowInsetsSides.Top + WindowInsetsSides.Bottom)),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Image(
                painter = painterResource(id = R.drawable.ic_sluice_logo),
                contentDescription = "The Sluice Logo",
                modifier = Modifier
                    .weight(1f, fill = false)
                    .wrapContentSize()
                    .padding(bottom = AppConstants.spacingLarge)
            )

            if (screenState.connectionState != CONNECTING && screenState.connectionState != DISCONNECTING) {
                ButtonCard(
                    isLandscape = true,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    ActionButtons(screenState = screenState, actions = actions)
                }
            }
        }
    }
}

@Composable
private fun StatusText(
    connectionState: ConnectionState,
    modifier: Modifier = Modifier
) {
    Text(
        text = stringResource(
            when (connectionState) {
                DISCONNECTED -> R.string.disconnected_status
                CONNECTING -> R.string.connecting_status
                CONNECTED -> R.string.connected_status
                DISCONNECTING -> R.string.disconnecting_status
                FAILED -> R.string.failed_status
            }
        ),
        fontSize = AppConstants.textSizeHeading,
        fontFamily = DmSansFontFamily,
        fontWeight = FontWeight.Bold,
        letterSpacing = LETTER_SPACING_TIGHT,
        color = MaterialTheme.colorScheme.onBackground,
        textAlign = TextAlign.Center,
        modifier = modifier.padding(horizontal = AppConstants.spacingSmall)
    )
}

@Composable
private fun DetailContent(
    screenState: MainScreenState,
    onChooseApps: () -> Unit,
    onChoosePorts: () -> Unit,
    modifier: Modifier = Modifier
) {
    when (screenState.connectionState) {
        DISCONNECTED -> {
            if (screenState.hasCamera) {
                DetailText(
                    text = stringResource(R.string.disconnected_details),
                    modifier = modifier.padding(top = AppConstants.spacingLarge)
                )
            } else {
                DetailText(
                    text = stringResource(R.string.disconnected_no_camera_details),
                    modifier = modifier.padding(top = AppConstants.spacingLarge)
                )
            }
        }

        CONNECTED -> {
            if (screenState.proxyConfig != null) {
                ConnectionStatusScreen(
                    proxyConfig = screenState.proxyConfig,
                    totalAppCount = screenState.totalAppCount,
                    interceptedAppCount = screenState.interceptedAppCount,
                    onChangeApps = onChooseApps,
                    interceptedPorts = screenState.interceptedPorts,
                    onChangePorts = onChoosePorts,
                    modifier = modifier
                )
            }
        }

        FAILED -> {
            DetailText(
                text = stringResource(R.string.failed_details),
                modifier = modifier.padding(top = AppConstants.spacingLarge)
            )
        }

        CONNECTING, DISCONNECTING -> {
            // No details shown during these states
        }
    }
}

@Composable
private fun ActionButtons(
    screenState: MainScreenState,
    actions: MainScreenActions
) {
    when (screenState.connectionState) {
        DISCONNECTED -> {
            if (screenState.hasCamera) {
                PrimaryButton(
                    text = stringResource(R.string.scan_button),
                    onClick = actions.onScanQRCode
                )
            }
            if (screenState.lastProxy != null) {
                SecondaryButton(
                    text = stringResource(R.string.reconnect_button),
                    onClick = actions.onReconnect
                )
            }
            CompanionSetup(actions)
        }

        CONNECTED -> {
            PrimaryButton(
                text = stringResource(R.string.disconnect_button),
                onClick = actions.onDisconnect
            )
            SecondaryButton(
                text = stringResource(R.string.test_button),
                onClick = actions.onTestInterception
            )
            SecondaryButton(
                text = "Verify HTTPS",
                onClick = actions.onVerifyHttps
            )
            SecondaryButton(text = "Domains", onClick = actions.onOpenDomains)
            SecondaryButton(text = "Apply Rules Live", onClick = actions.onApplyRules)
            SecondaryButton(text = "Privacy Policy", onClick = actions.onOpenPrivacy)
            actions.statusMessage?.let { Text(it) }
        }

        FAILED -> {
            PrimaryButton(
                text = stringResource(R.string.try_again_button),
                onClick = actions.onRecoverAfterFailure
            )
        }

        else -> {}
    }
}

@Composable
private fun CompanionSetup(actions: MainScreenActions) {
    var ip by remember(actions.desktopIp) { mutableStateOf(actions.desktopIp) }
    var port by remember(actions.desktopPort) { mutableStateOf(actions.desktopPort) }
    OutlinedTextField(value = ip, onValueChange = { ip = it }, label = { Text("Desktop IPv4") }, modifier = Modifier.fillMaxWidth())
    OutlinedTextField(value = port, onValueChange = { port = it }, label = { Text("Port") }, modifier = Modifier.fillMaxWidth())
    SecondaryButton(text = "Connect", onClick = { actions.onConnectManual(ip, port) })
    SecondaryButton(text = "Find on Network", onClick = actions.onFindDesktop)
    SecondaryButton(text = "Test Connection", onClick = { actions.onTestConnection(ip, port) })
    SecondaryButton(text = "Domains", onClick = actions.onOpenDomains)
    SecondaryButton(text = "Privacy Policy", onClick = actions.onOpenPrivacy)
    Text("Sluice is a local debugging tunnel to your own computer. It is not a public VPN service.")
    actions.statusMessage?.let { Text(it) }
}

@Composable
private fun DetailText(
    text: String,
    modifier: Modifier = Modifier
) {
    Text(
        text = text,
        fontSize = AppConstants.textSizeBodyLarge,
        fontFamily = DmSansFontFamily,
        fontWeight = FontWeight.Normal,
        color = MaterialTheme.colorScheme.onBackground,
        textAlign = TextAlign.Center,
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = AppConstants.spacingLarge, vertical = 0.dp)
    )
}

@Composable
private fun ButtonCard(
    isLandscape: Boolean,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit
) {
    val shape: Shape
    val contentPadding: PaddingValues

    if (isLandscape) {
        // Landscape: rounded corners all around, with margins
        shape = MaterialTheme.shapes.small
        contentPadding = PaddingValues(
            start = AppConstants.spacingNormal,
            end = AppConstants.spacingNormal,
            top = AppConstants.spacingNormal,
            bottom = AppConstants.spacingNormal
        )
    } else {
        // Portrait: rounded top corners only, extends to screen edges
        shape = RoundedCornerShape(
            topStart = AppConstants.spacingLarge,
            topEnd = AppConstants.spacingLarge,
            bottomEnd = 0.dp,
            bottomStart = 0.dp
        )
        // Content padding includes bottom inset padding, card extends to edge
        contentPadding = PaddingValues(
            start = AppConstants.spacingMedium,
            end = AppConstants.spacingMedium,
            top = AppConstants.spacingMedium,
            bottom = AppConstants.spacingSmall
        )
    }

    Card(
        modifier = modifier.padding(horizontal = AppConstants.spacingMedium),
        shape = shape,
        colors = CardDefaults.cardColors(
            containerColor = MaterialTheme.colorScheme.surface
        ),
        elevation = CardDefaults.cardElevation(defaultElevation = AppConstants.elevationDefault)
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .then(
                    if (!isLandscape) {
                        Modifier.windowInsetsPadding(WindowInsets.navigationBars.only(WindowInsetsSides.Bottom))
                    } else {
                        Modifier
                    }
                )
                .padding(contentPadding)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(AppConstants.spacingSmall),
            content = content
        )
    }
}

@Composable
private fun PrimaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Button(
        onClick = onClick,
        modifier = modifier
            .fillMaxWidth()
            .height(AppConstants.buttonHeight),
        colors = ButtonDefaults.buttonColors(
            containerColor = MaterialTheme.colorScheme.primary,
            contentColor = MaterialTheme.colorScheme.onPrimary
        ),
        shape = MaterialTheme.shapes.small
    ) {
        Text(
            text = text,
            fontSize = AppConstants.textSizeBodyLarge,
            fontFamily = DmSansFontFamily,
            fontWeight = FontWeight.Bold,
            letterSpacing = AppConstants.letterSpacingNone
        )
    }
}

@Composable
private fun SecondaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    OutlinedButton(
        onClick = onClick,
        modifier = modifier
            .fillMaxWidth()
            .height(AppConstants.buttonHeight),
        colors = ButtonDefaults.outlinedButtonColors(
            contentColor = MaterialTheme.colorScheme.onBackground
        ),
        border = ButtonDefaults.outlinedButtonBorder(enabled = true).copy(width = 1.dp),
        shape = MaterialTheme.shapes.small
    ) {
        Text(
            text = text,
            fontSize = AppConstants.textSizeBodyLarge,
            fontFamily = DmSansFontFamily,
            fontWeight = FontWeight.Normal,
            letterSpacing = AppConstants.letterSpacingNone
        )
    }
}
