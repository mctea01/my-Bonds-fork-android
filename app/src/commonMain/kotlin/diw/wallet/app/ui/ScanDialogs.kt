package diw.wallet.app.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import diw.wallet.app.QrScanStep
import diw.wallet.app.res.Res
import diw.wallet.app.res.action_cancel
import diw.wallet.app.res.scan_allow_camera
import diw.wallet.app.res.scan_camera_needed
import diw.wallet.app.res.scan_camera_needed_mrz
import diw.wallet.app.res.scan_from_image
import diw.wallet.app.res.scan_mrz_hint
import diw.wallet.app.res.scan_mrz_reading
import diw.wallet.app.res.scan_mrz_title
import diw.wallet.app.res.scan_qr_hint
import diw.wallet.app.res.scan_qr_title
import diw.wallet.app.res.scan_stop
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch
import org.jetbrains.compose.resources.stringResource

/** A camera scan: one code completes [result]; with [stream], every new code goes to it until it says done. */
class ScanRequest(val stream: ((String) -> QrScanStep)?) {
    val result = CompletableDeferred<String?>()
}

/** A camera scan of a travel document's machine readable zone; [result] is the zone's lines, or null when cancelled. */
class MrzScanRequest {
    val result = CompletableDeferred<String?>()
}

/** The shape of the window the camera looks through: square for QR Codes, a wide band for a zone. */
enum class ScanWindowShape(val widthFraction: Float, val aspect: Float) { QR(0.72f, 1f), MRZ(0.92f, 0.32f) }

/** Dims everything but the window and marks its corners, so the code or the zone is put where it is read. */
@Composable
private fun ScanWindow(window: ScanWindowShape, modifier: Modifier = Modifier) {
    Canvas(modifier.graphicsLayer { compositingStrategy = CompositingStrategy.Offscreen }) {
        val w = size.width * window.widthFraction
        val h = w * window.aspect
        val rect = Rect(Offset((size.width - w) / 2, (size.height - h) / 2), Size(w, h))
        drawRect(Color.Black.copy(alpha = 0.55f))
        drawRoundRect(Color.Transparent, rect.topLeft, rect.size, CornerRadius(16.dp.toPx()), blendMode = BlendMode.Clear)
        val corner = minOf(w, h) * 0.18f
        val stroke = Stroke(4.dp.toPx())
        val lines = listOf(
            rect.topLeft to Offset(corner, 0f), rect.topLeft to Offset(0f, corner),
            rect.topRight to Offset(-corner, 0f), rect.topRight to Offset(0f, corner),
            rect.bottomLeft to Offset(corner, 0f), rect.bottomLeft to Offset(0f, -corner),
            rect.bottomRight to Offset(-corner, 0f), rect.bottomRight to Offset(0f, -corner),
        )
        for ((start, delta) in lines) drawLine(Color.White, start, start + delta, stroke.width)
    }
}

/** Title over the camera, a hint under the window and the actions at the bottom. */
@Composable
private fun ScanLayout(
    title: String,
    hint: String,
    status: String?,
    window: ScanWindowShape,
    granted: Boolean,
    onAllow: () -> Unit,
    cameraNeeded: String,
    camera: @Composable (Modifier) -> Unit,
    actions: @Composable () -> Unit,
) {
    Surface(Modifier.fillMaxSize(), color = Color.Black) {
        Column(Modifier.fillMaxSize()) {
            Box(Modifier.fillMaxWidth().weight(1f)) {
                if (granted) {
                    camera(Modifier.fillMaxSize())
                    ScanWindow(window, Modifier.fillMaxSize())
                } else {
                    Column(
                        Modifier.align(Alignment.Center).padding(24.dp),
                        verticalArrangement = Arrangement.spacedBy(12.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Text(cameraNeeded, color = Color.White, textAlign = TextAlign.Center)
                        Button(onClick = onAllow) { Text(stringResource(Res.string.scan_allow_camera)) }
                    }
                }
                Text(
                    title, color = Color.White, style = MaterialTheme.typography.titleLarge,
                    modifier = Modifier.align(Alignment.TopCenter).padding(top = 32.dp, start = 16.dp, end = 16.dp),
                )
                Column(
                    Modifier.align(Alignment.BottomCenter).fillMaxWidth().padding(16.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(hint, color = Color.White, textAlign = TextAlign.Center, style = MaterialTheme.typography.bodyMedium)
                    status?.let {
                        Text(
                            it, color = Color.White, textAlign = TextAlign.Center, style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.background(Color.Black.copy(alpha = 0.5f), MaterialTheme.shapes.small).padding(horizontal = 8.dp, vertical = 4.dp),
                        )
                    }
                }
            }
            Surface(Modifier.fillMaxWidth(), color = MaterialTheme.colorScheme.surface) {
                Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) { actions() }
            }
        }
    }
}

/**
 * The QR Code scan screen for [request]. [scanner] is the platform's camera with QR Code detection: it shows the
 * preview in its modifier and hands every detected code (null when none) to its callback. [granted] and [onAllow]
 * are the camera permission; [readImage] reads a code from a picture instead.
 */
@Composable
fun QrScanDialog(
    request: ScanRequest,
    granted: Boolean,
    onAllow: suspend () -> Unit,
    readImage: suspend () -> String?,
    scanner: @Composable (Modifier, (String?) -> Unit) -> Unit,
) {
    val result = request.result
    val scope = rememberCoroutineScope()
    var last by remember(request) { mutableStateOf<String?>(null) }
    var progress by remember(request) { mutableStateOf<String?>(null) }
    Dialog(onDismissRequest = { result.complete(null) }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        ScanLayout(
            title = stringResource(Res.string.scan_qr_title),
            hint = stringResource(Res.string.scan_qr_hint),
            status = progress,
            window = ScanWindowShape.QR,
            granted = granted,
            onAllow = { scope.launch { onAllow() } },
            cameraNeeded = stringResource(Res.string.scan_camera_needed),
            camera = { modifier ->
                scanner(modifier) { code ->
                    val stream = request.stream
                    when {
                        code == null || code == last || result.isCompleted -> {}
                        stream == null -> result.complete(code)
                        else -> {
                            // The camera sees each frame many times; only a new one is handed on.
                            last = code
                            val step = stream(code)
                            progress = step.progress
                            if (step.done) result.complete(null)
                        }
                    }
                }
            },
        ) {
            // A code on this phone's own screen (an issuer page, a screenshot) cannot be scanned with its camera.
            if (request.stream == null) {
                OutlinedButton(onClick = { scope.launch { readImage()?.let { result.complete(it) } } }, modifier = Modifier.fillMaxWidth()) {
                    Text(stringResource(Res.string.scan_from_image))
                }
            }
            OutlinedButton(onClick = { result.complete(null) }, modifier = Modifier.fillMaxWidth()) {
                Text(if (request.stream == null) stringResource(Res.string.action_cancel) else stringResource(Res.string.scan_stop))
            }
        }
    }
}

/**
 * The machine readable zone scan screen for [request]. [camera] is the platform's camera reading text from its
 * frames: it completes the request with the first zone whose check digits hold, and reports through its second
 * argument how many zone-like lines it sees, which the screen shows while it reads.
 */
@Composable
fun MrzScanDialog(
    request: MrzScanRequest,
    granted: Boolean,
    onAllow: suspend () -> Unit,
    camera: @Composable (Modifier, (Int) -> Unit) -> Unit,
) {
    val result = request.result
    val scope = rememberCoroutineScope()
    var lines by remember(request) { mutableStateOf(0) }
    Dialog(onDismissRequest = { result.complete(null) }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        ScanLayout(
            title = stringResource(Res.string.scan_mrz_title),
            hint = stringResource(Res.string.scan_mrz_hint),
            status = if (lines > 0) stringResource(Res.string.scan_mrz_reading, lines) else null,
            window = ScanWindowShape.MRZ,
            granted = granted,
            onAllow = { scope.launch { onAllow() } },
            cameraNeeded = stringResource(Res.string.scan_camera_needed_mrz),
            camera = { modifier -> camera(modifier) { lines = it } },
        ) {
            OutlinedButton(onClick = { result.complete(null) }, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(Res.string.action_cancel))
            }
        }
    }
}
