package diw.wallet.app.desktop

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.toComposeImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import diw.wallet.app.res.Res
import diw.wallet.app.res.scan_camera_needed
import diw.wallet.app.ui.QrScanDialog
import diw.wallet.app.ui.ScanRequest
import diw.wallet.core.util.QrDecoder
import diw.wallet.core.zk.native.ZkNative
import diw.wallet.core.zk.native.bindings.CameraFrame
import diw.wallet.core.zk.native.bindings.CameraStream
import diw.wallet.core.zk.native.bindings.ZkException
import diw.wallet.core.zk.native.bindings.cameraList
import diw.wallet.core.zk.native.bindings.cameraOpen
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.withContext
import org.jetbrains.compose.resources.stringResource
import org.jetbrains.skia.ColorAlphaType
import org.jetbrains.skia.ColorType
import org.jetbrains.skia.ImageInfo
import kotlin.coroutines.coroutineContext

/**
 * The computer's camera through the native library (nokhwa: V4L2, Media Foundation, AVFoundation), for the QR Code
 * scan. Frames stay in memory and are dropped once decoded; nothing is kept or sent.
 */
object DesktopCamera {
    /**
     * macOS stops a process that opens a camera without NSCameraUsageDescription in its bundle, which a plain
     * `java -jar` does not have; there the camera is only used when this system property is true.
     */
    const val MACOS_PROPERTY = "diw.camera.macos"

    private val macBlocked: Boolean
        get() = System.getProperty("os.name").orEmpty().startsWith("Mac") && System.getProperty(MACOS_PROPERTY) != "true"

    /** The camera scan on screen, if any: one at a time, closed when its result is in. */
    internal val request = MutableStateFlow<ScanRequest?>(null)

    /** Whether the computer has a camera this build can use; checked once when the wallet opens. */
    suspend fun available(): Boolean = withContext(Dispatchers.IO) {
        !macBlocked && ZkNative.ensureLoaded() && runCatching { cameraList().isNotEmpty() }.getOrDefault(false)
    }

    suspend fun scan(scan: ScanRequest): String? {
        request.value = scan
        return try { scan.result.await() } finally { request.value = null }
    }

    /** Opens the first camera at about 720p; the exception says why it cannot be used. */
    fun open(): CameraStream {
        val index = cameraList().firstOrNull()?.index ?: throw ZkException.Unsupported("no_camera")
        return cameraOpen(index, 1280u, 720u)
    }

    /** [frame] as a picture for the preview and as ARGB pixels for the QR Code decoder. */
    fun convert(frame: CameraFrame): Pair<ImageBitmap, IntArray> {
        val w = frame.width.toInt()
        val h = frame.height.toInt()
        val rgba = frame.rgba
        val argb = IntArray(w * h) { i ->
            val o = i * 4
            (0xFF shl 24) or ((rgba[o].toInt() and 0xFF) shl 16) or ((rgba[o + 1].toInt() and 0xFF) shl 8) or (rgba[o + 2].toInt() and 0xFF)
        }
        val image = org.jetbrains.skia.Image.makeRaster(ImageInfo(w, h, ColorType.RGBA_8888, ColorAlphaType.OPAQUE), rgba, w * 4)
        return image.toComposeImageBitmap() to argb
    }
}

/** The QR Code scan with the computer's camera, on the screen shared with the phones. */
@Composable
internal fun DesktopQrScanDialog(request: ScanRequest, readImage: suspend () -> String?) {
    QrScanDialog(request, granted = true, onAllow = {}, readImage = readImage) { modifier, onCode ->
        DesktopCameraView(modifier, onCode)
    }
}

/**
 * The camera's preview, mirrored as people expect from a camera facing them, with every frame's most central QR
 * Code (or null) handed to [onCode]. A failure to open the camera is shown in its place.
 */
@Composable
private fun DesktopCameraView(modifier: Modifier, onCode: (String?) -> Unit) {
    var preview by remember { mutableStateOf<ImageBitmap?>(null) }
    var failed by remember { mutableStateOf(false) }
    val report by rememberUpdatedState(onCode)
    LaunchedEffect(Unit) {
        withContext(Dispatchers.IO) {
            val stream = try {
                DesktopCamera.open()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                failed = true
                return@withContext
            }
            try {
                while (true) {
                    coroutineContext.ensureActive()
                    val frame = try {
                        stream.frame(2_000u)
                    } catch (e: ZkException.ResourceExhausted) {
                        continue
                    }
                    val (image, argb) = DesktopCamera.convert(frame)
                    preview = image
                    val code = QrDecoder.decode(image.width, image.height, argb).firstOrNull()
                    withContext(Dispatchers.Main) { report(code) }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                failed = true
            } finally {
                stream.stop()
                stream.destroy()
            }
        }
    }
    Box(modifier) {
        val image = preview
        when {
            failed -> Text(
                stringResource(Res.string.scan_camera_needed), color = Color.White, textAlign = TextAlign.Center,
                modifier = Modifier.align(Alignment.Center).padding(24.dp),
            )
            image != null -> Image(
                image, contentDescription = null, contentScale = ContentScale.Crop,
                modifier = Modifier.matchParentSize().graphicsLayer { scaleX = -1f },
            )
        }
    }
}
