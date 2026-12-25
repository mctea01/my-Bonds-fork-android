package diw.wallet.app.android

import android.graphics.Bitmap
import android.graphics.Matrix
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import diw.wallet.app.ui.MrzScanRequest
import diw.wallet.app.ui.ScanRequest
import diw.wallet.app.ui.ScanWindowShape
import diw.wallet.core.document.mrtd.Mrz
import org.multipaz.compose.camera.Camera
import org.multipaz.compose.camera.CameraCaptureResolution
import org.multipaz.compose.camera.CameraFrame
import org.multipaz.compose.camera.CameraSelection
import org.multipaz.compose.permissions.rememberCameraPermissionState
import org.multipaz.compose.qrcode.QrCodeScanner
import diw.wallet.app.ui.MrzScanDialog as SharedMrzScanDialog
import diw.wallet.app.ui.QrScanDialog as SharedQrScanDialog

/** Text in a camera image; implemented by the OCR engine the build ships. */
internal interface MrzTextReader {
    /** The text lines of [bitmap], top to bottom. */
    suspend fun read(bitmap: Bitmap): String

    fun close()
}

@Composable
internal fun QrScanDialog(request: ScanRequest, readImage: suspend () -> String?) {
    val permission = rememberCameraPermissionState()
    LaunchedEffect(permission.isGranted) {
        if (!permission.isGranted) permission.launchPermissionRequest()
    }
    SharedQrScanDialog(request, permission.isGranted, { permission.launchPermissionRequest() }, readImage) { modifier, onCode ->
        QrCodeScanner(
            modifier = modifier,
            cameraSelection = CameraSelection.DEFAULT_BACK_CAMERA,
            captureResolution = CameraCaptureResolution.MEDIUM,
            showCameraPreview = true,
            onCodeScanned = onCode,
        )
    }
}

/**
 * Reads the zone through the camera: each frame's band behind the window goes to [reader] and the text to
 * [Mrz.recognize]; the scan ends at the first zone whose check digits all hold. Frames stay on this device and
 * nothing is kept.
 */
@Composable
internal fun MrzScanDialog(request: MrzScanRequest, reader: () -> MrzTextReader) {
    val result = request.result
    val permission = rememberCameraPermissionState()
    val engine = remember(request) { lazy(reader) }
    LaunchedEffect(permission.isGranted) {
        if (!permission.isGranted) permission.launchPermissionRequest()
    }
    DisposableEffect(request) {
        onDispose { if (engine.isInitialized()) engine.value.close() }
    }
    SharedMrzScanDialog(request, permission.isGranted, { permission.launchPermissionRequest() }) { modifier, onLines ->
        Camera(
            modifier = modifier,
            cameraSelection = CameraSelection.DEFAULT_BACK_CAMERA,
            captureResolution = CameraCaptureResolution.HIGH,
            showCameraPreview = true,
            onFrameCaptured = { frame ->
                if (!result.isCompleted) {
                    val band = band(frame)
                    val text = try { engine.value.read(band) } finally { band.recycle() }
                    onLines(text.lines().count { Mrz.normalize(it).length >= 28 })
                    Mrz.recognize(text)?.let { result.complete(it.lines.joinToString("\n")) }
                }
            },
        )
    }
}

/** The frame upright, cut to the band around the window (a little taller, as the preview is cropped to fill). */
private fun band(frame: CameraFrame): Bitmap {
    val source = frame.cameraImage.imageProxy.toBitmap()
    val upright = if (frame.rotation % 360 == 0) source else {
        Bitmap.createBitmap(source, 0, 0, source.width, source.height, Matrix().apply { postRotate(frame.rotation.toFloat()) }, true)
            .also { source.recycle() }
    }
    val h = (upright.width * ScanWindowShape.MRZ.aspect * 1.6f).toInt().coerceAtMost(upright.height)
    val top = ((upright.height - h) / 2).coerceAtLeast(0)
    return Bitmap.createBitmap(upright, 0, top, upright.width, h).also { if (it !== upright) upright.recycle() }
}
