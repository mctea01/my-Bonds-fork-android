package diw.wallet.app.ios

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import diw.wallet.app.ui.MrzScanDialog
import diw.wallet.app.ui.MrzScanRequest
import diw.wallet.app.ui.QrScanDialog
import diw.wallet.app.ui.ScanRequest
import diw.wallet.core.document.mrtd.Mrz
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.useContents
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.multipaz.compose.camera.Camera
import org.multipaz.compose.camera.CameraCaptureResolution
import org.multipaz.compose.camera.CameraSelection
import org.multipaz.compose.permissions.rememberCameraPermissionState
import org.multipaz.compose.qrcode.QrCodeScanner
import platform.CoreGraphics.CGRectMake
import platform.ImageIO.kCGImagePropertyOrientationDown
import platform.ImageIO.kCGImagePropertyOrientationLeft
import platform.ImageIO.kCGImagePropertyOrientationRight
import platform.ImageIO.kCGImagePropertyOrientationUp
import platform.UIKit.UIImage
import platform.Vision.VNImageRequestHandler
import platform.Vision.VNRecognizeTextRequest
import platform.Vision.VNRecognizedText
import platform.Vision.VNRecognizedTextObservation
import platform.Vision.VNRequestTextRecognitionLevelAccurate

/** The QR Code scan with the back camera (Multipaz's AVFoundation camera and its QR Code detector). */
@Composable
internal fun IosQrScanDialog(request: ScanRequest, readImage: suspend () -> String?) {
    val permission = rememberCameraPermissionState()
    LaunchedEffect(permission.isGranted) {
        if (!permission.isGranted) permission.launchPermissionRequest()
    }
    QrScanDialog(request, permission.isGranted, { permission.launchPermissionRequest() }, readImage) { modifier, onCode ->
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
 * Reads a travel document's machine readable zone with the back camera: each frame goes to the system's text
 * recognition (Vision, on this device) and the text to [Mrz.recognize]; the scan ends at the first zone whose check
 * digits all hold. Nothing is kept.
 */
@Composable
internal fun IosMrzScanDialog(request: MrzScanRequest) {
    val result = request.result
    val permission = rememberCameraPermissionState()
    LaunchedEffect(permission.isGranted) {
        if (!permission.isGranted) permission.launchPermissionRequest()
    }
    MrzScanDialog(request, permission.isGranted, { permission.launchPermissionRequest() }) { modifier, onLines ->
        Camera(
            modifier = modifier,
            cameraSelection = CameraSelection.DEFAULT_BACK_CAMERA,
            captureResolution = CameraCaptureResolution.HIGH,
            showCameraPreview = true,
            onFrameCaptured = { frame ->
                if (!result.isCompleted) {
                    val text = withContext(Dispatchers.Default) { VisionText.read(frame.cameraImage.uiImage, frame.rotation) }
                    onLines(text.lines().count { Mrz.normalize(it).length >= 28 })
                    Mrz.recognize(text)?.let { result.complete(it.lines.joinToString("\n")) }
                }
            },
        )
    }
}

/** Text recognition with Vision, for the machine readable zone. */
@OptIn(ExperimentalForeignApi::class)
internal object VisionText {
    /**
     * The text lines in the middle band of [image] (where the scan window is), top to bottom. [rotation] is the
     * device's angle clockwise from portrait when the frame was taken; the camera's buffer stays in the sensor's
     * landscape orientation, so it is turned upright here.
     */
    fun read(image: UIImage, rotation: Int): String {
        val cg = image.CGImage ?: return ""
        val orientation = when ((rotation % 360 + 360) % 360) {
            90 -> kCGImagePropertyOrientationUp
            180 -> kCGImagePropertyOrientationLeft
            270 -> kCGImagePropertyOrientationDown
            else -> kCGImagePropertyOrientationRight
        }
        val request = VNRecognizeTextRequest()
        request.recognitionLevel = VNRequestTextRecognitionLevelAccurate
        // The zone is not words: a dictionary would "correct" names and check digits.
        request.usesLanguageCorrection = false
        // Normalized, origin at the bottom left of the upright image.
        request.regionOfInterest = CGRectMake(0.0, 0.25, 1.0, 0.5)
        val handler = VNImageRequestHandler(cGImage = cg, orientation = orientation, options = emptyMap<Any?, Any?>())
        if (!handler.performRequests(listOf(request), null)) return ""
        val found = request.results.orEmpty().mapNotNull { it as? VNRecognizedTextObservation }.mapNotNull { observation ->
            val text = (observation.topCandidates(1u).firstOrNull() as? VNRecognizedText)?.string ?: return@mapNotNull null
            val (middle, left) = observation.boundingBox.useContents { (origin.y + size.height / 2) to origin.x }
            Triple(middle, left, text)
        }
        // Vision's y grows upwards, so the top line has the largest y.
        return found.sortedWith(compareByDescending<Triple<Double, Double, String>> { it.first }.thenBy { it.second })
            .joinToString("\n") { it.third }
    }
}
