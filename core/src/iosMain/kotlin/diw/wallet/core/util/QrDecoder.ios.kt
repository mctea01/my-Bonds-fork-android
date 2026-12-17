package diw.wallet.core.util

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import platform.CoreGraphics.CGBitmapContextCreate
import platform.CoreGraphics.CGBitmapContextCreateImage
import platform.CoreGraphics.CGColorSpaceCreateDeviceRGB
import platform.CoreGraphics.CGColorSpaceRelease
import platform.CoreGraphics.CGContextRelease
import platform.CoreGraphics.CGImageAlphaInfo
import platform.CoreGraphics.CGImageRelease
import platform.CoreGraphics.kCGBitmapByteOrder32Little
import platform.CoreImage.CIDetector
import platform.CoreImage.CIDetectorAccuracy
import platform.CoreImage.CIDetectorAccuracyHigh
import platform.CoreImage.CIDetectorTypeQRCode
import platform.CoreImage.CIImage
import platform.CoreImage.CIQRCodeFeature
import kotlinx.cinterop.useContents
import kotlin.math.hypot

/** iOS: Core Image's QR detector, on the image and (for light codes on dark backgrounds) on its inverse. */
@OptIn(ExperimentalForeignApi::class)
actual object QrDecoder {
    actual fun decode(width: Int, height: Int, argb: IntArray): List<String> {
        require(width > 0 && height > 0 && argb.size >= width * height) { "invalid image" }
        val image = ciImage(width, height, argb) ?: return emptyList()
        val detector = CIDetector.detectorOfType(CIDetectorTypeQRCode, null, mapOf<Any?, Any?>(CIDetectorAccuracy to CIDetectorAccuracyHigh))
            ?: return emptyList()
        for (candidate in listOfNotNull(image, image.imageByApplyingFilter("CIColorInvert"))) {
            val found = detector.featuresInImage(candidate).filterIsInstance<CIQRCodeFeature>()
            if (found.isEmpty()) continue
            val cx = width / 2.0
            val cy = height / 2.0
            return found
                .sortedBy { f ->
                    val b = f.bounds
                    hypot(b.useContents { origin.x + size.width / 2 } - cx, b.useContents { origin.y + size.height / 2 } - cy)
                }
                .mapNotNull { it.messageString?.takeIf { t -> t.isNotBlank() } }
                .distinct()
        }
        return emptyList()
    }

    /** ARGB pixels (as ints) are BGRA bytes in memory on a little-endian device: premultiplied first, 32-bit little. */
    private fun ciImage(width: Int, height: Int, argb: IntArray): CIImage? {
        val space = CGColorSpaceCreateDeviceRGB()
        try {
            return argb.usePinned { pin ->
                val ctx = CGBitmapContextCreate(pin.addressOf(0), width.toULong(), height.toULong(), 8u, (width * 4).toULong(), space,
                    CGImageAlphaInfo.kCGImageAlphaPremultipliedFirst.value or kCGBitmapByteOrder32Little) ?: return@usePinned null
                val cg = CGBitmapContextCreateImage(ctx)
                CGContextRelease(ctx)
                cg?.let { CIImage.imageWithCGImage(it).also { _ -> CGImageRelease(it) } }
            }
        } finally {
            CGColorSpaceRelease(space)
        }
    }
}
