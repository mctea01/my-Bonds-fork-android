package diw.wallet.core.document.image

import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.reinterpret
import org.multipaz.util.toByteArray
import org.multipaz.util.toNSData
import platform.CoreFoundation.CFDataRef
import platform.CoreFoundation.CFRelease
import platform.CoreGraphics.CGBitmapContextCreate
import platform.CoreGraphics.CGBitmapContextCreateImage
import platform.CoreGraphics.CGColorSpaceCreateDeviceRGB
import platform.CoreGraphics.CGColorSpaceRelease
import platform.CoreGraphics.CGContextDrawImage
import platform.CoreGraphics.CGContextRelease
import platform.CoreGraphics.CGImageAlphaInfo
import platform.CoreGraphics.CGImageGetHeight
import platform.CoreGraphics.CGImageGetWidth
import platform.CoreGraphics.CGImageRef
import platform.CoreGraphics.CGImageRelease
import platform.CoreGraphics.CGRectMake
import platform.Foundation.CFBridgingRetain
import platform.ImageIO.CGImageSourceCreateImageAtIndex
import platform.ImageIO.CGImageSourceCreateWithData
import platform.ImageIO.CGImageSourceGetCount
import platform.UIKit.UIImage
import platform.UIKit.UIImagePNGRepresentation

/** iOS: TIFF pages through ImageIO (multi-page, every compression the system knows); JBIG2 is not converted yet. */
@OptIn(ExperimentalForeignApi::class)
actual object ImagePages {
    private fun <T> withSource(bytes: ByteArray, block: (platform.ImageIO.CGImageSourceRef) -> T): T? {
        val data: CFDataRef = CFBridgingRetain(bytes.toNSData())?.reinterpret() ?: return null
        try {
            val source = CGImageSourceCreateWithData(data, null) ?: return null
            try {
                return block(source)
            } finally {
                CFRelease(source)
            }
        } finally {
            CFRelease(data)
        }
    }

    actual fun tiffPageCount(bytes: ByteArray): Int = withSource(bytes) { CGImageSourceGetCount(it).toInt() } ?: 0

    actual fun tiffPages(bytes: ByteArray, maxPages: Int, maxWidth: Int): List<ByteArray> = withSource(bytes) { source ->
        (0 until minOf(maxPages, CGImageSourceGetCount(source).toInt())).mapNotNull { i ->
            val page = CGImageSourceCreateImageAtIndex(source, i.toULong(), null) ?: return@mapNotNull null
            try {
                png(page, maxWidth)
            } finally {
                CGImageRelease(page)
            }
        }
    } ?: emptyList()

    actual fun jbig2(bytes: ByteArray, maxWidth: Int): ByteArray? = null

    private fun png(image: CGImageRef, maxWidth: Int): ByteArray? {
        val w = CGImageGetWidth(image).toInt()
        val h = CGImageGetHeight(image).toInt()
        if (w <= 0 || h <= 0) return null
        val scaled = if (w <= maxWidth) null else {
            val nw = maxWidth
            val nh = maxOf(1, (h.toLong() * maxWidth / w).toInt())
            val space = CGColorSpaceCreateDeviceRGB()
            val ctx = CGBitmapContextCreate(null, nw.toULong(), nh.toULong(), 8u, 0u, space, CGImageAlphaInfo.kCGImageAlphaPremultipliedLast.value)
            CGColorSpaceRelease(space)
            ctx?.let {
                CGContextDrawImage(it, CGRectMake(0.0, 0.0, nw.toDouble(), nh.toDouble()), image)
                CGBitmapContextCreateImage(it).also { _ -> CGContextRelease(it) }
            }
        }
        try {
            return UIImagePNGRepresentation(UIImage.imageWithCGImage(scaled ?: image))?.toByteArray()
        } finally {
            scaled?.let { CGImageRelease(it) }
        }
    }
}
