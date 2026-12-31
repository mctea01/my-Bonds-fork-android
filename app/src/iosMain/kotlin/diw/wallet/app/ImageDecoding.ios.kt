package diw.wallet.app

import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asSkiaBitmap
import androidx.compose.ui.graphics.toComposeImageBitmap
import diw.wallet.app.ios.toByteArray
import diw.wallet.app.ios.toNSData
import org.jetbrains.skia.EncodedImageFormat
import org.jetbrains.skia.Image
import platform.UIKit.UIImage
import platform.UIKit.UIImagePNGRepresentation

/**
 * Skia reads JPEG, PNG, GIF, WebP and BMP; anything else UIKit reads (TIFF page images, HEIC photos, JPEG 2000 chip
 * portraits) is converted to PNG by the system first.
 */
actual fun decodeImageBytes(bytes: ByteArray): ImageBitmap? =
    runCatching { Image.makeFromEncoded(bytes).toComposeImageBitmap() }.getOrNull()
        ?: runCatching {
            val image = UIImage.imageWithData(bytes.toNSData()) ?: return@runCatching null
            val png = UIImagePNGRepresentation(image)?.toByteArray() ?: return@runCatching null
            Image.makeFromEncoded(png).toComposeImageBitmap()
        }.getOrNull()

actual fun encodePng(image: ImageBitmap): ByteArray? =
    runCatching { Image.makeFromBitmap(image.asSkiaBitmap()).encodeToData(EncodedImageFormat.PNG)?.bytes }.getOrNull()
