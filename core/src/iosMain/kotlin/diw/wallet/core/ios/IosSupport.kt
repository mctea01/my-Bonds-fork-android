package diw.wallet.core.ios

import diw.wallet.core.i18n.ct
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import platform.CoreFoundation.CFStringConvertEncodingToNSStringEncoding
import platform.CoreFoundation.kCFStringEncodingBig5_HKSCS_1999
import platform.CoreFoundation.kCFStringEncodingEUC_KR
import platform.CoreFoundation.kCFStringEncodingGB_18030_2000
import platform.CoreFoundation.kCFStringEncodingShiftJIS
import platform.Foundation.NSString
import platform.Foundation.NSStringEncoding
import platform.Foundation.create
import platform.Security.SecRandomCopyBytes
import platform.Security.errSecSuccess
import platform.Security.kSecRandomDefault
import org.multipaz.util.toNSData

/**
 * A feature the iOS version does not have yet: its message names the feature, in the app's language. Callers already
 * show exception messages, so the reason reaches the screen where the feature was used.
 */
class IosUnsupportedException(feature: String) : UnsupportedOperationException(ct("core_ios_unsupported", feature))

fun iosUnsupported(feature: String): Nothing = throw IosUnsupportedException(feature)

/** Bytes from the system's cryptographically secure generator. */
@OptIn(ExperimentalForeignApi::class)
fun secureRandomBytes(size: Int): ByteArray {
    val out = ByteArray(size)
    if (size == 0) return out
    val status = out.usePinned { SecRandomCopyBytes(kSecRandomDefault, size.toULong(), it.addressOf(0)) }
    check(status == errSecSuccess) { "SecRandomCopyBytes failed: $status" }
    return out
}

/** Legacy text encodings that the JVM reads through java.nio.charset, read here through Foundation. */
object IosText {
    @OptIn(ExperimentalForeignApi::class)
    private fun nsEncoding(cf: Long): NSStringEncoding = CFStringConvertEncodingToNSStringEncoding(cf.toUInt())

    /** Big5 with the Hong Kong additions (a superset of the Windows code page 950 that Taiwan uses). */
    val big5: NSStringEncoding by lazy { nsEncoding(kCFStringEncodingBig5_HKSCS_1999) }

    /** GB 18030 (a superset of GBK and GB 2312). */
    val gb18030: NSStringEncoding by lazy { nsEncoding(kCFStringEncodingGB_18030_2000) }

    /** Shift_JIS (Japanese). */
    val shiftJis: NSStringEncoding by lazy { nsEncoding(kCFStringEncodingShiftJIS) }

    /** EUC-KR (Korean). */
    val eucKr: NSStringEncoding by lazy { nsEncoding(kCFStringEncodingEUC_KR) }

    /** The legacy encodings tried for undeclared names, in the JVM's order (TextEncodings): Big5 first, as most files come from Taiwan. */
    val legacy: List<NSStringEncoding> by lazy { listOf(big5, gb18030, shiftJis, eucKr) }

    /** Every reading of [bytes] in the [legacy] encodings that is valid, in that order. */
    fun legacyReadings(bytes: ByteArray): List<String> = legacy.mapNotNull { decode(bytes, it) }

    /** [bytes] in [encoding], or null when they are not valid in it. */
    @OptIn(kotlinx.cinterop.BetaInteropApi::class)
    fun decode(bytes: ByteArray, encoding: NSStringEncoding): String? =
        NSString.create(data = bytes.toNSData(), encoding = encoding)?.toString()
}
