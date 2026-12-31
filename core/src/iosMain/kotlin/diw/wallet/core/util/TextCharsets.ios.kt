package diw.wallet.core.util

import diw.wallet.core.ios.IosText
import kotlinx.cinterop.ExperimentalForeignApi
import platform.CoreFoundation.CFRelease
import platform.CoreFoundation.CFStringConvertEncodingToNSStringEncoding
import platform.CoreFoundation.CFStringConvertIANACharSetNameToEncoding
import platform.CoreFoundation.CFStringCreateWithCString
import platform.CoreFoundation.kCFAllocatorDefault
import platform.CoreFoundation.kCFStringEncodingASCII
import platform.CoreFoundation.kCFStringEncodingInvalidId

/** iOS: the IANA name through Core Foundation, the bytes through Foundation. */
actual object TextCharsets {
    @OptIn(ExperimentalForeignApi::class)
    actual fun decode(bytes: ByteArray, name: String): String? {
        val lower = name.trim().lowercase()
        val encoding = when (lower) {
            "big5", "big5-hkscs", "cp950", "x-windows-950", "windows-950" -> IosText.big5
            "gb2312", "gbk", "gb18030", "cp936", "windows-936", "x-gbk" -> IosText.gb18030
            else -> {
                val cf = CFStringCreateWithCString(kCFAllocatorDefault, lower, kCFStringEncodingASCII) ?: return null
                val id = try { CFStringConvertIANACharSetNameToEncoding(cf) } finally { CFRelease(cf) }
                if (id == kCFStringEncodingInvalidId) return null
                CFStringConvertEncodingToNSStringEncoding(id)
            }
        }
        return IosText.decode(bytes, encoding)
    }
}
