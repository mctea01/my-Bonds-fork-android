package diw.wallet.core.util

import diw.wallet.core.ios.IosText

/** iOS: percent-decoding as UTF-8, and Latin-1 text read again as Big5 or GB 18030, as the JVM version does. */
actual object FileNameRepair {
    private fun oddCharacters(s: String): Int = s.count { c ->
        !(c.code < 0x80 || c in '\u4E00'..'\u9FFF' || c in '\u3000'..'\u303F' || c in '\uFF00'..'\uFFEF' || c in '\u2010'..'\u2027')
    }

    private fun percentDecode(s: String): ByteArray? {
        val out = ArrayList<Byte>()
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '%' && i + 2 < s.length) {
                val v = s.substring(i + 1, i + 3).toIntOrNull(16) ?: return null
                out.add(v.toByte())
                i += 3
            } else {
                c.toString().encodeToByteArray().forEach { out.add(it) }
                i++
            }
        }
        return out.toByteArray()
    }

    private fun decode(bytes: ByteArray): String? =
        runCatching { bytes.decodeToString(throwOnInvalidSequence = true) }.getOrNull()
            ?: listOfNotNull(IosText.decode(bytes, IosText.big5), IosText.decode(bytes, IosText.gb18030)).minByOrNull { oddCharacters(it) }

    actual fun repair(name: String): String {
        var s = name
        if (Regex("%[0-9A-Fa-f]{2}").containsMatchIn(s)) percentDecode(s)?.let { b -> decode(b)?.let { s = it } }
        if (s.any { it.code in 0x80..0xFF } && s.all { it.code <= 0xFF }) {
            val fixed = decode(ByteArray(s.length) { s[it].code.toByte() })
            if (fixed != null && oddCharacters(fixed) < oddCharacters(s)) s = fixed
        }
        return s
    }
}
