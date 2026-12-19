package diw.wallet.core.util

import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.Charset
import java.nio.charset.CodingErrorAction

actual object TextCharsets {
    actual fun decode(bytes: ByteArray, name: String): String? {
        val cs = runCatching { Charset.forName(name) }.getOrNull() ?: return null
        return try {
            cs.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes)).toString()
        } catch (_: CharacterCodingException) {
            null
        }
    }
}
