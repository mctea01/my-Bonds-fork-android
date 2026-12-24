package diw.wallet.zknative

import diw.wallet.core.document.xml.XmlEngine
import diw.wallet.core.document.xml.XmlParseException
import diw.wallet.zknative.bindings.ZkException
import diw.wallet.zknative.bindings.xmlParse

/** XML parsing with libxml2 in the Rust library (native/diw-zk-ffi/src/xml.rs, native/diw-libxml2). */
internal object IosNativeXml : XmlEngine {
    override fun events(utf8: ByteArray): ByteArray? = try {
        xmlParse(utf8)
    } catch (e: ZkException.InvalidInput) {
        throw XmlParseException(if (e.reason == "too_large") "Document too large" else e.reason.removePrefix("invalid: "))
    } catch (_: ZkException) {
        null
    }
}
