package diw.wallet.core.zk.native

import diw.wallet.core.document.xml.XmlEngine
import diw.wallet.core.document.xml.XmlParseException
import diw.wallet.core.zk.native.bindings.ZkException
import diw.wallet.core.zk.native.bindings.xmlParse

/** XML parsing with libxml2 in the Rust library (native/diw-zk-ffi/src/xml.rs, native/diw-libxml2). */
object NativeXml : XmlEngine {
    override fun events(utf8: ByteArray): ByteArray? = try {
        xmlParse(utf8)
    } catch (e: ZkException.InvalidInput) {
        throw XmlParseException(if (e.reason == "too_large") "Document too large" else e.reason.removePrefix("invalid: "))
    } catch (_: ZkException) {
        null
    } catch (_: LinkageError) {
        null
    }
}
