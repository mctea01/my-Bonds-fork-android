package diw.wallet.core.w3c.ld

import diw.wallet.core.ios.iosUnsupported
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject

/** iOS: JSON-LD processing (Titanium on the JVM) is not available yet, so Data Integrity proofs are not checked. */
internal actual object JsonLdEngine {
    actual fun expand(document: JsonElement, contexts: (String) -> String?): JsonArray = iosUnsupported("JSON-LD")
    actual fun compact(document: JsonElement, context: JsonElement, contexts: (String) -> String?): JsonObject = iosUnsupported("JSON-LD")
    actual fun toRdf(document: JsonElement, contexts: (String) -> String?): List<Quad> = iosUnsupported("JSON-LD")
}
