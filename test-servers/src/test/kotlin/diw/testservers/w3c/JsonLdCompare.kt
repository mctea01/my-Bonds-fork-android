package diw.testservers.w3c

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** JSON-LD document comparison as the W3C test suite does it: arrays are unordered except the values of "@list". */
object JsonLdCompare {
    fun same(a: JsonElement, b: JsonElement, inList: Boolean = false): Boolean = when {
        a is JsonObject && b is JsonObject -> a.keys == b.keys && a.all { (k, v) -> same(v, b.getValue(k), k == "@list") }
        a is JsonArray && b is JsonArray -> {
            if (a.size != b.size) false
            else if (inList) a.indices.all { same(a[it], b[it]) }
            else {
                val used = BooleanArray(b.size)
                a.all { x -> b.indices.firstOrNull { !used[it] && same(x, b[it]) }?.also { used[it] = true } != null }
            }
        }
        a is JsonNull || b is JsonNull -> a == b
        a is JsonPrimitive && b is JsonPrimitive -> when {
            a.isString != b.isString -> false
            a.isString -> a.content == b.content
            else -> {
                val x = a.content.toDoubleOrNull()
                val y = b.content.toDoubleOrNull()
                a.content == b.content || (x != null && y != null && x == y)
            }
        }
        else -> false
    }
}
