package diw.testservers.tools

import com.sun.jna.Callback
import com.sun.jna.Library
import com.sun.jna.Structure
import diw.wallet.core.zk.native.bindings.RustBuffer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import java.io.File
import java.lang.reflect.Modifier
import java.net.URI
import java.util.jar.JarFile

/**
 * The GraalVM reachability metadata for the UniFFI bindings of the native proof library, derived from the compiled
 * bindings so that no callback interface is left out. JNA calls a callback through the reflected method of its
 * interface (CallbackReference), fills structures field by field and creates them by reflection, and loads the
 * library through a proxy; native-image allows none of that without registration, and a missing one only shows when
 * the native side first calls that callback (the zkTLS receipt issuer did, 2026-12-11).
 *
 * The result is core's `src/jvmMain/resources/META-INF/native-image/diw-wallet/core/reachability-metadata.json`, which
 * every native image that puts core on its class path reads (the server and the desktop app).
 * `./gradlew :test-servers:uniffiNativeMetadata` rewrites it; UniffiNativeMetadataTest fails when it is out of date.
 */
object UniffiNativeMetadata {
    const val PACKAGE = "diw.wallet.core.zk.native.bindings"
    const val RESOURCE = "META-INF/native-image/diw-wallet/core/reachability-metadata.json"

    private val json = Json { prettyPrint = true; prettyPrintIndent = "  " }

    /** Every class of the bindings package, loaded without initializing (which would load the library). */
    fun bindingClasses(): List<Class<*>> {
        val loader = RustBuffer::class.java.classLoader
        val prefix = PACKAGE.replace('.', '/') + "/"
        val location = File(URI(RustBuffer::class.java.protectionDomain.codeSource.location.toString()))
        val names = if (location.isDirectory) {
            File(location, prefix).listFiles().orEmpty().map { it.name }
        } else {
            JarFile(location).use { jar ->
                jar.entries().asSequence().map { it.name }.filter { it.startsWith(prefix) && it.indexOf('/', prefix.length) < 0 }
                    .map { it.substring(prefix.length) }.toList()
            }
        }
        return names.filter { it.endsWith(".class") }.map { PACKAGE + "." + it.removeSuffix(".class") }.sorted()
            .map { Class.forName(it, false, loader) }
    }

    /** The callback interfaces among [classes]: what the native side calls back into. */
    fun callbackInterfaces(classes: List<Class<*>>): List<Class<*>> =
        classes.filter { it.isInterface && Callback::class.java.isAssignableFrom(it) }

    private fun method(m: java.lang.reflect.Method): JsonObject = buildJsonObject {
        put("name", m.name)
        putJsonArray("parameterTypes") { m.parameterTypes.forEach { add(JsonPrimitive(it.typeName)) } }
    }

    private fun flags(vararg names: String): Map<String, JsonPrimitive> = names.associateWith { JsonPrimitive(true) }

    /** The reflection entry of [c], or null when JNA does not reach it by reflection. */
    private fun entry(c: Class<*>): JsonObject? {
        val extra: Map<String, kotlinx.serialization.json.JsonElement> = when {
            c.isInterface && Callback::class.java.isAssignableFrom(c) -> mapOf(
                "methods" to JsonArray(c.declaredMethods.filter { !it.isSynthetic && !Modifier.isStatic(it.modifiers) }
                    .sortedWith(compareBy({ it.name }, { it.parameterTypes.joinToString { p -> p.typeName } })).map(::method)),
            )
            Callback::class.java.isAssignableFrom(c) -> emptyMap()
            c.isInterface && Library::class.java.isAssignableFrom(c) -> flags("allPublicMethods")
            Structure::class.java.isAssignableFrom(c) ->
                flags("allDeclaredConstructors", "allPublicConstructors", "allDeclaredFields", "allPublicFields")
            Throwable::class.java.isAssignableFrom(c) ->
                flags("allDeclaredConstructors", "allPublicConstructors", "allDeclaredFields", "allPublicMethods")
            else -> return null
        }
        return JsonObject(mapOf("type" to JsonPrimitive(c.name)) + extra)
    }

    /** The metadata file's content. */
    fun render(): String {
        val classes = bindingClasses()
        val reflection = buildJsonArray {
            classes.mapNotNull(::entry).forEach { add(it) }
            classes.filter { it.isInterface && Library::class.java.isAssignableFrom(it) }.forEach { lib ->
                add(buildJsonObject { put("type", buildJsonObject { putJsonArray("proxy") { add(JsonPrimitive(lib.name)) } }) })
            }
        }
        val root = buildJsonObject {
            put("comment", "Generated by ./gradlew :test-servers:uniffiNativeMetadata from the UniFFI bindings; do not edit.")
            put("reflection", reflection)
        }
        return json.encodeToString(JsonObject.serializer(), root) + "\n"
    }

    @JvmStatic
    fun main(args: Array<String>) {
        val out = File(requireNotNull(args.firstOrNull()) { "usage: UniffiNativeMetadata <reachability-metadata.json>" })
        out.parentFile.mkdirs()
        out.writeText(render(), Charsets.UTF_8)
        println("Wrote ${out.path}")
    }
}
