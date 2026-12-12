package diw.testservers.zk

import diw.testservers.tools.UniffiNativeMetadata
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Keeps the GraalVM metadata of the UniFFI bindings in step with the bindings: a callback interface without its
 * method registered fails only when the native side first calls it in a native image (the zkTLS receipt issuer on
 * the server, 2026-12-11), which no JVM test sees.
 */
class UniffiNativeMetadataTest {
    private val file = File(requireNotNull(System.getProperty("diw.uniffiMetadata")) { "diw.uniffiMetadata not set" })

    @Test
    fun theCommittedMetadataMatchesTheBindings() {
        val expected = UniffiNativeMetadata.render()
        assertTrue(file.isFile, "Missing ${file.path}: run ./gradlew :test-servers:uniffiNativeMetadata")
        assertEquals(expected, file.readText(Charsets.UTF_8), "Out of date: run ./gradlew :test-servers:uniffiNativeMetadata")
    }

    @Test
    fun everyCallbackMethodIsRegisteredForInvocation() {
        val callbacks = UniffiNativeMetadata.callbackInterfaces(UniffiNativeMetadata.bindingClasses())
        assertTrue(callbacks.any { it.simpleName == "UniffiCallbackInterfaceZkTlsReceiptIssuerMethod0" })
        val reflection = Json.parseToJsonElement(file.readText(Charsets.UTF_8)).jsonObject["reflection"]!!.jsonArray
            .map { it.jsonObject }
        for (c in callbacks) {
            val entry = assertNotNull(reflection.firstOrNull { it["type"]?.let { t -> runCatching { t.jsonPrimitive.content }.getOrNull() } == c.name }, c.name)
            val methods = entry["methods"]!!.jsonArray.map { m ->
                m.jsonObject["name"]!!.jsonPrimitive.content to m.jsonObject["parameterTypes"]!!.jsonArray.map { it.jsonPrimitive.content }
            }
            for (m in c.declaredMethods.filter { !it.isSynthetic }) {
                assertTrue(m.name to m.parameterTypes.map { it.typeName } in methods, "${c.name}.${m.name} not registered")
            }
        }
    }

    @Test
    fun theMetadataShipsWithCore() {
        // The JVM jar of core carries it, so every native image built with core reads it.
        assertNotNull(UniffiNativeMetadata::class.java.classLoader.getResource(UniffiNativeMetadata.RESOURCE))
    }
}
