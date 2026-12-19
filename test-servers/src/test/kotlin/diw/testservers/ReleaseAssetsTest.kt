package diw.testservers

import diw.wallet.core.zk.ZkAssetManifest
import diw.wallet.core.zk.ZkTemplatePack
import diw.wallet.core.zkpassport.ZkPassportRegistry
import diw.wallet.core.util.DiwJson
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.io.File
import kotlin.test.Test
import java.security.MessageDigest
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Every GitHub Release the app downloads from is listed in docs/release-assets.md (this repository's or an outside one). */
class ReleaseAssetsTest {
    private val root = generateSequence(File(".").canonicalFile) { it.parentFile }.first { File(it, "settings.gradle.kts").isFile }
    private val own = Regex("^https://github\\.com/mctea01/my-Bonds-fork-android/releases/download/([^/]+)/")
    private val release = Regex("^(https://github\\.com/[^/]+/[^/]+/releases/download/[^/]+/)")

    /** The bundled catalog is pinned: an edit of native/assets.json without the new hash breaks every ZK asset. */
    @Test fun catalogMatchesItsPin() {
        val bytes = File(root, "native/assets.json").readBytes()
        val hex = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
        assertEquals(ZkAssetManifest.SHA256, hex, "update ZkAssetManifest.SHA256 with native/assets.json")
    }

    @Test fun everyReleaseUrlIsDocumented() {
        val doc = File(root, "docs/release-assets.md").readText(Charsets.UTF_8)
        // The tags of section 2, each in backticks at the start of a table row.
        val tags = Regex("^\\| `([^`]+)` \\|", RegexOption.MULTILINE).findAll(doc).map { it.groupValues[1] }.toSet()
        val catalog = DiwJson.parseToJsonElement(File(root, "native/assets.json").readText(Charsets.UTF_8)) as JsonArray
        val urls = catalog.flatMap { e -> ((e as JsonObject)["urls"] as JsonArray).map { (it as JsonPrimitive).content } } +
            listOf(ZkTemplatePack.RELEASE_URL, ZkTemplatePack.MANUAL_URL, ZkPassportRegistry.PROJECT_CIRCUITS + "/")
        assertTrue(urls.size > 30)
        for (url in urls) {
            val tag = own.find(url)?.groupValues?.get(1)
            if (tag != null) assertTrue(tag in tags, "Release $tag is not in docs/release-assets.md")
            else release.find(url)?.let { assertTrue(it.groupValues[1] in doc, "${it.groupValues[1]} is not in docs/release-assets.md") }
        }
        // Each Bonds-compatible OpenAC file has this repository's mirror after its first source; v2 files are this
        // repository's own, in the Release their group names.
        catalog.map { it as JsonObject }.filter { (it["backend"] as JsonPrimitive).content == "OPENAC_SPARTAN2" }.forEach { e ->
            val list = (e["urls"] as JsonArray).map { (it as JsonPrimitive).content }
            when (val group = (e["group"] as JsonPrimitive).content) {
                "openac-age-v1" -> assertTrue(list.size == 2 && own.find(list[1])?.groupValues?.get(1) == group, list.toString())
                "openac-age-v2" -> assertTrue(list.size == 1 && own.find(list[0])?.groupValues?.get(1) == group, list.toString())
                else -> error("Unknown OpenAC group $group")
            }
        }
    }

    /** Every file names its group (the Release it is published in) and version, which the settings page shows. */
    @Test fun everyAssetHasAGroupAndVersion() {
        val catalog = DiwJson.parseToJsonElement(File(root, "native/assets.json").readText(Charsets.UTF_8)) as JsonArray
        for (e in catalog.map { it as JsonObject }) {
            val group = (e["group"] as? JsonPrimitive)?.content.orEmpty()
            assertTrue(group.isNotEmpty() && (e["version"] as? JsonPrimitive)?.content.orEmpty().isNotEmpty(), e["id"].toString())
            (e["urls"] as JsonArray).map { (it as JsonPrimitive).content }.mapNotNull { own.find(it)?.groupValues?.get(1) }
                .filter { it != "openac-age-graph-v1" }.forEach { assertEquals(group, it, e["id"].toString()) }
        }
    }

    /** The v2 age files are exactly the native profile's pins (native/openac-age/VERSIONS.json). */
    @Test fun ageV2FilesMatchTheNativePins() {
        val versions = DiwJson.parseToJsonElement(File(root, "native/openac-age/VERSIONS.json").readText(Charsets.UTF_8)) as JsonObject
        fun pin(o: JsonObject?) = (o!!["sha256"] as JsonPrimitive).content
        val expected = mapOf(
            "jwt_2k.r1cs" to (versions["jwt_2k_r1cs_sha256"] as JsonPrimitive).content,
            "show.r1cs" to (versions["show_r1cs_sha256"] as JsonPrimitive).content,
            "jwt_2k.graph" to pin((versions["graphs"] as JsonObject)["jwt_2k"] as JsonObject),
            "show.graph" to pin((versions["graphs"] as JsonObject)["show"] as JsonObject),
        ) + (versions["keys"] as JsonObject).mapValues { pin(it.value as JsonObject) }
        val catalog = DiwJson.parseToJsonElement(File(root, "native/assets.json").readText(Charsets.UTF_8)) as JsonArray
        val v2 = catalog.map { it as JsonObject }.filter { (it["group"] as? JsonPrimitive)?.content == "openac-age-v2" }
            .associate { (it["id"] as JsonPrimitive).content.removePrefix("age-v2.") to (it["installedSha256"] as JsonPrimitive).content }
        assertEquals(expected, v2)
    }
}
