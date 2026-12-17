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
        // Each OpenAC file has this repository's mirror after its first source.
        catalog.map { it as JsonObject }.filter { (it["backend"] as JsonPrimitive).content == "OPENAC_SPARTAN2" }.forEach { e ->
            val list = (e["urls"] as JsonArray).map { (it as JsonPrimitive).content }
            assertTrue(list.size == 2 && own.find(list[1])?.groupValues?.get(1) == "openac-age-v1", list.toString())
        }
    }
}
