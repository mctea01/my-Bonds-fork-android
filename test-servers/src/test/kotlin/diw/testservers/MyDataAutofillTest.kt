package diw.testservers

import diw.wallet.core.profile.bonds.MyDataProfile
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.io.File
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * The MyData autofill script ([MyDataProfile.autofillScript]) run with Node against a minimal page model: which inputs
 * get the ID number or the birth date and which are left alone. Skipped where Node is not installed.
 */
class MyDataAutofillTest {
    private val id = "A123456789"
    private val birth = "20070216"

    /** A page model: each input as type, id, name, placeholder, its own label, its container's first label, decoy. */
    private data class Input(
        val type: String,
        val name: String = "",
        val placeholder: String = "",
        val label: String = "",
        val container: String = "",
        val decoy: Boolean = false,
    )

    private val harness = """
        const fs = require('fs');
        const page = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
        const inputs = page.map(p => ({
          type: p.type, value: '', disabled: false, readOnly: false, dataset: {}, attrs: {},
          id: '', name: p.name, className: '', placeholder: p.placeholder,
          labels: p.label ? [{ innerText: p.label }] : [],
          getAttribute(k) { return this.attrs[k] ?? null; }, setAttribute(k, v) { this.attrs[k] = v; },
          closest(sel) { return sel === '#fakeInput' ? (p.decoy ? {} : null) : (p.container ? { querySelector: () => ({ innerText: p.container }) } : null); },
          getClientRects() { return [1]; }, dispatchEvent() {},
        }));
        global.document = { querySelectorAll: () => inputs, documentElement: {} };
        global.window = {};
        global.getComputedStyle = () => ({ visibility: 'visible' });
        global.setTimeout = () => 0;
        global.clearTimeout = () => {};
        global.FocusEvent = class { constructor(t) { this.type = t; } };
        global.Event = global.FocusEvent;
        global.MutationObserver = class { observe() {} disconnect() {} };
        global.HTMLInputElement = function () {};
        Object.defineProperty(HTMLInputElement.prototype, 'value', { set(v) { this._v = v; }, configurable: true });
        const count = eval(fs.readFileSync(process.argv[3], 'utf8'));
        console.log(JSON.stringify({ count, values: inputs.map(i => i.attrs['data-value'] || '') }));
    """.trimIndent()

    private fun node(): String? = runCatching {
        val p = ProcessBuilder("node", "--version").redirectErrorStream(true).start()
        if (p.waitFor(20, TimeUnit.SECONDS) && p.exitValue() == 0) "node" else null
    }.getOrNull()

    /** Runs the script on [page]; the value each input received, in order ("" for none). */
    private fun fill(page: List<Input>): List<String> {
        val node = node()
        assumeTrue(node != null, "Node is not installed")
        val dir = kotlin.io.path.createTempDirectory("autofill").toFile()
        try {
            val pageJson = Json.encodeToString(kotlinx.serialization.json.JsonArray.serializer(), kotlinx.serialization.json.JsonArray(page.map { i ->
                kotlinx.serialization.json.buildJsonObject {
                    put("type", kotlinx.serialization.json.JsonPrimitive(i.type))
                    put("name", kotlinx.serialization.json.JsonPrimitive(i.name))
                    put("placeholder", kotlinx.serialization.json.JsonPrimitive(i.placeholder))
                    put("label", kotlinx.serialization.json.JsonPrimitive(i.label))
                    put("container", kotlinx.serialization.json.JsonPrimitive(i.container))
                    put("decoy", kotlinx.serialization.json.JsonPrimitive(i.decoy))
                }
            }))
            File(dir, "page.json").writeText(pageJson)
            File(dir, "script.js").writeText(MyDataProfile.autofillScript(id, birth))
            File(dir, "harness.js").writeText(harness)
            val p = ProcessBuilder(node, File(dir, "harness.js").path, File(dir, "page.json").path, File(dir, "script.js").path)
                .redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readText()
            check(p.waitFor(60, TimeUnit.SECONDS) && p.exitValue() == 0) { out }
            val result = Json.parseToJsonElement(out.trim().lines().last()).jsonObject
            return result.getValue("values").jsonArray.map { it.jsonPrimitive.content }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun fillsTheRealIdInputThatReplacesTheDecoy() {
        val values = fill(listOf(
            Input("text", placeholder = "英文字母為大寫", container = "身分證字號", decoy = true),
            Input("password", placeholder = "英文字母為大寫", container = "身分證字號"),
            Input("text", container = "生日"),
            Input("password", name = "pwd", label = "密碼"),
        ))
        assertEquals(listOf("", id, birth, ""), values)
    }

    @Test
    fun leavesPasswordsAndPinsAlone() {
        val values = fill(listOf(
            // The container's first label is the ID label, but this input is the health card PIN.
            Input("text", name = "uid", container = "身分證字號"),
            Input("password", name = "pin", placeholder = "請輸入健保卡密碼", container = "身分證字號"),
            // A password whose default is the birth date is still a password.
            Input("password", name = "pwd", placeholder = "密碼（預設為出生年月日）", container = "密碼"),
            Input("text", placeholder = "驗證碼", container = "生日"),
        ))
        assertEquals(listOf(id, "", "", ""), values)
    }

    @Test
    fun readsAPasswordInputByItsOwnLabelOnly() {
        val values = fill(listOf(
            Input("password", label = "身分證字號"),
            Input("password", container = "身分證字號"),
            Input("password", label = "出生年月日"),
        ))
        assertEquals(listOf(id, "", birth), values)
    }

    @Test
    fun leavesAPasswordNamedLikeOneAloneWhateverItsHint() {
        // "密碼" only in the outer label, the hint the same as the ID input's: the name alone says it is a password.
        val values = fill(listOf(
            Input("password", name = "pwd", placeholder = "英文字母為大寫，區分大小寫", container = "密碼"),
            Input("password", name = "pincode", placeholder = "英文字母為大寫"),
            Input("text", name = "userPwd", placeholder = "英文字母為大寫"),
            Input("password", name = "passwd", label = "出生年月日"),
            Input("password", placeholder = "英文字母為大寫，區分大小寫", container = "身分證字號"),
        ))
        assertEquals(listOf("", "", "", "", id), values)
    }
}
