package diw.testservers

import diw.wallet.core.profile.bonds.MyDataProfile
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.io.File
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * The MyData autofill script ([MyDataProfile.autofillScript]) run with Node against a minimal page model: which inputs
 * get the ID number or the birth date and which are left alone. Skipped where Node is not installed.
 */
class MyDataAutofillTest {
    private val id = "A123456789"
    private val birth = "20070216"

    /** What the page does to the ID input after the script filled it. */
    private enum class Page { KEEPS, EMPTIES_ONCE, REDRAWS_ONCE, BELIEVES_KEYS_ONLY, BELIEVES_BROWSER_INPUT_ONLY, READ_ONLY_UNTIL_FOCUS, ALWAYS_EMPTIES, HOLDER_CLEARS, HOLDER_CLEARS_BY_BUTTON, HOLDER_CLEARS_AND_PAGE_REDRAWS, HOLDER_PICKS }

    /** A page model: each input as type, id, name, placeholder, its own label, its container's first label, decoy. */
    private data class Input(
        val type: String,
        val name: String = "",
        val placeholder: String = "",
        val label: String = "",
        val container: String = "",
        val decoy: Boolean = false,
        val page: Page = Page.KEEPS,
    )

    private data class Filled(val count: Int, val values: List<String>, val shown: List<String>, val report: String? = null)

    /** The page on a clock of its own: ten seconds pass, with the script run again when the app runs it. */
    private val harness = """
        const fs = require('fs');
        const page = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
        const script = fs.readFileSync(process.argv[3], 'utf8');
        let now = 1000, seq = 0;
        const timers = new Map();
        Date.now = () => now;
        const add = (f, ms, every) => { timers.set(++seq, { f, at: now + (ms || 0), every }); return seq; };
        global.setTimeout = (f, ms) => add(f, ms, 0);
        global.setInterval = (f, ms) => add(f, ms, ms);
        global.clearTimeout = global.clearInterval = (id) => { timers.delete(id); };
        const advance = (to) => {
          for (;;) {
            const next = [...timers].filter(([, t]) => t.at <= to).sort((a, b) => a[1].at - b[1].at || a[0] - b[0])[0];
            if (!next) break;
            const [id, t] = next;
            now = t.at;
            if (t.every) t.at += t.every; else timers.delete(id);
            t.f();
          }
          now = to;
        };
        for (const name of ['FocusEvent', 'Event', 'InputEvent', 'KeyboardEvent']) {
          global[name] = class { constructor(type, init) { Object.assign(this, init); this.type = type; this.isTrusted = false; } };
        }
        const listeners = {};
        const trusted = (type, target) => (listeners[type] || []).forEach(f => f({ type, target, isTrusted: true }));
        global.HTMLInputElement = class {
          constructor(p, attrs) {
            Object.assign(this, { p, attrs: { ...attrs }, _v: '', type: p.type, name: p.name, placeholder: p.placeholder, id: '', className: '',
              tagName: 'INPUT', disabled: false, readOnly: false, dataset: {}, isConnected: true, keys: '',
              labels: p.label ? [{ innerText: p.label }] : [] });
            this.box = { querySelector: () => (p.container ? { innerText: p.container } : null), contains: (t) => t === this || t === this.box };
            this.parentElement = this.box;
          }
          get value() { return this._v; }
          set value(v) { this._v = v; }
          getAttribute(k) { return this.attrs[k] ?? null; }
          setAttribute(k, v) { this.attrs[k] = v; }
          closest(sel) { return sel === '#fakeInput' ? (this.p.decoy ? {} : null) : this.box; }
          getClientRects() { return [1]; }
          matches() { return false; }
          setSelectionRange() {}
          focus() { document.activeElement = this; this.dispatchEvent({ type: 'focus', isTrusted: true }); }
          blur() { document.activeElement = null; this.dispatchEvent({ type: 'blur', isTrusted: true }); }
          dispatchEvent(e) {
            if (this.p.page === 'READ_ONLY_UNTIL_FOCUS' && e.type === 'focus') this.readOnly = false;
            if (this.p.page === 'BELIEVES_BROWSER_INPUT_ONLY') {
              if (e.type === 'focus') this.keys = '';
              if (e.type === 'input' && e.isTrusted) this.keys += e.data;
              if (e.type === 'blur') { this._v = this.keys; this.attrs['data-value'] = this.keys; }
            }
            if (this.p.page === 'BELIEVES_KEYS_ONLY') {
              if (e.type === 'focus') this.keys = '';
              if (e.type === 'keyup') { this.keys += e.key; this.attrs['data-value'] = this.keys; }
              if (e.type === 'blur') { this._v = this.keys; this.attrs['data-value'] = this.keys; }
            }
          }
        };
        const inputs = page.map(p => new HTMLInputElement(p));
        const empty = (i) => { i._v = ''; i.attrs['data-value'] = ''; };
        page.forEach((p, n) => {
          if (p.page === 'READ_ONLY_UNTIL_FOCUS') inputs[n].readOnly = true;
          const at = (ms, f) => setTimeout(() => f(inputs[n]), ms);
          if (p.page === 'EMPTIES_ONCE') at(700, empty);
          // Drawn again from its markup: attributes and dataset stay, the value does not.
          const redraw = (i) => {
            i.isConnected = false;
            inputs[n] = new HTMLInputElement(p, i.attrs);
            inputs[n].dataset = { ...i.dataset };
          };
          if (p.page === 'REDRAWS_ONCE') at(700, redraw);
          if (p.page === 'HOLDER_CLEARS_AND_PAGE_REDRAWS') at(5000, (i) => { trusted('click', i.box); empty(i); redraw(i); });
          if (p.page === 'ALWAYS_EMPTIES') setInterval(() => empty(inputs[n]), 300);
          if (p.page === 'HOLDER_CLEARS') at(5000, (i) => { trusted('keydown', i); empty(i); trusted('input', i); });
          if (p.page === 'HOLDER_CLEARS_BY_BUTTON') at(5000, (i) => { trusted('click', i.box); empty(i); });
          if (p.page === 'HOLDER_PICKS') at(5000, (i) => { trusted('click', {}); i._v = i.attrs['data-value'] = '19990101'; });
        });
        global.document = { querySelectorAll: () => inputs, documentElement: {}, addEventListener: (t, f) => (listeners[t] ||= []).push(f),
          activeElement: null, body: { innerText: page.map(p => p.container + ' ' + p.label).join(' ') },
          execCommand(name, ui, text) {
            const i = this.activeElement;
            i.value += text;
            const e = { type: 'input', data: text, isTrusted: true, target: i };
            (listeners.input || []).forEach(f => f(e));
            i.dispatchEvent(e);
            return true;
          } };
        global.window = {};
        global.location = { origin: 'https://mydata.nat.gov.tw', pathname: '/' };
        global.getComputedStyle = () => ({ visibility: 'visible' });
        global.MutationObserver = class { observe() {} disconnect() {} };
        let count = 0;
        const start = now;
        for (const delay of [0, 1500, 3000, 4500, 6000, 8000, 10000, 12000]) {
          advance(start + delay);
          const n = eval(script);
          if (!count) count = n;
        }
        advance(start + 14000);
        console.log(JSON.stringify({ count, report: eval(fs.readFileSync(process.argv[4], "utf8")), values: inputs.map(i => i.attrs['data-value'] || ''), shown: inputs.map(i => i.value) }));
    """.trimIndent()

    private fun node(): String? = runCatching {
        val p = ProcessBuilder("node", "--version").redirectErrorStream(true).start()
        if (p.waitFor(20, TimeUnit.SECONDS) && p.exitValue() == 0) "node" else null
    }.getOrNull()

    /** Runs the script on [page]; the value each input received, in order ("" for none). */
    private fun fill(page: List<Input>): List<String> = run(page).values

    private fun run(page: List<Input>): Filled {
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
                    put("page", kotlinx.serialization.json.JsonPrimitive(i.page.name))
                }
            }))
            File(dir, "page.json").writeText(pageJson)
            File(dir, "script.js").writeText(MyDataProfile.autofillScript(id, birth))
            File(dir, "report.js").writeText(MyDataProfile.AUTOFILL_REPORT_SCRIPT)
            File(dir, "harness.js").writeText(harness)
            val p = ProcessBuilder(node, File(dir, "harness.js").path, File(dir, "page.json").path, File(dir, "script.js").path, File(dir, "report.js").path)
                .redirectErrorStream(true).start()
            val out = p.inputStream.bufferedReader().readText()
            check(p.waitFor(60, TimeUnit.SECONDS) && p.exitValue() == 0) { out }
            val result = Json.parseToJsonElement(out.trim().lines().last()).jsonObject
            fun texts(key: String) = result.getValue(key).jsonArray.map { it.jsonPrimitive.content }
            return Filled(result.getValue("count").jsonPrimitive.int, texts("values"), texts("shown"), result.getValue("report").jsonPrimitive.contentOrNull)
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

    private fun signIn(page: Page) = run(listOf(
        Input("password", placeholder = "英文字母為大寫", container = "身分證字號", page = page),
        Input("text", container = "生日"),
        Input("password", name = "pwd", label = "密碼"),
    ))

    @Test
    fun fillsAnInputAgainAfterThePageEmptiedIt() {
        for (page in listOf(Page.KEEPS, Page.EMPTIES_ONCE, Page.REDRAWS_ONCE, Page.BELIEVES_KEYS_ONLY,
            Page.BELIEVES_BROWSER_INPUT_ONLY, Page.READ_ONLY_UNTIL_FOCUS)) {
            assertEquals(Filled(2, listOf(id, birth, ""), listOf(id, birth, "")), signIn(page), page.name)
        }
    }

    @Test
    fun countsOnlyInputsThatKeepTheirValue() {
        val filled = signIn(Page.ALWAYS_EMPTIES)
        assertEquals(Filled(1, listOf("", birth, ""), listOf("", birth, "")), filled.copy(report = null))
        // What was missed is described for the holder to pass on, without the saved values.
        val report = assertNotNull(filled.report)
        assertTrue("missing: id\n" in report && "id filled (4)" in report, report)
        assertFalse(id in report || birth in report, report)
    }

    @Test
    fun fillsTheOnlyInputOnShowEvenWhenItLooksLikeADecoy() {
        val filled = run(listOf(
            Input("text", name = "fakeUid", placeholder = "英文字母為大寫", container = "身分證字號", decoy = true),
            Input("text", container = "生日"),
        ))
        assertEquals(Filled(2, listOf(id, birth), listOf(id, birth)), filled)
    }

    @Test
    fun leavesWhatTheHolderChanged() {
        assertEquals(listOf("", birth, ""), signIn(Page.HOLDER_CLEARS).shown)
        assertEquals(listOf("", birth, ""), signIn(Page.HOLDER_CLEARS_BY_BUTTON).shown)
        assertEquals(listOf("", birth, ""), signIn(Page.HOLDER_CLEARS_AND_PAGE_REDRAWS).shown)
        assertEquals(listOf("19990101", birth, ""), signIn(Page.HOLDER_PICKS).shown)
    }
}
