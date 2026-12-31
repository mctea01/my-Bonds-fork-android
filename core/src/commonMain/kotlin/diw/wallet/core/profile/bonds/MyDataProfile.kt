package diw.wallet.core.profile.bonds

import kotlinx.datetime.LocalDate
import kotlinx.serialization.json.JsonPrimitive

/**
 * The two values MyData asks for again and again (Bonds MyDataAutofillProfile): the national ID number and the
 * birth date (Gregorian yyyyMMdd, as MyData's sign-in hint writes it). The holder saves them on purpose; the wallet
 * fills them into recognised inputs of mydata.nat.gov.tw pages only and tries the ID number on MyData PDFs.
 */
object MyDataProfile {
    const val HOST = "mydata.nat.gov.tw"

    /** How often one input, and one value over all inputs, is filled before the script gives up on a page that empties it. */
    private const val MAX_FILLS = 4
    private const val MAX_KIND_FILLS = 12

    private val letterCodes = intArrayOf(10, 11, 12, 13, 14, 15, 16, 17, 34, 18, 19, 20, 21, 22, 35, 23, 24, 25, 26, 27, 28, 29, 32, 30, 31, 33)

    /** A Taiwan national ID number with a correct check digit (letter, 1 or 2, eight digits). */
    fun isValidId(value: String): Boolean {
        val id = value.trim().uppercase()
        if (id.length != 10 || id[0] !in 'A'..'Z' || id[1] !in "12" || id.drop(2).any { it !in '0'..'9' }) return false
        val code = letterCodes[id[0] - 'A']
        var sum = code / 10 + (code % 10) * 9
        for (i in 1..8) sum += (id[i] - '0') * (9 - i)
        sum += id[9] - '0'
        return sum % 10 == 0
    }

    fun normalizeId(value: String): String = value.trim().uppercase()

    /**
     * A birth date as yyyyMMdd: eight Gregorian digits, or seven 民國 digits (yyyMMdd); separators are ignored.
     * Null when it is not a real date or lies after [today] (yyyyMMdd).
     */
    fun normalizeBirthDate(value: String, today: String): String? {
        val d = value.filter { it.isDigit() }
        val gregorian = when (d.length) {
            7 -> (d.take(3).toInt() + 1911).toString().padStart(4, '0') + d.drop(3)
            8 -> d
            else -> return null
        }
        val date = runCatching { LocalDate(gregorian.take(4).toInt(), gregorian.substring(4, 6).toInt(), gregorian.substring(6).toInt()) }.getOrNull()
            ?: return null
        return gregorian.takeIf { date.year >= 1900 && it <= today }
    }

    /**
     * Script filling the ID number and birth date into empty, enabled, visible text inputs whose id, name, placeholder,
     * aria-label or label mentions them. The page is never given anything else.
     *
     * It returns how many inputs hold their value, or 0 while that is not settled yet (an input filled a moment ago,
     * or one the page emptied and the script is filling again), so the caller runs it again until the count is above
     * 0. An input the page emptied, or never took a value for, is not counted.
     *
     * MyData's sign-in form is built against autofill, so typing is replayed the way the site expects:
     * - Decoy inputs (inside `#fakeInput`, or named fake...) that the page swaps out after a second are skipped. The
     *   real ID number input that takes a decoy's place can be a password input (its eye button shows the value), so
     *   a password input is filled too when its own id, name, placeholder, aria-label or label names the ID number
     *   or birth date (MyData's ID hint "英文字母為大寫" counts); its container's label and its class are not read.
     *   An input whose words name a password, PIN or code (健保卡密碼, 密碼（預設為出生年月日）, a name such as pwd or
     *   pincode) is never filled, even where its hint reads like the ID hint.
     * - The site keeps the real value in `data-value` and shows a masked one ("A12345****"); its own keyup handler
     *   builds `data-value` one typed key at a time and ignores a value set by script. The script therefore sends
     *   focus, sets the value and `data-value`, sends input and change, then blur, whose handler masks the shown value
     *   and keeps the real one, exactly as after typing and leaving the field.
     * - The page can empty an input after it was filled, or draw it again as a new element (which copies attributes,
     *   so no mark is left on the element). The script looks again every half second and fills such an input again,
     *   every second time key by key for a page that only believes key events; at most [MAX_FILLS] times per input
     *   and [MAX_KIND_FILLS] per value. Once the holder types in an input, it is left to them, also when cleared;
     *   so is a value they picked or cleared with the page's own buttons.
     * - The form can appear after the page has loaded (tabs, dialogs), so the script watches for two minutes.
     */
    fun autofillScript(idNumber: String, birthDate: String): String {
        val id = JsonPrimitive(idNumber).toString()
        val birth = JsonPrimitive(birthDate).toString()
        return """
            (() => {
              const watchMs = 120000;
              if (window.__diwMyData) return window.__diwMyData(watchMs);
              const values = { id: $id, birth: $birth };
              const skipTypes = ['hidden','file','checkbox','radio','submit','button','search'];
              const fieldBox = '.form-group, .form-item, .field, .row, .input-wrap';
              const classify = (hint) => {
                if (/birth|生日|出生|yyyy.?mm.?dd|19880101|0770101/.test(hint)) return 'birth';
                if (/身分證|身份證|統一編號|national.?id|citizen.?id|\bpid\b|\buid\b|trueuid|英文字母為大寫|英文字母为大写/.test(hint)) return 'id';
                return null;
              };
              const join = (parts) => parts.filter(Boolean).join(' ').toLowerCase();
              const secret = /密碼|密码|password|passcode|passwd|pwd|pincode|\bpin\b|驗證碼|验证码|\botp\b/;
              const kind = (input) => {
                const labels = input.labels ? Array.from(input.labels).map(l => l.innerText) : [];
                // What the input says about itself: its id, name, placeholder, aria-label and its own labels.
                const own = join([input.id, input.name, input.placeholder, input.getAttribute('aria-label'), ...labels]);
                // A password, PIN or code input is never filled, whatever its hint says ("密碼（預設為出生年月日）").
                if (secret.test(own)) return null;
                // A password-type input is read by its own words only, never by its container's label or its class.
                if ((input.type || '').toLowerCase() === 'password') return classify(own);
                const field = input.closest(fieldBox);
                const fieldLabel = (field && field.querySelector('label')) ? field.querySelector('label').innerText : '';
                if (secret.test(join([fieldLabel]))) return null;
                return classify(join([own, input.className, fieldLabel]));
              };
              const usable = (input) => !input.disabled && !input.readOnly && !skipTypes.includes((input.type || '').toLowerCase()) &&
                !input.closest('#fakeInput') && !/^fake/i.test(input.name || '') && !/^fake/i.test(input.id || '') &&
                input.getClientRects().length > 0 && getComputedStyle(input).visibility !== 'hidden';
              const fire = (input, type) => {
                const event = (type === 'focus' || type === 'blur') ? new FocusEvent(type, { bubbles: false }) : new Event(type, { bubbles: true });
                input.dispatchEvent(event);
              };
              // What was filled: { value, fills, since, left } per element, kept here and not on the element.
              const records = new Map();
              const fills = { id: 0, birth: 0 };
              // Inputs the holder typed in (trusted events only). A new element in the place of one is theirs as well.
              const typed = new Map();
              for (const type of ['keydown', 'beforeinput', 'input', 'paste']) {
                document.addEventListener(type, (e) => {
                  if (e.isTrusted && e.target && e.target.tagName === 'INPUT') typed.set(e.target, kind(e.target));
                }, true);
              }
              const holders = (input, k) => typed.has(input) || Array.from(typed).some(([i, t]) => t === k && !i.isConnected);
              // A click next to a filled input may be its clear button: emptied after that, it stays empty. A click
              // anywhere may pick another value (a date picker), which then stays.
              let clicked = 0;
              document.addEventListener('click', (e) => {
                if (!e.isTrusted) return;
                clicked = Date.now();
                for (const [input, record] of records) {
                  const box = input.closest(fieldBox) || input.parentElement;
                  if (box && box.contains(e.target) && holds(input, record.value)) record.left = true;
                }
              }, true);
              const setValue = (input, value) => {
                const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
                if (setter && setter.set) setter.set.call(input, value); else input.value = value;
              };
              const typeKeys = (input, value) => {
                setValue(input, '');
                input.setAttribute('data-value', '');
                for (const key of value) {
                  const code = (/[0-9]/.test(key) ? 'Digit' : 'Key') + key;
                  const init = { key, code, keyCode: key.charCodeAt(0), which: key.charCodeAt(0), bubbles: true, cancelable: true };
                  input.dispatchEvent(new KeyboardEvent('keydown', init));
                  setValue(input, input.value + key);
                  input.dispatchEvent(new InputEvent('input', { data: key, inputType: 'insertText', bubbles: true }));
                  input.dispatchEvent(new KeyboardEvent('keyup', init));
                }
              };
              const same = (a, b) => a.replace(/[^0-9a-z]/gi, '').toUpperCase() === b.toUpperCase();
              // The page still shows something, and where it keeps the real value apart, that is the one filled in.
              const holds = (input, value) => {
                const kept = input.getAttribute('data-value');
                return !!input.value && (kept === null || same(kept, value));
              };
              const fill = (input, value, byKeys) => {
                fire(input, 'focus');
                if (byKeys) typeKeys(input, value);
                if (!byKeys || !input.value) setValue(input, value);
                if (!same(input.getAttribute('data-value') || '', value)) input.setAttribute('data-value', value);
                if (!byKeys) fire(input, 'input');
                fire(input, 'change');
                fire(input, 'blur');
              };
              const pass = () => {
                let held = 0;
                let settled = true;
                for (const input of document.querySelectorAll('input')) {
                  if (!usable(input)) continue;
                  const k = kind(input);
                  if (!k || holders(input, k)) continue;
                  let record = records.get(input);
                  if (record && holds(input, record.value)) {
                    held++;
                    if (Date.now() - record.since < 1400) settled = false;
                    continue;
                  }
                  // A value the script did not put there belongs to the page or the holder.
                  if (!record && input.value) continue;
                  if (record && (record.left || (input.value && clicked >= record.since))) continue;
                  if (!record) {
                    let value = values[k];
                    const max = parseInt(input.getAttribute('maxlength') || '0', 10);
                    // A field limited to seven digits asks for the ROC date (yyyMMdd).
                    if (k === 'birth' && max === 7) value = String(parseInt(value.substring(0, 4), 10) - 1911).padStart(3, '0') + value.substring(4);
                    if (max > 0 && value.length > max) continue;
                    record = { value, fills: 0, since: 0, left: false };
                    records.set(input, record);
                  }
                  if (record.fills >= $MAX_FILLS || fills[k] >= $MAX_KIND_FILLS) continue;
                  record.fills++;
                  fills[k]++;
                  record.since = Date.now();
                  settled = false;
                  fill(input, record.value, record.fills % 2 === 0);
                }
                return settled ? held : 0;
              };
              let until = 0;
              let timer = null;
              // Running the script again on the same page only looks again and watches for longer.
              window.__diwMyData = (ms) => {
                until = Date.now() + ms;
                if (timer === null) {
                  timer = setInterval(() => {
                    if (Date.now() < until) { pass(); return; }
                    clearInterval(timer);
                    timer = null;
                  }, 500);
                }
                return pass();
              };
              return window.__diwMyData(watchMs);
            })();
        """.trimIndent()
    }
}
