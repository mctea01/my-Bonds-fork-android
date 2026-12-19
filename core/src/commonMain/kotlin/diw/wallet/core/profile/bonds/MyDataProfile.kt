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
     * aria-label or label mentions them; it returns how many inputs it filled and can run again (a filled input is
     * marked and never filled twice, so a value the holder cleared stays cleared). The page is never given anything
     * else.
     *
     * MyData's sign-in form is built against autofill, so typing is replayed the way the site expects:
     * - Decoy inputs (inside `#fakeInput`, or named fake...) that the page swaps out after a second are skipped. The
     *   real ID number input that takes a decoy's place can be a password input (its eye button shows the value), so
     *   password inputs are filled too when their label names the ID number or birth date; other password inputs
     *   are never touched, since only those two kinds are filled.
     * - The site keeps the real value in `data-value` and shows a masked one ("A12345****"); its own keyup handler
     *   builds `data-value` one typed key at a time and ignores a value set by script. The script therefore sends
     *   focus, sets the value and `data-value`, sends input and change, then blur, whose handler masks the shown value
     *   and keeps the real one, exactly as after typing and leaving the field.
     * - The form can appear after the page has loaded (tabs, dialogs), so the script also watches the page for two
     *   minutes and fills inputs that show up later.
     */
    fun autofillScript(idNumber: String, birthDate: String): String {
        val id = JsonPrimitive(idNumber).toString()
        val birth = JsonPrimitive(birthDate).toString()
        return """
            (() => {
              const values = { id: $id, birth: $birth };
              const skipTypes = ['hidden','file','checkbox','radio','submit','button','search'];
              const kind = (input) => {
                const labels = input.labels ? Array.from(input.labels).map(l => l.innerText) : [];
                const field = input.closest('.form-group, .form-item, .field, .row, .input-wrap');
                const fieldLabel = (field && field.querySelector('label')) ? field.querySelector('label').innerText : '';
                const hint = [input.id, input.name, input.className, input.placeholder, input.getAttribute('aria-label'), ...labels, fieldLabel]
                  .filter(Boolean).join(' ').toLowerCase();
                if (/birth|生日|出生|yyyy.?mm.?dd|19880101|0770101/.test(hint)) return 'birth';
                if (/身分證|身份證|統一編號|national.?id|citizen.?id|\bpid\b|\buid\b|trueuid/.test(hint)) return 'id';
                return null;
              };
              const usable = (input) => !input.disabled && !input.readOnly && !skipTypes.includes((input.type || '').toLowerCase()) &&
                !input.closest('#fakeInput') && !/^fake/i.test(input.name || '') && !/^fake/i.test(input.id || '') &&
                input.getClientRects().length > 0 && getComputedStyle(input).visibility !== 'hidden';
              const fire = (input, type) => {
                const event = (type === 'focus' || type === 'blur') ? new FocusEvent(type, { bubbles: false }) : new Event(type, { bubbles: true });
                input.dispatchEvent(event);
              };
              const fill = () => {
                let filled = 0;
                for (const input of document.querySelectorAll('input')) {
                  if (input.dataset.diwFilled || !usable(input)) continue;
                  const k = kind(input);
                  // A password-type input is filled only when it names the ID number or birth date: MyData's real
                  // ID input hides what is typed (the eye button shows it) and takes the decoy's place.
                  if (!k || input.value) continue;
                  let value = values[k];
                  const max = parseInt(input.getAttribute('maxlength') || '0', 10);
                  // A field limited to seven digits asks for the ROC date (yyyMMdd).
                  if (k === 'birth' && max === 7) value = String(parseInt(value.substring(0, 4), 10) - 1911).padStart(3, '0') + value.substring(4);
                  if (max > 0 && value.length > max) continue;
                  input.dataset.diwFilled = '1';
                  fire(input, 'focus');
                  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value');
                  if (setter && setter.set) setter.set.call(input, value); else input.value = value;
                  input.setAttribute('data-value', value);
                  fire(input, 'input');
                  fire(input, 'change');
                  fire(input, 'blur');
                  filled++;
                }
                return filled;
              };
              const count = fill();
              if (!window.__diwMyDataWatch) {
                window.__diwMyDataWatch = new MutationObserver(() => {
                  clearTimeout(window.__diwMyDataTimer);
                  window.__diwMyDataTimer = setTimeout(fill, 300);
                });
                window.__diwMyDataWatch.observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ['class', 'style'] });
                setTimeout(() => { window.__diwMyDataWatch.disconnect(); }, 120000);
              }
              return count;
            })();
        """.trimIndent()
    }
}
