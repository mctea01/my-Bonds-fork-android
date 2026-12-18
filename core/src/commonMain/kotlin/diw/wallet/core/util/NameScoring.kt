package diw.wallet.core.util

/**
 * Picks among the readings of a name whose encoding is not declared (ZIP entries without the UTF-8 flag): a wrong
 * legacy decoder often still succeeds (GBK bytes read as Big5 give rare symbols), so every reading is scored.
 */
object NameScoring {
    /** Characters a file name in Chinese plausibly has: ASCII, common CJK ideographs and CJK or full-width punctuation. */
    fun oddCharacters(s: String): Int = s.count { c ->
        !(c.code < 0x80 || c in '\u4E00'..'\u9FFF' || c in '\u3000'..'\u303F' || c in '\uFF00'..'\uFFEF' || c in '\u2010'..'\u2027')
    }

    /** The reading with the fewest unusual characters; the first wins a tie, so list the likeliest encoding first. */
    fun best(candidates: List<String>): String? = candidates.minByOrNull(::oddCharacters)
}
