package diw.wallet.core.util

/** Text in a named legacy encoding (Big5, GB 18030, ISO-8859-1, Shift_JIS...), as the platform decodes it. */
expect object TextCharsets {
    /** [bytes] in the encoding named [name] (an IANA name), or null when the name is unknown or the bytes are not valid in it. */
    fun decode(bytes: ByteArray, name: String): String?
}
