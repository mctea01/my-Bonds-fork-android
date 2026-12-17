package diw.wallet.core.document.mrtd

import diw.wallet.core.x509.Der
import diw.wallet.core.x509.X509Names

/**
 * iOS: PACE key agreement, Active Authentication and master lists need the Bouncy Castle code of the JVM targets and
 * are not available yet, so chips are read with BAC only and their signatures are not checked here.
 */
actual object MrtdCrypto {
    actual fun standardDomain(id: Int): AgreementDomain? = null

    actual fun publicKeyDomain(spki: ByteArray): Pair<AgreementDomain, ByteArray>? = null

    actual fun verifyActiveAuthentication(spki: ByteArray, challenge: ByteArray, response: ByteArray, signatureOid: String?): String? = null

    actual fun describeKey(spki: ByteArray): String? = runCatching {
        val (algorithm, key) = Der.parse(spki).children().let { it[0].children() to it[1] }
        when (val oid = algorithm[0].oid()) {
            "1.2.840.113549.1.1.1" -> "RSA " + Der.parse(key.bitStringBytes()).children()[0].content.dropWhile { it == 0.toByte() }.size * 8
            "1.2.840.10045.2.1" -> "EC " + (algorithm.getOrNull(1)?.takeIf { it.isUniversal(6) }?.oid()?.let { X509Names.oid(it) ?: it } ?: "?")
            "1.2.840.10046.2.1", "1.2.840.113549.1.3.1" -> "DH"
            else -> oid
        }
    }.getOrNull()

    actual fun masterList(bytes: ByteArray): MasterList? = null

    /** ISO 3166-1 alpha-3 to alpha-2, as the JDK's locale data gives it (iOS has no alpha-3 lookup). */
    private val alpha2ByAlpha3: Map<String, String> by lazy {
        "ANDADAREAEAFGAFATGAGAIAAIALBALARMAMAGOAOATAAQARGARASMASAUTATAUSAUABWAWALAAXAZEAZBIHBABRBBBBGDBDBELBEBFABFBGRBGBHRBHBDIBIBENBJBLMBLBMUBMBRNBNBOLBOBESBQBRABRBHSBSBTNBTBVTBVBWABWBLRBYBLZBZCANCACCKCCCODCDCAFCFCOGCGCHECHCIVCICOKCKCHLCLCMRCMCHNCNCOLCOCRICRCUBCUCPVCVCUWCWCXRCXCYPCYCZECZDEUDEDJIDJDNKDKDMADMDOMDODZADZECUECESTEEEGYEGESHEHERIERESPESETHETFINFIFJIFJFLKFKFSMFMFROFOFRAFRGABGAGBRGBGRDGDGEOGEGUFGFGGYGGGHAGHGIBGIGRLGLGMBGMGINGNGLPGPGNQGQGRCGRSGSGSGTMGTGUMGUGNBGWGUYGYHKGHKHMDHMHNDHNHRVHRHTIHTHUNHUIDNIDIRLIEISRILIMNIMINDINIOTIOIRQIQIRNIRISLISITAITJEYJEJAMJMJORJOJPNJPKENKEKGZKGKHMKHKIRKICOMKMKNAKNPRKKPKORKRKWTKWCYMKYKAZKZLAOLALBNLBLCALCLIELILKALKLBRLRLSOLSLTULTLUXLULVALVLBYLYMARMAMCOMCMDAMDMNEMEMAFMFMDGMGMHLMHMKDMKMLIMLMMRMMMNGMNMACMOMNPMPMTQMQMRTMRMSRMSMLTMTMUSMUMDVMVMWIMWMEXMXMYSMYMOZMZNAMNANCLNCNERNENFKNFNGANGNICNINLDNLNORNONPLNPNRUNRNIUNUNZLNZOMNOMPANPAPERPEPYFPFPNGPGPHLPHPAKPKPOLPLSPMPMPCNPNPRIPRPSEPSPRTPTPLWPWPRYPYQATQAREUREROUROSRBRSRUSRURWARWSAUSASLBSBSYCSCSDNSDSWESESGPSGSHNSHSVNSISJMSJSVKSKSLESLSMRSMSENSNSOMSOSURSRSSDSSSTPSTSLVSVSXMSXSYRSYSWZSZTCATCTCDTDATFTFTGOTGTHATHTJKTJTKLTKTLSTLTKMTMTUNTNTONTOTURTRTTOTTTUVTVTWNTWTZATZUKRUAUGAUGUMIUMUSAUSURYUYUZBUZVATVAVCTVCVENVEVGBVGVIRVIVNMVNVUTVUWLFWFWSMWSYEMYEMYTYTZAFZAZMBZMZWEZW".chunked(5).associate { it.substring(0, 3) to it.substring(3) }
    }

    actual fun alpha2(code: String): String? = when (val c = code.trim('<', ' ').uppercase()) {
        "D" -> "DE"
        "RKS" -> "XK"
        else -> alpha2ByAlpha3[c]
    }
}
