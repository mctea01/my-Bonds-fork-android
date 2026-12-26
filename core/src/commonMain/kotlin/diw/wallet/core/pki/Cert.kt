package diw.wallet.core.pki

import diw.wallet.core.x509.Der
import diw.wallet.core.x509.X509Names
import kotlin.io.encoding.Base64
import kotlin.time.Instant

/**
 * An X.509 certificate read for signature checking (RFC 5280): the signed part, names, serial, key, validity and the
 * extensions the checks need. Display details come from [diw.wallet.core.x509.X509Details].
 */
class Cert private constructor(
    val der: ByteArray,
    val tbs: ByteArray,
    val signatureAlgorithm: ByteArray,
    val signature: ByteArray,
    /** The serial number's INTEGER content octets. */
    val serial: ByteArray,
    val issuer: ByteArray,
    val subject: ByteArray,
    val notBefore: Instant,
    val notAfter: Instant,
    val spki: ByteArray,
    private val extensions: Map<String, ByteArray>,
) {
    fun extension(oid: String): ByteArray? = extensions[oid]

    val serialHex: String get() = Names.serialHex(serial)

    /** The subjectPublicKey BIT STRING bytes (what an OCSP issuerKeyHash covers). */
    val publicKeyBits: ByteArray get() = Der.parse(spki).children()[1].bitStringBytes()

    val subjectKeyId: ByteArray? get() = extensions[X509Names.SUBJECT_KEY_IDENTIFIER]?.let { runCatching { Der.parse(it).content }.getOrNull() }

    fun validAt(at: Instant): Boolean = at >= notBefore && at <= notAfter

    /** Whether [issuer] signed this certificate: its subject is this certificate's issuer and the signature verifies. */
    fun issuedBy(issuer: Cert): Boolean =
        Names.equal(this.issuer, issuer.subject) && Signatures.verify(issuer.spki, signatureAlgorithm, tbs, signature) == true

    val selfSigned: Boolean get() = Names.equal(issuer, subject) && issuedBy(this)

    /** http(s) caIssuers URLs of the Authority Information Access extension. */
    val caIssuers: List<String> get() = accessUrls("1.3.6.1.5.5.7.48.2")

    /** http(s) OCSP responder URLs of the Authority Information Access extension. */
    val ocspUrls: List<String> get() = accessUrls("1.3.6.1.5.5.7.48.1")

    private fun accessUrls(method: String): List<String> = runCatching {
        val aia = extensions[X509Names.AUTHORITY_INFO_ACCESS] ?: return emptyList()
        Der.parse(aia).children().mapNotNull { ad ->
            val p = ad.children()
            if (p[0].oid() != method || !p[1].isContext(6)) null else p[1].content.decodeToString()
        }.filter { it.startsWith("http://") || it.startsWith("https://") }
    }.getOrDefault(emptyList())

    /** http(s) full names of the CRL distribution points. */
    val crlUrls: List<String> get() = runCatching {
        val dp = extensions[X509Names.CRL_DISTRIBUTION_POINTS] ?: return emptyList()
        Der.parse(dp).children().flatMap { point ->
            point.children().filter { it.isContext(0) }.flatMap { name ->
                // DistributionPointName [0] fullName [0] GeneralNames.
                val full = name.children().firstOrNull { it.isContext(0) } ?: return@flatMap emptyList()
                full.children().filter { it.isContext(6) }.map { it.content.decodeToString() }
            }
        }.filter { it.startsWith("http://") || it.startsWith("https://") }.distinct()
    }.getOrDefault(emptyList())

    override fun equals(other: Any?): Boolean = other is Cert && der.contentEquals(other.der)
    override fun hashCode(): Int = der.contentHashCode()

    companion object {
        fun parse(der: ByteArray): Cert {
            val root = Der.parse(der)
            val parts = root.children()
            require(parts.size == 3) { "A certificate has three elements" }
            val tbs = parts[0].children()
            var i = if (tbs[0].isContext(0)) 1 else 0
            val serial = tbs[i++].content
            i++ // signature algorithm inside the TBS
            val issuer = tbs[i++].encoded
            val validity = tbs[i++].children()
            val subject = tbs[i++].encoded
            val spki = tbs[i++].encoded
            val ext = HashMap<String, ByteArray>()
            while (i < tbs.size) {
                val e = tbs[i++]
                if (e.isContext(3)) for (x in e.inner().children()) {
                    val f = x.children()
                    ext.getOrPut(f[0].oid()) { f.last().content }
                }
            }
            return Cert(der, parts[0].encoded, parts[1].encoded, parts[2].bitStringBytes(), serial, issuer, subject,
                validity[0].time(), validity[1].time(), spki, ext)
        }

        fun orNull(der: ByteArray): Cert? = runCatching { parse(der) }.getOrNull()

        /** The DER certificates in [data]: DER, one or more PEM blocks, or a PKCS#7 certs-only bundle. */
        fun allIn(data: ByteArray): List<ByteArray> {
            val text = runCatching { data.decodeToString() }.getOrNull()
            if (text != null && "-----BEGIN CERTIFICATE-----" in text) {
                return PEM.findAll(text).mapNotNull { m -> runCatching { Base64.Mime.decode(m.groupValues[1]) }.getOrNull() }.toList()
            }
            if (orNull(data) != null) return listOf(data)
            return runCatching { CmsSignedData.parse(data).certificates }.getOrDefault(emptyList())
        }

        private val PEM = Regex("-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\\s]+)-----END CERTIFICATE-----")
    }
}

/** Distinguished name comparison and text (RFC 5280 7.1, RFC 4514). */
object Names {
    /** The same name: equal encodings, or the same attributes with case and inner spaces ignored (as X500Name compares). */
    fun equal(a: ByteArray, b: ByteArray): Boolean {
        if (a.contentEquals(b)) return true
        val x = runCatching { rdns(a) }.getOrNull() ?: return false
        val y = runCatching { rdns(b) }.getOrNull() ?: return false
        if (x.size != y.size) return false
        for (i in x.indices) {
            if (x[i].size != y[i].size) return false
            val left = x[i].map { it.first to normalize(it.second) }.sortedBy { it.first + "=" + it.second }
            val right = y[i].map { it.first to normalize(it.second) }.sortedBy { it.first + "=" + it.second }
            if (left != right) return false
        }
        return true
    }

    private fun normalize(v: String): String = v.trim().lowercase().replace(Regex("\\s+"), " ")

    /** The RDNs of a DER Name as (attribute OID, value) lists. */
    fun rdns(name: ByteArray): List<List<Pair<String, String>>> = Der.parse(name).children().map { set ->
        set.children().map { atv ->
            val p = atv.children()
            p[0].oid() to (if (p[1].isString) p[1].string() else "#" + Der.hex(p[1].encoded))
        }
    }

    /** The first value of attribute [oid] (most specific last, as CN is usually read). */
    fun first(name: ByteArray, oid: String): String? = runCatching { rdns(name).flatten().firstOrNull { it.first == oid }?.second }.getOrNull()

    fun cn(name: ByteArray): String? = first(name, "2.5.4.3")

    /** The name as Bouncy Castle prints it (RDNs in encoding order, short attribute names), so reports read the same on every platform. */
    fun text(name: ByteArray): String = runCatching {
        rdns(name).joinToString(",") { rdn -> rdn.joinToString("+") { (oid, v) -> (SHORT[oid] ?: oid) + "=" + escape(v) } }
    }.getOrDefault("")

    private fun escape(v: String): String {
        val sb = StringBuilder()
        for ((i, ch) in v.withIndex()) {
            if (ch in ",\"\\+=<>;" || (i == 0 && (ch == '#' || ch == ' ')) || (i == v.length - 1 && ch == ' ')) sb.append('\\')
            sb.append(ch)
        }
        return sb.toString()
    }

    /** A serial number's INTEGER content as Java BigInteger.toString(16) prints it. */
    fun serialHex(serial: ByteArray): String {
        var start = 0
        while (start < serial.size - 1 && serial[start].toInt() == 0) start++
        val hex = Der.hex(serial.copyOfRange(start, serial.size)).trimStart('0')
        return hex.ifEmpty { "0" }
    }

    /** Whether two serial INTEGER contents are the same number. */
    fun sameSerial(a: ByteArray, b: ByteArray): Boolean = serialHex(a) == serialHex(b)

    private val SHORT = mapOf(
        "2.5.4.3" to "CN", "2.5.4.6" to "C", "2.5.4.7" to "L", "2.5.4.8" to "ST", "2.5.4.10" to "O", "2.5.4.11" to "OU",
        "2.5.4.5" to "SERIALNUMBER", "2.5.4.9" to "STREET", "2.5.4.12" to "T", "2.5.4.4" to "SURNAME", "2.5.4.42" to "GIVENNAME",
        "2.5.4.43" to "INITIALS", "2.5.4.44" to "GENERATION", "2.5.4.46" to "DN", "2.5.4.65" to "PSEUDONYM", "2.5.4.97" to "organizationIdentifier",
        "2.5.4.17" to "PostalCode", "2.5.4.15" to "BusinessCategory", "2.5.4.13" to "DESCRIPTION", "2.5.4.16" to "PostalAddress",
        "2.5.4.20" to "TelephoneNumber", "2.5.4.41" to "NAME", "2.5.4.45" to "UniqueIdentifier", "2.5.4.54" to "DMD",
        "1.2.840.113549.1.9.1" to "E", "0.9.2342.19200300.100.1.25" to "DC", "0.9.2342.19200300.100.1.1" to "UID",
        "1.3.6.1.5.5.7.9.1" to "DateOfBirth", "1.3.6.1.5.5.7.9.2" to "PlaceOfBirth", "1.3.6.1.5.5.7.9.3" to "Gender",
        "1.3.6.1.5.5.7.9.4" to "CountryOfCitizenship", "1.3.6.1.5.5.7.9.5" to "CountryOfResidence",
        "1.2.840.113549.1.9.2" to "unstructuredName", "1.2.840.113549.1.9.8" to "unstructuredAddress",
        "1.3.36.8.3.14" to "NameAtBirth", "1.3.6.1.4.1.311.60.2.1.3" to "JurisdictionCountry",
        "1.3.6.1.4.1.311.60.2.1.2" to "JurisdictionState", "1.3.6.1.4.1.311.60.2.1.1" to "JurisdictionLocality",
        "2.5.4.51" to "HouseIdentifier", "2.5.4.18" to "PostOfficeBox", "2.5.4.26" to "RegisteredAddress", "2.5.4.67" to "Role",
    )
}
