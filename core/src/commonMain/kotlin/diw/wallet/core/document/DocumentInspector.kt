package diw.wallet.core.document

import diw.wallet.core.did.DidDocument
import diw.wallet.core.status.CredentialStatus
import diw.wallet.core.trust.TrustDecision
import diw.wallet.core.trust.TrustRole
import org.multipaz.crypto.X509Cert
import kotlinx.serialization.json.JsonObject
import kotlin.time.Clock
import kotlin.time.Instant

/**
 * What the document inspector needs from the wallet: trust decisions for signer and time-stamp chains, and (when
 * the wallet is online and allows it) the issuer certificates that a certificate's AIA extension points to.
 */
interface DocumentTrustSource {
    /** Trust of [chain] (leaf first) in [role] at [at]: [TrustRole.DOCUMENT] for signers, [TrustRole.TSA] for time stamps. */
    suspend fun decide(role: TrustRole, chain: List<X509Cert>, at: Instant): TrustDecision

    /** Certificates published at an AIA caIssuers URL (DER or PKCS#7 certs-only); empty when offline or not allowed. */
    suspend fun fetchIssuerCertificates(url: String): List<ByteArray>

    /** A CRL published at a certificate's CRL distribution point (DER); null when offline, not allowed or failed. */
    suspend fun fetchRevocationList(url: String): ByteArray? = null

    /** Trusted certificates (anchors) that may sign the CRLs of [role] signers under the same name, in DER. */
    suspend fun revocationSigners(role: TrustRole): List<ByteArray> = emptyList()

    /**
     * Intermediate certificates (built in and imported) and built-in roots that are offered for import, in DER: they
     * complete chains whose signatures leave issuers out. They never make a chain trusted by themselves.
     */
    suspend fun knownCertificates(): List<ByteArray> = emptyList()

    /**
     * OpenPGP certificates the user added (imported files, keys looked up and confirmed, their own OpenPGP card):
     * OpenPGP has no X.509 roots, so a signature is checked only against these keys.
     */
    suspend fun openPgpKeys(): List<diw.wallet.core.document.pgp.OpenPgpTrustedKey> = emptyList()

    /**
     * The DID document of [did], for the issuer of a CAWG identity claims aggregation credential. Throws a
     * [diw.wallet.core.util.ProtocolException] with code unsupported_did for a method the wallet does not resolve,
     * any other exception when the document cannot be fetched or read.
     */
    suspend fun resolveDid(did: String): DidDocument =
        throw diw.wallet.core.util.ProtocolException("unsupported_did", "DID resolution is not available here")

    /** Trust of a DID in [role] ([diw.wallet.core.trust.DidTrust]); null when no source knows it. */
    suspend fun decideDid(did: String, role: TrustRole): TrustDecision? = null

    /** The credentialStatus of a W3C credential issued by [issuer]; null when status is not checked here. */
    suspend fun w3cStatus(credential: JsonObject, issuer: String): CredentialStatus? = null
}

/**
 * Verifies the signatures of a stored file: PDF (PAdES, PKCS#7, document time stamps), CMS (.p7s with its
 * content, .p7m), XML signatures (XMLDSig, XAdES, including official documents), OFD seals and signatures
 * (GB/T 38540, GB/T 35275), ASiC-E containers and RFC 3161 tokens; and describes what it cannot verify (CMS
 * envelopes such as .asdt, OpenAttestation documents are checked by [diw.wallet.core.document.opencerts]).
 * Revocation is checked with the OCSP responses and CRLs embedded in the signature or the document only.
 */
expect object DocumentInspector {
    suspend fun inspect(
        bytes: ByteArray,
        fileName: String?,
        trust: DocumentTrustSource,
        /** Content of a detached signature (.p7s) when the user picked it. */
        detachedContent: ByteArray? = null,
        now: Instant = Clock.System.now(),
        /** Files of the same case by name, for the signing points of an online approval file (.si). */
        related: Map<String, ByteArray> = emptyMap(),
        /**
         * Retrieval of the external data of content credentials (C2PA 14.10.5) and of the manifests of live streams
         * (manifestUri), only when the user asked; null retrieves nothing.
         */
        externalData: diw.wallet.core.document.c2pa.C2paFetch? = null,
    ): DocumentReport

    /**
     * Checks the one PDF signature whose ByteRange is [byteRange] in a file whose signed bytes are partly withheld
     * (a zkPDF masked file): [sha256] is the proven digest of the signed ranges and stands for the file bytes. Trust,
     * validity, revocation, time stamps and later changes are checked as by [inspect]; the report lists only that
     * signature. Only SHA-256 CMS signatures (adbe.pkcs7.detached, ETSI.CAdES.detached) qualify.
     */
    suspend fun inspectWithheldPdf(
        bytes: ByteArray,
        byteRange: IntArray,
        sha256: ByteArray,
        trust: DocumentTrustSource,
        now: Instant = Clock.System.now(),
    ): DocumentReport

    /** Verifies an RFC 3161 token (or a response holding one) over [data] (the stored file). */
    suspend fun verifyTimestamp(token: ByteArray, data: ByteArray, trust: DocumentTrustSource): TimestampInfo

    /** Verifies an RFC 3161 token over data known only by its SHA-256 [sha256] (a derived credential's document). */
    suspend fun verifyTimestampDigest(token: ByteArray, sha256: ByteArray, trust: DocumentTrustSource): TimestampInfo

    /** DER of an RFC 3161 TimeStampReq for SHA-256 of [data], with a random nonce and certReq true. */
    fun timestampRequest(data: ByteArray): ByteArray

    /** The token of a TimeStampResp; throws with the TSA's status text when it was not granted. */
    fun timestampToken(response: ByteArray): ByteArray

    /** Content of an enveloping CMS signature (.p7m), or null when the signature is detached. */
    fun encapsulatedContent(cms: ByteArray): ByteArray?

    /** The seals of an OFD package's signatures as they show on its pages (empty for an unsigned or other file). */
    fun ofdStamps(bytes: ByteArray): List<diw.wallet.core.document.ofd.OfdStamp>
}
