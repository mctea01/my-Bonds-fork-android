package diw.wallet.core.zk.native

import diw.wallet.core.zk.LongfellowNative
import diw.wallet.core.zk.OpenAcAgeProver
import diw.wallet.core.zk.OpenAcAgeVerifier
import diw.wallet.core.zk.ZkAsset
import diw.wallet.core.zk.ZkAssetStore
import diw.wallet.core.zk.ZkBackend
import diw.wallet.core.zk.ZkEnvironment
import diw.wallet.core.zk.ZkErrors
import diw.wallet.core.zk.ZkNativeStatus
import diw.wallet.core.zk.ZkPdfAssets
import diw.wallet.core.zk.ZkPdfEngine
import diw.wallet.core.zk.ZkPlatformInfo
import diw.wallet.core.zk.ZkResult
import diw.wallet.core.zk.ffi.ZkException
import diw.wallet.core.zk.ffi.ZkFfi
import diw.wallet.core.zk.ffi.nativeInfo
import diw.wallet.core.zkpassport.NativeZkPassportVerifier
import diw.wallet.core.zkpassport.ZkPassportVerifier
import diw.wallet.core.profile.bonds.BondsLanLink
import diw.wallet.core.zktls.KtorZkTlsLan
import diw.wallet.core.zktls.NativeZkTlsEngine
import diw.wallet.core.zktls.ZkTlsEngine
import io.ktor.client.HttpClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.withContext

/**
 * The zero-knowledge environment where the Rust library is linked into the app and reached through the common
 * interface (iOS, and a Kotlin/Native computer build): asset store, OpenAC age proofs and their checks, zkPDF, and
 * zkTLS over the relay, verifier servers and, with [lan], straight over the local network, and zkPassport requests
 * checked on this device. Answering zkPassport requests with proofs made here still runs only in the JVM environment.
 */
class NativeZkEnvironment(
    private val dataDirectory: String,
    private val http: HttpClient,
    private val info: () -> ZkPlatformInfo,
    private val lan: BondsLanLink? = null,
) : ZkEnvironment, AutoCloseable {
    private val opened = lazy { runCatching { FileZkAssetStore.bundled(zkDir(ZkFiles.path(dataDirectory, "zk-assets")), http) }.getOrNull() }
    private val store: FileZkAssetStore? by opened
    private var loaded: ZkNativeStatus? = null

    override suspend fun platformInfo(): ZkPlatformInfo = withContext(Dispatchers.IO) { info() }

    override suspend fun loadNative(): ZkResult<ZkNativeStatus> = withContext(Dispatchers.IO) {
        loaded?.let { return@withContext ZkResult.Ok(it) }
        val longfellow = if (LongfellowNative.unavailableReason() == null) setOf(ZkBackend.LONGFELLOW) else emptySet()
        val rust = if (!ZkFfi.installed) null else try {
            nativeInfo()
        } catch (_: ZkException) {
            null
        }
        if (rust == null && longfellow.isEmpty()) return@withContext ZkErrors.unsupported
        val backends = rust?.features.orEmpty().mapNotNull { feature ->
            when (feature) {
                "zkpdf" -> ZkBackend.NOIR_ULTRAHONK
                "tlsn" -> ZkBackend.TLSN
                "openac" -> ZkBackend.OPENAC_SPARTAN2
                else -> null
            }
        }.toSet() + longfellow
        ZkResult.Ok(ZkNativeStatus(backends, rust?.crateVersion.orEmpty()).also { loaded = it })
    }

    override val catalog: List<ZkAsset> get() = store?.assets.orEmpty()

    override val assets: ZkAssetStore? get() = store

    override val ageProver: OpenAcAgeProver? by lazy {
        store?.let { OpenAcAgeNativeProver(it, zkDir(ZkFiles.path(dataDirectory, "zk-work")), zkDir(ZkFiles.path(dataDirectory, "zk-cache"))) }
    }

    override val ageVerifier: OpenAcAgeVerifier? by lazy { store?.let { OpenAcAgeNativeVerifier(it, zkDir(ZkFiles.path(dataDirectory, "zk-verify"))) } }

    override val pdf: ZkPdfEngine? by lazy { store?.let { ZkPdfNativeEngine(it) } }

    /** The zkPDF asset folder once its full CRS is installed, so a zkPassport check leaves zkPDF proving working. */
    private fun crsDirectory(): ZkDir? =
        store?.let { st -> ZkPdfAssets.CRS.map { st.installedPath(it) ?: return@let null }.first().let(ZkFiles::parent)?.let(::zkDir) }

    private suspend fun ultraHonkReady(): Boolean =
        (loadNative() as? ZkResult.Ok)?.value?.backends?.contains(ZkBackend.NOIR_ULTRAHONK) == true

    override val zkPassport: ZkPassportVerifier by lazy {
        NativeZkPassportVerifier(http, zkDir(ZkFiles.path(dataDirectory, "zkpassport-cache")), ::crsDirectory, ::ultraHonkReady)
    }

    override val tls: ZkTlsEngine by lazy {
        // Local network connections through ktor-network sockets when the platform lists its network cards ([lan]).
        NativeZkTlsEngine(http, { lan?.localAddresses() ?: emptyList() }, { lan?.preferred(it) ?: it }, lan?.let { KtorZkTlsLan() }) {
            (loadNative() as? ZkResult.Ok)?.value?.backends?.contains(ZkBackend.TLSN) == true
        }
    }

    override fun close() {
        if (opened.isInitialized()) store?.close()
    }
}
