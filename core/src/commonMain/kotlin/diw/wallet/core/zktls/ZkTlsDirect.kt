package diw.wallet.core.zktls

import diw.wallet.core.i18n.ct
import diw.wallet.core.util.ProtocolException
import diw.wallet.core.zk.ffi.ZkException
import diw.wallet.core.zk.ffi.ZkFfi
import diw.wallet.core.zk.ffi.tlsFetch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.IO
import kotlinx.coroutines.withContext
import kotlin.time.Clock

/**
 * The holder's own query of a verification page, without a verifier: this device makes the planner's exact request
 * over an ordinary TLS connection and reads the page with the profile's rules. It proves nothing to anyone else; what
 * it read can only be kept as this wallet's own statement (WebProofCredentials.VCT_RECORD, a device record, not a
 * zero-knowledge proof). The inputs stay in the request bytes and are never kept.
 *
 * The Rust library's TLS client (rustls with the platform's trust store) goes first; where it is not loaded or does
 * not serve the platform (Android), the platform's own client ([ZkTlsPlatformFetch]).
 */
object ZkTlsDirect {
    private const val TIMEOUT_MS = 30_000L

    /**
     * Sends [request] to the site of [profile] and returns the whole response. The site's certificate must chain to a
     * root of the platform or to one of [extraRoots] (DER), and its name must match the profile's host.
     */
    suspend fun fetch(profile: ZkTlsProfile, request: ByteArray, extraRoots: List<ByteArray>): ZkTlsFetched {
        if (ZkFfi.installed) {
            try {
                val r = withContext(Dispatchers.IO) {
                    tlsFetch(profile.host, profile.port.toUShort(), request, profile.limits.maxRecv.toULong(), extraRoots, TIMEOUT_MS.toULong())
                }
                return ZkTlsFetched(r.received, r.certChain, r.cipherSuite, r.protocol, Clock.System.now().epochSeconds)
            } catch (e: ZkException.InvalidInput) {
                val kind = e.reason.substringBefore(':')
                val detail = e.reason.substringAfter(": ", "")
                if (kind == "untrusted") throw ProtocolException("untrusted_server", ct("core_zkd_tls", profile.host, detail), e)
                throw ProtocolException("unavailable", ct("core_zkd_unreachable", profile.host, detail), e)
            } catch (_: ZkException) {
                // Not on this platform (Android) or an older library: the platform's client below.
            }
        }
        return ZkTlsPlatformFetch.fetch(profile, request, extraRoots)
    }
}

/** The platform's TLS client for [ZkTlsDirect] (JSSE on the JVM and Android; none on iOS, which has the Rust one). */
expect object ZkTlsPlatformFetch {
    suspend fun fetch(profile: ZkTlsProfile, request: ByteArray, extraRoots: List<ByteArray>): ZkTlsFetched
}

/** A response read over this device's own TLS connection. */
class ZkTlsFetched(
    val received: ByteArray,
    val certChainDer: List<ByteArray>,
    val cipherSuite: String?,
    val protocol: String?,
    val time: Long,
)

/** Reading a fetched page the way a verifier would: only the parts the planner reveals, with the same rules. */
object ZkTlsDirectRead {
    fun outcome(profile: ZkTlsProfile, request: ByteArray, fetched: ZkTlsFetched, purpose: String): ZkTlsOutcome {
        if (fetched.received.size > profile.limits.maxRecv) {
            throw ProtocolException("invalid_response", ct("core_zkp_recv_limit", profile.limits.maxRecv))
        }
        val fields = profile.fields.map { it.name }
        val plan = ZkTlsPlanner.receivedReveal(profile, fields, fetched.received)
        val seen = ZkTlsHolder.masked(profile.host, fetched.certChainDer, fetched.time, request, fetched.received,
            ZkTlsPlanner.sentReveal(profile, request), plan.received)
        // A request object only names the fields to read; nothing of it leaves this device.
        val session = ZkTlsSessionRequest.create(listOf(ZkTlsTransport.Lan("192.168.0.1", 1)), ByteArray(32), profile, fields, purpose)
        return ZkTlsCheck.check(session, profile, seen)
    }
}
