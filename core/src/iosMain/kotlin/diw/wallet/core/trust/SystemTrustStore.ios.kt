package diw.wallet.core.trust

import diw.wallet.core.pki.Cert
import diw.wallet.core.pki.Names
import kotlinx.cinterop.BetaInteropApi
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.ptr
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.value
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import org.multipaz.crypto.X509Cert
import org.multipaz.util.toByteArray
import org.multipaz.util.toNSData
import platform.CoreFoundation.CFArrayCreateMutable
import platform.CoreFoundation.CFArrayAppendValue
import platform.CoreFoundation.CFArrayGetCount
import platform.CoreFoundation.CFArrayGetValueAtIndex
import platform.CoreFoundation.CFDataRef
import platform.CoreFoundation.CFErrorRefVar
import platform.CoreFoundation.CFRelease
import platform.CoreFoundation.CFTypeRef
import platform.CoreFoundation.kCFTypeArrayCallBacks
import platform.Foundation.CFBridgingRelease
import platform.Foundation.CFBridgingRetain
import platform.Foundation.NSData
import platform.Security.SecCertificateCopyData
import platform.Security.SecCertificateCreateWithData
import platform.Security.SecCertificateRef
import platform.Security.SecPolicyCreateBasicX509
import platform.Security.SecTrustCopyCertificateChain
import platform.Security.SecTrustCreateWithCertificates
import platform.Security.SecTrustEvaluateWithError
import platform.Security.SecTrustRefVar
import platform.Security.SecTrustSetVerifyDate
import platform.CoreFoundation.CFDateCreate
import platform.CoreFoundation.kCFAbsoluteTimeIntervalSince1970
import kotlin.time.Instant

/**
 * iOS does not let apps list the system root store, so [anchors] is empty; [anchorOf] asks the system (SecTrust with
 * the basic X.509 policy) whether a chain ends at one of its roots and which.
 */
@OptIn(ExperimentalForeignApi::class, BetaInteropApi::class)
actual object SystemTrustStore {
    actual fun anchors(): List<X509Cert> = emptyList()

    actual fun anchorOf(chain: List<X509Cert>, at: Instant): X509Cert? {
        if (chain.isEmpty()) return null
        val certs = CFArrayCreateMutable(null, chain.size.toLong(), kCFTypeArrayCallBacks.ptr) ?: return null
        val refs = ArrayList<SecCertificateRef>()
        try {
            for (c in chain) {
                val data: CFDataRef? = CFBridgingRetain(c.encoded.toByteArray().toNSData())?.reinterpret()
                val ref = SecCertificateCreateWithData(null, data)
                data?.let { CFRelease(it) }
                if (ref == null) return null
                refs += ref
                CFArrayAppendValue(certs, ref)
            }
            val policy = SecPolicyCreateBasicX509() ?: return null
            memScoped {
                val trust = alloc<SecTrustRefVar>()
                if (SecTrustCreateWithCertificates(certs, policy, trust.ptr) != 0) { CFRelease(policy); return null }
                val t = trust.value ?: run { CFRelease(policy); return null }
                val date = CFDateCreate(null, at.epochSeconds.toDouble() - kCFAbsoluteTimeIntervalSince1970)
                SecTrustSetVerifyDate(t, date)
                val error = alloc<CFErrorRefVar>()
                val ok = SecTrustEvaluateWithError(t, error.ptr)
                var result: X509Cert? = null
                if (ok) {
                    val path = SecTrustCopyCertificateChain(t)
                    if (path != null) {
                        val n = CFArrayGetCount(path)
                        if (n > 0) {
                            val root: SecCertificateRef? = CFArrayGetValueAtIndex(path, n - 1)?.reinterpret()
                            val der = root?.let { SecCertificateCopyData(it) }
                            if (der != null) result = X509Cert(ByteString((CFBridgingRelease(der) as NSData).toByteArray()))
                        }
                        CFRelease(path)
                    }
                }
                error.value?.let { CFRelease(it) }
                date?.let { CFRelease(it) }
                CFRelease(t)
                CFRelease(policy)
                return result
            }
        } finally {
            refs.forEach { CFRelease(it) }
            CFRelease(certs)
        }
    }
}

/**
 * Path validation in pure Kotlin (no platform PKIX on iOS): the chain, or a leading part of it, must be signed in turn
 * and end at an anchor, every certificate valid at the time, every issuer a CA. Names must chain at every step, and the anchor's
 * key must verify the last certificate. Revocation is checked elsewhere, as on the other platforms.
 */
actual object Pkix {
    actual fun anchorOf(chain: List<X509Cert>, anchors: List<X509Cert>, at: Instant, bouncyCastle: Boolean): X509Cert? {
        if (chain.isEmpty() || anchors.isEmpty()) return null
        val first = chain.first()
        if (first in anchors) return first.takeIf { at in it.validityNotBefore..it.validityNotAfter }
        val path = chain.takeWhile { it !in anchors }
        for (n in path.size downTo 1) {
            val p = path.subList(0, n)
            if (!validPath(p, at)) continue
            val last = p.last()
            val lastIssuer = Cert.orNull(last.encoded.toByteArray())?.issuer ?: continue
            // Names match as RFC 5280 7.1 compares them (case, spacing and string type aside), as JDK PKIX and OpenSSL do.
            val anchor = anchors.firstOrNull { a ->
                val subject = Cert.orNull(a.encoded.toByteArray())?.subject ?: return@firstOrNull false
                Names.equal(subject, lastIssuer) && at in a.validityNotBefore..a.validityNotAfter && signedBy(last, a)
            }
            if (anchor != null) return anchor
        }
        return null
    }

    private fun validPath(path: List<X509Cert>, at: Instant): Boolean {
        for (i in path.indices) {
            val c = path[i]
            if (at !in c.validityNotBefore..c.validityNotAfter) return false
            if (i + 1 < path.size) {
                val issuer = path[i + 1]
                val bc = runCatching { issuer.basicConstraints }.getOrNull()
                if (bc == null || !bc.first) return false
                // Each certificate's issuer must name the next one's subject, not only verify under its key: two CAs
                // can share a key under different names (RFC 5280 6.1.3 (a)(4)).
                val childIssuer = Cert.orNull(c.encoded.toByteArray())?.issuer ?: return false
                val issuerSubject = Cert.orNull(issuer.encoded.toByteArray())?.subject ?: return false
                if (!Names.equal(issuerSubject, childIssuer)) return false
                if (!signedBy(c, issuer)) return false
            }
        }
        return true
    }

    actual fun signedBy(child: X509Cert, issuer: X509Cert): Boolean =
        runCatching { runBlocking { child.verify(issuer.publicKey) } }.isSuccess
}
