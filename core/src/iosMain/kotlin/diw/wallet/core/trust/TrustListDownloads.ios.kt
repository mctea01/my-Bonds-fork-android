package diw.wallet.core.trust

import diw.wallet.core.ios.iosUnsupported
import io.ktor.client.HttpClient

/** iOS: the lists are signed PDF (AATL) and XML signatures (EUTL), which need the JVM's CMS and XML code. */
actual object TrustListDownloads {
    actual suspend fun aatl(client: HttpClient, previous: TrustListSnapshot?): TrustListSnapshot = iosUnsupported("Adobe AATL")

    actual suspend fun eutl(client: HttpClient, previous: TrustListSnapshot?): TrustListSnapshot = iosUnsupported("EUTL")
}
