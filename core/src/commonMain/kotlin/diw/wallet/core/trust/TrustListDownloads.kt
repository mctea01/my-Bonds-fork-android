package diw.wallet.core.trust

import io.ktor.client.HttpClient

/** Downloads and checks the Adobe AATL and the EU trusted lists (docs/design: trust anchors). */
expect object TrustListDownloads {
    suspend fun aatl(client: HttpClient, previous: TrustListSnapshot?): TrustListSnapshot

    suspend fun eutl(client: HttpClient, previous: TrustListSnapshot?): TrustListSnapshot
}
