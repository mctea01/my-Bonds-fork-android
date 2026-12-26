package diw.wallet.core.trust

import io.ktor.client.HttpClient

/** Downloads and checks the Adobe AATL and the EU trusted lists (docs/design: trust anchors), on every platform. */
object TrustListDownloads {
    suspend fun aatl(client: HttpClient, previous: TrustListSnapshot?): TrustListSnapshot =
        TrustListLoader(client, parallelism = 2).aatl(previous)

    suspend fun eutl(client: HttpClient, previous: TrustListSnapshot?): TrustListSnapshot =
        TrustListLoader(client, parallelism = 2).eutl(previous)
}
