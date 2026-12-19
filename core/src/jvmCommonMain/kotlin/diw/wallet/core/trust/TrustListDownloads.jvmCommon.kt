package diw.wallet.core.trust

import io.ktor.client.HttpClient

actual object TrustListDownloads {
    actual suspend fun aatl(client: HttpClient, previous: TrustListSnapshot?): TrustListSnapshot =
        TrustListLoader(client, parallelism = 2).aatl(previous)

    actual suspend fun eutl(client: HttpClient, previous: TrustListSnapshot?): TrustListSnapshot =
        TrustListLoader(client, parallelism = 2).eutl(previous)
}
