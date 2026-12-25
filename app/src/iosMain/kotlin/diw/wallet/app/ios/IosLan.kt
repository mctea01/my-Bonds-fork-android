package diw.wallet.app.ios

import diw.wallet.core.profile.bonds.LanNic
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.CPointerVar
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.alloc
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.pointed
import kotlinx.cinterop.ptr
import kotlinx.cinterop.readBytes
import kotlinx.cinterop.reinterpret
import kotlinx.cinterop.toKString
import kotlinx.cinterop.value
import platform.posix.AF_INET
import platform.posix.IFF_LOOPBACK
import platform.posix.IFF_UP
import platform.darwin.freeifaddrs
import platform.darwin.getifaddrs
import platform.darwin.ifaddrs
import platform.posix.sockaddr_in

/** The IPv4 addresses of the network cards that are up (getifaddrs), for the local network link. */
@OptIn(ExperimentalForeignApi::class)
internal fun iosLanNics(): List<LanNic> = memScoped {
    val list = alloc<CPointerVar<ifaddrs>>()
    if (getifaddrs(list.ptr) != 0) return@memScoped emptyList()
    val found = ArrayList<LanNic>()
    try {
        var cursor: CPointer<ifaddrs>? = list.value
        while (cursor != null) {
            val entry = cursor.pointed
            val flags = entry.ifa_flags.toInt()
            val address = entry.ifa_addr
            val mask = entry.ifa_netmask
            if (address != null && address.pointed.sa_family.toInt() == AF_INET && flags and IFF_UP != 0 && flags and IFF_LOOPBACK == 0) {
                val name = entry.ifa_name?.toKString().orEmpty()
                // sin_addr is in network byte order: its bytes are the address as written.
                val bytes = address.reinterpret<sockaddr_in>().pointed.sin_addr.ptr.readBytes(4)
                val prefix = mask?.reinterpret<sockaddr_in>()?.pointed?.sin_addr?.ptr?.readBytes(4)
                    ?.sumOf { (it.toInt() and 0xff).countOneBits() } ?: 0
                // On iPhone and iPad en0 is always the Wi-Fi card.
                found += LanNic(name, if (name == "en0") "Wi-Fi" else "", bytes, prefix)
            }
            cursor = entry.ifa_next
        }
    } finally {
        freeifaddrs(list.value)
    }
    found
}
