package diw.wallet.core.profile.bonds

import io.ktor.http.Url

/**
 * One IPv4 address of a network card that is up: [name] is the system's interface name (wlan0, en0, eth3),
 * [display] the card's description where the system has one (Windows), [address] the four bytes and [prefix] the
 * subnet's prefix length.
 */
class LanNic(val name: String, val display: String, val address: ByteArray, val prefix: Int) {
    val text: String get() = address.joinToString(".") { (it.toInt() and 0xff).toString() }
}

/**
 * Which network cards another phone could reach, shared by every platform's [BondsLanLink]: private addresses of Wi-Fi,
 * hotspot and wired cards, best first; mobile data, VPN tunnels and virtual machine adapters are left out.
 */
object LanNics {
    fun interfaces(nics: List<LanNic>): List<LanInterface> = nics
        .filter { siteLocal(it.address) && rank(it.name) < REMOTE_RANK && !virtual(it) }
        // Wi-Fi and hotspot interfaces first. Mobile data and VPN tunnels are left out: another phone on the same
        // Wi-Fi cannot reach their private addresses, and listening there would only expose the socket to the carrier.
        .sortedBy { rank(it.name) * 10 + kind(it).ordinal }
        .map { LanInterface(it.text, it.name, it.display.takeIf { d -> d.isNotBlank() } ?: it.name, kind(it)) }
        .distinctBy { it.address }

    /** [urls] reordered so those on a subnet of one of [nics] come first; the rest keep their order. */
    fun preferred(nics: List<LanNic>, urls: List<String>): List<String> = urls.sortedBy { url ->
        val host = runCatching { Url(url).host }.getOrNull()?.let(::ipv4)
        if (host != null && nics.any { sameSubnet(it, host) }) 0 else 1
    }

    /** The four bytes of a dotted IPv4 address, or null when [text] is not one. */
    fun ipv4(text: String): ByteArray? {
        val parts = text.split('.')
        if (parts.size != 4) return null
        return ByteArray(4) { i -> (parts[i].toIntOrNull()?.takeIf { it in 0..255 && parts[i].length <= 3 } ?: return null).toByte() }
    }

    private fun siteLocal(a: ByteArray): Boolean {
        val b0 = a[0].toInt() and 0xff
        val b1 = a[1].toInt() and 0xff
        return b0 == 10 || (b0 == 172 && b1 in 16..31) || (b0 == 192 && b1 == 168)
    }

    private fun sameSubnet(own: LanNic, other: ByteArray): Boolean {
        val bits = own.prefix
        if (bits !in 1..32) return false
        val mask = if (bits == 32) -1 else (-1 shl (32 - bits))
        return (toInt(own.address) and mask) == (toInt(other) and mask)
    }

    private fun toInt(b: ByteArray): Int = b.fold(0) { acc, x -> (acc shl 8) or (x.toInt() and 0xff) }

    /**
     * Adapters no phone can reach: virtual machine, container and tunnel adapters (Hyper-V, WSL, VirtualBox, VMware,
     * Docker, bridges). Windows names every card ethN, so the display name decides there.
     */
    private fun virtual(nic: LanNic): Boolean {
        val name = nic.name.lowercase()
        val display = nic.display.lowercase()
        // Windows' mobile hotspot runs on the Wi-Fi Direct virtual adapter: another phone does reach that one.
        if ("wi-fi direct" in display) return false
        return VIRTUAL_NAMES.any { name.startsWith(it) } || VIRTUAL_WORDS.any { it in display }
    }

    private fun kind(nic: LanNic): LanInterface.Kind {
        val name = nic.name.lowercase()
        val display = nic.display.lowercase()
        return when {
            HOTSPOT.any { name.startsWith(it) } || "wi-fi direct" in display -> LanInterface.Kind.HOTSPOT
            name.startsWith("wlan") || name.startsWith("wifi") || name.startsWith("wl") ||
                listOf("wi-fi", "wireless", "802.11", "wlan").any { it in display } -> LanInterface.Kind.WIFI
            listOf("ethernet", "gbe", "gigabit", "realtek", "intel(r) ethernet").any { it in display } -> LanInterface.Kind.ETHERNET
            // Linux and Android name wired cards ethN; macOS en0 is often Wi-Fi, so it stays unnamed.
            name.startsWith("eth") && (display.isEmpty() || display == name) -> LanInterface.Kind.ETHERNET
            else -> LanInterface.Kind.OTHER
        }
    }

    private fun rank(name: String): Int = when {
        LOCAL.any { name.startsWith(it) } -> 0
        REMOTE.any { name.startsWith(it) } -> REMOTE_RANK
        else -> 1
    }

    private const val REMOTE_RANK = 2
    // iOS: en0 is Wi-Fi, bridge100 the Personal Hotspot.
    private val LOCAL = listOf("wlan", "swlan", "ap", "en", "eth", "wifi", "softap", "bridge1")
    private val HOTSPOT = listOf("swlan", "ap", "softap", "bridge1")
    private val VIRTUAL_NAMES = listOf("docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "zt", "tailscale", "lxc", "lxd", "cni", "flannel", "podman")
    private val VIRTUAL_WORDS = listOf("hyper-v", "virtual", "vmware", "virtualbox", "wsl", "vethernet", "loopback", "tap-", "tunnel",
        "bluetooth", "zerotier", "tailscale", "wireguard", "openvpn", "docker")
    // iOS: pdp_ip is mobile data, ipsec and utun are VPNs, awdl and llw are Apple's peer-to-peer Wi-Fi.
    private val REMOTE = listOf("rmnet", "ccmni", "tun", "ppp", "ipsec", "wg", "utun", "clat", "v4-", "pdp_ip", "awdl", "llw", "anpi")
}
