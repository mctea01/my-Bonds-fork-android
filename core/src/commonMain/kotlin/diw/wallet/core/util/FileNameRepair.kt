package diw.wallet.core.util

/**
 * File names that went through the wrong decoder on the way (a server's raw header, a percent-encoded link) back as
 * they were written; a name that is already right is never changed.
 */
expect object FileNameRepair {
    fun repair(name: String): String
}
