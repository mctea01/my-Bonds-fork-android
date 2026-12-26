package diw.wallet.core.util

actual object FileNameRepair {
    actual fun repair(name: String): String = TextEncodings.repairName(name)
}
