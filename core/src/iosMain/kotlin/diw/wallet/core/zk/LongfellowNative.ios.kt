package diw.wallet.core.zk

/** iOS: multipaz-longfellow links its prover into the app for both device and simulator, so it is always present. */
internal actual object LongfellowNative {
    actual fun unavailableReason(): String? = null
}
