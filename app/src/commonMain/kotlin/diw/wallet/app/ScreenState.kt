package diw.wallet.app

import kotlinx.coroutines.ExperimentalForInheritanceCoroutinesApi
import kotlinx.coroutines.flow.FlowCollector
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update

/**
 * The screen shown, as a state flow, plus the screens it was reached through. Every assignment records the way back:
 * going to a screen already on the way back returns to it (the screens after it are dropped), going home clears it,
 * and any other screen is a step forward. Pages that open from more than one place ([WalletModel.back]) go back with
 * [previous] instead of a fixed page, so the trust anchors opened from a certificate return to the certificate and
 * the zero-knowledge server page opened from a shared link returns to where the link was handled.
 *
 * The screen and the way back are one atomic state, so writers racing each other (the interface and background flows)
 * can never leave the screen shown and the way back out of step.
 */
@OptIn(ExperimentalForInheritanceCoroutinesApi::class)
class ScreenState : MutableStateFlow<Screen> {
    /** The screen and the screens before it, changed together. */
    private class Nav(val screen: Screen, val trail: List<Screen>)

    private val nav = MutableStateFlow(Nav(Screen.Home, emptyList()))

    override var value: Screen
        get() = nav.value.screen
        set(next) = nav.update { record(it, next) }

    override val replayCache: List<Screen> get() = listOf(value)

    override val subscriptionCount: StateFlow<Int> get() = nav.subscriptionCount

    /** Emits the current screen, then every change of it, like any state flow (equal screens are not repeated). */
    override suspend fun collect(collector: FlowCollector<Screen>): Nothing {
        var last: Screen? = null
        nav.collect { n ->
            if (n.screen != last) {
                last = n.screen
                collector.emit(n.screen)
            }
        }
    }

    override suspend fun emit(value: Screen) {
        this.value = value
    }

    override fun tryEmit(value: Screen): Boolean {
        this.value = value
        return true
    }

    override fun compareAndSet(expect: Screen, update: Screen): Boolean {
        while (true) {
            val current = nav.value
            if (current.screen != expect) return false
            if (nav.compareAndSet(current, record(current, update))) return true
        }
    }

    @kotlinx.coroutines.ExperimentalCoroutinesApi
    override fun resetReplayCache() = throw UnsupportedOperationException("ScreenState.resetReplayCache is not supported")

    private fun record(current: Nav, next: Screen): Nav {
        if (next == current.screen) return current
        if (next == Screen.Home) return Nav(next, emptyList())
        val at = current.trail.lastIndexOf(next)
        // Back to a screen on the way, else one step forward; a long walk keeps only its recent part.
        val trail = if (at >= 0) current.trail.subList(0, at).toList() else (current.trail + current.screen).takeLast(MAX)
        return Nav(next, trail)
    }

    /** The screen this one was reached from, or null when there is none to return to. */
    fun previousOrNull(): Screen? = nav.value.trail.lastOrNull()

    /** The screen this one was reached from, else [fallback]. */
    fun previous(fallback: Screen): Screen = previousOrNull() ?: fallback

    private companion object {
        const val MAX = 32
    }
}
