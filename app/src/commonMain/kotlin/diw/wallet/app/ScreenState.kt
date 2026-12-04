package diw.wallet.app

import kotlinx.coroutines.ExperimentalForInheritanceCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update

/**
 * The screen shown, as a state flow, plus the screens it was reached through. Every assignment records the way back:
 * going to a screen already on the way back returns to it (the screens after it are dropped), going home clears it,
 * and any other screen is a step forward. Pages that open from more than one place ([WalletModel.back]) go back with
 * [previous] instead of a fixed page, so the trust anchors opened from a certificate return to the certificate and
 * the zero-knowledge server page opened from a shared link returns to where the link was handled.
 */
@OptIn(ExperimentalForInheritanceCoroutinesApi::class)
class ScreenState private constructor(
    private val state: MutableStateFlow<Screen>,
) : MutableStateFlow<Screen> by state {
    constructor() : this(MutableStateFlow(Screen.Home))

    /** The screen and the screens before it, changed together without a lock. */
    private class Nav(val screen: Screen, val trail: List<Screen>)

    private val nav = MutableStateFlow(Nav(Screen.Home, emptyList()))

    override var value: Screen
        get() = state.value
        set(next) {
            nav.update { record(it, next) }
            // Writers racing each other all publish the latest step, so the screen always matches the trail.
            state.value = nav.value.screen
        }

    override fun compareAndSet(expect: Screen, update: Screen): Boolean {
        while (true) {
            val current = nav.value
            if (current.screen != expect) return false
            if (nav.compareAndSet(current, record(current, update))) {
                state.value = nav.value.screen
                return true
            }
        }
    }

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
