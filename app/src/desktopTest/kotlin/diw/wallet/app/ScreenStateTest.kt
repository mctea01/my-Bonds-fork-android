package diw.wallet.app

import diw.wallet.app.ui.ZkPart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The way back that [ScreenState] records: pages opened from several places return to where they were opened. */
class ScreenStateTest {
    @Test
    fun forwardStepsAreRecordedAndHomeClearsThem() {
        val s = ScreenState()
        assertNull(s.previousOrNull())
        s.value = Screen.Settings
        s.value = Screen.SettingsPage(SettingsSection.TRUST)
        s.value = Screen.TrustAnchors
        assertEquals(Screen.SettingsPage(SettingsSection.TRUST), s.previousOrNull())
        s.value = Screen.Home
        assertNull(s.previousOrNull())
        assertEquals(Screen.Home, s.value)
    }

    @Test
    fun goingToAScreenOnTheWayReturnsToIt() {
        val s = ScreenState()
        s.value = Screen.Settings
        s.value = Screen.SettingsPage(SettingsSection.ZK)
        s.value = Screen.ZkSettings(ZkPart.HOSTS)
        s.value = s.previous(Screen.Settings)
        assertEquals(Screen.SettingsPage(SettingsSection.ZK), s.value)
        assertEquals(Screen.Settings, s.previousOrNull())
        s.value = s.previous(Screen.Home)
        assertEquals(Screen.Settings, s.value)
        assertEquals(Screen.Home, s.previousOrNull())
    }

    @Test
    fun theSamePageReturnsToWhereItWasOpened() {
        val s = ScreenState()
        s.value = Screen.Settings
        s.value = Screen.SettingsPage(SettingsSection.ZK)
        s.value = Screen.ZkSettings(ZkPart.HOSTS)
        assertEquals(Screen.SettingsPage(SettingsSection.ZK), s.previousOrNull())
        s.value = Screen.Home
        s.value = Screen.Settings
        s.value = Screen.ZkSettings(ZkPart.HOSTS)
        assertEquals(Screen.Settings, s.previous(Screen.SettingsPage(SettingsSection.ZK)))
    }

    @Test
    fun withoutAWayBackTheFallbackIsUsed() {
        val s = ScreenState()
        s.value = Screen.Home
        assertEquals(Screen.SettingsPage(SettingsSection.TRUST), s.previous(Screen.SettingsPage(SettingsSection.TRUST)))
    }

    @Test
    fun aLongWalkKeepsOnlyItsRecentPart() {
        val s = ScreenState()
        for (i in 0 until 40) s.value = Screen.DocumentDetail("d$i")
        var steps = 0
        while (true) {
            val back = s.previousOrNull() ?: break
            s.value = back
            steps++
        }
        assertEquals(32, steps)
        assertEquals(Screen.DocumentDetail("d7"), s.value)
    }

    @Test
    fun compareAndSetRecordsTheStep() {
        val s = ScreenState()
        assertTrue(s.compareAndSet(Screen.Home, Screen.Settings))
        assertFalse(s.compareAndSet(Screen.Home, Screen.Issuance))
        assertEquals(Screen.Settings, s.value)
        assertEquals(Screen.Home, s.previousOrNull())
    }

    @Test
    fun collectorsSeeEachNewScreenOnce() = runBlocking {
        val s = ScreenState()
        val seen = async { s.take(3).toList() }
        yield()
        s.value = Screen.Settings
        yield()
        s.value = Screen.Settings
        s.value = Screen.SettingsPage(SettingsSection.ZK)
        assertEquals(listOf(Screen.Home, Screen.Settings, Screen.SettingsPage(SettingsSection.ZK)), seen.await())
    }

    @Test
    fun racingWritersKeepTheScreenAndTheWayBackTogether() = runBlocking {
        repeat(20) { round ->
            val s = ScreenState()
            (0 until 8).map { w ->
                launch(Dispatchers.Default) {
                    for (i in 0 until 200) {
                        s.value = if (i % 7 == 0) Screen.Settings else Screen.DocumentDetail("r$round-w$w-$i")
                    }
                }
            }.forEach { it.join() }
            // The screen shown is never on its own way back, which a screen published apart from its trail breaks.
            val shown = s.value
            val trail = generateSequence(s.previousOrNull()) { null }.toList()
            assertFalse(shown in trail)
            val walked = mutableListOf<Screen>()
            while (true) {
                val back = s.previousOrNull() ?: break
                assertFalse(back in walked)
                walked += back
                s.value = back
            }
        }
    }
}
