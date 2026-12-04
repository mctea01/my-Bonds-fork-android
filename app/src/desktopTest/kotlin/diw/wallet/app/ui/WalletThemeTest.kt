package diw.wallet.app.ui

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import diw.wallet.app.Appearance
import diw.wallet.app.MemoryAppearanceStore
import diw.wallet.app.ThemeColor
import diw.wallet.app.ThemeContrast
import diw.wallet.app.ThemeMode
import kotlin.math.max
import kotlin.math.min
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/** The preset schemes and the appearance store (docs/design/settings.md section 3). */
class WalletThemeTest {
    private fun contrast(a: Color, b: Color): Double {
        val la = a.luminance() + 0.05
        val lb = b.luminance() + 0.05
        return (max(la, lb) / min(la, lb)).toDouble()
    }

    @Test
    fun indigoAtStandardContrastIsTheBondsScheme() {
        for (dark in listOf(false, true)) {
            assertEquals(bondsColorScheme(dark).primary, presetColorScheme(ThemeColor.INDIGO, dark, ThemeContrast.STANDARD).primary)
            // Following the system where it has no colours falls back to indigo.
            assertEquals(bondsColorScheme(dark).primary, presetColorScheme(ThemeColor.DYNAMIC, dark, ThemeContrast.STANDARD).primary)
        }
    }

    @Test
    fun everyPresetGivesReadableSchemes() {
        for (color in ThemeColor.entries.filter { it.seed != null }) for (dark in listOf(false, true)) for (c in ThemeContrast.entries) {
            val s = presetColorScheme(color, dark, c)
            assertTrue(contrast(s.primary, s.onPrimary) >= 3.0, "$color $dark $c primary")
            assertTrue(contrast(s.surface, s.onSurface) >= 4.5, "$color $dark $c surface")
            assertEquals(dark, s.surface.luminance() < 0.5f, "$color $dark $c surface tone")
        }
    }

    @Test
    fun presetsDifferAndHigherContrastRaisesContrast() {
        val primaries = ThemeColor.entries.filter { it.seed != null }.map { presetColorScheme(it, false, ThemeContrast.STANDARD).primary }
        assertEquals(primaries.size, primaries.toSet().size)
        val standard = seedColorScheme(ThemeColor.TEAL.seed!!, false, ThemeContrast.STANDARD)
        val high = seedColorScheme(ThemeColor.TEAL.seed!!, false, ThemeContrast.HIGH)
        assertNotEquals(standard.primary, high.primary)
        assertTrue(contrast(high.primary, high.surface) > contrast(standard.primary, standard.surface))
    }

    @Test
    fun theStoreKeepsOnlyChangesFromTheDefault() {
        val store = MemoryAppearanceStore()
        assertEquals(Appearance(), store.appearance.value)
        assertEquals(ThemeColor.DYNAMIC, store.appearance.value.color)
        val chosen = Appearance(ThemeMode.DARK, ThemeColor.DYNAMIC, ThemeContrast.HIGH)
        store.set(chosen)
        assertEquals(chosen, store.appearance.value)
        assertEquals(ThemeMode.SYSTEM, ThemeMode.of("unknown"))
        assertEquals(ThemeColor.DYNAMIC, ThemeColor.of(null))
        assertEquals(ThemeContrast.STANDARD, ThemeContrast.of(""))
        ThemeColor.entries.forEach { assertEquals(it, ThemeColor.of(it.id)) }
    }
}
