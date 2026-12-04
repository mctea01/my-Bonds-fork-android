package diw.wallet.app.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.Color
import com.materialkolor.dynamiccolor.ColorSpec
import com.materialkolor.dynamiccolor.DynamicColor
import com.materialkolor.dynamiccolor.DynamicScheme
import com.materialkolor.dynamiccolor.MaterialDynamicColors
import com.materialkolor.hct.Hct
import com.materialkolor.scheme.SchemeNeutral
import com.materialkolor.scheme.SchemeTonalSpot
import diw.wallet.app.Appearance
import diw.wallet.app.ThemeColor
import diw.wallet.app.ThemeContrast
import diw.wallet.app.ThemeMode
import diw.wallet.app.WalletModel
import org.jetbrains.compose.resources.StringResource

/** What "follow the system" means for the theme colour on this platform. */
enum class SystemColorKind {
    /** Android 12 and later: the colours the system takes from the wallpaper (Material You). */
    WALLPAPER,

    /** Desktop: a scheme built from the accent colour set in the operating system. */
    ACCENT,

    /** Neither is available; [ThemeColor.DYNAMIC] falls back to [ThemeColor.INDIGO]. */
    NONE,
}

/** The system's own colours, where the platform offers them. */
expect object SystemColors {
    val kind: SystemColorKind

    /** Why [ThemeColor.DYNAMIC] is not available here, shown under the disabled choice. */
    val unavailableReason: StringResource

    /** The system scheme, or null when [kind] is [SystemColorKind.NONE]. */
    @Composable
    fun scheme(dark: Boolean, contrast: ThemeContrast): ColorScheme?
}

/** Lets the system bars draw light or dark icons to match the app rather than the system setting. */
@Composable
expect fun SystemBarAppearance(dark: Boolean)

/** The theme of every window, following [WalletModel.appearance]. */
@Composable
fun WalletTheme(model: WalletModel, content: @Composable () -> Unit) {
    val appearance by model.appearance.collectAsState()
    WalletTheme(appearance, content)
}

/**
 * The Material 3 theme for [appearance]. The verdict colours in [Tokens] are not part of the scheme and never change
 * with it (AGENTS.md rule 11); everything interactive takes the scheme's primary colour.
 */
@Composable
fun WalletTheme(appearance: Appearance = Appearance(), content: @Composable () -> Unit) {
    val dark = isDark(appearance.mode)
    val system = if (appearance.color == ThemeColor.DYNAMIC) SystemColors.scheme(dark, appearance.contrast) else null
    val preset = if (appearance.color == ThemeColor.DYNAMIC) ThemeColor.INDIGO else appearance.color
    val colors = system ?: remember(preset, dark, appearance.contrast) { presetColorScheme(preset, dark, appearance.contrast) }
    SystemBarAppearance(dark)
    MaterialTheme(colorScheme = colors, content = content)
}

/** The colour in use: following the system where it has no colours is the Bonds indigo. */
fun effectiveColor(color: ThemeColor): ThemeColor =
    if (color == ThemeColor.DYNAMIC && SystemColors.kind == SystemColorKind.NONE) ThemeColor.INDIGO else color

@Composable
fun isDark(mode: ThemeMode): Boolean = when (mode) {
    ThemeMode.SYSTEM -> isSystemInDarkTheme()
    ThemeMode.LIGHT -> false
    ThemeMode.DARK -> true
}

/**
 * The scheme of a preset colour. [ThemeColor.INDIGO] at standard contrast is the hand-tuned Bonds scheme the app has
 * always had; every other preset, and indigo at a higher contrast, is the Material You tonal-spot scheme of the seed
 * ([ThemeColor.GRAPHITE] the neutral scheme), so the presets look like the system's own dynamic colours.
 */
fun presetColorScheme(color: ThemeColor, dark: Boolean, contrast: ThemeContrast): ColorScheme {
    val preset = if (color == ThemeColor.DYNAMIC) ThemeColor.INDIGO else color
    if (preset == ThemeColor.INDIGO && contrast == ThemeContrast.STANDARD) return bondsColorScheme(dark)
    return seedColorScheme(preset.seed!!, dark, contrast, neutral = preset == ThemeColor.GRAPHITE)
}

/** The Bonds design tokens: indigo accent over the Material 3 baseline. */
fun bondsColorScheme(dark: Boolean): ColorScheme = if (dark) {
    darkColorScheme(
        primary = Tokens.AccentDark,
        onPrimary = Color(0xFF0B0B3B),
        primaryContainer = Color(0xFF2B2C7A),
        onPrimaryContainer = Color(0xFFE2E1FF),
    )
} else {
    lightColorScheme(
        primary = Tokens.AccentLight,
        onPrimary = Color.White,
        primaryContainer = Color(0xFFE4E3FF),
        onPrimaryContainer = Color(0xFF14146B),
    )
}

/**
 * A full Material 3 scheme from one source colour (ARGB), with the 2021 colour specification that Android 12 to 15
 * use for wallpaper colours.
 */
fun seedColorScheme(seed: Int, dark: Boolean, contrast: ThemeContrast, neutral: Boolean = false): ColorScheme {
    val hct = Hct.fromInt(seed)
    val spec = ColorSpec.SpecVersion.SPEC_2021
    val scheme: DynamicScheme =
        if (neutral) SchemeNeutral(hct, dark, contrast.level, spec, DynamicScheme.Platform.PHONE)
        else SchemeTonalSpot(hct, dark, contrast.level, spec, DynamicScheme.Platform.PHONE)
    val m = MaterialDynamicColors()
    fun c(color: DynamicColor) = Color(color.getArgb(scheme))
    return (if (dark) darkColorScheme() else lightColorScheme()).copy(
        primary = c(m.primary),
        onPrimary = c(m.onPrimary),
        primaryContainer = c(m.primaryContainer),
        onPrimaryContainer = c(m.onPrimaryContainer),
        inversePrimary = c(m.inversePrimary),
        secondary = c(m.secondary),
        onSecondary = c(m.onSecondary),
        secondaryContainer = c(m.secondaryContainer),
        onSecondaryContainer = c(m.onSecondaryContainer),
        tertiary = c(m.tertiary),
        onTertiary = c(m.onTertiary),
        tertiaryContainer = c(m.tertiaryContainer),
        onTertiaryContainer = c(m.onTertiaryContainer),
        background = c(m.background),
        onBackground = c(m.onBackground),
        surface = c(m.surface),
        onSurface = c(m.onSurface),
        surfaceVariant = c(m.surfaceVariant),
        onSurfaceVariant = c(m.onSurfaceVariant),
        surfaceTint = c(m.surfaceTint),
        inverseSurface = c(m.inverseSurface),
        inverseOnSurface = c(m.inverseOnSurface),
        error = c(m.error),
        onError = c(m.onError),
        errorContainer = c(m.errorContainer),
        onErrorContainer = c(m.onErrorContainer),
        outline = c(m.outline),
        outlineVariant = c(m.outlineVariant),
        scrim = c(m.scrim),
        surfaceBright = c(m.surfaceBright),
        surfaceContainer = c(m.surfaceContainer),
        surfaceContainerHigh = c(m.surfaceContainerHigh),
        surfaceContainerHighest = c(m.surfaceContainerHighest),
        surfaceContainerLow = c(m.surfaceContainerLow),
        surfaceContainerLowest = c(m.surfaceContainerLowest),
        surfaceDim = c(m.surfaceDim),
        primaryFixed = c(m.primaryFixed),
        primaryFixedDim = c(m.primaryFixedDim),
        onPrimaryFixed = c(m.onPrimaryFixed),
        onPrimaryFixedVariant = c(m.onPrimaryFixedVariant),
        secondaryFixed = c(m.secondaryFixed),
        secondaryFixedDim = c(m.secondaryFixedDim),
        onSecondaryFixed = c(m.onSecondaryFixed),
        onSecondaryFixedVariant = c(m.onSecondaryFixedVariant),
        tertiaryFixed = c(m.tertiaryFixed),
        tertiaryFixedDim = c(m.tertiaryFixedDim),
        onTertiaryFixed = c(m.onTertiaryFixed),
        onTertiaryFixedVariant = c(m.onTertiaryFixedVariant),
    )
}
