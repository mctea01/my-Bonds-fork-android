package diw.wallet.app.ui

import androidx.compose.material3.ColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import diw.wallet.app.ThemeContrast
import diw.wallet.app.res.Res
import diw.wallet.app.res.theme_dynamic_unavailable_ios
import org.jetbrains.compose.resources.StringResource
import diw.wallet.app.ios.IosFiles
import platform.UIKit.UIUserInterfaceStyle

/** iOS gives apps neither the wallpaper colours nor an accent colour, so "follow the system" falls back to indigo. */
actual object SystemColors {
    actual val kind: SystemColorKind get() = SystemColorKind.NONE

    actual val unavailableReason: StringResource get() = Res.string.theme_dynamic_unavailable_ios

    @Composable
    actual fun scheme(dark: Boolean, contrast: ThemeContrast): ColorScheme? = null
}

/**
 * The window takes the app's light or dark mode, so the status bar and the system sheets the wallet opens (document
 * picker, share sheet) match the app rather than the system setting.
 */
@Composable
actual fun SystemBarAppearance(dark: Boolean) {
    LaunchedEffect(dark) {
        IosFiles.window()?.overrideUserInterfaceStyle = if (dark) UIUserInterfaceStyle.UIUserInterfaceStyleDark else UIUserInterfaceStyle.UIUserInterfaceStyleLight
    }
}
