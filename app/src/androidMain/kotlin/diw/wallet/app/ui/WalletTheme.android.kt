package diw.wallet.app.ui

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.os.Build
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat
import diw.wallet.app.ThemeContrast
import diw.wallet.app.res.Res
import diw.wallet.app.res.theme_dynamic_unavailable_android
import org.jetbrains.compose.resources.StringResource

/**
 * Android 12 and later give the wallpaper colours (Material You). The system applies its own contrast setting
 * (Android 14 and later) to them, so the app's contrast choice does not change them.
 */
actual object SystemColors {
    actual val kind: SystemColorKind
        get() = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) SystemColorKind.WALLPAPER else SystemColorKind.NONE

    actual val unavailableReason: StringResource get() = Res.string.theme_dynamic_unavailable_android

    @Composable
    actual fun scheme(dark: Boolean, contrast: ThemeContrast): ColorScheme? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return null
        val context = LocalContext.current
        return if (dark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
    }
}

/** Edge-to-edge bars follow the system setting by default; a theme forced light or dark needs icons that match it. */
@Composable
actual fun SystemBarAppearance(dark: Boolean) {
    val view = LocalView.current
    if (view.isInEditMode) return
    SideEffect {
        val window = view.context.activity()?.window ?: return@SideEffect
        WindowCompat.getInsetsController(window, view).apply {
            isAppearanceLightStatusBars = !dark
            isAppearanceLightNavigationBars = !dark
        }
    }
}

private tailrec fun Context.activity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.activity()
    else -> null
}
