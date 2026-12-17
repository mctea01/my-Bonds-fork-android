package diw.wallet.app.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.ProvidedValue
import androidx.compose.runtime.staticCompositionLocalOf
import diw.wallet.app.ios.IosLanguageStore

/**
 * iOS takes the interface language from the preferred languages of the app (AppleLanguages in its user defaults),
 * which Compose resources read as well; providing a tag writes it there, null restores the system's list.
 */
actual object LocalAppLocale {
    private val local = staticCompositionLocalOf { IosLanguageStore.systemLanguage() }

    actual val current: String
        @Composable get() = local.current

    @Composable
    actual infix fun provides(value: String?): ProvidedValue<*> {
        IosLanguageStore.applyPreferred(value)
        return local.provides(value ?: IosLanguageStore.systemLanguage())
    }
}
