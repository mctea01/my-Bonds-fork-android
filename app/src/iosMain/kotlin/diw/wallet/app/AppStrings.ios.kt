package diw.wallet.app

import org.jetbrains.compose.resources.ResourceEnvironment

/**
 * iOS reads the string resources in the first of the preferred languages, which [ui.LocalAppLocale] and the language
 * store set to the language chosen in the app (AppleLanguages of the app), so the system environment already has it.
 */
internal actual fun languageEnvironment(language: String, region: String): ResourceEnvironment? = null
