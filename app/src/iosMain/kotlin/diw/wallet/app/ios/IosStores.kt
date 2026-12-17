package diw.wallet.app.ios

import diw.wallet.app.AppLanguageStore
import diw.wallet.app.AppearanceStore
import platform.Foundation.NSLocale
import platform.Foundation.NSUserDefaults
import platform.Foundation.preferredLanguages

/**
 * The language chosen in the app, kept in the user defaults. iOS and Compose resources read the interface language
 * from AppleLanguages of the app, so a choice is written there too and removed again for "follow the system".
 */
class IosLanguageStore : AppLanguageStore() {
    override fun read(): String? = defaults.stringForKey(KEY)

    override fun write(tag: String?) {
        if (tag == null) defaults.removeObjectForKey(KEY) else defaults.setObject(tag, KEY)
        applyPreferred(tag)
    }

    companion object {
        private const val KEY = "diw.language"
        private const val APPLE_LANGUAGES = "AppleLanguages"
        private val defaults: NSUserDefaults get() = NSUserDefaults.standardUserDefaults

        /** The first language of the system list, read before the app wrote its own list. */
        private val system: String by lazy {
            val global = defaults.persistentDomainForName("NSGlobalDomain")?.get(APPLE_LANGUAGES) as? List<*>
            (global?.firstOrNull() as? String) ?: (NSLocale.preferredLanguages.firstOrNull() as? String) ?: "en"
        }

        fun systemLanguage(): String = system

        /** Makes [tag] the language iOS and the resources use; null restores the system list. */
        fun applyPreferred(tag: String?) {
            system
            if (tag == null) defaults.removeObjectForKey(APPLE_LANGUAGES) else defaults.setObject(listOf(tag), APPLE_LANGUAGES)
        }
    }
}

/** Light or dark mode, theme colour and contrast in the user defaults. */
class IosAppearanceStore : AppearanceStore() {
    private val defaults: NSUserDefaults get() = NSUserDefaults.standardUserDefaults

    override fun read(key: String): String? = defaults.stringForKey(PREFIX + key)

    override fun write(key: String, value: String?) {
        if (value == null) defaults.removeObjectForKey(PREFIX + key) else defaults.setObject(value, PREFIX + key)
    }

    private companion object {
        const val PREFIX = "diw.appearance."
    }
}
