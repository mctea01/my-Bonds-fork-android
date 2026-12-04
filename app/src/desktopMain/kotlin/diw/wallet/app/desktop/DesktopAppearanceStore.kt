package diw.wallet.app.desktop

import diw.wallet.app.AppearanceStore
import java.util.prefs.Preferences

/** The appearance in the user's Java preferences, next to the language, so the unlock window has it too. */
class DesktopAppearanceStore : AppearanceStore() {
    private val prefs = Preferences.userRoot().node("diw/wallet/app")

    override fun read(key: String): String? = runCatching { prefs.get(key, null) }.getOrNull()

    override fun write(key: String, value: String?) {
        runCatching {
            if (value == null) prefs.remove(key) else prefs.put(key, value)
            prefs.flush()
        }
    }

    companion object {
        /** One store for the unlock window and the wallet window, so a change shows in both. */
        val shared: DesktopAppearanceStore by lazy { DesktopAppearanceStore() }
    }
}
