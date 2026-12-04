package diw.wallet.app.android

import android.content.Context
import diw.wallet.app.AppearanceStore

/** The appearance in the app's own preferences, readable before the encrypted storage is open. */
class AndroidAppearanceStore(context: Context) : AppearanceStore() {
    private val prefs = context.getSharedPreferences("diw-appearance", Context.MODE_PRIVATE)

    override fun read(key: String): String? = prefs.getString(key, null)

    override fun write(key: String, value: String?) {
        prefs.edit().apply { if (value == null) remove(key) else putString(key, value) }.apply()
    }
}
