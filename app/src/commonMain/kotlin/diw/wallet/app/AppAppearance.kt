package diw.wallet.app

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Light or dark interface: the system's choice, or always one of them. */
enum class ThemeMode(val id: String) {
    SYSTEM("system"),
    LIGHT("light"),
    DARK("dark");

    companion object {
        fun of(id: String?): ThemeMode = entries.firstOrNull { it.id == id } ?: SYSTEM
    }
}

/**
 * Where the colour scheme comes from. [DYNAMIC] follows the system: the wallpaper colours on Android 12 and later
 * (Material You), the accent colour on the desktop, and it is the default; where the platform has no system colours it
 * shows [INDIGO], the Bonds accent. [seed] is the source colour of every preset, from which the whole scheme is built.
 * None of the presets is green, orange or red, the colours reserved for verdicts.
 */
enum class ThemeColor(val id: String, val seed: Int?) {
    DYNAMIC("dynamic", null),
    INDIGO("indigo", 0xFF4B4ED6.toInt()),
    BLUE("blue", 0xFF1E6FD9.toInt()),
    TEAL("teal", 0xFF00838F.toInt()),
    PURPLE("purple", 0xFF7B4FBF.toInt()),
    GRAPHITE("graphite", 0xFF5F6B7A.toInt());

    companion object {
        fun of(id: String?): ThemeColor = entries.firstOrNull { it.id == id } ?: DYNAMIC
    }
}

/** Contrast of the generated schemes, as the Material colour system's contrast level. */
enum class ThemeContrast(val id: String, val level: Double) {
    STANDARD("standard", 0.0),
    MEDIUM("medium", 0.5),
    HIGH("high", 1.0);

    companion object {
        fun of(id: String?): ThemeContrast = entries.firstOrNull { it.id == id } ?: STANDARD
    }
}

/** How the interface looks. The default follows the system: its colours and its light or dark choice. */
data class Appearance(
    val mode: ThemeMode = ThemeMode.SYSTEM,
    val color: ThemeColor = ThemeColor.DYNAMIC,
    val contrast: ThemeContrast = ThemeContrast.STANDARD,
)

/**
 * Where the appearance is kept: plain platform preferences outside the encrypted storage, so the first frame, the
 * unlock window and the system dialogs already have it. It holds no personal data.
 */
abstract class AppearanceStore {
    protected abstract fun read(key: String): String?

    protected abstract fun write(key: String, value: String?)

    private val state by lazy {
        MutableStateFlow(Appearance(ThemeMode.of(read(MODE)), ThemeColor.of(read(COLOR)), ThemeContrast.of(read(CONTRAST))))
    }

    val appearance: StateFlow<Appearance> get() = state.asStateFlow()

    fun set(value: Appearance) {
        val d = Appearance()
        write(MODE, value.mode.id.takeIf { value.mode != d.mode })
        write(COLOR, value.color.id.takeIf { value.color != d.color })
        write(CONTRAST, value.contrast.id.takeIf { value.contrast != d.contrast })
        state.value = value
    }

    protected companion object {
        const val MODE = "theme_mode"
        const val COLOR = "theme_color"
        const val CONTRAST = "theme_contrast"
    }
}

/** A store that lives only while the process runs (tests, platforms without settings). */
class MemoryAppearanceStore : AppearanceStore() {
    private val saved = mutableMapOf<String, String>()

    override fun read(key: String): String? = saved[key]

    override fun write(key: String, value: String?) {
        if (value == null) saved.remove(key) else saved[key] = value
    }
}
