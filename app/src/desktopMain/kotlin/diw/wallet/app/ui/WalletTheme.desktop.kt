package diw.wallet.app.ui

import androidx.compose.material3.ColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import diw.wallet.app.ThemeContrast
import diw.wallet.app.res.Res
import diw.wallet.app.res.theme_dynamic_unavailable_desktop
import org.jetbrains.compose.resources.StringResource
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * The desktop has no wallpaper colours; "follow the system" builds a Material You scheme from the accent colour set
 * in the operating system, read once per run.
 */
actual object SystemColors {
    private val accent: Int? by lazy { runCatching { DesktopAccent.read() }.getOrNull() }

    actual val kind: SystemColorKind get() = if (accent != null) SystemColorKind.ACCENT else SystemColorKind.NONE

    actual val unavailableReason: StringResource get() = Res.string.theme_dynamic_unavailable_desktop

    @Composable
    actual fun scheme(dark: Boolean, contrast: ThemeContrast): ColorScheme? {
        val seed = accent ?: return null
        return remember(seed, dark, contrast) { seedColorScheme(seed, dark, contrast) }
    }
}

/** The window decorations belong to the operating system. */
@Composable
actual fun SystemBarAppearance(dark: Boolean) = Unit

/**
 * The accent colour of the desktop as opaque ARGB: Windows (DWM AccentColor), macOS (AppleAccentColor) and Linux
 * (GNOME 47 accent-color, else KDE kdeglobals AccentColor). Null when the system has none or it cannot be read.
 */
internal object DesktopAccent {
    fun read(): Int? {
        val os = System.getProperty("os.name").orEmpty().lowercase()
        return when {
            "win" in os -> windows()
            "mac" in os -> mac()
            else -> gnome() ?: kde()
        }
    }

    /** REG_DWORD in ABGR order, for example 0xffd77800 is RGB 0078d7. */
    private fun windows(): Int? {
        val out = run("reg", "query", "HKCU\\Software\\Microsoft\\Windows\\DWM", "/v", "AccentColor") ?: return null
        val abgr = Regex("0x([0-9a-fA-F]{1,8})").find(out)?.groupValues?.get(1)?.toLong(16) ?: return null
        val r = (abgr and 0xFF).toInt()
        val g = ((abgr shr 8) and 0xFF).toInt()
        val b = ((abgr shr 16) and 0xFF).toInt()
        return argb(r, g, b)
    }

    /** No key is the default (multicolour) blue; -1 graphite, 0 red to 6 pink, the colours of System Settings. */
    private fun mac(): Int? {
        val out = run("defaults", "read", "-g", "AppleAccentColor")
        val value = out?.trim()?.toIntOrNull() ?: return 0xFF007AFF.toInt()
        return when (value) {
            -1 -> 0xFF8C8C8C
            0 -> 0xFFFF5257
            1 -> 0xFFF7821B
            2 -> 0xFFFFC600
            3 -> 0xFF62BA46
            4 -> 0xFF007AFF
            5 -> 0xFFA550A7
            6 -> 0xFFF74F9E
            else -> return null
        }.toInt()
    }

    /** GNOME's named accents and their colours (libadwaita). */
    private fun gnome(): Int? {
        val name = run("gsettings", "get", "org.gnome.desktop.interface", "accent-color")?.trim()?.trim('\'') ?: return null
        return when (name) {
            "blue" -> 0xFF3584E4
            "teal" -> 0xFF2190A4
            "green" -> 0xFF3A944A
            "yellow" -> 0xFFC88800
            "orange" -> 0xFFED5B00
            "red" -> 0xFFE62D42
            "pink" -> 0xFFD56199
            "purple" -> 0xFF9141AC
            "slate" -> 0xFF6F8396
            else -> return null
        }.toInt()
    }

    /** AccentColor=r,g,b under [General] in ~/.config/kdeglobals. */
    private fun kde(): Int? {
        val home = System.getenv("XDG_CONFIG_HOME")?.takeIf { it.isNotBlank() } ?: (System.getProperty("user.home") + "/.config")
        val file = File(home, "kdeglobals").takeIf { it.isFile } ?: return null
        var general = false
        for (line in file.readLines()) {
            val t = line.trim()
            if (t.startsWith("[")) general = t == "[General]"
            else if (general && t.startsWith("AccentColor=")) {
                val parts = t.substringAfter('=').split(',').mapNotNull { it.trim().toIntOrNull() }
                if (parts.size >= 3 && parts.take(3).all { it in 0..255 }) return argb(parts[0], parts[1], parts[2])
            }
        }
        return null
    }

    private fun argb(r: Int, g: Int, b: Int): Int = (0xFF shl 24) or (r shl 16) or (g shl 8) or b

    /** Standard output of a short command, or null when it is missing, fails or takes longer than two seconds. */
    private fun run(vararg command: String): String? = runCatching {
        val p = ProcessBuilder(*command).redirectErrorStream(true).start()
        p.outputStream.close()
        if (!p.waitFor(2, TimeUnit.SECONDS)) {
            p.destroyForcibly()
            return null
        }
        val text = p.inputStream.bufferedReader(Charsets.UTF_8).readText()
        text.takeIf { p.exitValue() == 0 }
    }.getOrNull()
}
