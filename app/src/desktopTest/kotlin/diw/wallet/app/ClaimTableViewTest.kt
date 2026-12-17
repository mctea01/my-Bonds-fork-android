package diw.wallet.app

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.ImageComposeScene
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import diw.wallet.app.ui.ClaimTableView
import diw.wallet.app.ui.LabelValue
import diw.wallet.core.credential.ClaimTables
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.put
import org.jetbrains.skia.EncodedImageFormat
import java.io.File
import kotlin.test.Test
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** The table of a record claim renders on a phone-wide screen (synthetic rows); DIW_SCREENSHOTS keeps the picture. */
class ClaimTableViewTest {
    @Test fun recordTableRenders() {
        val rows = buildJsonArray {
            (1..32).forEach { i ->
                addJsonObject {
                    put("no", i)
                    put("direction", if (i % 2 == 1) "入境" else "出境")
                    put("date", "20${26 - i / 4}-0${1 + i % 9}-1${i % 10}")
                    put("document", "台湾居民来往大陆通行证")
                    put("documentNumber", "00000001" + (if (i > 20) "02" else "01"))
                    put("port", if (i % 3 == 0) "厦门高崎机场" else "福州机场")
                    if (i % 5 != 0) put("flight", "MF88$i")
                }
            }
        }
        val table = assertNotNull(ClaimTables.of("entryExitRecords", rows))
        val scene = ImageComposeScene(412 * 2, 900 * 2, Density(2f)) {
            MaterialTheme {
                Column(Modifier.fillMaxSize().background(MaterialTheme.colorScheme.surface).padding(16.dp)) {
                    LabelValue("出入境記錄筆數", "32")
                    ClaimTableView("出入境記錄", table)
                }
            }
        }
        try {
            var image = scene.render(0)
            for (i in 1..4) image = scene.render(i * 100_000_000L)
            val png = image.encodeToData(EncodedImageFormat.PNG)!!.bytes
            assertTrue(png.size > 1000)
            System.getenv("DIW_SCREENSHOTS")?.let { dir -> File(dir).apply { mkdirs() }.resolve("claim-table.png").writeBytes(png) }
        } finally {
            scene.close()
        }
    }
}
