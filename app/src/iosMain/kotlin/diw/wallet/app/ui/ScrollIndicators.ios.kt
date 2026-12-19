package diw.wallet.app.ui

import androidx.compose.foundation.ScrollState
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier

/** Touch screens show no scroll bars; iOS users scroll by swiping. */
@Composable
actual fun VerticalScrollIndicator(state: ScrollState, modifier: Modifier) {
}

@Composable
actual fun HorizontalScrollIndicator(state: ScrollState, modifier: Modifier) {
}
