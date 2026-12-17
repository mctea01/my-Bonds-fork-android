package diw.wallet.app.ui

import androidx.compose.runtime.Composable

/** iOS has no system Back button; the app's own Back button is used. */
@Composable
actual fun SystemBackHandler(enabled: Boolean, onBack: () -> Unit) {
}
