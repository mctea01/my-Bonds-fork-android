package diw.wallet.core.document.pgp

/** iOS has no platform OpenPGP library: the native one (rPGP, linked into the app) is installed at start. */
internal actual fun platformPgpEngine(): PgpEngine? = null
