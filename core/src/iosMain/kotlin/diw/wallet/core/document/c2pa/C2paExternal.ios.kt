package diw.wallet.core.document.c2pa

import diw.wallet.core.i18n.ct

/**
 * iOS: retrieval of external data with the countermeasures of C2PA 14.10.5.3 (public addresses only, checked per
 * connection) is not available yet; every retrieval is reported as inaccessible with the reason.
 */
actual fun secureExternalFetch(): C2paFetch = C2paFetch { _, _ -> throw C2paFetchException(ct("core_ios_unsupported", "C2PA external data")) }
