package diw.wallet.app.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.viewinterop.UIKitView
import diw.wallet.app.PickedFile
import diw.wallet.app.ios.toByteArray
import diw.wallet.app.res.Res
import diw.wallet.app.res.action_cancel
import diw.wallet.app.res.action_close
import diw.wallet.app.res.action_confirm
import diw.wallet.app.res.file_over_64mb
import diw.wallet.app.res.portal_download_failed
import diw.wallet.app.res.portal_download_unreadable
import diw.wallet.app.tr
import diw.wallet.core.util.FileNameRepair
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.ObjCSignatureOverride
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import platform.CoreGraphics.CGRectMake
import platform.Foundation.NSData
import platform.Foundation.NSError
import platform.Foundation.NSFileManager
import platform.Foundation.NSHTTPURLResponse
import platform.Foundation.NSNumber
import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.NSURL
import platform.Foundation.NSURLRequest
import platform.Foundation.NSURLResponse
import platform.Foundation.NSUUID
import platform.Foundation.dataWithContentsOfURL
import platform.UIKit.UIAlertAction
import platform.UIKit.UIAlertActionStyleCancel
import platform.UIKit.UIAlertActionStyleDefault
import platform.UIKit.UIAlertController
import platform.UIKit.UIAlertControllerStyleAlert
import platform.UIKit.UITextField
import platform.UIKit.UIViewController
import platform.WebKit.WKDownload
import platform.WebKit.WKDownloadDelegateProtocol
import platform.WebKit.WKFrameInfo
import platform.WebKit.WKNavigation
import platform.WebKit.WKNavigationAction
import platform.WebKit.WKNavigationActionPolicy
import platform.WebKit.WKNavigationDelegateProtocol
import platform.WebKit.WKNavigationResponse
import platform.WebKit.WKNavigationResponsePolicy
import platform.WebKit.WKScriptMessage
import platform.WebKit.WKScriptMessageHandlerProtocol
import platform.WebKit.WKUIDelegateProtocol
import platform.WebKit.WKUserContentController
import platform.WebKit.WKUserScript
import platform.WebKit.WKUserScriptInjectionTime
import platform.WebKit.WKWebView
import platform.WebKit.WKWebViewConfiguration
import platform.WebKit.WKWebsiteDataStore
import platform.WebKit.WKWindowFeatures
import platform.darwin.NSObject
import kotlin.io.encoding.Base64

private const val MAX_DOWNLOAD = 64 * 1024 * 1024

/** Longest data: URL the script handler accepts: base64 of [MAX_DOWNLOAD] bytes plus the header. */
private const val MAX_DATA_URL = (MAX_DOWNLOAD / 3 + 1) * 4 + 256

private const val HANDLER = "diwVault"

/**
 * Keeps the Blob behind every blob: URL the page creates, so a download survives the page revoking the URL right
 * after clicking it (MyData fetches the ZIP with XHR, clicks an <a download> and revokes at once, then leaves the
 * page). Clicks on such links and window.open of a blob (MyData's PDF preview) hand the Blob to the vault instead.
 * Messages: "tooLarge", "failed", or "blob" + the URI-encoded name + newline + the data: URL.
 */
private val BLOB_HOOK = """
(function(){
  if (window.__diwHooked) return; window.__diwHooked = true;
  var post = function(m){ window.webkit.messageHandlers.$HANDLER.postMessage(m); };
  var blobs = {};
  var create = URL.createObjectURL.bind(URL), revoke = URL.revokeObjectURL.bind(URL);
  URL.createObjectURL = function(o){ var u = create(o); if (o instanceof Blob) blobs[u] = o; return u; };
  URL.revokeObjectURL = function(u){ setTimeout(function(){ delete blobs[u]; revoke(u); }, 120000); };
  function send(b, name){
    if (b.size > $MAX_DOWNLOAD) { post('tooLarge'); return; }
    var f = new FileReader();
    f.onload = function(){ post('blob' + encodeURIComponent(name || '') + '\n' + f.result); };
    f.onerror = function(){ post('failed'); };
    f.readAsDataURL(b);
  }
  var click = HTMLAnchorElement.prototype.click;
  HTMLAnchorElement.prototype.click = function(){
    if (this.href && this.href.indexOf('blob:') === 0 && blobs[this.href]) { send(blobs[this.href], this.download || ''); return; }
    return click.apply(this, arguments);
  };
  var open = window.open;
  window.open = function(u){
    if (typeof u === 'string' && u.indexOf('blob:') === 0 && blobs[u]) { send(blobs[u], ''); return null; }
    return open.apply(window, arguments);
  };
})();
"""

/** When the MyData autofill script runs after a page has loaded, and is asked again for what it filled. */
private val AUTOFILL_DELAYS_MS = longArrayOf(0L, 1500L, 3000L, 4500L, 6000L, 8000L)

/**
 * A source site inside the app (WKWebView): https pages load here, other schemes (mobilemoica: and other apps' links)
 * go to the system, and downloads are saved by WebKit with the page's cookies and handed to the vault. Downloads
 * made from a blob: URL by script are read by the page itself and passed back through a script message handler.
 * Script dialogs (alert, confirm, prompt) are shown, since the citizen certificate steps of MyData rely on them, and
 * a new window opens in the same view. Swiping from the edge goes back a page.
 */
@OptIn(ExperimentalForeignApi::class)
@Composable
actual fun PortalWebView(url: String, modifier: Modifier, onFile: (PickedFile) -> Unit, onExternal: (String) -> Unit, onError: (String) -> Unit, autofill: PortalAutofill?) {
    val portal = remember { PortalDelegate() }
    portal.onFile = onFile
    portal.onExternal = onExternal
    portal.onError = onError
    portal.autofill = autofill
    DisposableEffect(Unit) { onDispose { portal.close() } }
    UIKitView(
        factory = {
            val config = WKWebViewConfiguration()
            // Sign-ins on the source site are kept like in a browser, so a later visit can skip them.
            config.websiteDataStore = WKWebsiteDataStore.defaultDataStore()
            config.defaultWebpagePreferences.allowsContentJavaScript = true
            config.userContentController.addUserScript(
                WKUserScript(BLOB_HOOK, WKUserScriptInjectionTime.WKUserScriptInjectionTimeAtDocumentStart, forMainFrameOnly = true),
            )
            config.userContentController.addScriptMessageHandler(portal, HANDLER)
            val web = WKWebView(frame = CGRectMake(0.0, 0.0, 0.0, 0.0), configuration = config)
            web.navigationDelegate = portal
            web.UIDelegate = portal
            web.allowsBackForwardNavigationGestures = true
            NSURL.URLWithString(url)?.let { web.loadRequest(NSURLRequest.requestWithURL(it)) }
            web
        },
        modifier = modifier,
        onRelease = { web ->
            web.stopLoading()
            web.navigationDelegate = null
            web.UIDelegate = null
            web.configuration.userContentController.removeScriptMessageHandlerForName(HANDLER)
            web.configuration.userContentController.removeAllUserScripts()
        },
    )
}

/** Navigation, dialogs, downloads and script messages of one portal view; called on the main thread. */
@OptIn(ExperimentalForeignApi::class)
private class PortalDelegate : NSObject(), WKNavigationDelegateProtocol, WKUIDelegateProtocol, WKDownloadDelegateProtocol, WKScriptMessageHandlerProtocol {
    var onFile: (PickedFile) -> Unit = {}
    var onExternal: (String) -> Unit = {}
    var onError: (String) -> Unit = {}
    var autofill: PortalAutofill? = null

    private val scope = MainScope()

    /** The autofill message was shown for the page now loaded; didFinishNavigation can come more than once for it. */
    private var reported = false

    /** Where each download is written, with the type its response gave, until it finishes. */
    private val downloads = mutableMapOf<WKDownload, Pair<NSURL, String>>()

    fun close() {
        scope.cancel()
        downloads.forEach { (download, target) ->
            download.cancel(null)
            NSFileManager.defaultManager.removeItemAtURL(target.first, null)
        }
        downloads.clear()
    }

    // Navigation

    override fun webView(webView: WKWebView, decidePolicyForNavigationAction: WKNavigationAction, decisionHandler: (WKNavigationActionPolicy) -> Unit) {
        val target = decidePolicyForNavigationAction.request.URL
        val scheme = target?.scheme?.lowercase()
        when {
            scheme == null || scheme in PAGE_SCHEMES -> decisionHandler(
                if (decidePolicyForNavigationAction.shouldPerformDownload) WKNavigationActionPolicy.WKNavigationActionPolicyDownload
                else WKNavigationActionPolicy.WKNavigationActionPolicyAllow,
            )
            else -> {
                target.absoluteString?.let(onExternal)
                decisionHandler(WKNavigationActionPolicy.WKNavigationActionPolicyCancel)
            }
        }
    }

    override fun webView(webView: WKWebView, decidePolicyForNavigationResponse: WKNavigationResponse, decisionHandler: (WKNavigationResponsePolicy) -> Unit) {
        val response = decidePolicyForNavigationResponse.response
        val disposition = (response as? NSHTTPURLResponse)?.valueForHTTPHeaderField("Content-Disposition")
        val mime = response.MIMEType?.lowercase()
        // Documents are saved to the vault rather than shown: an attachment, a type the view cannot show, and PDF or
        // ZIP files opened in the page itself (a PDF would otherwise be shown with no way to keep it).
        val save = decidePolicyForNavigationResponse.forMainFrame && (
            disposition?.trim()?.lowercase()?.startsWith("attachment") == true ||
                !decidePolicyForNavigationResponse.canShowMIMEType ||
                mime in SAVED_TYPES
            )
        decisionHandler(if (save) WKNavigationResponsePolicy.WKNavigationResponsePolicyDownload else WKNavigationResponsePolicy.WKNavigationResponsePolicyAllow)
    }

    override fun webView(webView: WKWebView, navigationAction: WKNavigationAction, didBecomeDownload: WKDownload) {
        didBecomeDownload.delegate = this
    }

    override fun webView(webView: WKWebView, navigationResponse: WKNavigationResponse, didBecomeDownload: WKDownload) {
        didBecomeDownload.delegate = this
    }

    @ObjCSignatureOverride
    override fun webView(webView: WKWebView, didStartProvisionalNavigation: WKNavigation?) {
        reported = false
    }

    @ObjCSignatureOverride
    override fun webView(webView: WKWebView, didFinishNavigation: WKNavigation?) {
        val fill = autofill ?: return
        // Saved MyData details go only to the exact host over https, never to a lookalike or a frame.
        if (!onHost(webView, fill)) return
        // The script keeps filling on its own; it is run again to ask how many inputs still hold their value, which
        // it answers once that is settled (MyData swaps its decoy inputs for the real ones a second after load and
        // can empty them). One message per page.
        scope.launch {
            var last = 0L
            for (at in AUTOFILL_DELAYS_MS) {
                delay(at - last)
                last = at
                if (!onHost(webView, fill)) return@launch
                webView.evaluateJavaScript(fill.script) { result, _ ->
                    val n = count(result)
                    if (n > 0 && !reported) {
                        reported = true
                        fill.onFilled(n)
                    }
                }
            }
        }
    }

    private fun onHost(webView: WKWebView, fill: PortalAutofill): Boolean {
        val now = webView.URL ?: return false
        return now.scheme?.lowercase() == "https" && now.host?.equals(fill.host, ignoreCase = true) == true
    }

    private fun count(result: Any?): Int = when (result) {
        is NSNumber -> result.intValue
        is Number -> result.toInt()
        is String -> result.toIntOrNull() ?: 0
        else -> 0
    }

    // Dialogs and new windows

    override fun webView(webView: WKWebView, createWebViewWithConfiguration: WKWebViewConfiguration, forNavigationAction: WKNavigationAction, windowFeatures: WKWindowFeatures): WKWebView? {
        // A link that opens a new window (target=_blank, window.open) loads in this view, as on Android.
        if (forNavigationAction.targetFrame == null) webView.loadRequest(forNavigationAction.request)
        return null
    }

    override fun webView(webView: WKWebView, runJavaScriptAlertPanelWithMessage: String, initiatedByFrame: WKFrameInfo, completionHandler: () -> Unit) {
        val alert = UIAlertController.alertControllerWithTitle(webView.URL?.host, runJavaScriptAlertPanelWithMessage, UIAlertControllerStyleAlert)
        alert.addAction(UIAlertAction.actionWithTitle(tr(Res.string.action_close), UIAlertActionStyleDefault) { completionHandler() })
        if (!present(webView, alert)) completionHandler()
    }

    override fun webView(webView: WKWebView, runJavaScriptConfirmPanelWithMessage: String, initiatedByFrame: WKFrameInfo, completionHandler: (Boolean) -> Unit) {
        val alert = UIAlertController.alertControllerWithTitle(webView.URL?.host, runJavaScriptConfirmPanelWithMessage, UIAlertControllerStyleAlert)
        alert.addAction(UIAlertAction.actionWithTitle(tr(Res.string.action_cancel), UIAlertActionStyleCancel) { completionHandler(false) })
        alert.addAction(UIAlertAction.actionWithTitle(tr(Res.string.action_confirm), UIAlertActionStyleDefault) { completionHandler(true) })
        if (!present(webView, alert)) completionHandler(false)
    }

    override fun webView(webView: WKWebView, runJavaScriptTextInputPanelWithPrompt: String, defaultText: String?, initiatedByFrame: WKFrameInfo, completionHandler: (String?) -> Unit) {
        val alert = UIAlertController.alertControllerWithTitle(webView.URL?.host, runJavaScriptTextInputPanelWithPrompt, UIAlertControllerStyleAlert)
        alert.addTextFieldWithConfigurationHandler { field: UITextField? -> field?.text = defaultText }
        alert.addAction(UIAlertAction.actionWithTitle(tr(Res.string.action_cancel), UIAlertActionStyleCancel) { completionHandler(null) })
        alert.addAction(
            UIAlertAction.actionWithTitle(tr(Res.string.action_confirm), UIAlertActionStyleDefault) {
                completionHandler((alert.textFields?.firstOrNull() as? UITextField)?.text ?: "")
            },
        )
        if (!present(webView, alert)) completionHandler(null)
    }

    /** Shows [alert] over the top view controller of the web view's window; false when there is none. */
    private fun present(webView: WKWebView, alert: UIAlertController): Boolean {
        var top: UIViewController = webView.window?.rootViewController ?: return false
        while (true) top = top.presentedViewController ?: break
        top.presentViewController(alert, animated = true, completion = null)
        return true
    }

    // Downloads

    override fun download(download: WKDownload, decideDestinationUsingResponse: NSURLResponse, suggestedFilename: String, completionHandler: (NSURL?) -> Unit) {
        if (decideDestinationUsingResponse.expectedContentLength > MAX_DOWNLOAD) {
            onError(tr(Res.string.file_over_64mb))
            completionHandler(null)
            return
        }
        // WebKit reads filename* itself; a name sent as raw UTF-8 or Big5 in filename= is repaired here.
        val name = FileNameRepair.repair(suggestedFilename).ifBlank { defaultName(decideDestinationUsingResponse.MIMEType ?: "") }
        val dir = NSURL.fileURLWithPath(NSTemporaryDirectory()).URLByAppendingPathComponent("diw-portal-" + NSUUID().UUIDString, isDirectory = true)
        if (dir == null || !NSFileManager.defaultManager.createDirectoryAtURL(dir, withIntermediateDirectories = true, attributes = null, error = null)) {
            onError(tr(Res.string.portal_download_unreadable))
            completionHandler(null)
            return
        }
        val target = dir.URLByAppendingPathComponent(name.replace('/', '_'))
        if (target == null) {
            completionHandler(null)
            return
        }
        downloads[download] = target to (decideDestinationUsingResponse.MIMEType ?: "application/octet-stream")
        completionHandler(target)
    }

    override fun downloadDidFinish(download: WKDownload) {
        val (target, mime) = downloads.remove(download) ?: return
        val data: NSData? = NSData.dataWithContentsOfURL(target)
        remove(target)
        when {
            data == null -> onError(tr(Res.string.portal_download_unreadable))
            data.length.toLong() > MAX_DOWNLOAD -> onError(tr(Res.string.file_over_64mb))
            else -> onFile(PickedFile(target.lastPathComponent ?: defaultName(mime), data.toByteArray(), mime))
        }
    }

    override fun download(download: WKDownload, didFailWithError: NSError, resumeData: NSData?) {
        downloads.remove(download)?.let { remove(it.first) }
        onError(tr(Res.string.portal_download_failed) + didFailWithError.localizedDescription)
    }

    private fun remove(file: NSURL) {
        val dir = file.URLByDeletingLastPathComponent ?: file
        NSFileManager.defaultManager.removeItemAtURL(dir, null)
    }

    // Blobs read by the page

    override fun userContentController(userContentController: WKUserContentController, didReceiveScriptMessage: WKScriptMessage) {
        if (didReceiveScriptMessage.name != HANDLER) return
        val body = didReceiveScriptMessage.body as? String ?: return
        when {
            body == "tooLarge" -> onError(tr(Res.string.file_over_64mb))
            body == "failed" -> onError(tr(Res.string.portal_download_unreadable))
            body.startsWith("blob") -> {
                // Any page can post to this handler, so the size is checked before anything is decoded.
                if (body.length > MAX_DATA_URL) {
                    onError(tr(Res.string.file_over_64mb))
                    return
                }
                val newline = body.indexOf('\n')
                if (newline < 0) return
                val name = decodeUriComponent(body.substring(4, newline))
                val dataUrl = body.substring(newline + 1)
                val comma = dataUrl.indexOf(',')
                if (!dataUrl.startsWith("data:") || comma < 0) return
                val mime = dataUrl.substring(5, comma).substringBefore(';')
                val bytes = runCatching { Base64.Default.decode(dataUrl, comma + 1) }.getOrNull()
                if (bytes == null) {
                    onError(tr(Res.string.portal_download_unreadable))
                    return
                }
                onFile(PickedFile(name.ifBlank { defaultName(mime) }, bytes, mime))
            }
        }
    }
}

private val PAGE_SCHEMES = setOf("https", "http", "about", "blob", "data")

private val SAVED_TYPES = setOf("application/pdf", "application/zip", "application/x-zip-compressed", "application/octet-stream")

private fun defaultName(mime: String): String = when (mime.lowercase()) {
    "application/pdf" -> "download.pdf"
    "application/zip", "application/x-zip-compressed" -> "download.zip"
    else -> "download"
}

/** Reverses encodeURIComponent: %XX escapes of UTF-8 bytes; anything malformed is kept as it is. */
private fun decodeUriComponent(s: String): String {
    if ('%' !in s) return s
    val out = ArrayList<Byte>(s.length)
    var i = 0
    while (i < s.length) {
        val c = s[i]
        if (c == '%' && i + 2 < s.length) {
            val b = s.substring(i + 1, i + 3).toIntOrNull(16)
            if (b != null) {
                out += b.toByte()
                i += 3
                continue
            }
        }
        // encodeURIComponent leaves only ASCII unescaped.
        out += c.code.toByte()
        i++
    }
    return out.toByteArray().decodeToString()
}
