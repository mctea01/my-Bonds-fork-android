package diw.wallet.app.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.viewinterop.UIKitView
import diw.wallet.core.document.opencerts.OpenCertRenderer
import kotlinx.cinterop.ExperimentalForeignApi
import platform.CoreGraphics.CGRectMake
import platform.Foundation.NSURL
import platform.WebKit.WKContentRuleListStore
import platform.WebKit.WKNavigationAction
import platform.WebKit.WKNavigationActionPolicy
import platform.WebKit.WKNavigationDelegateProtocol
import platform.WebKit.WKWebView
import platform.WebKit.WKWebViewConfiguration
import platform.WebKit.WKWebsiteDataStore
import platform.darwin.NSObject

/**
 * The renderer host page in a web view, loaded under a base URL that never resolves so the page has an https origin
 * of its own. Only the renderer's frame loads from the network; the top page never navigates away, links open in
 * the browser. An offline page is shown with scripts off and every load blocked by a content rule list.
 */
@OptIn(ExperimentalForeignApi::class)
@Composable
actual fun OpenCertRendererView(html: String, modifier: Modifier, offline: Boolean, onExternal: (String) -> Unit) {
    val delegate = remember { RendererNavigation() }
    delegate.onExternal = onExternal
    UIKitView(
        factory = {
            val config = WKWebViewConfiguration()
            config.defaultWebpagePreferences.allowsContentJavaScript = !offline
            // Nothing the renderer stores outlives the view.
            config.websiteDataStore = WKWebsiteDataStore.nonPersistentDataStore()
            val web = WKWebView(frame = CGRectMake(0.0, 0.0, 0.0, 0.0), configuration = config)
            web.navigationDelegate = delegate
            val base = NSURL.URLWithString(OpenCertRenderer.HOST_BASE_URL)
            if (offline) {
                WKContentRuleListStore.defaultStore()?.compileContentRuleListForIdentifier(OFFLINE_RULES_ID, OFFLINE_RULES) { list, _ ->
                    if (list != null) {
                        web.configuration.userContentController.addContentRuleList(list)
                        web.loadHTMLString(html, base)
                    }
                }
            } else {
                web.loadHTMLString(html, base)
            }
            web
        },
        modifier = modifier,
        onRelease = { web ->
            web.navigationDelegate = null
            web.stopLoading()
        },
    )
}

/** Lets the first page load through; every later navigation of the top page, and any new window, opens outside. */
private class RendererNavigation : NSObject(), WKNavigationDelegateProtocol {
    var onExternal: (String) -> Unit = {}
    private var loaded = false

    override fun webView(webView: WKWebView, decidePolicyForNavigationAction: WKNavigationAction, decisionHandler: (WKNavigationActionPolicy) -> Unit) {
        val frame = decidePolicyForNavigationAction.targetFrame
        val topLevel = frame == null || frame.mainFrame
        if (!topLevel) {
            decisionHandler(WKNavigationActionPolicy.WKNavigationActionPolicyAllow)
            return
        }
        if (!loaded) {
            loaded = true
            decisionHandler(WKNavigationActionPolicy.WKNavigationActionPolicyAllow)
            return
        }
        decidePolicyForNavigationAction.request.URL?.absoluteString?.let(onExternal)
        decisionHandler(WKNavigationActionPolicy.WKNavigationActionPolicyCancel)
    }
}

private const val OFFLINE_RULES_ID = "diw-opencert-offline"

/** Every load but the page itself, which is given as a string. */
private const val OFFLINE_RULES =
    """[{"trigger":{"url-filter":".*","resource-type":["image","style-sheet","script","font","raw","svg-document","media","popup","ping","fetch","websocket","other"]},"action":{"type":"block"}}]"""
