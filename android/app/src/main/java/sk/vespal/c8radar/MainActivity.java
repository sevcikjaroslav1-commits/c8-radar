package sk.vespal.c8radar;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.print.PrintAttributes;
import android.print.PrintManager;
import android.webkit.JavascriptInterface;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebView;
import android.webkit.WebViewClient;

public class MainActivity extends Activity {
    private static final String HOME = "https://sevcikjaroslav1-commits.github.io/c8-radar/";
    private WebView web;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().setStatusBarColor(0xFF0B1220);
        getWindow().setNavigationBarColor(0xFF0B1220);
        web = new WebView(this);
        web.setBackgroundColor(0xFF0B1220);
        web.getSettings().setJavaScriptEnabled(true);
        web.getSettings().setDomStorageEnabled(true);
        web.addJavascriptInterface(this, "C8App");
        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
                if (r.getUrl().toString().startsWith(HOME)) return false;
                try { startActivity(new Intent(Intent.ACTION_VIEW, r.getUrl())); } catch (Exception ignored) { }
                return true;
            }
            @Override
            public void onPageFinished(WebView v, String url) {
                v.evaluateJavascript("window.print=function(){C8App.print(document.title)}", null);
            }
            @Override
            public void onReceivedError(WebView v, WebResourceRequest r, WebResourceError e) {
                if (r.isForMainFrame()) v.loadData("<body style='background:#0B1220;color:#E2E8F0;font-family:sans-serif;padding:32px'><h2>Bez pripojenia</h2><p>Zapnite internet a skúste znova.</p><p><a style='color:#22D3EE' href='" + HOME + "'>Skúsiť znova</a></p>", "text/html; charset=utf-8", "utf-8");
            }
        });
        setContentView(web);
        web.loadUrl(HOME);
    }

    @JavascriptInterface
    public void print(final String title) {
        runOnUiThread(() -> ((PrintManager) getSystemService(Context.PRINT_SERVICE))
            .print(title, web.createPrintDocumentAdapter(title), new PrintAttributes.Builder().build()));
    }

    @Override
    public void onBackPressed() {
        if (web.canGoBack()) web.goBack(); else super.onBackPressed();
    }
}
