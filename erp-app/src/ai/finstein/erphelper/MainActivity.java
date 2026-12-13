package ai.finstein.erphelper;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Hosts the UI (assets/index.html) in a WebView and gives it what a page can't do
 * by itself: HTTP without CORS limits, TOTP, device location, opening the browser.
 * All app logic lives in index.html — a port of astin.bat.
 *
 * Location is faked: every getLocation() call returns the same fixed coordinates
 * defined below. No permission dialog, no GPS, no provider check.
 */
public class MainActivity extends Activity {

    // --------------------------------------------------------------- location
    // <<< EDIT THESE TWO NUMBERS TO THE POSITION YOU WANT REPORTED >>>
    private static final double FIXED_LAT = 13.0574082;
    private static final double FIXED_LON = 80.2532681;
    /** Reported as "acc" (metres). A small value looks like a good, tight fix. */
    private static final int FIXED_ACC = 8;

    private WebView web;
    private final Handler ui = new Handler(Looper.getMainLooper());

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        getWindow().setStatusBarColor(0xFF0F172A);
        getWindow().setNavigationBarColor(0xFF0F172A);
        web = new WebView(this);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(true);
        web.setBackgroundColor(0xFF0F172A);
        web.setWebChromeClient(new WebChromeClient());
        web.addJavascriptInterface(new Bridge(), "Native");
        setContentView(web);
        web.loadUrl("file:///android_asset/index.html");
    }

    @Override
    public void onBackPressed() {
        web.evaluateJavascript("(window.App && App.back()) ? '1' : '0'", v -> {
            if (!"\"1\"".equals(v)) finish();
        });
    }

    /** Hand a result object back to the page: window.__native(id, json). */
    private void deliver(String id, JSONObject obj) {
        final String js = "window.__native(" + JSONObject.quote(id) + ","
                + JSONObject.quote(obj.toString()) + ")";
        ui.post(() -> web.evaluateJavascript(js, null));
    }

    private static JSONObject err(String msg) {
        JSONObject o = new JSONObject();
        try {
            o.put("ok", false).put("error", msg);
        } catch (Exception ignored) {
        }
        return o;
    }

    private static String readAll(InputStream in) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        in.close();
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    /** Always answers with the fixed position. Same shape as a real fix:
     *  {ok:true, lat, lon, acc}. */
    private static JSONObject fixedFix() {
        JSONObject o = new JSONObject();
        try {
            o.put("ok", true)
                    .put("lat", FIXED_LAT)
                    .put("lon", FIXED_LON)
                    .put("acc", FIXED_ACC);
        } catch (Exception ignored) {
        }
        return o;
    }

    // ----------------------------------------------------------------- bridge

    private class Bridge {

        /** Async HTTP. Result: {ok, status, body, cookies[]} or {ok:false, error}. */
        @JavascriptInterface
        public void request(final String id, final String method, final String url,
                            final String headersJson, final String body) {
            new Thread(() -> {
                HttpURLConnection c = null;
                JSONObject out;
                try {
                    c = (HttpURLConnection) new URL(url).openConnection();
                    c.setInstanceFollowRedirects(true);
                    c.setConnectTimeout(30000);
                    c.setReadTimeout(30000);
                    c.setUseCaches(false);
                    c.setRequestMethod(method);
                    JSONObject h = new JSONObject(headersJson);
                    Iterator<String> it = h.keys();
                    while (it.hasNext()) {
                        String k = it.next();
                        c.setRequestProperty(k, h.getString(k));
                    }
                    if (body != null && !body.isEmpty()) {
                        byte[] b = body.getBytes(StandardCharsets.UTF_8);
                        c.setDoOutput(true);
                        c.setFixedLengthStreamingMode(b.length);
                        try (OutputStream os = c.getOutputStream()) {
                            os.write(b);
                        }
                    }
                    int code = c.getResponseCode();
                    InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
                    String text = in == null ? "" : readAll(in);
                    JSONArray cookies = new JSONArray();
                    for (Map.Entry<String, List<String>> e : c.getHeaderFields().entrySet()) {
                        if (e.getKey() != null && e.getKey().equalsIgnoreCase("Set-Cookie")) {
                            for (String v : e.getValue()) cookies.put(v);
                        }
                    }
                    out = new JSONObject();
                    out.put("ok", true).put("status", code).put("body", text).put("cookies", cookies);
                } catch (Exception e) {
                    out = err(e.getMessage() != null ? e.getMessage() : e.toString());
                } finally {
                    if (c != null) c.disconnect();
                }
                deliver(id, out);
            }).start();
        }

        /** RFC 6238 TOTP (SHA1, 6 digits, 30 s), same as totp() in astin.bat. */
        @JavascriptInterface
        public String totp(String secret, double epochSeconds) {
            try {
                byte[] key = base32(secret);
                long counter = ((long) Math.floor(epochSeconds)) / 30;
                byte[] msg = new byte[8];
                for (int i = 7; i >= 0; i--) {
                    msg[i] = (byte) (counter & 0xFF);
                    counter >>= 8;
                }
                Mac mac = Mac.getInstance("HmacSHA1");
                mac.init(new SecretKeySpec(key, "HmacSHA1"));
                byte[] d = mac.doFinal(msg);
                int off = d[d.length - 1] & 0x0F;
                int code = ((d[off] & 0x7F) << 24) | ((d[off + 1] & 0xFF) << 16)
                        | ((d[off + 2] & 0xFF) << 8) | (d[off + 3] & 0xFF);
                return String.format(java.util.Locale.US, "%06d", code % 1000000);
            } catch (Exception e) {
                return "";
            }
        }

        /** No permission prompt, no GPS — always the fixed coordinates. */
        @JavascriptInterface
        public void getLocation(final String id) {
            deliver(id, fixedFix());
        }

        @JavascriptInterface
        public boolean openUrl(String url) {
            try {
                Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
                i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                startActivity(i);
                return true;
            } catch (Exception e) {
                return false;
            }
        }

        @JavascriptInterface
        public void copy(String text) {
            ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            cm.setPrimaryClip(ClipData.newPlainText("OTP", text));
        }
    }

    private static byte[] base32(String s) {
        String alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        s = s.toUpperCase(java.util.Locale.US).replaceAll("[\\s=]", "");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int buffer = 0, bits = 0;
        for (char ch : s.toCharArray()) {
            int v = alpha.indexOf(ch);
            if (v < 0) throw new IllegalArgumentException("bad base32 secret");
            buffer = (buffer << 5) | v;
            bits += 5;
            if (bits >= 8) {
                out.write((buffer >> (bits - 8)) & 0xFF);
                bits -= 8;
            }
        }
        return out.toByteArray();
    }
}