package sk.vespal.c8radar;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.graphics.Typeface;
import android.graphics.drawable.ColorDrawable;
import android.graphics.drawable.GradientDrawable;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.RouteInfo;
import android.net.Uri;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.ParcelFileDescriptor;
import android.print.PageRange;
import android.print.PrintAttributes;
import android.print.PrintDocumentAdapter;
import android.print.PrintDocumentInfo;
import android.print.PrintManager;
import android.text.SpannableString;
import android.text.TextUtils;
import android.text.InputType;
import android.text.style.ForegroundColorSpan;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.view.animation.OvershootInterpolator;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.PopupWindow;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.FileOutputStream;
import java.io.IOException;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.Socket;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Natívna aplikácia RadarC8 – všetko sa kreslí priamo v Androide, bez webovej stránky. */
public class MainActivity extends Activity {
    private static final int BG = 0xFF0B1220, PANEL = 0xFF111A2E, LINE = 0xFF1E293B, TEXT = 0xFFF8FAFC,
            MUTED = 0xFF94A3B8, CYAN = 0xFF22D3EE, PURPLE = 0xFF7C3AED, LILAC = 0xFFA78BFA;
    private static final int[] SEV_COLOR = {0xFFF87171, 0xFFFBBF24, 0xFFF97316, 0xFF67E8F9, 0xFF94A3B8, 0xFF4ADE80};
    private static final String EMAIL = "radarc8security@gmail.com";

    private Typeface regular, semi, title;
    private EditText input;
    private TextView go;
    private RadarView radar;
    private ScrollView scroll;
    private LinearLayout intro, progress, results;
    private LinearLayout checks;
    private TextView checkStatus;
    private final Map<String, LinearLayout> cards = new LinkedHashMap<>();
    private final Map<String, View> ticks = new LinkedHashMap<>();
    private volatile int run;
    private Scanner.Result last;
    /* výsledok, ktorý sa po zmene jazyka zobrazí znova */
    private static Scanner.Result keep;
    private String adminHash;
    private TextView adminLabel;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Scanner.shodan = getResources().getBoolean(R.bool.shodan);
        L.init(this);
        adminHash = getString(R.string.admin_hash);
        boolean admin = isAdmin();
        Scanner.lockGuides = !admin;
        getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);

        regular = font("Inter_400Regular.ttf", Typeface.DEFAULT);
        semi = font("Inter_600SemiBold.ttf", Typeface.DEFAULT_BOLD);
        title = font("SpaceGrotesk_700Bold.ttf", Typeface.DEFAULT_BOLD);

        scroll = new ScrollView(this);
        scroll.setBackgroundColor(BG);
        LinearLayout root = column();
        root.setPadding(dp(16), dp(12), dp(16), dp(32));
        root.setFocusableInTouchMode(true);
        scroll.addView(root);
        /* obsah nesmie zasahovať pod lištu hore, dole ani pod klávesnicu */
        scroll.setOnApplyWindowInsetsListener((v, in) -> {
            v.setPadding(in.getSystemWindowInsetLeft(), in.getSystemWindowInsetTop(), in.getSystemWindowInsetRight(), in.getSystemWindowInsetBottom());
            return in;
        });

        LinearLayout logo = row();
        logo.addView(new Shapes.Logo(this), new LinearLayout.LayoutParams(dp(28), dp(28)));
        TextView name = title(Scanner.shodan ? "RadarC7S" : "RadarC8", 20, TEXT);
        name.setPadding(dp(10), 0, 0, 0);
        logo.addView(name);
        /* RadarC8 v strede, vpravo len vlajka zvoleného jazyka */
        FrameLayout header = new FrameLayout(this);
        header.addView(logo, new FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.CENTER));
        Shapes.Flag flag = flag(L.en);
        flag.setOnClickListener(v -> chooseLanguage(flag));
        header.addView(flag, new FrameLayout.LayoutParams(dp(48), dp(44), Gravity.END | Gravity.CENTER_VERTICAL));
        LinearLayout.LayoutParams hp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        hp.leftMargin = hp.rightMargin = -dp(8);
        root.setClipToPadding(false);
        root.addView(header, hp);
        TextView free = centered(text("Bezplatná kontrola domény", 12, MUTED, false));
        free.setLetterSpacing(0.04f);
        root.addView(free, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        holdForAdmin(logo);
        adminLabel = centered(text("Správca · návody odomknuté", 12, LILAC, true));
        adminLabel.setPadding(dp(12), dp(6), dp(12), dp(6));
        adminLabel.setVisibility(admin ? View.VISIBLE : View.GONE);
        adminLabel.setOnClickListener(v -> new AlertDialog.Builder(this)
                .setTitle(L.t("Správca")).setMessage(L.t("Chcete návody v tomto telefóne znova zamknúť?"))
                .setPositiveButton(L.t("Zamknúť"), (d, w) -> setAdmin(false)).setNegativeButton(L.t("Nechať odomknuté"), null).show());
        root.addView(adminLabel, center(4));

        LinearLayout badge = row();
        badge.setBackground(box(0xFF0E2A3A, CYAN, 30, 2));
        badge.setPadding(dp(18), dp(9), dp(18), dp(9));
        badge.addView(new Shapes.Blink(this), new LinearLayout.LayoutParams(dp(12), dp(12)));
        TextView warn = text("ZISTITE VIAC O SVOJEJ DOMÉNE", 13, 0xFFA5F3FC, true);
        warn.setLetterSpacing(0.08f);
        warn.setPadding(dp(12), 0, 0, 0);
        badge.addView(warn);
        root.addView(badge, center(14));

        String sl = L.t("Zistite, čo o vašej firme vidí hacker – skôr, než to využije.");
        SpannableString slogan = new SpannableString(sl);
        int hot = sl.indexOf(L.t("skôr, než to využije."));
        slogan.setSpan(new ForegroundColorSpan(CYAN), Math.max(0, hot), slogan.length(), 0);
        TextView h1 = title("", 26, TEXT);
        h1.setText(slogan);
        h1.setGravity(Gravity.CENTER);
        root.addView(h1, gap(18));

        input = new EditText(this);
        input.setHint(L.t("vasafirma.sk"));
        input.setHintTextColor(0xFF64748B);
        input.setTextColor(TEXT);
        input.setTextSize(17);
        input.setTypeface(regular);
        input.setSingleLine(true);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setImeOptions(EditorInfo.IME_ACTION_GO);
        input.setBackground(box(PANEL, 0xFF334155, 12));
        input.setPadding(dp(16), dp(14), dp(16), dp(14));
        input.setOnEditorActionListener((v, id, ev) -> {
            start();
            return true;
        });
        root.addView(input, gap(12));

        go = button("Skontrolovať zadarmo", CYAN, BG);
        go.setOnClickListener(v -> start());
        root.addView(go, gap(10));
        TextView note = text(Texts.sources(L.t("Bez registrácie · Nič neukladáme a nič aktívne neskenujeme · Verejné zdroje: Google a Cloudflare DNS, crt.sh, Shodan InternetDB, RDAP, endoflife.date, CISA KEV")), 12, MUTED, false);
        note.setGravity(Gravity.CENTER);
        root.addView(note, gap(10));
        root.addView(termsLink("Kontrolou súhlasíte s podmienkami používania"), gap(0));

        radar = new RadarView(this);
        root.addView(radar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(130)));
        ((LinearLayout.LayoutParams) radar.getLayoutParams()).topMargin = dp(10);

        progress = column();
        root.addView(progress, gap(8));
        addHow(root);
        results = column();
        root.addView(results);

        intro = column();
        root.addView(intro);
        buildIntro();

        addChecks(root);
        addNetwork(root);
        addProtection(root);
        TextView footer = text((Scanner.shodan ? "© 2026 RadarC7S ·" : "© 2026 RadarC8 ·") + " prevádzkuje VESPAL s. r. o. · Výsledok je orientačný. · verzia " + version() + (Scanner.shodan ? "" : "\nThis product uses data from the NVD API but is not endorsed or certified by the NVD."), 12, MUTED, false);
        footer.setGravity(Gravity.CENTER);
        root.addView(footer, gap(24));
        root.addView(termsLink("Podmienky používania"), gap(0));
        TextView privacy = termsLink("Ochrana súkromia");
        privacy.setOnClickListener(v -> showText("Ochrana súkromia", Texts.PRIVACY_DATE, Texts.PRIVACY));
        root.addView(privacy, gap(0));

        FrameLayout pages = new FrameLayout(this);
        pages.addView(scroll);
        buildNetworkPage();
        pages.addView(netPage);
        setContentView(pages);
        root.requestFocus();
        if (keep != null) {
            Scanner.Result r = keep;
            keep = null;
            intro.setVisibility(View.GONE);
            for (String k : cards.keySet()) cardState(k, false, true);
            finishRun(++run, r, null);
        }
    }

    /* ---------- úvodná obrazovka ---------- */
    private void buildIntro() {
        intro.addView(heading("Čo vám hrozí"), gap(20));
        intro.addView(text("Ukážka výsledku pre vymyslenú firmu vasafirma.sk", 13, MUTED, false));
        intro.addView(answer("Môže niekto posielať e-maily vo vašom mene?", "NIE", Scanner.OK, "Falošné e-maily z vašej adresy majú príjemcovia zahodiť alebo dať do spamu."), gap(8));
        if (Scanner.shodan) intro.addView(answer("Sú na serveri otvorené rizikové služby?", "ÁNO", Scanner.CRIT, "Útočník cez ne môže skúšať heslá a dostať sa k údajom."), gap(8));
        else intro.addView(answer("Vidno z internetu firemné prihlásenia?", "ÁNO", Scanner.HIGH, "Útočník tam môže skúšať ukradnuté heslá a dostať sa do firmy."), gap(8));
        intro.addView(answer("Chýbajú webu základné ochrany?", "ČIASTOČNE", Scanner.LOW, "Web je šifrovaný, ale neposiela prehliadaču všetky ochrany."), gap(8));
        intro.addView(answer("Existujú domény podobné vašej?", "ÁNO", Scanner.MED, "Niekto z nich môže písať vašim zákazníkom. Overte, komu patria."), gap(8));
        intro.addView(answer("Má server známe bezpečnostné chyby?", "MOŽNO", Scanner.CRIT, "Cez neaktualizovaný softvér sa dá dostať dnu aj bez hesla."), gap(8));
        intro.addView(answer("Beží web na zastaranom softvéri?", "MOŽNO", Scanner.HIGH, "Do zastaraného softvéru sa útočníci dostávajú najľahšie."), gap(8));
        intro.addView(answer("Dajú sa zneužiť zabudnuté adresy vášho webu?", "ÁNO", Scanner.HIGH, "Podvodník môže na starej adrese zobraziť falošnú stránku pod vaším menom."), gap(8));
        intro.addView(answer("Môže vám vypadnúť web alebo doména?", "NIE", Scanner.OK, "Certifikát platí a registrácia domény čoskoro nekončí."), gap(8));
    }

    /* postup v jednom nízkom riadku, aby nezaberal miesto */
    private void addHow(LinearLayout root) {
        String[] how = {"Zadajte doménu", "Pozrite si výsledok", "Opravte to"};
        float[] weight = {14, 17, 11};
        LinearLayout line = row();
        for (int i = 0; i < how.length; i++) {
            LinearLayout r = row();
            TextView n = centered(text(String.valueOf(i + 1), 11, BG, true));
            n.setIncludeFontPadding(false);
            n.setBackground(box(CYAN, CYAN, 9));
            r.addView(n, new LinearLayout.LayoutParams(dp(18), dp(18)));
            TextView t = text(how[i], 12, TEXT, false);
            t.setPadding(dp(5), 0, dp(4), 0);
            r.addView(t, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
            line.addView(r, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, weight[i]));
        }
        root.addView(line, gap(10));
    }

    /* karty, na ktorých počas kontroly naskakujú zelené fajky */
    private void addChecks(LinearLayout root) {
        Object[][] items = {
                {"ports", R.drawable.ic_server, Scanner.shodan ? "Server" : "Služby", Scanner.shodan ? "Otvorené porty a známe zraniteľnosti." : "Firemné prihlásenia viditeľné z internetu."},
                {"web", R.drawable.ic_web, "Web", "Ochrany stránky a zastaraný softvér."},
                {"mail", R.drawable.ic_mail, "E-mail", "Či sa dá poslať správa vo vašom mene."},
                {"dns", R.drawable.ic_dns, "DNS", "Ochrana záznamov vašej domény."},
                {"cert", R.drawable.ic_cert, "Certifikát", "Či web beží bezpečne cez HTTPS."},
                {"reg", R.drawable.ic_reg, "Expirácia", "Kedy vyprší registrácia domény."},
                {"look", R.drawable.ic_look, "Falošné domény", "Napodobeniny názvu vašej firmy."},
                {"subs", R.drawable.ic_subs, "Subdomény", "Zabudnuté a osirelé adresy."},
                {"", R.drawable.ic_guide, "Návody", "Ako nájdené problémy opraviť."}};
        checks = column();
        checks.addView(heading("Čo skontrolujeme"));
        checkStatus = text("", 15, CYAN, true);
        checkStatus.setVisibility(View.GONE);
        checks.addView(checkStatus, gap(6));
        LinearLayout line = null;
        for (int i = 0; i < items.length; i++) {
            if (i % 2 == 0) {
                line = new LinearLayout(this);
                checks.addView(line, gap(12));
            }
            LinearLayout c = card();
            c.setPadding(dp(14), dp(14), dp(14), dp(14));
            LinearLayout top = row();
            ImageView icon = new ImageView(this);
            icon.setImageResource((Integer) items[i][1]);
            top.addView(icon, new LinearLayout.LayoutParams(dp(30), dp(30)));
            top.addView(new View(this), new LinearLayout.LayoutParams(0, 1, 1));
            TextView tick = centered(text("✓", 18, BG, true));
            tick.setIncludeFontPadding(false);
            tick.setBackground(box(SEV_COLOR[Scanner.OK], SEV_COLOR[Scanner.OK], 17));
            tick.setVisibility(View.INVISIBLE);
            top.addView(tick, new LinearLayout.LayoutParams(dp(34), dp(34)));
            c.addView(top);
            c.addView(text((String) items[i][2], 16, TEXT, true), gap(8));
            c.addView(text((String) items[i][3], 14, MUTED, false), gap(4));
            LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, 1);
            if (i % 2 == 1) p.leftMargin = dp(12);
            line.addView(c, p);
            String key = (String) items[i][0];
            if (!key.isEmpty()) {
                cards.put(key, c);
                ticks.put(key, tick);
            }
        }
        root.addView(checks, gap(24));
    }

    private void cardState(String key, boolean running, boolean done) {
        LinearLayout c = cards.get(key);
        View tick = ticks.get(key);
        if (c == null || tick == null) return;
        c.setBackground(box(PANEL, done ? 0xFF16A34A : running ? CYAN : LINE, 16, done || running ? 2 : 1));
        boolean was = tick.getVisibility() == View.VISIBLE;
        tick.setVisibility(done ? View.VISIBLE : View.INVISIBLE);
        if (done && !was) {
            tick.setScaleX(0.3f);
            tick.setScaleY(0.3f);
            tick.animate().scaleX(1f).scaleY(1f).setDuration(350).setInterpolator(new OvershootInterpolator()).start();
        }
    }

    private void resetCards() {
        for (String k : cards.keySet()) cardState(k, false, false);
        checkStatus.setVisibility(View.GONE);
    }

    /* ---------- Moja sieť ---------- */
    private LinearLayout netList;
    private TextView netStatus, netGo;

    private ScrollView netPage;

    private void addNetwork(LinearLayout root) {
        TextView open = title("📶 Moja sieť  ›", 18, SEV_COLOR[Scanner.OK]);
        open.setBackground(box(0xFF0F2A22, SEV_COLOR[Scanner.OK], 14));
        open.setPadding(dp(14), dp(14), dp(14), dp(14));
        open.setClickable(true);
        open.setFocusable(true);
        open.setOnClickListener(v -> {
            scroll.setVisibility(View.GONE);
            netPage.setVisibility(View.VISIBLE);
        });
        root.addView(open, gap(20));
    }

    private void closeNetwork() {
        netPage.setVisibility(View.GONE);
        scroll.setVisibility(View.VISIBLE);
    }

    /* samostatná stránka: všetky zariadenia v jednej tabuľke bez posúvania */
    private void buildNetworkPage() {
        netPage = new ScrollView(this);
        netPage.setBackgroundColor(BG);
        netPage.setFillViewport(true);
        netPage.setVisibility(View.GONE);
        netPage.setOnApplyWindowInsetsListener((v, in) -> {
            v.setPadding(in.getSystemWindowInsetLeft(), in.getSystemWindowInsetTop(), in.getSystemWindowInsetRight(), in.getSystemWindowInsetBottom());
            return in;
        });
        LinearLayout page = column();
        page.setPadding(dp(14), dp(8), dp(14), dp(12));
        netPage.addView(page);

        LinearLayout head = row();
        TextView back = centered(text("←", 26, TEXT, false));
        back.setContentDescription(L.t("Späť"));
        back.setClickable(true);
        back.setFocusable(true);
        back.setOnClickListener(v -> closeNetwork());
        head.addView(back, new LinearLayout.LayoutParams(dp(44), dp(48)));
        head.addView(title("Moja sieť", 21, TEXT), new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        netGo = small("Hľadať", SEV_COLOR[Scanner.OK], SEV_COLOR[Scanner.OK], BG);
        netGo.setOnClickListener(v -> scanNetwork());
        head.addView(netGo);
        page.addView(head);

        netStatus = text("Ukáže router a zariadenia, ktoré sú práve v tej istej Wi-Fi ako váš telefón. Kontrolujte len svoju sieť alebo sieť, kde to máte dovolené. Zoznam ostáva v telefóne, nikam ho neposielame.", 14, MUTED, false);
        netStatus.setPadding(dp(6), dp(4), dp(6), dp(8));
        page.addView(netStatus);
        netList = column();
        page.addView(netList);
        TextView note = text("Ťuknite na zariadenie a označte ho ako svoje alebo ho pomenujte. Vypnuté a spiace sa nemusia ukázať. Cudzie zariadenie: zmeňte heslo Wi-Fi a vypnite WPS.", 12, MUTED, false);
        note.setPadding(dp(6), dp(8), dp(6), 0);
        page.addView(note);
    }

    private void netSay(String s, int color) {
        netStatus.setText(L.t(s));
        netStatus.setTextColor(color);
    }

    private void scanNetwork() {
        ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        Network wifi = null;
        String own = null, gate = null;
        for (Network n : cm.getAllNetworks()) {
            NetworkCapabilities c = cm.getNetworkCapabilities(n);
            LinkProperties p = cm.getLinkProperties(n);
            if (c == null || p == null || c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue;
            if (!c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) && !c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) continue;
            for (LinkAddress a : p.getLinkAddresses())
                if (a.getAddress() instanceof Inet4Address && a.getAddress().isSiteLocalAddress()) {
                    wifi = n;
                    own = a.getAddress().getHostAddress();
                }
            for (RouteInfo r : p.getRoutes())
                if (r.isDefaultRoute() && r.getGateway() instanceof Inet4Address && !r.getGateway().isAnyLocalAddress()) gate = r.getGateway().getHostAddress();
            if (own != null) break;
        }
        netList.removeAllViews();
        if (own == null) {
            netSay("Telefón nie je pripojený na Wi-Fi. Pripojte sa a skúste znova.", SEV_COLOR[Scanner.HIGH]);
            return;
        }
        final Network net = wifi;
        final String ip = own, gateway = gate;
        netGo.setEnabled(false);
        netGo.setAlpha(0.5f);
        netSay("Hľadám zariadenia… 0 %", CYAN);
        new Thread(() -> {
            List<LanScanner.Device> found = null;
            try {
                found = new LanScanner(new LanScanner.Binder() {
                    @Override
                    public void bind(Socket s) throws IOException { net.bindSocket(s); }

                    @Override
                    public void bind(DatagramSocket s) throws IOException { net.bindSocket(s); }
                }).scan(ip, gateway, (done, total) -> {
                    int pct = done * 100 / total;
                    if (done % 10 == 0) runOnUiThread(() -> { if (!netGo.isEnabled()) netSay(pct >= 98 ? "Zisťujem, čo sú zač…" : "Hľadám zariadenia… " + pct + " %", CYAN); });
                });
            } catch (InterruptedException | RuntimeException ignored) { }
            final List<LanScanner.Device> list = found;
            runOnUiThread(() -> {
                if (isFinishing()) return;
                netGo.setEnabled(true);
                netGo.setAlpha(1f);
                netGo.setText(L.t("Hľadať znova"));
                if (list == null) netSay("Hľadanie sa nepodarilo. Skúste to znova.", SEV_COLOR[Scanner.CRIT]);
                else showDevices(list, gateway == null ? "" : gateway);
            });
        }).start();
    }

    /* zapamätané zariadenie; ak na tej istej adrese zrazu vyzerá inak, treba ho overiť */
    private String[] known(LanScanner.Device d, String gateway) {
        String key = gateway + "|" + d.ip, now = getSharedPreferences("siet2", MODE_PRIVATE).getString(key, "");
        if (now.isEmpty()) {
            /* záznam zo staršej verzie, ktorá zariadenia popisovala inak */
            String[] old = getSharedPreferences("siet", MODE_PRIVATE).getString(key, "").split("\t", 2);
            if (old.length != 2) return null;
            remember(d, gateway, old[1]);
            return new String[]{d.label(), old[1]};
        }
        String[] v = now.split("\t", 2);
        if (v.length != 2) return null;
        if (LanScanner.same(v[0], d.label()) && d.label().length() > v[0].length()) {
            remember(d, gateway, v[1]);
            v[0] = d.label();
        }
        return v;
    }

    private void remember(LanScanner.Device d, String gateway, String name) {
        getSharedPreferences("siet2", MODE_PRIVATE).edit().putString(gateway + "|" + d.ip, d.label() + "\t" + name.replace("\t", " ")).apply();
    }

    private TextView cell(String t, int sp, int color, boolean bold) {
        TextView v = text(t, sp, color, bold);
        v.setSingleLine(true);
        v.setEllipsize(TextUtils.TruncateAt.END);
        v.setIncludeFontPadding(false);
        return v;
    }

    private void showDevices(List<LanScanner.Device> list, String gateway) {
        netList.removeAllViews();
        int fresh = 0;
        LinearLayout head = row();
        head.setBackground(box(LINE, LINE, 8));
        head.setPadding(dp(10), dp(6), dp(10), dp(6));
        head.addView(cell("Stav", 12, 0xFFA9B6C8, false), new LinearLayout.LayoutParams(dp(60), ViewGroup.LayoutParams.WRAP_CONTENT));
        head.addView(cell("Čo to asi je", 12, 0xFFA9B6C8, false), new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        head.addView(cell("IP adresa", 12, 0xFFA9B6C8, false));
        netList.addView(head);
        /* pri väčšom počte sa riadky zúžia, aby sa zmestili na jednu stránku */
        int height = dp(list.size() > 10 ? 44 : 52);
        for (LanScanner.Device d : list) {
            String[] k = known(d, gateway);
            boolean changed = k != null && !LanScanner.same(k[0], d.label()), isNew = !d.router && !d.self && (k == null || changed);
            boolean named = k != null && !k[1].isEmpty();
            if (isNew) fresh++;
            String kind = d.type.isEmpty() || d.type.startsWith("neodpovedá") ? "neznáme zariadenie" : d.type;
            String tk = L.t(kind), name = named ? k[1] : tk.substring(0, 1).toUpperCase(Locale.ROOT) + tk.substring(1);
            String more = k != null && !changed && d.name.isEmpty() && !d.router ? k[0] : named ? kind + (d.name.isEmpty() ? "" : ", " + d.name) : !d.name.isEmpty() ? d.name : d.silent ? "neodpovedá, možno telefón" : "";

            LinearLayout r = row();
            r.setPadding(dp(10), 0, dp(10), 0);
            r.setMinimumHeight(height);
            int color = d.router || d.self ? CYAN : isNew ? SEV_COLOR[Scanner.HIGH] : SEV_COLOR[Scanner.OK];
            r.addView(cell(d.router ? "router" : d.self ? "ja" : changed ? "OVERTE" : isNew ? "NOVÉ" : "moje", 13, color, isNew), new LinearLayout.LayoutParams(dp(60), ViewGroup.LayoutParams.WRAP_CONTENT));
            LinearLayout what = column();
            what.addView(cell(name, 15, TEXT, true));
            if (!more.isEmpty()) what.addView(cell(more, 12, MUTED, false), gap(2));
            LinearLayout.LayoutParams wl = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1);
            wl.rightMargin = dp(8);
            r.addView(what, wl);
            r.addView(cell(d.ip, 13, 0xFFCBD5E1, false));
            if (!d.self) {
                r.setClickable(true);
                r.setFocusable(true);
                r.setOnClickListener(v -> deviceSheet(d, name, more, k, changed, isNew, list, gateway));
            }
            netList.addView(r);
            View line = new View(this);
            line.setBackgroundColor(LINE);
            netList.addView(line, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));
        }
        netSay("Nájdené " + list.size() + " · nové " + fresh, fresh > 0 ? SEV_COLOR[Scanner.HIGH] : SEV_COLOR[Scanner.OK]);
    }

    /* okno, ktoré sa po ťuknutí na riadok vysunie zdola */
    private void deviceSheet(LanScanner.Device d, String name, String more, String[] k, boolean changed, boolean isNew, List<LanScanner.Device> list, String gateway) {
        Dialog dialog = new Dialog(this);
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        LinearLayout c = column();
        c.setBackground(box(PANEL, 0xFF334155, 20));
        c.setPadding(dp(18), dp(20), dp(18), dp(16));
        c.addView(title(name, 20, TEXT));
        c.addView(text(d.ip + (more.isEmpty() ? "" : " · " + more) + (d.info.isEmpty() ? "" : " · " + d.info), 14, MUTED, false), gap(4));
        if (changed) c.addView(text("Na tejto adrese bolo predtým: " + k[0] + ". Overte, či je to stále vaše zariadenie.", 14, SEV_COLOR[Scanner.HIGH], false), gap(10));
        else if (isNew) c.addView(text("Je to vaše zariadenie? Ak ho poznáte, označte ho, aby už nebolo medzi novými.", 14, 0xFFCBD5E1, false), gap(10));
        String custom = k == null ? "" : k[1];
        if (isNew) {
            TextView mine = button("Je moje", SEV_COLOR[Scanner.OK], BG);
            mine.setOnClickListener(v -> {
                remember(d, gateway, custom);
                dialog.dismiss();
                showDevices(list, gateway);
            });
            c.addView(mine, gap(14));
        }
        if (!d.router) {
            TextView rename = button("Pomenovať", LINE, TEXT);
            rename.setOnClickListener(v -> {
                dialog.dismiss();
                EditText e = new EditText(this);
                e.setSingleLine(true);
                e.setHint(L.t("napr. kamera na dvore"));
                e.setText(custom);
                new AlertDialog.Builder(this).setTitle(L.t("Pomenovať ") + d.ip).setView(e)
                        .setPositiveButton(L.t("Uložiť"), (dl, w) -> {
                            remember(d, gateway, e.getText().toString().trim());
                            showDevices(list, gateway);
                        }).setNegativeButton(L.t("Zrušiť"), null).show();
            });
            c.addView(rename, gap(10));
        }
        TextView close = button("Zavrieť", PANEL, 0xFFCBD5E1);
        close.setOnClickListener(v -> dialog.dismiss());
        c.addView(close, gap(4));
        dialog.setContentView(c);
        Window w = dialog.getWindow();
        w.setBackgroundDrawable(new ColorDrawable(0));
        w.setGravity(Gravity.BOTTOM);
        w.setLayout(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        dialog.show();
    }

    private void addProtection(LinearLayout root) {
        LinearLayout body = column();
        for (String[] group : Texts.PROTECT) {
            LinearLayout c = card();
            c.addView(text(group[0], 16, TEXT, true));
            for (int i = 1; i < group.length; i++) c.addView(text("•  " + group[i], 14, MUTED, false), gap(6));
            body.addView(c, gap(8));
        }
        body.addView(text("Tieto kroky riziko výrazne znižujú, úplnú istotu však nedá nič. Ak vám už ukradli peniaze, hneď volajte banku a políciu (158).", 13, MUTED, false), gap(10));
        root.addView(foldable("🛡️ Ako sa chrániť pred útokom", CYAN, 0xFF0E2A3A, body, false), gap(20));
    }

    /* ---------- kontrola ---------- */
    private void start() {
        final String value = input.getText().toString();
        if (Scanner.normalize(value) == null) {
            message("Zadajte platnú doménu, napr. vasafirma.sk");
            return;
        }
        InputMethodManager imm = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
        imm.hideSoftInputFromWindow(input.getWindowToken(), 0);
        final int id = ++run;
        go.setEnabled(false);
        go.setAlpha(0.5f);
        results.removeAllViews();
        intro.setVisibility(View.GONE);
        radar.show(null);
        progress.removeAllViews();
        resetCards();
        checkStatus.setText(L.t("Kontrolujem…"));
        checkStatus.setVisibility(View.VISIBLE);
        /* posun ku kartám, aby bolo vidieť, čo je už skontrolované */
        scroll.postDelayed(() -> {
            if (id == run && !go.isEnabled()) scroll.smoothScrollTo(0, Math.max(0, checks.getTop() - dp(12)));
        }, 250);
        new Thread(() -> {
            try {
                Scanner.Result r = new Scanner().scan(value, (key, done) -> runOnUiThread(() -> step(id, key, done)));
                Thread.sleep(900);  // chvíľu nechá vidieť aj poslednú fajku
                runOnUiThread(() -> finishRun(id, r, null));
            } catch (Scanner.ScanException e) {
                runOnUiThread(() -> finishRun(id, null, e.getMessage()));
            } catch (Exception e) {
                runOnUiThread(() -> finishRun(id, null, "Kontrola sa nepodarila. Skúste to znova."));
            }
        }).start();
    }

    private void step(int id, String key, boolean done) {
        if (id != run) return;
        cardState(key, !done, done);
        int n = 0;
        for (View t : ticks.values()) if (t.getVisibility() == View.VISIBLE) n++;
        checkStatus.setText(L.t("Kontrolujem… hotové " + n + " z " + ticks.size()));
    }

    private void finishRun(int id, Scanner.Result r, String error) {
        if (id != run || isFinishing()) return;
        go.setEnabled(true);
        go.setAlpha(1f);
        progress.removeAllViews();
        if (r == null) {
            resetCards();
            intro.setVisibility(View.VISIBLE);
            message(error);
            scroll.smoothScrollTo(0, 0);
            return;
        }
        last = r;
        input.setText(r.domain);
        /* fajku nedostane časť, ktorú sa nepodarilo overiť */
        if (r.portsFailed) cardState("ports", false, false);
        if (r.webFailed) cardState("web", false, false);
        if (r.lookFailed) cardState("look", false, false);
        if (r.spoof == null) cardState("mail", false, false);
        checkStatus.setVisibility(View.GONE);
        render(r);
    }

    private void message(String m) {
        progress.removeAllViews();
        progress.addView(text(m, 15, SEV_COLOR[Scanner.CRIT], false));
    }

    /* ---------- výsledky ---------- */
    private void render(Scanner.Result r) {
        radar.show(r);
        results.removeAllViews();
        int score = r.score();
        int color = score >= 80 ? SEV_COLOR[Scanner.OK] : score >= 55 ? SEV_COLOR[Scanner.HIGH] : SEV_COLOR[Scanner.CRIT];
        LinearLayout head = card();
        LinearLayout top = row();
        top.addView(new Shapes.Ring(this, score, color, title), new LinearLayout.LayoutParams(dp(104), dp(104)));
        LinearLayout info = column();
        info.setPadding(dp(16), 0, 0, 0);
        /* dlhá doména sa zmenší, aby sa nelámala uprostred */
        info.addView(title(r.domain, Math.max(12, Math.min(20, 270 / r.domain.length())), TEXT));
        info.addView(title(score >= 80 ? "Dobré zabezpečenie" : score >= 55 ? "Zvýšené riziko" : "Vysoké riziko", 18, color));
        info.addView(text("Orientačné skóre " + score + " % · " + new SimpleDateFormat("d. M. yyyy H:mm", Locale.ROOT).format(new Date()), 13, MUTED, false), gap(4));
        if (!Scanner.shodan) info.addView(text("Otvorené porty v tomto čísle nie sú.", 13, MUTED, false), gap(2));
        top.addView(info, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        head.addView(top);
        head.addView(new Shapes.Scale(this, score, regular), gap(16));
        head.addView(text(score >= 80 ? "Základ je v poriadku, treba doladiť drobnosti." : score >= 55 ? "Niečo dôležité chýba." : "Treba konať, chýbajú dôležité ochrany.", 15, color, true), gap(8));
        Shapes.Flow counts = new Shapes.Flow(this, dp(8));
        for (int s : new int[]{Scanner.CRIT, Scanner.HIGH, Scanner.MED, Scanner.LOW, Scanner.OK})
            if (r.count(s) > 0) counts.addView(chip(r.count(s) + "× " + Scanner.SEV_LABEL[s], s));
        head.addView(counts, gap(14));
        Date when = new Date();
        Shapes.Flow actions = new Shapes.Flow(this, dp(10));
        TextView report = small("Report (PDF)", CYAN, CYAN, BG);
        report.setOnClickListener(v -> printReport(r, when));
        actions.addView(report);
        TextView share = small("Zdieľať", PANEL, 0xFF334155, TEXT);
        share.setOnClickListener(v -> share(r, when));
        actions.addView(share);
        TextView again = small("Nová kontrola", PANEL, 0xFF334155, TEXT);
        again.setOnClickListener(v -> {
            scroll.smoothScrollTo(0, 0);
            input.requestFocus();
            input.selectAll();
        });
        actions.addView(again);
        head.addView(actions, gap(14));
        results.addView(head, gap(8));

        results.addView(heading("Čo vám hrozí"), gap(20));
        for (Scanner.Answer a : Scanner.summary(r)) results.addView(answer(a.question, a.chip, a.sev, a.text), gap(8));
        results.addView(serverStrip(r), gap(14));
        results.addView(centered(text("Podľa verejných údajov. Výsledok je orientačný.", 12, MUTED, false)), gap(6));
        results.addView(fixButton(r), gap(14));

        results.addView(heading("Výsledky kontroly"), gap(20));
        results.addView(text("Najzávažnejšie hore. Pred každou zmenou si spravte zálohu.", 13, MUTED, false));
        for (Scanner.Finding f : r.findings) results.addView(finding(f, r), gap(8));

        /* RadarC8Security – návody a pod posledným z nich tlačidlo */
        LinearLayout body = column();
        body.addView(text("Návody krok za krokom podľa toho, čo Radar našiel. Pred každou zmenou si odložte pôvodné nastavenie.", 13, MUTED, false), gap(8));
        for (String[] g : Texts.guides(r)) {
            LinearLayout list = column();
            /* všetky návody: prvý krok pre každého, celé len pre správcu */
            boolean locked = Scanner.lockGuides && !Scanner.shodan && g.length > 2;
            for (int i = 1; i < g.length; i++) {
                /* upozornenia ostávajú čitateľné vždy */
                boolean show = !locked || i == 1 || g[i].startsWith("Pozor");
                list.addView(show ? text(i + ".  " + g[i], 14, MUTED, false) : blurred(i + ".  " + g[i], 1), gap(8));
            }
            if (locked) list.addView(lockRow(r), gap(10));
            body.addView(foldable(g[0], TEXT, PANEL, list, false), gap(8));
        }
        body.addView(fixButton(r), gap(14));
        results.addView(foldable("RadarC8Security – ako to opraviť", LILAC, 0xFF1E1638, body, false), gap(20));

        if (!r.hosts.isEmpty()) {
            results.addView(heading("Server: porty a zraniteľnosti"), gap(20));
            for (Scanner.Host h : r.hosts) {
                LinearLayout c = card();
                c.addView(text(h.ip, 16, TEXT, true));
                StringBuilder ports = new StringBuilder();
                for (int p : h.ports) ports.append(ports.length() > 0 ? ", " : "").append(p).append(Scanner.RISKY.containsKey(p) ? " ⚠" : "");
                c.addView(text("Otvorené porty: " + (h.ports.isEmpty() ? "–" : ports), 14, MUTED, false), gap(4));
                List<String> v = h.vulns;
                c.addView(text("Známe zraniteľnosti: " + (v.isEmpty() ? "žiadne" : v.size()), 14, MUTED, false), gap(4));
                if (!v.isEmpty()) {
                    TextView all = text(String.join(", ", v), 13, CYAN, false);
                    all.setTextIsSelectable(true);
                    c.addView(foldable("Zoznam CVE", CYAN, PANEL, all, false), gap(6));
                }
                results.addView(c, gap(8));
            }
        }
        if (r.webUrl != null && r.software != null) {
            results.addView(heading("Čo web o sebe prezrádza"), gap(20));
            LinearLayout c = card();
            c.addView(text(r.webUrl, 15, TEXT, true));
            c.addView(text(r.software.isEmpty() ? "Softvér ani verziu neukazuje, to je správne." : "•  " + String.join("\n•  ", r.software), 14, MUTED, false), gap(6));
            c.addView(text("Otvorili sme len túto verejnú stránku ako bežný návštevník. Heslá ani porty sami neskúšame.", 13, MUTED, false), gap(8));
            results.addView(c, gap(8));
        }
        if (!r.looks.isEmpty()) {
            LinearLayout list = column();
            for (Scanner.Look l : r.looks) {
                LinearLayout c = card();
                c.addView(text(l.domain, 15, TEXT, true));
                c.addView(text(l.why + " · web: " + (l.web ? "áno" : "nie") + " · e-mail: " + (l.mail ? "áno" : "nie"), 13, MUTED, false));
                list.addView(c, gap(6));
            }
            results.addView(foldable("Podobné domény (" + r.looks.size() + ")", TEXT, PANEL, list, false), gap(20));
        }
        scroll.post(() -> scroll.smoothScrollTo(0, results.getTop()));
    }

    /* vlastný server alebo hosting */
    private View serverStrip(Scanner.Result r) {
        boolean shield = "shield".equals(r.server);
        int line = r.server == null ? 0xFF64748B : shield ? SEV_COLOR[Scanner.OK] : CYAN;
        LinearLayout c = row();
        c.setBackground(box(r.server == null ? PANEL : shield ? 0xFF0E2A1E : 0xFF0E2A3A, line, 14));
        c.setPadding(dp(16), dp(14), dp(16), dp(14));
        ImageView icon = new ImageView(this);
        icon.setImageResource(shield ? R.drawable.ic_shield : "hosted".equals(r.server) ? R.drawable.ic_cloud : R.drawable.ic_server);
        icon.setColorFilter(line);
        c.addView(icon, new LinearLayout.LayoutParams(dp(30), dp(30)));
        LinearLayout t = column();
        t.setPadding(dp(14), 0, 0, 0);
        t.addView(text(Scanner.serverTitle(r), 17, r.server == null ? TEXT : shield ? 0xFFBBF7D0 : 0xFFA5F3FC, true));
        t.addView(text(r.serverText, 14, 0xFFCBD5E1, false), gap(3));
        c.addView(t, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        return c;
    }

    private View finding(Scanner.Finding f, Scanner.Result r) {
        String domain = r.domain;
        LinearLayout c = card();
        c.addView(chip(Scanner.SEV_LABEL[f.sev], f.sev), wrap());
        c.addView(text(f.title, 16, TEXT, true), gap(6));
        TextView d = text(f.area + " · " + f.shown(), 14, MUTED, false);
        d.setTextIsSelectable(true);
        c.addView(d, gap(4));
        if (f.locked()) {
            TextView lead = text("Ako opraviť: " + f.lead(), 14, TEXT, false);
            lead.setMaxLines(1);
            lead.setEllipsize(android.text.TextUtils.TruncateAt.END);
            c.addView(lead, gap(8));
            String[] g = Texts.guide(f.area);
            c.addView(blurred(String.join(" ", java.util.Arrays.copyOfRange(g, 2, g.length)), 4), gap(2));
            c.addView(lockRow(r), gap(10));
            return c;
        }
        if (f.fix != null) c.addView(text("Ako opraviť: " + f.fix, 14, TEXT, false), gap(8));
        if (f.recValue != null) {
            String name = f.recName.equals("@") ? "@ (" + domain + ")" : f.recName + " (" + f.recName + "." + domain + ")";
            c.addView(text("Záznam na pridanie do DNS\nTyp: " + f.recType + "\nNázov: " + name, 13, MUTED, false), gap(8));
            TextView v = text(f.recValue, 13, CYAN, false);
            v.setTypeface(Typeface.MONOSPACE);
            v.setTextIsSelectable(true);
            c.addView(v, gap(4));
            TextView copy = button("Kopírovať hodnotu", LINE, TEXT);
            copy.setOnClickListener(x -> copy(f.recValue));
            c.addView(copy, gap(8));
        }
        return c;
    }

    /* ---------- jazyk ---------- */
    private PopupWindow languages;

    @Override
    protected void onDestroy() {
        if (languages != null) languages.dismiss();
        super.onDestroy();
    }

    private Shapes.Flag flag(boolean uk) {
        Shapes.Flag f = new Shapes.Flag(this, uk);
        f.setContentDescription(uk ? "English" : "Slovensky");
        return f;
    }

    /** Cez zvolenú vlajku sa otvorí okienko: hore zvolená, pod ňou druhá. Klik mimo ho zatvorí. */
    private void chooseLanguage(View anchor) {
        LinearLayout box = column();
        box.setBackground(box(PANEL, CYAN, 12));
        for (boolean uk : new boolean[]{L.en, !L.en}) {
            Shapes.Flag f = flag(uk);
            f.setOnClickListener(v -> {
                languages.dismiss();
                setLanguage(uk);
            });
            box.addView(f, new LinearLayout.LayoutParams(dp(48), dp(uk == L.en ? 44 : 48)));
            if (uk == L.en) {
                View line = new View(this);
                line.setBackgroundColor(0xFF334155);
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1));
                lp.leftMargin = lp.rightMargin = dp(9);
                box.addView(line, lp);
            }
        }
        languages = new PopupWindow(box, dp(48), ViewGroup.LayoutParams.WRAP_CONTENT, true);
        languages.setBackgroundDrawable(new ColorDrawable(0));
        languages.setOutsideTouchable(true);
        languages.showAsDropDown(anchor, 0, -anchor.getHeight());
    }

    private void setLanguage(boolean english) {
        if (L.en == english) return;
        L.set(this, english);
        keep = last;
        recreate();
    }

    /* ---------- správca: odomkne si návody heslom ---------- */
    private boolean isAdmin() {
        return !adminHash.isEmpty() && adminHash.equals(getSharedPreferences("spravca", MODE_PRIVATE).getString("h", ""));
    }

    private void setAdmin(boolean on) {
        getSharedPreferences("spravca", MODE_PRIVATE).edit().putString("h", on ? adminHash : "").apply();
        Scanner.lockGuides = !on;
        adminLabel.setVisibility(on ? View.VISIBLE : View.GONE);
        if (last != null && results.getChildCount() > 0) render(last);
    }

    @android.annotation.SuppressLint("ClickableViewAccessibility")
    private void holdForAdmin(View v) {
        if (adminHash.isEmpty() || Scanner.shodan) return;
        Runnable ask = this::askAdmin;
        v.setOnTouchListener((x, e) -> {
            if (e.getActionMasked() == android.view.MotionEvent.ACTION_DOWN) v.postDelayed(ask, 3000);
            else if (e.getActionMasked() == android.view.MotionEvent.ACTION_UP || e.getActionMasked() == android.view.MotionEvent.ACTION_CANCEL) v.removeCallbacks(ask);
            return true;
        });
    }

    private void askAdmin() {
        if (isAdmin() || isFinishing()) return;
        EditText e = new EditText(this);
        e.setSingleLine(true);
        e.setHint(L.t("Heslo správcu"));
        e.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        FrameLayout f = new FrameLayout(this);
        f.setPadding(dp(20), dp(8), dp(20), 0);
        f.addView(e);
        new AlertDialog.Builder(this).setTitle(L.t("Správca")).setView(f)
                .setPositiveButton(L.t("Odomknúť"), (d, w) -> {
                    char[] pass = e.getText().toString().trim().toCharArray();
                    new Thread(() -> {
                        boolean ok = adminMatches(pass);
                        runOnUiThread(() -> {
                            if (isFinishing()) return;
                            if (ok) setAdmin(true);
                            Toast.makeText(this, L.t(ok ? "Návody sú odomknuté" : "Nesprávne heslo"), Toast.LENGTH_LONG).show();
                        });
                    }).start();
                })
                .setNegativeButton(L.t("Zrušiť"), null).show();
    }

    /* v apke je len odtlačok hesla (soľ:PBKDF2), nie heslo */
    private boolean adminMatches(char[] pass) {
        if (pass.length == 0) return false;
        try {
            String[] p = adminHash.split(":");
            byte[] salt = p[0].getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            byte[] h = javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1")
                    .generateSecret(new javax.crypto.spec.PBEKeySpec(pass, salt, 200000, 160)).getEncoded();
            StringBuilder s = new StringBuilder();
            for (byte b : h) s.append(String.format(Locale.ROOT, "%02x", b & 0xff));
            return s.toString().equals(p[1]);
        } catch (java.security.GeneralSecurityException | RuntimeException e) {
            return false;
        }
    }

    /* ---------- zamknutý zvyšok postupu ---------- */
    private View blurred(String s, int lines) {
        TextView v = text(s, 14, TEXT, false);
        v.setMaxLines(lines);
        v.setAlpha(0.75f);
        v.setLayerType(View.LAYER_TYPE_SOFTWARE, null);
        v.getPaint().setMaskFilter(new android.graphics.BlurMaskFilter(dp(4), android.graphics.BlurMaskFilter.Blur.NORMAL));
        v.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        return v;
    }

    private View lockRow(Scanner.Result r) {
        LinearLayout c = row();
        c.setBackground(box(0xFF1E1638, PURPLE, 10));
        c.setPadding(dp(12), dp(12), dp(12), dp(12));
        ImageView icon = new ImageView(this);
        icon.setImageResource(R.drawable.ic_lock);
        icon.setColorFilter(LILAC);
        c.addView(icon, new LinearLayout.LayoutParams(dp(20), dp(20)));
        TextView t = text("Celý postup máme pripravený. Napíšte nám.", 14, 0xFFDDD6FE, true);
        t.setPadding(dp(10), 0, 0, 0);
        c.addView(t, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        c.setOnClickListener(v -> writeToUs(r));
        return c;
    }

    /* ---------- Poradíme pri oprave ---------- */
    private View fixButton(Scanner.Result r) {
        TextView b = button(Scanner.shodan ? "Poradíme pri oprave\nzadarmo" : "Opravíme to za Vás", PURPLE, 0xFFFFFFFF);
        b.setOnClickListener(v -> writeToUs(r));
        return b;
    }

    private void writeToUs(Scanner.Result r) {
        String subject = L.t("RadarC8 – oprava domény " + r.domain);
        String body = L.t("Dobrý deň,\n\nmám záujem o " + (Scanner.shodan ? "bezplatnú radu pri oprave" : "opravu") + " nálezov pre doménu " + r.domain + " (skóre " + r.score() + " %).\n\nĎakujem");
        Intent mail = new Intent(Intent.ACTION_SENDTO, Uri.parse("mailto:" + EMAIL + "?subject=" + Uri.encode(subject) + "&body=" + Uri.encode(body)));
        mail.putExtra(Intent.EXTRA_EMAIL, new String[]{EMAIL});
        mail.putExtra(Intent.EXTRA_SUBJECT, subject);
        mail.putExtra(Intent.EXTRA_TEXT, body);
        try {
            startActivity(mail);
        } catch (ActivityNotFoundException e) {
            new AlertDialog.Builder(this)
                    .setTitle(L.t("Napíšte nám"))
                    .setMessage(L.t("V telefóne sme nenašli aplikáciu na e-mail. Napíšte nám na ") + EMAIL)
                    .setPositiveButton(L.t("Kopírovať adresu"), (d, w) -> copy(EMAIL))
                    .setNegativeButton(L.t("Zavrieť"), null)
                    .show();
        }
    }

    /* ---------- podmienky používania ---------- */
    private TextView termsLink(String label) {
        TextView t = centered(text(label, 12, CYAN, false));
        t.setPadding(dp(12), dp(14), dp(12), dp(14));
        t.setClickable(true);
        t.setFocusable(true);
        t.setOnClickListener(v -> showText("Podmienky používania", Texts.TERMS_DATE, Texts.TERMS));
        return t;
    }

    private void showText(String head, String date, String[][] rows) {
        Dialog d = new Dialog(this);
        d.requestWindowFeature(Window.FEATURE_NO_TITLE);
        LinearLayout box = column();
        box.setBackground(box(PANEL, LINE, 16));
        box.setPadding(dp(18), dp(18), dp(18), dp(14));
        box.addView(title(head, 21, TEXT));
        LinearLayout list = column();
        list.addView(text(date, 13, MUTED, false), gap(2));
        for (String[] t : rows) {
            list.addView(text(t[0], 16, TEXT, true), gap(16));
            list.addView(text(Texts.sources(L.t(t[1])), 14, 0xFFCBD5E1, false), gap(4));
        }
        ScrollView sc = new ScrollView(this);
        sc.addView(list);
        box.addView(sc, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        TextView close = button("Zavrieť", CYAN, BG);
        close.setOnClickListener(v -> d.dismiss());
        box.addView(close, gap(12));
        d.setContentView(box);
        d.getWindow().setBackgroundDrawable(new ColorDrawable(0));
        d.getWindow().setLayout(Math.round(getResources().getDisplayMetrics().widthPixels * 0.94f), Math.round(getResources().getDisplayMetrics().heightPixels * 0.85f));
        d.show();
    }

    /* ---------- report ---------- */
    private byte[] pdf(Scanner.Result r, Date when) throws IOException {
        return new Report(r, when, EMAIL + (Scanner.shodan ? " · https://sevcikjaroslav1-commits.github.io/c8-radar/" : ""), regular, semi, title).pdf();
    }

    /* ukáže náhľad v systémovom okne, odkiaľ sa dá vytlačiť alebo uložiť ako PDF */
    private void printReport(Scanner.Result r, Date when) {
        try {
            byte[] data = pdf(r, when);
            String name = Report.fileName(r.domain);
            ((PrintManager) getSystemService(Context.PRINT_SERVICE)).print(name, new PrintDocumentAdapter() {
                @Override
                public void onLayout(PrintAttributes old, PrintAttributes now, CancellationSignal cancel, LayoutResultCallback callback, Bundle extras) {
                    if (cancel.isCanceled()) callback.onLayoutCancelled();
                    else callback.onLayoutFinished(new PrintDocumentInfo.Builder(name).setContentType(PrintDocumentInfo.CONTENT_TYPE_DOCUMENT).build(), old == null || !old.equals(now));
                }

                @Override
                public void onWrite(PageRange[] ranges, ParcelFileDescriptor to, CancellationSignal cancel, WriteResultCallback callback) {
                    try (FileOutputStream out = new FileOutputStream(to.getFileDescriptor())) {
                        out.write(data);
                        callback.onWriteFinished(new PageRange[]{PageRange.ALL_PAGES});
                    } catch (IOException e) {
                        callback.onWriteFailed(e.getMessage());
                    }
                }
            }, new PrintAttributes.Builder().setMediaSize(PrintAttributes.MediaSize.ISO_A4).build());
        } catch (Exception e) {
            /* telefón bez tlačovej služby: PDF sa dá aspoň poslať alebo otvoriť inde */
            share(r, when);
        }
    }

    private void share(Scanner.Result r, Date when) {
        try {
            try (FileOutputStream out = new FileOutputStream(ReportProvider.file(this))) {
                out.write(pdf(r, when));
            }
            Uri uri = ReportProvider.uri(this, Report.fileName(r.domain));
            Intent i = new Intent(Intent.ACTION_SEND);
            i.setType("application/pdf");
            i.putExtra(Intent.EXTRA_SUBJECT, "RadarC8 report " + r.domain);
            i.putExtra(Intent.EXTRA_STREAM, uri);
            i.setClipData(ClipData.newRawUri(null, uri));
            i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(i, L.t("Zdieľať report")));
        } catch (Exception e) {
            Toast.makeText(this, L.t("Report sa nepodarilo vytvoriť."), Toast.LENGTH_LONG).show();
        }
    }

    private void copy(String value) {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        cm.setPrimaryClip(ClipData.newPlainText("RadarC8", value));
        Toast.makeText(this, L.t("Skopírované ✓"), Toast.LENGTH_SHORT).show();
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (netPage.getVisibility() == View.VISIBLE) {
            closeNetwork();
            return;
        }
        /* z výsledkov sa Späť vráti na úvod, až potom zavrie appku */
        if (last != null && results.getChildCount() > 0) {
            results.removeAllViews();
            intro.setVisibility(View.VISIBLE);
            resetCards();
            radar.show(null);
            last = null;
            scroll.smoothScrollTo(0, 0);
        } else {
            super.onBackPressed();
        }
    }

    /* ---------- stavebné prvky ---------- */
    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }

    private LinearLayout column() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        return l;
    }

    private String version() {
        try {
            return getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (android.content.pm.PackageManager.NameNotFoundException e) {
            return "?";
        }
    }

    private Typeface font(String file, Typeface fallback) {
        try {
            return Typeface.createFromAsset(getAssets(), file);
        } catch (RuntimeException e) {
            return fallback;
        }
    }

    private LinearLayout row() {
        LinearLayout l = new LinearLayout(this);
        l.setGravity(Gravity.CENTER_VERTICAL);
        return l;
    }

    private LinearLayout.LayoutParams center(int top) {
        LinearLayout.LayoutParams p = wrap();
        p.gravity = Gravity.CENTER_HORIZONTAL;
        p.topMargin = dp(top);
        return p;
    }

    private TextView title(String s, int sp, int color) {
        TextView t = text(s, sp, color, false);
        t.setTypeface(title);
        return t;
    }

    private TextView small(String label, int fill, int stroke, int color) {
        TextView b = centered(text(label, 14, color, true));
        b.setBackground(box(fill, stroke, 8));
        b.setPadding(dp(14), dp(12), dp(14), dp(12));
        b.setClickable(true);
        b.setFocusable(true);
        return b;
    }

    private GradientDrawable box(int fill, int stroke, int radius) {
        return box(fill, stroke, radius, 1);
    }

    private GradientDrawable box(int fill, int stroke, int radius, int line) {
        GradientDrawable g = new GradientDrawable();
        g.setColor(fill);
        g.setCornerRadius(dp(radius));
        g.setStroke(dp(line), stroke);
        return g;
    }

    private LinearLayout card() {
        LinearLayout c = column();
        c.setBackground(box(PANEL, LINE, 16));
        c.setPadding(dp(18), dp(18), dp(18), dp(18));
        return c;
    }

    private TextView text(String s, int sp, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(L.t(s));
        t.setTextSize(sp);
        t.setTextColor(color);
        t.setLineSpacing(0, 1.15f);
        t.setTypeface(bold ? semi : regular);
        return t;
    }

    private TextView centered(TextView t) {
        t.setGravity(Gravity.CENTER);
        return t;
    }

    private TextView heading(String s) {
        return title(s, 24, TEXT);
    }

    private TextView button(String label, int fill, int color) {
        TextView b = centered(text(label, 16, color, true));
        b.setBackground(box(fill, fill, 12));
        b.setPadding(dp(16), dp(14), dp(16), dp(14));
        b.setClickable(true);
        b.setFocusable(true);
        return b;
    }

    private TextView chip(String label, int sev) {
        TextView t = text(label, 12, BG, true);
        t.setBackground(box(SEV_COLOR[sev], SEV_COLOR[sev], 6));
        t.setPadding(dp(8), dp(3), dp(8), dp(3));
        return t;
    }

    private View answer(String question, String chip, int sev, String body) {
        LinearLayout c = card();
        c.addView(chip(sev == Scanner.CRIT ? "⚠ " + chip : chip, sev), wrap());
        c.addView(text(question, 16, TEXT, true), gap(8));
        c.addView(text(body, 14, MUTED, false), gap(4));
        return c;
    }

    /* nadpis, po ťuknutí sa obsah otvorí alebo zavrie */
    private View foldable(String title, int color, int fill, View content, boolean open) {
        LinearLayout wrapper = column();
        TextView h = title("", 18, color);
        h.setBackground(box(fill, color == TEXT ? LINE : color, 14));
        h.setPadding(dp(14), dp(14), dp(14), dp(14));
        h.setClickable(true);
        h.setFocusable(true);
        content.setVisibility(open ? View.VISIBLE : View.GONE);
        h.setText(L.t(title) + (open ? "  ▲" : "  ▼"));
        h.setOnClickListener(v -> {
            boolean show = content.getVisibility() != View.VISIBLE;
            content.setVisibility(show ? View.VISIBLE : View.GONE);
            h.setText(L.t(title) + (show ? "  ▲" : "  ▼"));
        });
        wrapper.addView(h);
        wrapper.addView(content, gap(4));
        return wrapper;
    }

    private LinearLayout.LayoutParams wrap() {
        return new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
    }

    private LinearLayout.LayoutParams gap(int top) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        p.topMargin = dp(top);
        return p;
    }
}
