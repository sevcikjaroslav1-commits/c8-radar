package sk.vespal.c8radar;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.IDN;
import java.net.URL;
import java.net.URLEncoder;
import java.security.cert.X509Certificate;
import java.text.Normalizer;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLException;

/** Pasívna kontrola domény z verejných zdrojov. Bez závislosti na obrazovke. */
public class Scanner {

    /* ---------- výsledky ---------- */
    public static final int CRIT = 0, HIGH = 1, MED = 2, LOW = 3, INFO = 4, OK = 5;
    public static final String[] SEV_LABEL = {"KRITICKÉ", "VYSOKÉ", "STREDNÉ", "NÍZKE", "INFO", "OK"};
    static final int[] SEV_PTS = {25, 12, 6, 2, 0, 0};
    /* bez Shodanu kontrolujeme menej vecí, preto každý nález váži viac */
    static final int[] SEV_PTS_STRICT = {35, 20, 10, 2, 0, 0};

    /* zamknutý zvyšok postupu pri vážnejších nálezoch; správcovi sa odomkne heslom (rovnaké pravidlo má index.html) */
    static boolean lockGuides = true;

    public static class Finding {
        public final int sev;
        public final String area, title, detail;
        public String fix, recType, recName, recValue;

        Finding(int sev, String area, String title, String detail) {
            this.sev = sev;
            this.area = area;
            this.title = title;
            this.detail = detail;
        }

        Finding fix(String f) { fix = f; return this; }

        /** Pri vážnejšom náleze ukážeme len začiatok opravy. Končiaci certifikát či doménu nezamykáme, tam ide o čas. Ani opravu na jednu vetu. */
        boolean locked() {
            if (!lockGuides || shodan || sev > MED || (fix == null && recValue == null)) return false;
            if (area.equals("Certifikáty") || area.equals("Doména") || area.equals("DNS")) return false;
            boolean simple = recValue == null && fix.length() <= 100 && !fix.contains(". ") && !area.equals("Služby") && !area.equals("Server");
            return !simple;
        }

        /** Popis nálezu; pri zamknutom bez rady k hodnote, ktorú nevidno. */
        String shown() { return locked() ? detail.replace(" Adresa v rua= dostáva reporty – použite existujúcu schránku alebo časť rua= vynechajte.", "") : detail; }

        /** Začiatok opravy, ktorý vidno vždy. */
        String lead() {
            if (fix != null || recValue == null) return fix;
            return recName.equals("_dmarc") ? "Do DNS domény treba pridať alebo upraviť TXT záznam s názvom _dmarc. Povie ostatným, čo majú robiť s falošnými e-mailami."
                    : "V DNS domény musí byť jeden správny TXT záznam SPF. Určuje, kto smie posielať e-maily vo vašom mene.";
        }

        Finding rec(String type, String name, String value) {
            recType = type;
            recName = name;
            recValue = value;
            return this;
        }
    }

    public static class Host {
        public String ip;
        public final List<Integer> ports = new ArrayList<>();
        public final List<String> vulns = new ArrayList<>();
    }

    public static class Look {
        public String domain, why;
        public boolean web, mail;
    }

    public static class Result {
        public String domain;
        public final List<Finding> findings = Collections.synchronizedList(new ArrayList<>());
        public final List<Host> hosts = new ArrayList<>();
        /* own = vlastný server, hosted = u poskytovateľa, shield = za Cloudflare, null = nevieme */
        public String server, serverText = "";
        final List<String> mx = Collections.synchronizedList(new ArrayList<>());
        final Map<String, List<String>> live = new LinkedHashMap<>();   // živé subdomény a ich adresy
        public final List<Look> looks = new ArrayList<>();
        public String spoof;            // yes / partly / no / null = nevieme
        public boolean portsFailed, webFailed, lookFailed;
        /* verzia bez Shodanu: nájdené prihlasovacie stránky a služby podľa názvu */
        boolean servicesDone;
        boolean wildcard;           // DNS odpovedá na každý názov, skúšanie bežných mien nič nepovie
        /* softvér so známou verziou a jeho chyby z NVD */
        final List<Seen> seen = Collections.synchronizedList(new ArrayList<>());
        int cveAsked, cveTotal, cveSerious;
        boolean cveFailed, cveKev;
        final Set<String> webIps = new LinkedHashSet<>();
        final List<String> panels = new ArrayList<>(), gates = new ArrayList<>(), guessed = new ArrayList<>();
        /* čo web prezradil o svojom softvéri; null = web sa nepodarilo prečítať */
        public List<String> software;
        public String webUrl;
        boolean softUnknown;
        int webBad, webMissing;     // vážnejšie chyby a chýbajúce doplnkové ochrany
        final List<String> outdated = new ArrayList<>();
        final Set<Integer> subPorts = Collections.synchronizedSet(new LinkedHashSet<>());
        final Set<String> subdomains = Collections.synchronizedSet(new LinkedHashSet<>());
        final Set<String> issuers = Collections.synchronizedSet(new LinkedHashSet<>());

        public int score() {
            int s = 100;
            for (Finding f : findings) s -= (shodan ? SEV_PTS : SEV_PTS_STRICT)[f.sev];
            return Math.max(0, s);
        }

        public int count(int sev) {
            int n = 0;
            for (Finding f : findings) if (f.sev == sev) n++;
            return n;
        }

        public List<Integer> riskyPorts() {
            Set<Integer> s = new LinkedHashSet<>();
            for (Host h : hosts) for (int p : h.ports) if (RISKY.containsKey(p)) s.add(p);
            s.addAll(subPorts);
            List<Integer> l = new ArrayList<>(s);
            Collections.sort(l);
            return l;
        }
    }

    public interface Progress { void step(String key, boolean done); }

    public static final String[][] STEPS = {
            {"exist", "Doména"}, {"ports", "Server"}, {"web", "Web"}, {"mail", "E-mail"}, {"dns", "DNS"},
            {"cert", "Certifikát"}, {"reg", "Expirácia"}, {"look", "Falošné domény"}, {"subs", "Subdomény"}};

    public static class ScanException extends Exception {
        ScanException(String m) { super(m); }
    }

    /* ---------- sieť (v testoch sa nahrádza) ---------- */
    public static class Response {
        final int code;
        final String body;
        Response(int code, String body) { this.code = code; this.body = body; }
        boolean ok() { return code >= 200 && code < 300; }
    }

    static final String AGENT = "Mozilla/5.0 (compatible; RadarC8; +https://sevcikjaroslav1-commits.github.io/c8-radar/)";

    public static class Page {
        int code;
        String url = "", body = "";
        final Map<String, List<String>> headers = new LinkedHashMap<>();

        void add(String name, String value) {
            String k = name.toLowerCase(Locale.ROOT);
            if (!headers.containsKey(k)) headers.put(k, new ArrayList<>());
            headers.get(k).add(value);
        }

        String header(String name) {
            List<String> v = headers.get(name);
            return v == null ? "" : String.join(", ", v);
        }
    }

    public static class Net {
        public Response get(String url, int ms, String accept) throws IOException {
            HttpURLConnection c = (HttpURLConnection) new URL(url).openConnection();
            c.setConnectTimeout(ms);
            c.setReadTimeout(ms);
            c.setRequestProperty("User-Agent", "RadarC8-Android");
            if (accept != null) c.setRequestProperty("Accept", accept);
            try {
                int code = c.getResponseCode();
                InputStream in = code < 400 ? c.getInputStream() : c.getErrorStream();
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                if (in != null) {
                    byte[] buf = new byte[16384];
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        out.write(buf, 0, n);
                        if (out.size() > 8_000_000) throw new IOException("príliš veľká odpoveď");
                    }
                    in.close();
                }
                return new Response(code, out.toString("UTF-8"));
            } finally {
                c.disconnect();
            }
        }

        /** Otvorí jednu stránku ako bežný návštevník. Presmerovanie nenasleduje, vráti ho volajúcemu. */
        public Page page(String url) throws IOException {
            URL u = new URL(url);
            Page p = new Page();
            p.url = url;
            if (u.getProtocol().equals("http")) {
                /* nešifrovanú stránku čítame len preto, aby sme zistili, či web presmeruje na https */
                try (java.net.Socket s = new java.net.Socket()) {
                    s.connect(new java.net.InetSocketAddress(u.getHost(), 80), 8000);
                    s.setSoTimeout(8000);
                    s.getOutputStream().write(("GET " + (u.getFile().isEmpty() ? "/" : u.getFile()) + " HTTP/1.1\r\nHost: " + u.getHost() + "\r\nUser-Agent: " + AGENT + "\r\nConnection: close\r\n\r\n").getBytes("US-ASCII"));
                    String raw = read(s.getInputStream(), 65536);
                    String[] lines = raw.split("\r?\n\r?\n", 2)[0].split("\r?\n");
                    Matcher m = Pattern.compile("^HTTP/\\S+ (\\d{3})").matcher(lines[0]);
                    if (!m.find()) throw new IOException("neplatná odpoveď");
                    p.code = Integer.parseInt(m.group(1));
                    for (int i = 1; i < lines.length; i++) {
                        int c = lines[i].indexOf(':');
                        if (c > 0) p.add(lines[i].substring(0, c), lines[i].substring(c + 1).trim());
                    }
                }
                return p;
            }
            HttpURLConnection c = (HttpURLConnection) u.openConnection();
            c.setConnectTimeout(10000);
            c.setReadTimeout(12000);
            c.setInstanceFollowRedirects(false);
            c.setRequestProperty("User-Agent", AGENT);
            c.setRequestProperty("Accept", "text/html,*/*;q=0.5");
            try {
                p.code = c.getResponseCode();
                for (Map.Entry<String, List<String>> e : c.getHeaderFields().entrySet())
                    if (e.getKey() != null) for (String v : e.getValue()) p.add(e.getKey(), v);
                InputStream in = p.code < 400 ? c.getInputStream() : c.getErrorStream();
                if (in != null) p.body = read(in, 700_000);
                return p;
            } finally {
                c.disconnect();
            }
        }

        private static String read(InputStream in, int max) throws IOException {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[16384];
            int n;
            try {
                while (out.size() < max && (n = in.read(buf)) > 0) out.write(buf, 0, n);
            } catch (IOException e) {
                if (out.size() == 0) throw e;
            }
            return out.toString("UTF-8");
        }

        /** Certifikát webu: {vydavateľ, adresa, adresa, …} tak, ako ho server ukáže každému návštevníkovi. */
        public List<String> certNames(String host) throws Exception {
            HttpsURLConnection c = (HttpsURLConnection) new URL("https://" + host + "/").openConnection();
            c.setConnectTimeout(10000);
            c.setReadTimeout(10000);
            c.setInstanceFollowRedirects(false);
            c.setRequestMethod("HEAD");
            try {
                c.connect();
                X509Certificate x = (X509Certificate) c.getServerCertificates()[0];
                List<String> out = new ArrayList<>();
                out.add(x.getIssuerX500Principal().getName());
                if (x.getSubjectAlternativeNames() != null)
                    for (List<?> n : x.getSubjectAlternativeNames()) if (Integer.valueOf(2).equals(n.get(0))) out.add(String.valueOf(n.get(1)));
                return out;
            } finally {
                c.disconnect();
            }
        }

        /** Dátum vypršania certifikátu; SSLException = certifikát nie je dôveryhodný. */
        public Date certExpiry(String host) throws IOException {
            HttpsURLConnection c = (HttpsURLConnection) new URL("https://" + host + "/").openConnection();
            c.setConnectTimeout(10000);
            c.setReadTimeout(10000);
            c.setInstanceFollowRedirects(false);
            c.setRequestMethod("HEAD");
            try {
                c.connect();
                return ((X509Certificate) c.getServerCertificates()[0]).getNotAfter();
            } finally {
                c.disconnect();
            }
        }
    }

    private final Net net;

    public Scanner() { this(new Net()); }

    Scanner(Net net) { this.net = net; }

    /* ---------- vstup ---------- */
    private static final Pattern HOST = Pattern.compile("^[a-z0-9.-]+\\.[a-z0-9-]{2,}$");

    public static String normalize(String input) {
        if (input == null) return null;
        String s = input.replaceAll("[\\s\\u00A0\\u200B]+", "").replace(',', '.').toLowerCase(Locale.ROOT);
        s = s.replaceFirst("^[a-z]+://", "");
        s = s.split("[/?#]", 2)[0];
        int at = s.lastIndexOf('@');
        if (at >= 0) s = s.substring(at + 1);
        s = s.replaceFirst(":\\d*$", "").replaceFirst("\\.$", "").replaceFirst("^www\\.", "");
        try {
            s = IDN.toASCII(s);
        } catch (IllegalArgumentException e) {
            return null;
        }
        return HOST.matcher(s).matches() ? s : null;
    }

    static String baseDomain(String host) {
        String[] p = host.split("\\.");
        return p.length > 2 ? p[p.length - 2] + "." + p[p.length - 1] : host;
    }

    static String stripAccents(String s) {
        return Normalizer.normalize(s, Normalizer.Form.NFD).replaceAll("[\\u0300-\\u036f]", "");
    }

    /* ---------- DNS cez HTTPS ---------- */
    private static final String[] DOH = {"https://dns.google/resolve", "https://cloudflare-dns.com/dns-query"};

    private JSONObject dns(String name, String type) throws Exception {
        Exception last = null;
        /* každú službu skúsime dvakrát, aby krátky výpadok nezmenil skóre */
        for (int i = 0; i < DOH.length * 2; i++) {
            String url = DOH[i % DOH.length];
            if (i == DOH.length) Thread.sleep(500);
            try {
                Response r = net.get(url + "?name=" + URLEncoder.encode(name, "UTF-8") + "&type=" + type, 8000, "application/dns-json");
                if (!r.ok()) { last = new IOException("HTTP " + r.code); continue; }
                JSONObject j = new JSONObject(r.body);
                if (j.optInt("Status", -1) == 2) { last = new IOException("SERVFAIL"); continue; }
                return j;
            } catch (Exception e) {
                last = e;
            }
        }
        throw last != null ? last : new IOException("DNS nedostupné");
    }

    private static int typeNum(String t) {
        switch (t) {
            case "A": return 1;
            case "NS": return 2;
            case "CNAME": return 5;
            case "PTR": return 12;
            case "MX": return 15;
            case "TXT": return 16;
            case "SRV": return 33;
            case "DS": return 43;
            case "CAA": return 257;
            default: return 0;
        }
    }

    private static List<String> answers(JSONObject j, String type) {
        List<String> out = new ArrayList<>();
        JSONArray a = j.optJSONArray("Answer");
        for (int i = 0; a != null && i < a.length(); i++) {
            JSONObject o = a.optJSONObject(i);
            if (o != null && o.optInt("type") == typeNum(type)) out.add(o.optString("data"));
        }
        return out;
    }

    private List<String> records(String name, String type) throws Exception {
        return answers(dns(name, type), type);
    }

    private List<String> safe(String name, String type) {
        try {
            return records(name, type);
        } catch (Exception e) {
            return new ArrayList<>();
        }
    }

    private List<String> txt(String name) throws Exception {
        List<String> out = new ArrayList<>();
        for (String s : records(name, "TXT")) out.add(s.replaceAll("^\"|\"$", "").replaceAll("\"\\s*\"", ""));
        return out;
    }

    private static <T> List<T> parallel(int threads, List<Callable<T>> jobs) throws InterruptedException {
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            List<T> out = new ArrayList<>();
            for (Future<T> f : pool.invokeAll(jobs)) {
                try {
                    out.add(f.get());
                } catch (Exception e) {
                    out.add(null);
                }
            }
            return out;
        } finally {
            pool.shutdown();
        }
    }

    /* ---------- hlavná kontrola ---------- */
    public Result scan(String input, Progress progress) throws ScanException {
        String host = normalize(input);
        if (host == null) throw new ScanException("Zadajte platnú doménu, napr. vasafirma.sk");
        String domain = baseDomain(host);
        progress.step("exist", false);
        try {
            JSONObject ns = dns(domain, "NS");
            if (ns.optInt("Status") == 3) {
                /* klávesnica rada doplní diakritiku (cas.sk → čas.sk) */
                String plain = normalize(stripAccents(input));
                if (plain != null && !baseDomain(plain).equals(domain) && dns(baseDomain(plain), "NS").optInt("Status") != 3) {
                    domain = baseDomain(plain);
                } else {
                    throw new ScanException("Doména „" + input.trim() + "“ neexistuje. Skontrolujte, či ju klávesnica nezmenila.");
                }
            }
        } catch (ScanException e) {
            throw e;
        } catch (Exception e) {
            throw new ScanException("Kontrola sa nepodarila. Skontrolujte pripojenie na internet a skúste znova.");
        }
        progress.step("exist", true);

        final Result r = new Result();
        r.domain = domain;
        List<Callable<Void>> jobs = new ArrayList<>();
        if (shodan) jobs.add(task(r, progress, "ports", () -> checkPorts(r)));
        jobs.add(task(r, progress, "web", () -> checkWeb(r)));
        jobs.add(task(r, progress, "mail", () -> checkEmail(r)));
        jobs.add(task(r, progress, "dns", () -> checkDns(r)));
        jobs.add(task(r, progress, "cert", () -> checkCerts(r)));
        jobs.add(task(r, progress, "reg", () -> checkRegistration(r)));
        jobs.add(task(r, progress, "look", () -> checkLookalikes(r)));
        try {
            parallel(jobs.size(), jobs);
            task(r, progress, "subs", () -> {
                try {
                    checkSubdomains(r);
                } finally {
                    checkServer(r);
                }
            }).call();
            if (!shodan) task(r, progress, "ports", () -> {
                try {
                    checkServices(r);
                } finally {
                    checkCves(r);
                }
            }).call();
        } catch (Exception e) {
            throw new ScanException("Kontrola sa nepodarila. Skúste to znova o chvíľu.");
        }
        mergeSoftware(r);
        if (!shodan) spoofIsCritical(r);
        completeCaa(r);
        Collections.sort(r.findings, (a, b) -> a.sev - b.sev);
        return r;
    }

    private interface Check { void run() throws Exception; }

    private Callable<Void> task(Result r, Progress p, String key, Check c) {
        return () -> {
            p.step(key, false);
            try {
                c.run();
            } catch (Exception e) {
                r.findings.add(new Finding(INFO, "Kontrola", "Časť kontroly zlyhala", String.valueOf(e.getMessage())));
                if (key.equals("ports")) r.portsFailed = true;
                if (key.equals("web")) r.webFailed = true;
                if (key.equals("look")) r.lookFailed = true;
            }
            p.step(key, true);
            return null;
        };
    }

    private static void add(Result r, int sev, String area, String t, String d) {
        r.findings.add(new Finding(sev, area, t, d));
    }

    /* ---------- e-mail ---------- */
    private static final Pattern ALL = Pattern.compile("(^|\\s)[-~?+]?all(\\s|$)", Pattern.CASE_INSENSITIVE);

    private static boolean has(String s, String regex) {
        return Pattern.compile(regex, Pattern.CASE_INSENSITIVE).matcher(s).find();
    }

    private static String group(String s, String regex) {
        Matcher m = Pattern.compile(regex, Pattern.CASE_INSENSITIVE).matcher(s);
        return m.find() ? m.group(1) : null;
    }

    static String spfFromMx(List<String> mx) {
        String m = String.join(" ", mx).toLowerCase(Locale.ROOT);
        List<String> inc = new ArrayList<>();
        if (has(m, "google|googlemail")) inc.add("include:_spf.google.com");
        if (has(m, "outlook\\.com|protection\\.outlook")) inc.add("include:spf.protection.outlook.com");
        return "v=spf1 " + (inc.isEmpty() ? "mx" : String.join(" ", inc)) + " ~all";
    }

    static String spfMerge(List<String> list) {
        Set<String> parts = new LinkedHashSet<>();
        for (String s : list) {
            String[] p = s.trim().split("\\s+");
            for (int i = 1; i < p.length; i++) if (!p[i].matches("(?i)[-~?+]?all")) parts.add(p[i]);
        }
        return ("v=spf1 " + String.join(" ", parts) + " ~all").replaceAll("\\s+", " ");
    }

    private void checkEmail(Result r) throws Exception {
        String domain = r.domain;
        List<String> mx = records(domain, "MX");
        List<String> all;
        all = txt(domain);
        List<String> spf = new ArrayList<>();
        for (String t : all) if (has(t, "^v=spf1\\b")) spf.add(t);
        if (!shodan) for (String t : spf) for (String x : t.split("\\s+")) known(r, x.replaceFirst("(?i)^[-~?+]?(a|mx|include|redirect)[:=]", "").replaceFirst("/\\d+$", ""));
        r.mx.addAll(mx);
        if (!shodan) for (String m : mx) known(r, m.replaceFirst("^\\s*\\d+\\s+", ""));
        boolean hasMail = !mx.isEmpty();
        String spfState = "";

        if (!hasMail)
            add(r, INFO, "E-mail", "Doména nemá e-mailový server (MX)", "Ak z nej neposielate e-maily, zakážte to aj ostatným – záznamy nižšie.");

        if (spf.isEmpty()) {
            r.findings.add(new Finding(hasMail ? HIGH : MED, "E-mail", "Chýba SPF záznam",
                    "Bez SPF môže ktokoľvek posielať e-maily, ktoré vyzerajú, že sú od vás." + (hasMail ? " Ak posielate e-maily aj cez iný systém (e-shop, newsletter), doplňte ho do záznamu." : ""))
                    .rec("TXT", "@", hasMail ? spfFromMx(mx) : "v=spf1 -all"));
        } else if (spf.size() > 1) {
            r.findings.add(new Finding(HIGH, "E-mail", "Viac SPF záznamov naraz",
                    "Dva a viac SPF záznamov je podľa štandardu chyba – SPF potom neplatí vôbec. Staré záznamy zmažte a nahraďte jedným zlúčeným.")
                    .rec("TXT", "@", spfMerge(spf)));
        } else {
            String s = spf.get(0);
            /* redirect= : pravidlo (all) je až v odkazovanom zázname */
            String eff = s;
            int via = 0;
            while (!eff.isEmpty() && !ALL.matcher(eff).find() && has(eff, "(^|\\s)redirect=") && via < 5) {
                String target = group(eff, "(?:^|\\s)redirect=(\\S+)");
                String next = "";
                if (target != null) {
                    try {
                        for (String t : txt(target)) if (has(t, "^v=spf1\\b")) { next = t; break; }
                    } catch (Exception ignored) { }
                }
                eff = next;
                via++;
            }
            String d = via > 0 ? "Súčasný záznam: " + s + " → " + eff : "Súčasný záznam: " + s;
            String fixed = ALL.matcher(s).find() ? s.replaceFirst("(?i)(^|\\s)[-~?+]?all(?=\\s|$)", "$1~all") : s + " ~all";
            int badSev = -1;
            String badTitle = null;
            if (eff.isEmpty()) add(r, INFO, "E-mail", "SPF odkazuje inam a cieľ sa nepodarilo overiť", "Súčasný záznam: " + s);
            else if (has(eff, "(^|\\s)\\+?all(\\s|$)")) { badSev = CRIT; badTitle = "SPF povoľuje posielať komukoľvek (+all)"; spfState = "open"; }
            else if (!has(eff, "(^|\\s)[-~]all(\\s|$)")) { badSev = MED; badTitle = "SPF je príliš mierny"; }
            else { add(r, OK, "E-mail", "SPF je nastavený", via > 0 ? s + " → " + eff : s); spfState = "strict"; }
            if (badTitle != null) {
                Finding f = new Finding(badSev, "E-mail", badTitle, d);
                if (via > 0) f.fix("Pravidlo je v zázname, na ktorý odkazuje redirect. Upravte ho tam alebo sa obráťte na poskytovateľa pošty.");
                else f.rec("TXT", "@", fixed);
                r.findings.add(f);
            }
        }

        boolean dkimOk = false;
        if (hasMail) {
            String[] sels = {"selector1", "selector2", "google", "default", "k1", "k2", "mail", "dkim", "s1", "s2", "smtp"};
            List<Callable<String>> jobs = new ArrayList<>();
            for (String sel : sels)
                jobs.add(() -> {
                    for (String t : txt(sel + "._domainkey." + domain)) if (t.contains("p=")) return sel;
                    return "";
                });
            List<String> found = new ArrayList<>();
            boolean dkimFailed = false;
            for (String s : parallel(4, jobs)) {
                if (s == null) dkimFailed = true;
                else if (!s.isEmpty()) found.add(s);
            }
            dkimOk = !found.isEmpty();
            if (dkimOk) add(r, OK, "E-mail", "DKIM podpis nájdený", "Selektor: " + String.join(", ", found));
            else if (dkimFailed) add(r, INFO, "E-mail", "DKIM sa nepodarilo overiť", "DNS služba neodpovedala. Skúste kontrolu zopakovať.");
            else add(r, LOW, "E-mail", "DKIM sme nenašli", "Skúšali sme bežné selektory. Váš poskytovateľ pošty môže používať iný – overte si v jeho nastaveniach, či je DKIM zapnutý.");
        }

        boolean dmFailed = false;
        List<String> dm = new ArrayList<>();
        try {
            for (String t : txt("_dmarc." + domain)) if (has(t, "^v=DMARC1")) dm.add(t);
        } catch (Exception e) {
            dmFailed = true;
        }
        String policy = dm.isEmpty() ? null : group(dm.get(0), "\\bp=(\\w+)");
        policy = policy == null ? "" : policy.toLowerCase(Locale.ROOT);
        boolean enforced = dm.size() == 1 && (policy.equals("reject") || policy.equals("quarantine"));
        if (dmFailed) {
            add(r, INFO, "E-mail", "DMARC sa nepodarilo overiť", "DNS služba neodpovedala. Skúste kontrolu zopakovať.");
        } else if (dm.isEmpty()) {
            boolean ready = spf.size() == 1 && dkimOk;
            String value = !hasMail ? "v=DMARC1; p=reject;" : ready ? "v=DMARC1; p=quarantine; rua=mailto:dmarc@" + domain : "v=DMARC1; p=none; rua=mailto:dmarc@" + domain;
            r.findings.add(new Finding(hasMail ? HIGH : MED, "E-mail", "Chýba DMARC",
                    "Prijímajúce servery nevedia, čo robiť s podvrhnutými e-mailmi z vašej domény." + (hasMail ? " Adresa v rua= dostáva reporty – použite existujúcu schránku alebo časť rua= vynechajte." : ""))
                    .rec("TXT", "_dmarc", value));
        } else if (policy.equals("reject") || policy.equals("quarantine")) {
            add(r, OK, "E-mail", "DMARC chráni (p=" + policy + ")", dm.get(0));
        } else {
            r.findings.add(new Finding(MED, "E-mail", "DMARC len sleduje (p=none)",
                    "Podvrhnuté e-maily sa stále doručujú. Keď v reportoch neuvidíte problémy s vlastnými e-mailmi, sprísnite ho.")
                    .rec("TXT", "_dmarc", dm.get(0).replaceFirst("(?i)\\bp=\\w+", "p=quarantine")));
        }
        if (!dmFailed) {
            String pctText = dm.size() == 1 ? group(dm.get(0), "\\bpct=(\\d{1,3})") : null;
            int pct = dm.size() != 1 ? 0 : pctText == null ? 100 : Integer.parseInt(pctText);
            r.spoof = spfState.equals("open") ? "yes" : enforced && pct >= 100 ? "no" : enforced || spfState.equals("strict") ? "partly" : "yes";
        }
    }

    /* ---------- DNS ---------- */
    private void checkDns(Result r) {
        String again = "DNS služba neodpovedala. Skúste kontrolu zopakovať.";
        List<String> ds = null, caa = null;
        try { ds = records(r.domain, "DS"); } catch (Exception ignored) { }
        try { caa = records(r.domain, "CAA"); } catch (Exception ignored) { }
        if (ds == null) add(r, INFO, "DNS", "DNSSEC sa nepodarilo overiť", again);
        else if (!ds.isEmpty()) add(r, OK, "DNS", "DNSSEC je zapnutý", "DNS odpovede sú podpísané.");
        else r.findings.add(new Finding(LOW, "DNS", "DNSSEC nie je zapnutý", "Útočník by mohol ľahšie podvrhnúť DNS odpovede.")
                .fix("Zapnite DNSSEC u registrátora domény (často jedno kliknutie)."));
        if (caa == null) add(r, INFO, "DNS", "CAA záznam sa nepodarilo overiť", again);
        else if (!caa.isEmpty()) add(r, OK, "DNS", "CAA záznam je nastavený", String.join(" · ", caa));
        else r.findings.add(new Finding(LOW, "DNS", "Chýba CAA záznam", "Certifikát pre vašu doménu môže vydať ktorákoľvek certifikačná autorita.")
                .fix("Opýtajte sa poskytovateľa hostingu, ktoré certifikačné autority používa. Nesprávny CAA záznam zablokuje obnovu certifikátu."));
    }

    /* starý softvér servera už započítal Shodan cez známe chyby, druhýkrát ho trestáme len mierne */
    private static void mergeSoftware(Result r) {
        boolean known = false;
        for (Host h : r.hosts) if (!h.vulns.isEmpty()) known = true;
        if (!known) return;
        for (int i = 0; i < r.findings.size(); i++) {
            Finding f = r.findings.get(i);
            if (f.sev < LOW && f.title.matches("Web zrejme používa zastaraný (PHP|Apache|nginx|OpenSSL|Microsoft IIS) .*"))
                r.findings.set(i, new Finding(LOW, f.area, f.title, f.detail).fix(f.fix));
        }
    }

    /* ktokoľvek môže písať v mene firmy, ktorá používa e-mail: to je kritické aj v otázkach hore */
    private static void spoofIsCritical(Result r) {
        if (!"yes".equals(r.spoof) || r.mx.isEmpty()) return;
        for (Finding f : r.findings) if (f.sev == CRIT && f.area.equals("E-mail")) return;
        for (int i = 0; i < r.findings.size(); i++) {
            Finding f = r.findings.get(i);
            if (!f.title.equals("Chýba DMARC") && !f.title.startsWith("DMARC len sleduje")) continue;
            Finding n = new Finding(CRIT, f.area, f.title + ": ktokoľvek môže písať vo vašom mene", f.detail);
            n.fix = f.fix;
            r.findings.set(i, n.rec(f.recType, f.recName, f.recValue));
            return;
        }
    }

    private static void completeCaa(Result r) {
        if (r.issuers.isEmpty()) return;
        for (Finding f : r.findings) {
            if (!f.title.equals("Chýba CAA záznam")) continue;
            StringBuilder v = new StringBuilder();
            for (String i : r.issuers) v.append(v.length() > 0 ? "\n" : "").append("0 issue \"").append(i).append('"');
            f.rec("CAA", "@", v.toString()).fix("Každý riadok pridajte ako samostatný CAA záznam. Najprv si u hostingu overte, že nepoužíva ešte inú certifikačnú autoritu, inak sa certifikát neobnoví.");
        }
    }

    /* ---------- certifikát ---------- */
    private static final String[][] ISSUERS = {
            {"let'?s encrypt", "letsencrypt.org"}, {"sectigo|zerossl|comodo", "sectigo.com"},
            {"digicert|geotrust|rapidssl|thawte", "digicert.com"}, {"godaddy|starfield", "godaddy.com"},
            {"google trust", "pki.goog"}, {"globalsign", "globalsign.com"}, {"amazon", "amazon.com"}};
    private static final long DAY = 86_400_000L;

    static String date(long ms) {
        return new SimpleDateFormat("d. M. yyyy", Locale.ROOT).format(new Date(ms));
    }

    static String days(long n) {
        return n + " " + plural(n, "deň", "dni", "dní");
    }

    static String plural(long n, String one, String few, String many) {
        return n == 1 ? one : n >= 2 && n <= 4 ? few : many;
    }

    /* adresa firmy, ktorú sama zverejňuje (certifikát, odkazy na webe, pošta) */
    private static void known(Result r, String host) {
        String h = host.trim().toLowerCase(Locale.ROOT).replaceFirst("\\.$", "");
        if (h.endsWith("." + r.domain) && h.matches("[a-z0-9_.-]+")) r.subdomains.add(h);
    }

    private void checkCerts(Result r) {
        String domain = r.domain;
        boolean listed = false;
        /* bez Shodanu nepoužívame ani crt.sh; adresy a vydavateľa prečítame z certifikátu webu */
        if (!shodan) {
            listed = true;
            for (String host : new String[]{domain, "www." + domain}) {
                try {
                    List<String> names = net.certNames(host);
                    for (String[] is : ISSUERS) if (has(names.get(0), is[0])) r.issuers.add(is[1]);
                    for (String n : names.subList(1, names.size())) known(r, n);
                    break;
                } catch (Exception ignored) { }
            }
        } else
        /* crt.sh: zoznam subdomén a vydavateľov; býva preťažený, bez neho sa zaobídeme */
        try {
            Response res = net.get("https://crt.sh/?q=" + URLEncoder.encode(domain, "UTF-8") + "&output=json&exclude=expired", 25000, null);
            if (res.ok()) {
                JSONArray list = new JSONArray(res.body);
                for (int i = 0; i < list.length(); i++) {
                    JSONObject c = list.getJSONObject(i);
                    boolean main = false;
                    for (String n : c.optString("name_value").split("\n")) {
                        String nm = n.trim().toLowerCase(Locale.ROOT);
                        if (nm.equals(domain) || nm.equals("www." + domain) || nm.equals("*." + domain)) main = true;
                        if (nm.endsWith("." + domain) && !nm.startsWith("*.")) r.subdomains.add(nm);
                    }
                    if (main) for (String[] is : ISSUERS) if (has(c.optString("issuer_name"), is[0])) r.issuers.add(is[1]);
                }
                listed = true;
            }
        } catch (Exception ignored) { }
        if (!listed) add(r, INFO, "Subdomény", "Zoznam subdomén nemusí byť úplný", "Databáza crt.sh teraz neodpovedala, preto sme skúsili len bežné názvy. Pri ďalšej kontrole sa môže výsledok mierne líšiť.");

        boolean badCert = false;
        for (String host : new String[]{domain, "www." + domain}) {
            try {
                long exp = net.certExpiry(host).getTime();
                long left = Math.floorDiv(exp - System.currentTimeMillis(), DAY);
                String d = "Certifikát pre " + host + " platí do " + date(exp) + " (" + days(left) + ").";
                if (left > 3 && left < 14) r.findings.add(new Finding(MED, "Certifikáty", "SSL certifikát vyprší o " + days(left), d + " Mnohé certifikáty sa obnovia samy až tesne pred koncom.").fix("Overte u hostingu, či sa certifikát obnovuje automaticky. Ak áno, netreba nič robiť, ak nie, obnovte ho teraz."));
                else if (left <= 3) r.findings.add(new Finding(HIGH, "Certifikáty", "SSL certifikát vyprší o " + days(left), d).fix("Obnovte certifikát alebo zapnite automatické obnovovanie."));
                else if (left < 30) add(r, OK, "Certifikáty", "SSL certifikát je platný", d + " Zvyčajne sa obnoví sám, overte si automatické obnovovanie.");
                else add(r, OK, "Certifikáty", "SSL certifikát je platný", d);
                return;
            } catch (SSLException e) {
                badCert = true;
            } catch (Exception ignored) { }
        }
        if (badCert)
            r.findings.add(new Finding(HIGH, "Certifikáty", "Bezpečné pripojenie (HTTPS) zlyhalo", "Telefón sa so serverom nedokázal bezpečne spojiť. Certifikát môže byť neplatný, vypršaný alebo vystavený na iné meno.")
                    .fix("Otvorte web v prehliadači. Ak hlási chybu, obnovte certifikát na hostingu."));
        else
            add(r, INFO, "Certifikáty", "Certifikát sa nepodarilo overiť", "Na adrese sme sa cez HTTPS nespojili. Doména možná nemá web.");
    }

    /* ---------- registrácia domény ---------- */
    static long parseDate(String s) throws Exception {
        SimpleDateFormat f = new SimpleDateFormat("yyyy-MM-dd", Locale.ROOT);
        f.setTimeZone(TimeZone.getTimeZone("UTC"));
        return f.parse(s.substring(0, 10)).getTime();
    }

    private void checkRegistration(Result r) {
        JSONObject j;
        try {
            Response res = net.get("https://rdap.org/domain/" + URLEncoder.encode(r.domain, "UTF-8"), 12000, "application/rdap+json");
            if (!res.ok()) throw new IOException("HTTP " + res.code);
            j = new JSONObject(res.body);
        } catch (Exception e) {
            add(r, INFO, "Doména", "Dátum expirácie domény sa nedá overiť", "Pre túto koncovku nie sú údaje verejne dostupné. Overte si dátum u registrátora a zapnite automatické predlžovanie.");
            return;
        }
        long exp = 0;
        JSONArray ev = j.optJSONArray("events");
        for (int i = 0; ev != null && i < ev.length(); i++) {
            JSONObject e = ev.optJSONObject(i);
            if (e != null && e.optString("eventAction").equals("expiration")) {
                try {
                    exp = parseDate(e.optString("eventDate"));
                } catch (Exception ignored) { }
            }
        }
        if (exp == 0) {
            add(r, INFO, "Doména", "Registrátor nezverejňuje dátum expirácie", "Overte si ho u registrátora a zapnite automatické predlžovanie.");
        } else {
            long left = Math.floorDiv(exp - System.currentTimeMillis(), DAY);
            String d = "Doména je zaregistrovaná do " + date(exp) + " (" + days(left) + "). Ak ju nepredĺžite, môže ju kúpiť ktokoľvek – aj s vašimi e-mailmi.";
            String fix = "Predĺžte doménu a zapnite automatické predlžovanie.";
            int sev = left < 7 ? CRIT : left < 30 ? HIGH : left < 60 ? MED : OK;
            if (sev == OK) add(r, OK, "Doména", "Registrácia domény je v poriadku", "Platí do " + date(exp) + ".");
            else r.findings.add(new Finding(sev, "Doména", "Doména vyprší o " + days(left), d).fix(fix));
        }
        JSONArray st = j.optJSONArray("status");
        if (st != null && st.length() > 0) {
            boolean locked = false;
            for (int i = 0; i < st.length(); i++)
                if (st.optString(i).toLowerCase(Locale.ROOT).contains("transfer prohibited")) locked = true;
            if (locked) add(r, OK, "Doména", "Doména má zámok proti prevodu", "Nikto ju nemôže ľahko previesť k inému registrátorovi.");
            else r.findings.add(new Finding(LOW, "Doména", "Doména nemá zámok proti prevodu", "S ukradnutými prihlasovacími údajmi by sa dala previesť inam.")
                    .fix("Zapnite u registrátora „Transfer lock“ (zámok domény)."));
        }
    }

    /* ---------- server ---------- */
    public static final Map<Integer, Object[]> RISKY = new LinkedHashMap<>();

    static {
        Object[][] t = {
                {23, "Telnet", CRIT}, {445, "SMB – zdieľanie súborov Windows", CRIT}, {3389, "RDP – vzdialená plocha Windows", CRIT},
                {5900, "VNC – vzdialená plocha", CRIT}, {27017, "MongoDB databáza", CRIT}, {6379, "Redis", CRIT},
                {9200, "Elasticsearch", CRIT}, {2375, "Docker API", CRIT}, {21, "FTP", HIGH}, {139, "NetBIOS", HIGH},
                {3306, "MySQL databáza", HIGH}, {5432, "PostgreSQL databáza", HIGH}, {1433, "MS SQL databáza", HIGH},
                {11211, "Memcached", HIGH}, {5985, "WinRM – vzdialená správa Windows", HIGH}, {8291, "MikroTik Winbox", HIGH},
                {161, "SNMP", MED}, {1723, "PPTP VPN (zastaraná)", MED}};
        for (Object[] o : t) RISKY.put((Integer) o[0], new Object[]{o[1], o[2]});
    }

    private static final String KEV = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";

    /* zdroj, ktorý práve neodpovedal, skúsime po chvíli ešte raz */
    private Response getRetry(String url, int ms) throws Exception {
        try {
            Response r = net.get(url, ms, null);
            if (r.ok() || (r.code != 429 && r.code < 500)) return r;
        } catch (IOException ignored) { }
        Thread.sleep(1500);
        return net.get(url, ms, null);
    }

    private Host shodan(String ip) throws Exception {
        Response res = getRetry("https://internetdb.shodan.io/" + ip, 12000);
        Host h = new Host();
        h.ip = ip;
        if (res.code == 404) return h;
        if (!res.ok()) throw new IOException("HTTP " + res.code);
        JSONObject j = new JSONObject(res.body);
        JSONArray p = j.optJSONArray("ports"), v = j.optJSONArray("vulns");
        for (int i = 0; p != null && i < p.length(); i++) h.ports.add(p.getInt(i));
        for (int i = 0; v != null && i < v.length(); i++) h.vulns.add(v.getString(i));
        Collections.sort(h.ports);
        return h;
    }

    private void checkPorts(Result r) throws Exception {
        Set<String> ips = new LinkedHashSet<>(safe(r.domain, "A"));
        ips.addAll(safe("www." + r.domain, "A"));
        List<String> list = new ArrayList<>(ips);
        Collections.sort(list);
        if (list.size() > 3) list = list.subList(0, 3);
        if (list.isEmpty()) {
            add(r, INFO, "Server", "Doména nemá IP adresu servera", "Kontrolu portov sme preskočili.");
            return;
        }
        int failed = 0;
        for (String ip : list) {
            try {
                r.hosts.add(shodan(ip));
            } catch (Exception e) {
                failed++;
            }
        }
        r.portsFailed = failed > 0;
        if (failed == list.size()) {
            add(r, INFO, "Server", "Kontrola portov je teraz nedostupná", "Zdroj Shodan InternetDB neodpovedal. Skúste to znova neskôr.");
            return;
        }
        Set<Integer> seen = new LinkedHashSet<>();
        Set<String> vulns = new LinkedHashSet<>();
        for (Host h : r.hosts) {
            vulns.addAll(h.vulns);
            for (int p : h.ports) {
                Object[] risk = RISKY.get(p);
                if (risk == null || !seen.add(p)) continue;
                r.findings.add(new Finding((Integer) risk[1], "Server", "Port " + p + " (" + risk[0] + ") je otvorený do internetu",
                        "IP " + h.ip + ". Útočníci takéto služby automaticky skúšajú – hádajú heslá a zneužívajú chyby.")
                        .fix("Zatvorte port vo firewalle alebo ho sprístupnite len cez VPN. Pri zdieľanom hostingu sa obráťte na poskytovateľa."));
            }
        }
        if (!vulns.isEmpty()) {
            int n = vulns.size();
            r.findings.add(new Finding(n >= 10 ? CRIT : HIGH, "Server", "Server má " + n + " " + plural(n, "známu zraniteľnosť", "známe zraniteľnosti", "známych zraniteľností") + " (CVE)",
                    "Zistené podľa verzie softvéru, ktorú server o sebe prezrádza – môže ísť aj o falošný poplach, ak je softvér záplatovaný. Zoznam je nižšie.")
                    .fix("Aktualizujte softvér servera. Pri hostingu pošlite tento report poskytovateľovi."));
            try {
                Response res = getRetry(KEV, 15000);
                if (!res.ok()) throw new IOException("HTTP " + res.code);
                JSONArray a = new JSONObject(res.body).getJSONArray("vulnerabilities");
                List<String> hit = new ArrayList<>();
                for (int i = 0; i < a.length(); i++) {
                    JSONObject v = a.getJSONObject(i);
                    if (vulns.contains(v.optString("cveID")))
                        hit.add(v.optString("cveID") + " (" + v.optString("vendorProject") + " " + v.optString("product") + ")");
                }
                int k = hit.size();
                if (k > 0)
                    r.findings.add(new Finding(CRIT, "Server", k == 1 ? "Možná zraniteľnosť, ktorú útočníci zneužívajú" : "Možné zraniteľnosti, ktoré útočníci zneužívajú (" + k + ")",
                            "Zistené nepriamo podľa verzie softvéru, preto to nemusí platiť. Nech to overí správca. Podľa zoznamu CISA KEV: "
                                    + String.join(", ", hit.subList(0, Math.min(8, k))) + (k > 8 ? " a ďalších " + (k - 8) : "") + ".")
                            .fix("Čo najskôr overte verziu uvedeného softvéru. Ak je stará, aktualizujte ju."));
            } catch (Exception e) {
                add(r, INFO, "Server", "Zoznam zneužívaných zraniteľností je nedostupný", "Nevedeli sme overiť, či sa niektorá z nájdených zraniteľností práve zneužíva.");
            }
        }
        if (seen.isEmpty() && vulns.isEmpty()) {
            Set<Integer> ports = new LinkedHashSet<>();
            for (Host h : r.hosts) ports.addAll(h.ports);
            add(r, OK, "Server", "Žiadne rizikové porty ani známe zraniteľnosti",
                    ports.isEmpty() ? "Verejná databáza o serveri nemá žiadne záznamy." : "Otvorené porty: " + ports.toString().replaceAll("[\\[\\]]", ""));
        }
    }

    /* ---------- web: čítame len to, čo ukáže každému návštevníkovi ---------- */
    static class Soft {
        final String slug, name, version;
        final boolean distro;      // verzie z Linuxu bývajú opravované aj po konci podpory
        Soft(String slug, String name, String version, boolean distro) { this.slug = slug; this.name = name; this.version = version; this.distro = distro; }
    }

    static List<Soft> detect(Page p) {
        String head = p.header("server") + " " + p.header("x-powered-by") + " " + p.header("x-generator");
        String gen = group(p.body, "<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)");
        if (gen == null) gen = group(p.body, "<meta[^>]+content=[\"']([^\"']+)[\"'][^>]+name=[\"']generator[\"']");
        if (gen == null) gen = "";
        List<Soft> out = new ArrayList<>();
        soft(out, "php", "PHP", group(head, "\\bPHP/(\\d+\\.\\d+(?:\\.\\d+)?)"), false);
        soft(out, "apache-http-server", "Apache", group(head, "\\bApache/(\\d+\\.\\d+(?:\\.\\d+)?)"), true);
        soft(out, "nginx", "nginx", group(head, "\\bnginx/(\\d+\\.\\d+(?:\\.\\d+)?)"), true);
        soft(out, "openssl", "OpenSSL", group(head, "\\bOpenSSL/(\\d+\\.\\d+(?:\\.\\d+)?)"), true);
        soft(out, "iis", "Microsoft IIS", group(head, "\\bMicrosoft-IIS/(\\d+\\.\\d+)"), false);
        String wp = group(gen, "WordPress (\\d+\\.\\d+(?:\\.\\d+)?)");
        if (wp == null) wp = group(p.body, "/wp-includes/js/(?:wp-embed|wp-emoji-release)(?:\\.min)?\\.js\\?ver=(\\d+\\.\\d+(?:\\.\\d+)?)");
        soft(out, "wordpress", "WordPress", wp, false);
        soft(out, "drupal", "Drupal", group(gen + " " + p.header("x-generator"), "Drupal (\\d+(?:\\.\\d+)*)"), false);
        soft(out, "joomla", "Joomla", group(gen, "Joomla!? (\\d+\\.\\d+(?:\\.\\d+)?)"), false);
        String jq = group(p.body, "jquery[-.](\\d+\\.\\d+(?:\\.\\d+)?)(?:\\.slim)?(?:\\.min)?\\.js");
        if (jq == null) jq = group(p.body, "/jquery/(\\d+\\.\\d+(?:\\.\\d+)?)/jquery(?:\\.slim)?(?:\\.min)?\\.js");
        if (jq == null) jq = group(p.body, "/jquery(?:\\.min)?\\.js\\?ver=(\\d+\\.\\d+(?:\\.\\d+)?)");
        soft(out, "jquery", "jQuery", jq, false);
        return out;
    }

    private static void soft(List<Soft> out, String slug, String name, String version, boolean distro) {
        if (version != null) out.add(new Soft(slug, name, version, distro));
    }

    static int compare(String a, String b) {
        String[] x = a.split("\\."), y = b.split("\\.");
        for (int i = 0; i < Math.max(x.length, y.length); i++) {
            int d = (i < x.length ? Integer.parseInt(x[i]) : 0) - (i < y.length ? Integer.parseInt(y[i]) : 0);
            if (d != 0) return d;
        }
        return 0;
    }

    /** 1 = bez podpory, 0 = podporovaná, -1 = nevieme. Údaje: endoflife.date (licencia MIT). */
    private int outdated(Soft s) {
        if (s.slug.equals("jquery")) return compare(s.version, "3.5.0") < 0 ? 1 : 0;
        if (s.slug.equals("iis")) return compare(s.version, "10.0") < 0 ? 1 : 0;
        try {
            Response r = getRetry("https://endoflife.date/api/" + s.slug + ".json", 12000);
            if (!r.ok()) return -1;
            JSONArray a = new JSONArray(r.body);
            JSONObject best = null;
            for (int i = 0; i < a.length(); i++) {
                JSONObject o = a.getJSONObject(i);
                String c = o.optString("cycle");
                if ((s.version.equals(c) || s.version.startsWith(c + ".")) && (best == null || c.length() > best.optString("cycle").length())) best = o;
            }
            if (best == null) return -1;
            Object eol = best.opt("eol");
            if (eol instanceof Boolean) return (Boolean) eol ? 1 : 0;
            return parseDate(String.valueOf(eol)) < System.currentTimeMillis() ? 1 : 0;
        } catch (Exception e) {
            return -1;
        }
    }

    private static final String[][] KEV_NAMES = {{"php", "^php( group)?$", "^php$"}, {"apache-http-server", "^apache$", "http server"}, {"wordpress", "^wordpress$", "."}, {"drupal", "^drupal$", "."},
            {"joomla", "^joomla", "."}, {"iis", "^microsoft$", "internet information services"}, {"openssl", "^openssl$", "."}, {"nginx", "^(nginx|f5)$", "nginx"}, {"jquery", "^jquery$", "."}};

    /* chyby tohto softvéru, ktoré útočníci naozaj zneužili (CISA KEV, voľné dielo) */
    private String exploited(JSONArray kev, Soft s) {
        List<String> hit = new ArrayList<>();
        for (String[] k : KEV_NAMES)
            if (k[0].equals(s.slug))
                for (int i = kev.length() - 1; i >= 0; i--) {
                    JSONObject v = kev.optJSONObject(i);
                    if (v != null && has(v.optString("vendorProject").trim(), k[1]) && has(v.optString("product").trim(), k[2])) hit.add(v.optString("cveID"));
                }
        Collections.sort(hit, Collections.reverseOrder());
        return hit.isEmpty() ? "" : " Pri tomto softvéri už útočníci zneužili napríklad " + String.join(", ", hit.subList(0, Math.min(3, hit.size()))) + ". Či sa to týka vašej verzie, musí overiť správca.";
    }

    private static String host(String url) {
        try {
            return new URL(url).getHost().toLowerCase(Locale.ROOT);
        } catch (Exception e) {
            return "";
        }
    }

    /* ide po presmerovaniach ako prehliadač, najviac päťkrát */
    private Page open(String url) throws IOException {
        Page p = null;
        for (int i = 0; i < 6; i++) {
            p = net.page(url);
            String to = p.header("location");
            if (p.code < 300 || p.code >= 400 || to.isEmpty()) return p;
            url = new URL(new URL(url), to).toString();
            if (!url.startsWith("https://")) { p.url = url; return p; }
        }
        return p;
    }

    private void checkWeb(Result r) throws Exception {
        String domain = r.domain;
        Page p = null;
        for (String h : new String[]{domain, "www." + domain}) {
            try {
                p = open("https://" + h + "/");
                if (p.code >= 200 && p.code < 300) break;
            } catch (IOException ignored) { }
        }
        if (p == null) {
            r.webFailed = true;
            add(r, INFO, "Web", "Web sa nepodarilo otvoriť", "Na adrese sme cez HTTPS nenašli stránku. Doména možná nemá web.");
            return;
        }
        r.webUrl = p.url;
        remember(r, p);
        if (p.url.startsWith("http://")) {
            r.webBad++;
            r.findings.add(new Finding(MED, "Web", "Web presmeruje na nešifrovanú stránku", "Zo zabezpečenej adresy pošle návštevníka na " + p.url + ". V cudzej Wi-Fi sa dá taká stránka odpočúvať alebo zmeniť.")
                    .fix("Na hostingu zapnite HTTPS pre celý web a presmerujte naň aj túto adresu."));
            return;
        }
        if (p.code < 200 || p.code >= 300) {
            r.webFailed = true;
            add(r, INFO, "Web", "Web nám svoju stránku neukázal", "Odpovedal kódom " + p.code + ". Často ide o ochranu proti robotom, čo je v poriadku. Stránku sme preto nevedeli prečítať.");
            return;
        }
        if (!shodan) {
            Matcher link = Pattern.compile("//([a-z0-9-]+(?:\\.[a-z0-9-]+)*\\." + Pattern.quote(domain) + ")(?![a-z0-9.-])", Pattern.CASE_INSENSITIVE).matcher(p.body);
            for (int i = 0; i < 200 && link.find(); i++) known(r, link.group(1));
        }
        String to = host(p.url), where = to.equals(domain) || to.endsWith("." + domain) ? "" : " Doména presmeruje na " + to + ", kontrolovali sme túto stránku.";

        /* 1. prechod z http na https */
        try {
            Page h = net.page("http://" + domain + "/");
            remember(r, h);
            String loc = h.header("location").toLowerCase(Locale.ROOT);
            for (int i = 0; i < 3 && h.code >= 300 && h.code < 400 && loc.startsWith("http://"); i++) {
                h = net.page(h.header("location"));
                loc = h.header("location").toLowerCase(Locale.ROOT);
            }
            if (h.code >= 300 && h.code < 400 && loc.startsWith("https://")) add(r, OK, "Web", "Web presmeruje na zabezpečené HTTPS", "Kto zadá adresu bez https, dostane sa na šifrovanú stránku.");
            else if (h.code >= 200 && h.code < 300) {
                r.findings.add(new Finding(MED, "Web", "Web funguje aj bez šifrovania (HTTP)", "Kto otvorí adresu bez https, ostane na nešifrovanej stránke. V cudzej Wi-Fi sa dá taká stránka odpočúvať alebo zmeniť.")
                        .fix("Zapnite na hostingu presmerovanie z HTTP na HTTPS, často je to jedno tlačidlo."));
                r.webBad++;
            }
        } catch (IOException ignored) {
            /* port 80 je zatvorený: nešifrovaná stránka neexistuje */
        }

        /* 2. ochrany, ktoré web posiela prehliadaču */
        String csp = p.header("content-security-policy");
        if (p.header("strict-transport-security").isEmpty()) {
            r.findings.add(new Finding(LOW, "Web", "Chýba ochrana HSTS", "Prehliadač si nepamätá, že má na web chodiť vždy šifrovane." + where)
                    .fix("Až keď celý web spoľahlivo funguje cez HTTPS, pridajte hlavičku Strict-Transport-Security, najprv s krátkou platnosťou."));
            r.webMissing++;
        }
        List<String> miss = new ArrayList<>();
        if (csp.isEmpty()) miss.add("Content-Security-Policy (bráni vloženiu cudzieho kódu)");
        if (p.header("x-frame-options").isEmpty() && !has(csp, "frame-ancestors")) miss.add("X-Frame-Options (bráni podvrhnutiu stránky v cudzom okne)");
        if (!has(p.header("x-content-type-options"), "nosniff")) miss.add("X-Content-Type-Options (bráni zámene typu súboru)");
        if (!miss.isEmpty()) {
            r.findings.add(new Finding(LOW, "Web", "Chýbajú doplnkové ochrany webu (" + miss.size() + " z 3)", String.join(", ", miss) + "." + where)
                    .fix("Pridajte tieto hlavičky na serveri alebo cez Cloudflare. Content-Security-Policy najprv vyskúšajte, zlé nastavenie môže pokaziť časti webu."));
            r.webMissing++;
        } else if (!p.header("strict-transport-security").isEmpty()) add(r, OK, "Web", "Web má nastavené doplnkové ochrany", "Posiela prehliadaču HSTS, CSP aj ochranu proti podvrhnutiu." + where);

        /* 3. prihlasovacie cookies */
        List<String> weak = new ArrayList<>();
        List<String> cookies = p.headers.get("set-cookie");
        if (cookies != null) for (String c : cookies) {
            String n = c.split("=", 2)[0].trim();
            if (has(n, "sess|sid$|auth|token|login") && !has(n, "csrf|xsrf") && (!has(c, ";\\s*secure") || !has(c, ";\\s*httponly")) && !weak.contains(n)) weak.add(n);
        }
        if (!weak.isEmpty()) {
            r.findings.add(new Finding(LOW, "Web", "Prihlasovacie cookies sú slabšie chránené", "Cookie " + String.join(", ", weak) + " nemá príznak Secure alebo HttpOnly. Útočník ju môže ľahšie ukradnúť a prihlásiť sa namiesto používateľa.")
                    .fix("V nastavení webu zapnite pre cookies príznaky Secure a HttpOnly."));
            r.webMissing++;
        }

        /* 4. nezabezpečený obsah na šifrovanej stránke */
        if (has(p.body, "<form[^>]+action=[\"']http://")) {
            r.findings.add(new Finding(HIGH, "Web", "Formulár odosiela údaje bez šifrovania", "Na stránke je formulár, ktorý posiela vyplnené údaje cez obyčajné HTTP.").fix("Zmeňte adresu formulára na https."));
            r.webBad++;
        }
        if (has(p.body, "<(script|iframe)[^>]+src=[\"']http://")) {
            r.findings.add(new Finding(MED, "Web", "Stránka načítava časť obsahu bez šifrovania", "Skript alebo vložená stránka sa sťahuje cez HTTP. Prehliadač ju môže zablokovať a útočník zmeniť.").fix("Zmeňte odkazy na https."));
            r.webBad++;
        }

        /* 5. softvér a jeho verzia */
        List<Soft> soft = detect(p);
        r.software = new ArrayList<>();
        JSONArray kev = null;
        for (Soft s : soft) {
            int old = outdated(s);
            r.software.add(s.name + " " + s.version + (old == 1 ? " – zastarané" : old == 0 ? " – podporované" : " – podpora neoverená"));
            if (old == -1) { r.softUnknown = true; continue; }
            if (old == 0) continue;
            if (kev == null) {
                kev = new JSONArray();
                try {
                    Response res = getRetry(KEV, 15000);
                    if (res.ok()) kev = new JSONObject(res.body).getJSONArray("vulnerabilities");
                } catch (Exception ignored) { }
            }
            boolean jq = s.slug.equals("jquery");
            r.outdated.add(s.name + " " + s.version);
            r.findings.add(new Finding(jq ? LOW : s.distro ? MED : HIGH, "Web", "Web zrejme používa zastaraný " + s.name + " " + s.version,
                    (jq ? "Verzie staršie ako 3.5.0 majú známe chyby, cez ktoré sa dá za určitých okolností vložiť cudzí kód." : "Táto verzia už nedostáva bezpečnostné opravy od výrobcu."
                            + (s.distro ? " Ak ju opravuje poskytovateľ systému (napríklad Ubuntu alebo Debian), môže byť v poriadku." : " Niektoré hostingy ju opravujú samy."))
                            + exploited(kev, s) + where)
                    .fix(jq ? "Aktualizujte jQuery alebo tému a pluginy, ktoré ho prinášajú. Najprv to vyskúšajte na kópii webu." : "Aktualizujte na podporovanú verziu. Najprv si spravte zálohu a overte, že s ňou web funguje."));
        }
        if (!soft.isEmpty() && r.outdated.isEmpty() && !r.softUnknown) add(r, OK, "Web", "Viditeľný softvér je podporovaný", String.join(", ", r.software) + ".");
    }

    /* ---------- podobné domény ---------- */
    static Map<String, String> lookalikes(String domain) {
        int dot = domain.lastIndexOf('.');
        String label = domain.substring(0, dot), tld = domain.substring(dot + 1);
        Map<String, String> out = new LinkedHashMap<>();
        String[][] homo = {{"o", "0"}, {"l", "1"}, {"l", "i"}, {"i", "1"}, {"i", "l"}, {"e", "3"}, {"a", "4"}, {"s", "5"},
                {"m", "rn"}, {"m", "nn"}, {"w", "vv"}, {"g", "q"}, {"b", "d"}, {"d", "b"}, {"n", "m"}, {"u", "v"}, {"v", "u"}, {"c", "e"}, {"t", "f"}};
        for (int i = 0; i < label.length(); i++) {
            String a = label.substring(0, i), rest = label.substring(i + 1);
            char ch = label.charAt(i);
            put(out, domain, a + rest, tld, "chýbajúce písmeno");
            put(out, domain, a + ch + label.substring(i), tld, "zdvojené písmeno");
            if (i < label.length() - 1) put(out, domain, a + label.charAt(i + 1) + ch + label.substring(i + 2), tld, "prehodené písmená");
            for (String[] h : homo) if (h[0].charAt(0) == ch) put(out, domain, a + h[1] + rest, tld, "podobný znak");
            if (i > 0) put(out, domain, a + "-" + label.substring(i), tld, "pomlčka");
        }
        for (String w : new String[]{"-sk", "sk", "-eu", "-online", "-login", "-info", "-shop", "-faktura"}) put(out, domain, label + w, tld, "pridané slovo");
        put(out, domain, "www" + label, tld, "pridané www");
        for (String t : new String[]{"sk", "com", "eu", "cz", "net", "org", "info", "shop", "online"}) if (!t.equals(tld)) put(out, domain, label, t, "iná koncovka");
        return out;
    }

    private static void put(Map<String, String> out, String domain, String l, String t, String why) {
        String d = l + "." + t;
        if (d.equals(domain) || out.containsKey(d) || l.length() < 2 || l.length() > 63) return;
        if (!l.matches("[a-z0-9]([a-z0-9-]*[a-z0-9])?")) return;
        out.put(d, why);
    }

    private void checkLookalikes(Result r) throws Exception {
        Map<String, String> cands = lookalikes(r.domain);
        List<Callable<Look>> jobs = new ArrayList<>();
        for (Map.Entry<String, String> c : cands.entrySet())
            jobs.add(() -> {
                Look l = new Look();
                l.domain = c.getKey();
                l.why = c.getValue();
                if (dns(l.domain, "NS").optInt("Status", -1) != 0) { l.domain = ""; return l; }
                l.web = !safe(l.domain, "A").isEmpty();
                l.mail = !safe(l.domain, "MX").isEmpty();
                return l;
            });
        int withMail = 0;
        for (Look l : parallel(6, jobs)) {
            if (l == null) { r.lookFailed = true; continue; }
            if (l.domain.isEmpty()) continue;
            r.looks.add(l);
            if (l.mail) withMail++;
        }
        if (withMail > 0)
            r.findings.add(new Finding(LOW, "Falošné domény", withMail + "× podobná doména s e-mailovým serverom", "Z takej domény sa dajú posielať falošné faktúry a phishing. Ak nie sú vaše, preverte ich v zozname nižšie.")
                    .fix("Najprv overte, komu patria – nemusí ísť o podvod. Ak vás niekto napodobňuje, nahláste to registrátorovi a upozornite zákazníkov."));
        else if (!r.looks.isEmpty())
            add(r, LOW, "Falošné domény", r.looks.size() + "× zaregistrovaná podobná doména", "Zatiaľ bez e-mailového servera. Môžu byť nevinné, ale oplatí sa ich sledovať.");
        else if (r.lookFailed)
            add(r, INFO, "Falošné domény", "Podobné domény sa nepodarilo overiť celé", "Časť dopytov zlyhala. Skúste kontrolu zopakovať.");
        else
            add(r, OK, "Falošné domény", "Nenašli sme zaregistrované podobné domény", "Skontrolovaných variantov: " + cands.size() + ".");
    }

    /* ---------- subdomény ---------- */
    private static final String COMMON = "test dev staging stage old new beta demo backup admin portal intranet vpn remote ftp mail webmail shop eshop blog api app cloud files db phpmyadmin crm";
    private static final Pattern FORGOTTEN = Pattern.compile("(^|[.-])(test|dev|staging|stage|old|demo|beta|backup|bak|admin|phpmyadmin|db)\\d*([.-]|$)");

    private static class Sub {
        String name, cname;
        final List<String> ips = new ArrayList<>();
        boolean failed, orphan;
    }

    private void checkSubdomains(Result r) throws Exception {
        String domain = r.domain;
        Set<String> names = new LinkedHashSet<>();
        synchronized (r.subdomains) {
            for (String n : r.subdomains) if (!n.equals(domain) && !n.equals("www." + domain)) names.add(n);
        }
        /* rovnaké poradie pri každej kontrole */
        List<String> sorted = new ArrayList<>(names);
        Collections.sort(sorted);
        names = new LinkedHashSet<>(sorted);
        boolean wildcard = !safe("x" + Long.toString(System.nanoTime(), 36) + "." + domain, "A").isEmpty();
        if (!wildcard) for (String c : (shodan ? COMMON : COMMON + " " + SERVICE_NAMES + " " + MORE_NAMES).split(" ")) names.add(c + "." + domain);
        List<Callable<Sub>> jobs = new ArrayList<>();
        for (String name : names) {
            if (jobs.size() >= (shodan ? 80 : 300)) break;
            jobs.add(() -> {
                Sub s = new Sub();
                s.name = name;
                try {
                    JSONObject j = dns(name, "A");
                    for (String c : answers(j, "CNAME")) s.cname = c.replaceFirst("\\.$", "");
                    s.ips.addAll(answers(j, "A"));
                    Collections.sort(s.ips);
                    s.orphan = s.cname != null && j.optInt("Status") == 3;
                } catch (Exception e) {
                    s.failed = true;
                }
                return s;
            });
        }
        int failed = 0, orphans = 0;
        List<Sub> alive = new ArrayList<>();
        List<String> old = new ArrayList<>();
        for (Sub s : parallel(shodan ? 8 : 16, jobs)) {
            if (s == null || s.failed) { failed++; continue; }
            if (s.orphan) {
                orphans++;
                if (orphans > 5) continue;
                if (s.cname.equals(domain) || s.cname.endsWith("." + domain))
                    add(r, INFO, "Subdomény", s.name + " smeruje na neexistujúcu adresu", "Ukazuje na " + s.cname + " vo vašej vlastnej doméne. Cudzí človek ju zaregistrovať nemôže, ide len o neporiadok v DNS.");
                else
                    r.findings.add(new Finding(HIGH, "Subdomény", "Osirelá subdoména " + s.name, "Ukazuje na " + s.cname + ", ktorý už neexistuje. Ak si ho zaregistruje niekto cudzí, môže na vašej adrese zobraziť vlastný obsah.")
                            .fix("Ak službu už nepoužívate, zmažte tento CNAME záznam v DNS."));
            } else if (!s.ips.isEmpty()) {
                alive.add(s);
                r.live.put(s.name, s.ips);
                if (s.name.length() > domain.length() + 1 && FORGOTTEN.matcher(s.name.substring(0, s.name.length() - domain.length() - 1)).find()) old.add(s.name);
            }
        }
        if (!jobs.isEmpty() && failed == jobs.size()) {
            add(r, INFO, "Subdomény", "Kontrola subdomén sa nepodarila", "DNS služba neodpovedala.");
            return;
        }
        if (!old.isEmpty())
            r.findings.add(new Finding(LOW, "Subdomény", old.size() + "× možná zabudnutá subdoména",
                    String.join(", ", old.subList(0, Math.min(8, old.size()))) + (old.size() > 8 ? "…" : "") + ". Zistené len podľa názvu, môžu byť v poriadku. Testovacie, staré a administračné adresy bývajú slabšie chránené.")
                    .fix("Overte, či ich ešte potrebujete. Nepotrebné vypnite a zmažte z DNS, ostatné aktualizujte a chráňte silným heslom a dvojfaktorom."));

        Set<String> mainIps = new LinkedHashSet<>();
        for (Host h : r.hosts) mainIps.add(h.ip);
        Map<String, String> others = new LinkedHashMap<>();
        if (shodan) for (Sub s : alive)
            for (String ip : s.ips)
                if (!mainIps.contains(ip) && !ip.matches("(10\\.|127\\.|192\\.168\\.|172\\.(1[6-9]|2\\d|3[01])\\.).*") && !others.containsKey(ip) && others.size() < 5)
                    others.put(ip, s.name);
        for (Map.Entry<String, String> o : others.entrySet()) {
            try {
                List<Integer> bad = new ArrayList<>();
                for (int p : shodan(o.getKey()).ports) if (RISKY.containsKey(p)) bad.add(p);
                if (bad.isEmpty()) continue;
                r.subPorts.addAll(bad);
                r.findings.add(new Finding(HIGH, "Subdomény", o.getValue() + ": rizikové porty " + bad.toString().replaceAll("[\\[\\]]", ""),
                        "Subdoména beží na inom serveri (IP " + o.getKey() + ") a má do internetu otvorené služby, ktoré útočníci skúšajú.")
                        .fix("Porty zatvorte alebo sa obráťte na správcu servera."));
            } catch (Exception ignored) { }
        }
        r.wildcard = wildcard;
        if (wildcard && orphans == 0 && old.isEmpty())
            add(r, INFO, "Subdomény", "Zabudnuté adresy sa nedajú spoľahlivo zistiť", "DNS tejto domény odpovedá na každý názov, aj na vymyslený. Bežné názvy sme preto neskúšali" + (jobs.isEmpty() ? "." : ", overili sme len adresy, ktoré firma sama zverejňuje: " + jobs.size() + "."));
        else if (orphans == 0 && old.isEmpty())
            add(r, OK, "Subdomény", "Nenašli sme zabudnuté ani osirelé subdomény", "Skontrolovaných adries: " + jobs.size() + ". Subdomény s neobvyklým názvom sa nemuseli nájsť.");
    }

    /* ---------- vlastný server alebo hosting (podľa verejných registrov adries) ---------- */
    static final int UNSURE = 0, OWN = 1, HOSTED = 2, SHIELD = 3;
    private static final String[][] CLOUDFLARE = {{"173.245.48.0", "20"}, {"103.21.244.0", "22"}, {"103.22.200.0", "22"}, {"103.31.4.0", "22"}, {"141.101.64.0", "18"},
            {"108.162.192.0", "18"}, {"190.93.240.0", "20"}, {"188.114.96.0", "20"}, {"197.234.240.0", "22"}, {"198.41.128.0", "17"}, {"162.158.0.0", "15"},
            {"104.16.0.0", "13"}, {"104.24.0.0", "14"}, {"172.64.0.0", "13"}, {"131.0.72.0", "22"}};
    /* poskytovatelia hostingu a pošty */
    private static final String PROVIDER = "websupport|loopia|exohosting|exo ?technologies|webglobe|yegon|forpsi|\\baruba|wedos|hostcreators|webhouse|\\bplaton|active ?24|hetzner|\\bovh|digitalocean|amazon|\\baws\\b|google|microsoft|azure|outlook\\.com|github"
            + "|fastly|akamai|linode|netlify|vercel|squarespace|\\bwix|webnode|shoptet|shopify|upgates|contabo|ionos|strato\\b|hostinger|namecheap|godaddy|seznam|vshosting|zoner|casablanca|master ?internet|superhosting|cloudflare|leaseweb|vultr|scaleway|oracle|rackspace|zoho|proton|mailgun|proofpoint|mimecast|barracuda|hornetsecurity|wpengine|automattic|incapsula|imperva|cloudfront";
    private static final String HOSTING = "hosting|webhost|\\bvps|data ?cent|\\bcloud|dedicated|coloc?ation|server ?hous|\\bidc\\b";
    /* pripojenia firiem a domácností na internet */
    private static final String ACCESS = "telekom|telecom|\\bt-com|\\borange|\\bo2\\b|\\bupc\\b|liberty ?global|\\bantik|slovanet|\\bswan\\b|benestra|energotel|rainside|satro|vodafone|t-mobile|\\bcetin\\b|\\bpoda\\b|\\bsanet\\b"
            + "|broadband|[avx]dsl|\\bdsl|\\bftt[hxbc]|dynamic|\\bdyn[.-]|pppoe|residential|\\bcable|wireless|\\bwifi|customer|static[.-]";

    static boolean inCloudflare(String ip) {
        try {
            long a = ipNum(ip);
            for (String[] n : CLOUDFLARE) {
                int shift = 32 - Integer.parseInt(n[1]);
                if (a >> shift == ipNum(n[0]) >> shift) return true;
            }
        } catch (RuntimeException ignored) { }
        return false;
    }

    private static long ipNum(String ip) {
        long v = 0;
        for (String p : ip.split("\\.")) v = v << 8 | Integer.parseInt(p);
        return v;
    }

    /** Komu patrí adresa: názov, popis a správca z verejného registra (RDAP). */
    private String owner(String ip) {
        for (String base : new String[]{"https://rdap.org/ip/", "https://rdap.db.ripe.net/ip/"}) {
            try {
                Response res = net.get(base + ip, 9000, "application/rdap+json");
                if (!res.ok()) continue;
                JSONObject j = new JSONObject(res.body);
                StringBuilder s = new StringBuilder(j.optString("name"));
                JSONArray rem = j.optJSONArray("remarks");
                for (int i = 0; rem != null && i < rem.length(); i++) {
                    JSONObject o = rem.optJSONObject(i);
                    JSONArray d = o == null ? null : o.optJSONArray("description");
                    for (int k = 0; d != null && k < d.length(); k++) s.append(" | ").append(d.optString(k));
                }
                JSONArray ent = j.optJSONArray("entities");
                for (int i = 0; ent != null && i < ent.length(); i++) {
                    JSONObject o = ent.optJSONObject(i);
                    if (o == null || !has(String.valueOf(o.optJSONArray("roles")), "registrant|administrative|technical")) continue;
                    JSONArray v = o.optJSONArray("vcardArray");
                    JSONArray f = v == null ? null : v.optJSONArray(1);
                    for (int k = 0; f != null && k < f.length(); k++) {
                        JSONArray x = f.optJSONArray(k);
                        if (x != null && x.optString(0).equals("fn")) s.append(" | ").append(x.optString(3));
                    }
                }
                return stripAccents(s.toString().replace('_', ' '));
            } catch (Exception ignored) { }
        }
        return "";
    }

    static int classify(String domain, String owner, String ptr) {
        String label = domain.substring(0, domain.indexOf('.'));
        String plain = label.replaceAll("[^a-z0-9]", "");
        /* rozsah adries je zapísaný priamo na firmu */
        if (plain.length() >= 5 && has(owner, "(^|[^a-z0-9])(" + Pattern.quote(label) + "|" + Pattern.quote(plain) + ")([^a-z0-9]|$)")) return OWN;
        /* meno, ktoré si počítaču dala sama firma, o poskytovateľovi nič nehovorí */
        String foreign = ptr.equals(domain) || ptr.endsWith("." + domain) ? "" : ptr;
        String all = owner + " | " + foreign;
        if (has(all, PROVIDER) || has(all, HOSTING)) return HOSTED;
        if (has(foreign, "^(web|www|host|vhost|shared|cpanel|plesk)[a-z]*-?\\d*\\.")) return HOSTED;
        return has(all, ACCESS) ? OWN : UNSURE;
    }

    private int where(String domain, String ip) {
        if (inCloudflare(ip)) return SHIELD;
        String[] p = ip.split("\\.");
        String ptr = "";
        if (p.length == 4) for (String s : safe(p[3] + "." + p[2] + "." + p[1] + "." + p[0] + ".in-addr.arpa", "PTR")) ptr = s.replaceFirst("\\.$", "").toLowerCase(Locale.ROOT);
        return classify(domain, owner(ip), ptr);
    }

    private static final Pattern INHOUSE = Pattern.compile("^(mail|webmail|owa|exchange|intranet|remote|files|cloud|nas|crm|erp|portal)\\d*\\.");

    private void checkServer(Result r) {
        try {
            String domain = r.domain;
            List<String> web = safe(domain, "A");
            if (web.isEmpty()) web = safe("www." + domain, "A");
            Collections.sort(web);
            r.webIps.addAll(web);

            List<String> mx = new ArrayList<>();
            boolean mailKnown = false;
            for (String m : r.mx) {
                String h = m.replaceFirst("^\\s*\\d+\\s+", "").replaceFirst("\\.$", "").toLowerCase(Locale.ROOT);
                if (h.isEmpty()) continue;
                if (!h.endsWith("." + domain) && has(h, PROVIDER)) mailKnown = true;
                else if (!mx.contains(h)) mx.add(h);
            }
            Collections.sort(mx);
            Set<String> mailIps = new LinkedHashSet<>();
            for (String h : mx.subList(0, Math.min(2, mx.size()))) {
                List<String> a = safe(h, "A");
                Collections.sort(a);
                if (!a.isEmpty()) mailIps.add(a.get(0));
            }
            Set<String> other = new LinkedHashSet<>();
            for (Map.Entry<String, List<String>> e : r.live.entrySet())
                if (INHOUSE.matcher(e.getKey()).find() && !web.contains(e.getValue().get(0)) && other.size() < 3) other.add(e.getValue().get(0));

            Set<String> all = new LinkedHashSet<>();
            if (!web.isEmpty()) all.add(web.get(0));
            all.addAll(mailIps);
            all.addAll(other);
            List<String> ips = new ArrayList<>(all);
            List<Callable<Integer>> jobs = new ArrayList<>();
            for (String ip : ips) jobs.add(() -> where(domain, ip));
            Map<String, Integer> kind = new LinkedHashMap<>();
            if (!jobs.isEmpty()) {
                List<Integer> got = parallel(3, jobs);
                for (int i = 0; i < ips.size(); i++) kind.put(ips.get(i), got.get(i) == null ? UNSURE : got.get(i));
            }

            int w = web.isEmpty() ? -1 : kind.get(web.get(0));
            int m = r.mx.isEmpty() ? -1 : mailKnown ? HOSTED : UNSURE;
            for (String ip : mailIps) {
                int k = kind.get(ip);
                if (k == OWN) { m = OWN; break; }
                if (k == HOSTED) m = HOSTED;
            }
            boolean o = false;
            for (String ip : other) if (kind.get(ip) == OWN) o = true;
            verdict(r, w, m, o);
        } catch (Exception e) {
            r.serverText = "Túto časť sa teraz nepodarilo overiť. Skúste kontrolu zopakovať.";
        }
    }

    /** w = web, m = pošta (−1 = doména ho nemá), o = iná služba firmy beží na jej pripojení */
    static void verdict(Result r, int w, int m, boolean o) {
        if (w == OWN || m == OWN || o) {
            r.server = "own";
            r.serverText = (w == OWN && m == OWN ? "Web aj pošta bežia" : w == OWN ? "Web beží" : m == OWN ? "Pošta beží" : "Časť služieb beží")
                    + " na vlastnom serveri. Staráte sa oň vy. Porty riešte so svojím IT správcom.";
        } else if (w == SHIELD) {
            r.server = "shield";
            r.serverText = "Skutočný server webu nevidno, a to je dobre. Bežne ho nevidí ani útočník.";
        } else if (w == -1 && m == -1) {
            r.serverText = "Doména nemá web ani poštu.";
        } else if (w == UNSURE || m == UNSURE) {
            r.serverText = "Z verejných údajov sa nedá zistiť, kde beží " + (w == UNSURE && m == UNSURE ? "web a pošta." : w == UNSURE ? "web." : "pošta.");
        } else {
            r.server = "hosted";
            r.serverText = (w == -1 ? "Pošta beží" : m == -1 ? "Web beží" : "Web aj pošta bežia") + " u poskytovateľa. O server sa stará on. Porty riešte s ním.";
        }
    }

    public static String serverTitle(Result r) {
        return r.server == null ? "Server sa nedá určiť" : r.server.equals("own") ? "Vlastný server" : r.server.equals("shield") ? "Chránené cez Cloudflare" : "Bez vlastného servera";
    }

    /* ---------- viditeľné služby bez skúšania portov (verzia bez Shodanu) ---------- */
    /* false = Shodan sa nepoužije; nastavuje sa pri zostavení aplikácie */
    static boolean shodan = true;

    /* služby, ktoré firma sama ohlasuje v DNS (SRV záznamy) */
    private static final String[][] SRV = {{"_ldap._tcp", "LDAP", "1"}, {"_kerberos._tcp", "Kerberos", "1"}, {"_ldap._tcp.dc._msdcs", "Active Directory", "1"},
            {"_imap._tcp", "IMAP", "0"}, {"_pop3._tcp", "POP3", "0"}, {"_sip._tcp", "SIP telefónia", "0"}, {"_sip._udp", "SIP telefónia", "0"}, {"_sip._tls", "SIP telefónia", "0"},
            {"_ftp._tcp", "FTP", "0"}, {"_ssh._tcp", "SSH", "0"}, {"_xmpp-client._tcp", "XMPP chat", "0"}};

    /* {podľa názvu adresy, čo to zrejme je} */
    private static final String[][] BY_NAME = {{"rdp|rds|rdweb|rdgw|remote|ts|terminal", "vzdialený prístup"}, {"vpn|sslvpn|citrix", "VPN alebo vzdialený prístup"},
            {"ftp|sftp", "prenos súborov (FTP)"}, {"db|sql|mysql|mssql|phpmyadmin|pma", "databáza"}, {"nas|synology|qnap", "sieťové úložisko"},
            {"router|mikrotik|fw|firewall|gw|gateway", "router alebo firewall"}, {"kamera|kamery|cam|camera|nvr|dvr", "kamery"},
            {"proxmox|esxi|vcenter|idrac|ilo", "správa serverov"}, {"jenkins|gitlab|git", "vývoj softvéru"}};
    private static final String SERVICE_NAMES = "rdp rds rdweb ts sslvpn citrix sql mysql pma nas synology qnap router mikrotik fw firewall gw gateway kamera kamery cam nvr dvr proxmox vcenter jenkins gitlab git owa exchange";

    /* bežné názvy firemných adries, náhrada za databázu certifikátov */
    private static final String MORE_NAMES = "sklad objednavky faktury fakturacia dochadzka eshop2 obchod katalog cennik rezervacie rezervacia zakaznik zakaznici klient klienti zona portal2 ucto uctovnictvo mzdy pohoda money helios sap stary stara novy nova test1 test2 testweb demo1 web web1 web2 www2 m mobile wap forum wiki docs help helpdesk support podpora ticket tickets status monitor monitoring zabbix grafana nagios log logs stat stats analytics partner partneri b2b b2c shop2 store pay platby media img images static cdn assets download uploads share data owncloud nextcloud drive sharepoint teams zoom meet video stream tv radio jira redmine svn repo ci build jobs kariera school kurzy elearning moodle skola info news newsletter mailing smtp imap pop pop3 mx mx1 mx2 webmail2 mail1 mail2 ns1 ns2 dns cpanel plesk webdisk whm hosting server1 server2 srv srv1 host auth login sso secure ssl gis mapy mapa api2 dev2 beta2 sandbox uat qa preprod prod live archiv archive zaloha zalohy old2";

    /* {znaky na verejnej stránke alebo v jej adrese, názov} */
    private static final String[][] PANELS = {{"/RDWeb|RD Web Access|Remote Desktop Web", "Vzdialená plocha Windows (RD Web)"}, {"/remote/login|FortiGate|FortiToken", "VPN Fortinet"},
            {"\\+CSCOE\\+", "VPN Cisco"}, {"/global-protect/", "VPN Palo Alto GlobalProtect"}, {"/dana-na/", "VPN Ivanti / Pulse Secure"}, {"NetScaler|Citrix Gateway|/logon/LogonPoint", "Citrix"},
            {"<title>[^<]*SonicWall", "SonicWall"}, {"RouterOS|/webfig/", "Router MikroTik"}, {"<title>[^<]*(Synology|DiskStation)|webman/index\\.cgi", "Úložisko Synology"}, {"<title>[^<]*QNAP|/cgi-bin/QTS", "Úložisko QNAP"},
            {"<title>[^<]*phpMyAdmin", "Správa databázy phpMyAdmin"}, {"<title>[^<]*Proxmox", "Správa serverov Proxmox"}, {"<title>[^<]*(vSphere|VMware|ESXi)", "VMware"}, {"<title>[^<]*Webmin", "Webmin"},
            {"/doc/page/login\\.asp|<title>[^<]*(Hikvision|DVR|NVR)", "Kamerový systém"}, {"<title>[^<]*Jenkins|\\[Jenkins\\]", "Jenkins"}};
    /* vstup pre zamestnancov na diaľku býva verejný zámerne, dôležité je, ako je chránený */
    private static boolean isGate(String name) {
        return name.startsWith("VPN") || name.startsWith("Vzdialená plocha") || name.equals("Citrix") || name.equals("SonicWall");
    }

    private static final Pattern MAIL_LOGIN = Pattern.compile("/owa/|Outlook Web|<title>[^<]*(Roundcube|Zimbra|webmail)", Pattern.CASE_INSENSITIVE);
    private static final Pattern PRIVATE_IP = Pattern.compile("(10\\.|127\\.|192\\.168\\.|172\\.(1[6-9]|2\\d|3[01])\\.).*");

    static String byName(String host, String domain) {
        if (!host.endsWith("." + domain)) return null;
        String first = host.substring(0, host.length() - domain.length() - 1).split("\\.")[0];
        for (String[] n : BY_NAME) if (first.matches("(.*-)?(" + n[0] + ")\\d*(-.*)?")) return n[1];
        return null;
    }

    static String panel(Page p) {
        String s = p.url + "\n" + p.header("server") + "\n" + p.body;
        for (String[] k : PANELS) if (has(s, k[0])) return k[1];
        return null;
    }

    private void checkServices(Result r) throws Exception {
        String domain = r.domain;
        r.servicesDone = true;
        Set<String> seen = new LinkedHashSet<>();

        /* 1. prihlasovacie stránky: otvoríme len úvodnú stránku verejnej adresy, heslá neskúšame */
        List<String> hosts = new ArrayList<>();
        for (Map.Entry<String, List<String>> e : r.live.entrySet())
            if (!PRIVATE_IP.matcher(e.getValue().get(0)).matches() && (byName(e.getKey(), domain) != null || INHOUSE.matcher(e.getKey()).find())) hosts.add(e.getKey());
        List<Callable<String[]>> jobs = new ArrayList<>();
        for (String h : hosts.subList(0, Math.min(12, hosts.size())))
            jobs.add(() -> {
                try {
                    Page p = open("https://" + h + "/");
                    /* kam nás poslali inam, to už nie je služba tejto firmy */
                    String at = host(p.url);
                    if (!at.equals(domain) && !at.endsWith("." + domain)) return new String[]{h, null, ""};
                    remember(r, p);
                    return new String[]{h, panel(p), MAIL_LOGIN.matcher(p.url + "\n" + p.body).find() ? "mail" : ""};
                } catch (IOException e) {
                    return new String[]{h, null, ""};
                }
            });
        List<String> mail = new ArrayList<>();
        Map<String, List<String>> logins = new LinkedHashMap<>();
        if (!jobs.isEmpty()) for (String[] x : parallel(4, jobs)) {
            if (x == null) continue;
            if (x[1] != null) {
                seen.add(x[0]);
                logins.computeIfAbsent(x[1], k -> new ArrayList<>()).add(x[0]);
            } else if (!x[2].isEmpty()) {
                seen.add(x[0]);
                mail.add(x[0]);
            }
        }
        for (Map.Entry<String, List<String>> e : logins.entrySet()) {
            if (isGate(e.getKey())) {
                r.gates.add(e.getKey());
                r.findings.add(new Finding(MED, "Služby", e.getKey() + ": vzdialený vstup do firmy je viditeľný z internetu", "Prihlasovacia stránka je na adrese " + String.join(", ", e.getValue()) + ". Pre prácu na diaľku je to bežné. Útočníci však na takých stránkach skúšajú ukradnuté heslá a zneužívajú neaktualizované verzie.")
                        .fix("Overte, že prihlásenie vyžaduje okrem hesla aj kód z mobilu a že je systém aktualizovaný. Ak ho nepotrebujete, vypnite ho."));
                continue;
            }
            r.panels.add(e.getKey());
            r.findings.add(new Finding(HIGH, "Služby", e.getKey() + ": prihlásenie je dostupné z internetu", "Prihlasovacia stránka sa otvorí komukoľvek na adrese " + String.join(", ", e.getValue()) + ". Útočníci na takých stránkach skúšajú ukradnuté heslá a zneužívajú neaktualizované verzie.")
                    .fix("Takáto stránka nemá byť verejná. Sprístupnite ju len cez VPN alebo z vybraných adries a pravidelne ju aktualizujte."));
        }
        if (!mail.isEmpty()) add(r, INFO, "Služby", "Prihlásenie do pošty je dostupné z internetu", String.join(", ", mail) + ". Pri webovej pošte je to bežné. Zapnite si na nej dvojité overenie.");

        /* 2. služby podľa názvu adresy */
        List<String> guess = new ArrayList<>(), inner = new ArrayList<>();
        for (Map.Entry<String, List<String>> e : r.live.entrySet()) {
            if (PRIVATE_IP.matcher(e.getValue().get(0)).matches()) { inner.add(e.getKey()); continue; }
            String n = byName(e.getKey(), domain);
            /* ftp a databáza na tom istom prenajatom hostingu ako web sú bežné, tie patria hostingu */
            if (r.webIps.contains(e.getValue().get(0)) && !"own".equals(r.server)) continue;
            if (n != null && !seen.contains(e.getKey())) guess.add(e.getKey() + " – " + n);
        }
        if (!guess.isEmpty()) {
            r.guessed.addAll(guess);
            r.findings.add(new Finding(LOW, "Služby", guess.size() + "× adresa, ktorá prezrádza firemnú službu", String.join(", ", guess.subList(0, Math.min(8, guess.size()))) + (guess.size() > 8 ? "…" : "") + ". Zistené len podľa názvu. Či je služba naozaj dostupná, sme neskúšali.")
                    .fix("Overte, či má byť služba dostupná z celého internetu. Ak nie, zatvorte ju vo firewalle alebo ju sprístupnite len cez VPN."));
        }
        if (!inner.isEmpty())
            r.findings.add(new Finding(LOW, "Služby", "DNS prezrádza vnútorné adresy firmy", String.join(", ", inner.subList(0, Math.min(8, inner.size()))) + (inner.size() > 8 ? "…" : "") + ". Ukazujú na adresy vo vnútornej sieti. Útočníkovi pomáhajú zistiť, ako je sieť postavená.")
                    .fix("Vnútorné adresy držte len vo firemnom DNS a z verejného ich zmažte."));

        /* 3. služby ohlásené v DNS */
        boolean any = !safe("_x" + Long.toString(System.nanoTime(), 36) + "._tcp." + domain, "SRV").isEmpty();
        if (!any) {
            List<Callable<String[]>> q = new ArrayList<>();
            for (String[] s : SRV)
                q.add(() -> {
                    for (String a : safe(s[0] + "." + domain, "SRV")) {
                        String[] f = a.trim().split("\\s+");
                        if (f.length == 4 && !f[3].equals(".") && !f[2].equals("0")) return new String[]{s[1], f[3].replaceFirst("\\.$", "") + ":" + f[2], s[2]};
                    }
                    return null;
                });
            Set<String> ad = new LinkedHashSet<>(), open = new LinkedHashSet<>();
            for (String[] x : parallel(4, q)) if (x != null) (x[2].equals("1") ? ad : open).add(x[0] + " (" + x[1] + ")");
            if (!ad.isEmpty()) {
                r.panels.add("vnútorná firemná sieť");
                r.findings.add(new Finding(MED, "Služby", "Verejné DNS ohlasuje vnútornú firemnú sieť", String.join(", ", ad) + ". Tieto služby spravujú účty a heslá celej firmy a na internete nemajú čo robiť.")
                        .fix("Záznamy zmažte z verejného DNS a overte vo firewalle, že služby nie sú dostupné z internetu."));
            }
            if (!open.isEmpty()) add(r, INFO, "Služby", "Služby, ktoré firma ohlasuje v DNS", String.join(", ", open) + ". Je to bežné nastavenie, len si overte, že ich ešte používate.");
        }
        if (!(r.wildcard && r.live.isEmpty()) && r.panels.isEmpty() && r.gates.isEmpty() && r.guessed.isEmpty() && inner.isEmpty()) add(r, OK, "Služby", "Nenašli sme verejne viditeľné firemné prihlásenia", "Hľadali sme podľa bežných názvov a verejných záznamov. Otvorené porty sme neskúšali.");
    }

    /* ---------- známe chyby servera podľa verzie, ktorú sám ukazuje (NVD, verejná databáza NIST) ---------- */
    /* {softvér, výrobca a produkt v NVD}; OpenSSL chýba, lebo server neukazuje písmeno verzie (1.1.1k) */
    private static final String[][] NVD_NAMES = {{"php", "php:php"}, {"apache-http-server", "apache:http_server"}, {"nginx", "f5:nginx"}, {"wordpress", "wordpress:wordpress"}, {"drupal", "drupal:drupal"}, {"joomla", "joomla:joomla\\!"}};
    private static final Pattern PATCHED = Pattern.compile("ubuntu|debian|\\+deb|centos|red ?hat|rocky|almalinux|fedora|suse|\\.el\\d|amzn", Pattern.CASE_INSENSITIVE);

    static class Seen {
        final Soft soft;
        final String host;
        final boolean patched, windows;    // verziu s opravami od Linuxu ukazuje server slovom (Ubuntu) a podobne
        Seen(Soft soft, String host, boolean patched, boolean windows) { this.soft = soft; this.host = host; this.patched = patched; this.windows = windows; }
    }

    static class Cves {
        int total, serious;
        final List<String> top = new ArrayList<>(), kev = new ArrayList<>();
    }

    /* softvér z každej stránky, ktorú sme aj tak otvorili */
    private static void remember(Result r, Page p) {
        if (shodan || p == null) return;
        String head = p.header("server") + " " + p.header("x-powered-by");
        synchronized (r.seen) {
            for (Soft s : detect(p)) {
                boolean known = false;
                for (Seen x : r.seen) if (x.soft.slug.equals(s.slug) && x.soft.version.equals(s.version)) known = true;
                if (!known) r.seen.add(new Seen(s, host(p.url), PATCHED.matcher(head).find(), has(head, "win32|win64|microsoft|windows")));
            }
        }
    }

    /* opakovaná kontrola nemá zbytočne zaťažovať NVD (najviac 5 dopytov za 30 sekúnd) */
    private static final Map<String, Cves> NVD_CACHE = Collections.synchronizedMap(new LinkedHashMap<>());

    /** null = NVD neodpovedala alebo túto verziu nepozná */
    private Cves cves(Seen x) {
        String product = null;
        for (String[] n : NVD_NAMES) if (n[0].equals(x.soft.slug)) product = n[1];
        if (product == null) return null;
        String cpe = "cpe:2.3:a:" + product + ":" + x.soft.version + ":*:*:*:*:*:*:*";
        Cves c = NVD_CACHE.get(cpe);
        if (c != null) return c;
        try {
            Response res = net.get("https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=" + URLEncoder.encode(cpe, "UTF-8") + "&isVulnerable&noRejected&resultsPerPage=500", 30000, "application/json");
            if (!res.ok()) return null;
            c = parseCves(new JSONObject(res.body), x.windows);
            NVD_CACHE.put(cpe, c);
            return c;
        } catch (Exception e) {
            return null;
        }
    }

    static Cves parseCves(JSONObject j, boolean windows) {
        Cves c = new Cves();
        List<Object[]> list = new ArrayList<>();
        JSONArray a = j.optJSONArray("vulnerabilities");
        for (int i = 0; a != null && i < a.length(); i++) {
            JSONObject v = a.optJSONObject(i) == null ? null : a.optJSONObject(i).optJSONObject("cve");
            if (v == null) continue;
            String id = v.optString("id");
            /* túto chybu má len PHP na Windows */
            if (id.equals("CVE-2024-4577") && !windows) continue;
            double score = -1;
            JSONObject m = v.optJSONObject("metrics");
            for (String k : new String[]{"cvssMetricV31", "cvssMetricV30", "cvssMetricV40"}) {
                JSONArray s = m == null ? null : m.optJSONArray(k);
                for (int n = 0; s != null && n < s.length(); n++) {
                    JSONObject d = s.optJSONObject(n) == null ? null : s.optJSONObject(n).optJSONObject("cvssData");
                    if (d != null) score = Math.max(score, d.optDouble("baseScore", -1));
                }
            }
            /* pradávne záznamy bez dnešného hodnotenia sa ťahajú pri každej verzii, nerátame ich */
            if (score < 0) continue;
            c.total++;
            if (score >= 7) c.serious++;
            if (v.has("cisaExploitAdd")) c.kev.add(id);
            list.add(new Object[]{score, id});
        }
        Collections.sort(list, (x, y) -> Double.compare((Double) y[0], (Double) x[0]));
        for (Object[] o : list.subList(0, Math.min(5, list.size()))) c.top.add(o[1] + " (" + o[0] + ")");
        return c;
    }

    private void checkCves(Result r) throws Exception {
        List<Seen> list = new ArrayList<>();
        synchronized (r.seen) {
            for (Seen x : r.seen) {
                boolean full = x.soft.version.split("\\.").length >= 3 || x.soft.slug.equals("joomla") || x.soft.slug.equals("wordpress") || x.soft.slug.equals("drupal") && x.soft.version.contains(".");
                for (String[] n : NVD_NAMES) if (full && n[0].equals(x.soft.slug) && list.size() < 4) list.add(x);
            }
        }
        r.cveAsked = list.size();
        if (list.isEmpty()) return;
        List<Callable<Cves>> jobs = new ArrayList<>();
        for (Seen x : list) jobs.add(() -> cves(x));
        List<Cves> got = parallel(4, jobs);
        for (int i = 0; i < list.size(); i++) {
            Seen x = list.get(i);
            Cves c = got.get(i);
            String name = x.soft.name + " " + x.soft.version, at = x.host.isEmpty() || x.host.equals(r.domain) || x.host.equals("www." + r.domain) ? "" : " na " + x.host;
            if (c == null) { r.cveFailed = true; continue; }
            if (c.total == 0) continue;
            r.cveTotal += c.total;
            r.cveSerious += c.serious;
            String maybe = x.patched ? " Server ukazuje verziu z Linuxu, ktorý opravy dopĺňa bez zmeny čísla. Chyby preto môžu byť už opravené." : " Zistené len podľa čísla verzie, hosting ju mohol opraviť sám.";
            int sev = c.serious == 0 ? LOW : x.patched ? MED : c.serious >= 10 ? CRIT : HIGH;
            r.findings.add(new Finding(sev, "Web", name + at + " má " + c.total + " " + plural(c.total, "známu chybu", "známe chyby", "známych chýb") + (c.serious == 0 ? ", žiadna nie je vážna" : ", z toho vážnych " + c.serious),
                    "Najvážnejšie: " + String.join(", ", c.top) + "." + maybe)
                    .fix("Overte u správcu alebo hostingu, či je " + x.soft.name + " opravený. Ak nie, aktualizujte ho. Najprv si spravte zálohu."));
            if (!c.kev.isEmpty()) {
                r.cveKev = true;
                r.findings.add(new Finding(x.patched ? HIGH : CRIT, "Web", name + at + ": možná chyba, ktorú útočníci už zneužili",
                        "Podľa zoznamu CISA KEV: " + String.join(", ", c.kev.subList(0, Math.min(5, c.kev.size()))) + "." + maybe)
                        .fix("Nech to správca overí čo najskôr. Ak server spravuje hosting, pošlite mu tento report."));
            }
            /* to isté netrestáme dvakrát */
            for (int k = 0; k < r.findings.size(); k++) {
                Finding f = r.findings.get(k);
                if (f.sev < LOW && f.title.equals("Web zrejme používa zastaraný " + name)) r.findings.set(k, new Finding(LOW, f.area, f.title, f.detail).fix(f.fix));
            }
        }
    }

    /* ---------- odpovede „Čo vám hrozí“ ---------- */
    public static class Answer {
        public final String question, chip, text;
        public final int sev;
        Answer(String q, String chip, int sev, String text) { question = q; this.chip = chip; this.sev = sev; this.text = text; }
    }

    private static Answer unknown(String q) {
        return new Answer(q, "NEVIEME", INFO, "Túto časť sa teraz nepodarilo overiť. Skúste kontrolu zopakovať.");
    }

    public static List<Answer> summary(Result r) {
        List<Answer> a = new ArrayList<>();
        String q1 = "Môže niekto posielať e-maily vo vašom mene?";
        if (r.spoof == null) a.add(unknown(q1));
        else if (r.spoof.equals("yes")) a.add(new Answer(q1, "ÁNO", CRIT, "Podvodník môže poslať e-mail, ktorý vyzerá, že je od vás. Váš zákazník tak môže dostať falošnú faktúru s cudzím číslom účtu a zaplatiť ju."));
        else if (r.spoof.equals("partly")) a.add(new Answer(q1, "ČIASTOČNE", HIGH, "Ochrana je nastavená len čiastočne. Niektoré podvodné e-maily vo vašom mene môžu stále prejsť, napríklad falošná faktúra zákazníkovi."));
        else a.add(new Answer(q1, "NIE", OK, "E-maily, ktoré sa falošne tvária ako z vašej adresy, majú príjemcovia zahodiť alebo dať do spamu."));

        if (shodan) {
            String q2 = "Sú na serveri otvorené rizikové služby?";
            List<Integer> ports = r.riskyPorts();
            if (!ports.isEmpty()) a.add(new Answer(q2, "ÁNO", CRIT, "Niektoré „dvere“ do servera sú otvorené pre celý internet (porty " + ports.toString().replaceAll("[\\[\\]]", "") + "). Útočník cez ne môže skúšať heslá, a ak uspeje, ukradnúť údaje, zašifrovať ich a žiadať výkupné, alebo vyradiť web. Údaje môžu byť niekoľko dní staré. Po oprave skúste kontrolu znova asi o týždeň."));
            else if (r.hosts.isEmpty() || r.portsFailed) a.add(unknown(q2));
            else a.add(new Answer(q2, "NENAŠLI", OK, "Vo verejnej databáze nevidno otvorené rizikové služby. Údaje môžu byť niekoľko dní staré."));
        } else {
            String q2 = "Vidno z internetu firemné prihlásenia?";
            if (!r.panels.isEmpty()) a.add(new Answer(q2, "ÁNO", HIGH, "Našli sme: " + String.join(", ", new LinkedHashSet<>(r.panels)) + ". Útočník tam môže skúšať ukradnuté heslá, a ak uspeje, dostane sa do firmy."));
            else if (!r.gates.isEmpty()) a.add(new Answer(q2, "ÁNO", MED, "Našli sme vstup pre prácu na diaľku: " + String.join(", ", r.gates) + ". Býva verejný zámerne. Overte, že okrem hesla vyžaduje aj kód z mobilu a že je aktualizovaný."));
            else if (!r.guessed.isEmpty()) a.add(new Answer(q2, "MOŽNO", LOW, "Názvy vašich adries prezrádzajú firemné služby. Útočník tak vie, kde začať. Overte, či majú byť dostupné z celého internetu."));
            else if (!r.servicesDone) a.add(unknown(q2));
            else if (r.wildcard && r.live.isEmpty()) a.add(new Answer(q2, "NEVIDNO", INFO, "DNS vašej domény odpovedá na každý názov, preto sa firemné služby podľa názvu nedajú hľadať. Otvorené porty sme neskúšali."));
            else a.add(new Answer(q2, "NENAŠLI", OK, "Podľa verejných názvov sme nenašli vzdialený prístup, databázu ani router. Otvorené porty sme neskúšali."));
        }

        String qw = "Chýbajú webu základné ochrany?";
        if (r.webFailed) a.add(unknown(qw));
        else if (r.webBad > 0) a.add(new Answer(qw, "ÁNO", HIGH, "Časť webu funguje bez šifrovania. V cudzej Wi-Fi môže niekto stránku odpočúvať alebo návštevníkovi podstrčiť falošnú."));
        else if (r.webMissing > 0) a.add(new Answer(qw, "ČIASTOČNE", LOW, "Web je šifrovaný, ale neposiela prehliadaču všetky ochrany. Útočník má o niečo ľahšiu cestu, napríklad pri podvrhnutí stránky."));
        else a.add(new Answer(qw, "NIE", OK, "Web je šifrovaný a posiela prehliadaču aj doplnkové ochrany."));

        String q3 = "Existujú domény podobné vašej?";
        int mail = 0;
        for (Look l : r.looks) if (l.mail) mail++;
        if (mail > 0) a.add(new Answer(q3, "ÁNO", LOW, "Našli sme ich " + r.looks.size() + ", z toho s e-mailom " + mail + ". Ak nie sú vaše, môže z nich niekto písať vašim zákazníkom. Nemusí ísť o podvod, overte, komu patria."));
        else if (!r.looks.isEmpty()) a.add(new Answer(q3, "ÁNO", LOW, "Našli sme ich " + r.looks.size() + ", zatiaľ bez e-mailu. Môžu byť nevinné, ale dá sa na nich postaviť aj napodobenina vášho webu."));
        else if (r.lookFailed) a.add(unknown(q3));
        else a.add(new Answer(q3, "NENAŠLI", OK, "Z bežných napodobenín vášho názvu sme nenašli zaregistrovanú žiadnu."));

        int softSev = INFO;
        boolean exploited = false, orphan = false, old = false, subsOk = false, certOk = false, regOk = false;
        int worst = OK;
        StringBuilder expiry = new StringBuilder();
        for (Finding f : r.findings) {
            if (f.area.equals("Server") && f.sev == CRIT && f.title.contains("zneužívajú")) exploited = true;
            if (f.title.startsWith("Web zrejme používa zastaraný")) softSev = Math.min(softSev, f.sev);
            if (f.area.equals("Subdomény")) {
                if (f.title.startsWith("Osirelá")) orphan = true;
                if (f.title.contains("zabudnutá")) old = true;
                if (f.sev == OK || f.title.contains("neexistujúcu")) subsOk = true;
            }
            if (f.area.equals("Certifikáty") && f.sev == OK) certOk = true;
            if (f.title.equals("Registrácia domény je v poriadku")) regOk = true;
            if (f.sev <= MED && (f.area.equals("Certifikáty") || f.area.equals("Doména"))) {
                worst = Math.min(worst, f.sev);
                expiry.append(f.title).append(". ");
            }
        }
        if (shodan) {
            String q4 = "Má server známe bezpečnostné chyby?";
            Set<String> cves = new LinkedHashSet<>();
            for (Host h : r.hosts) cves.addAll(h.vulns);
            if (exploited) a.add(new Answer(q4, "MOŽNO", CRIT, "Podľa verzie softvéru môže mať server chybu, ktorú útočníci práve zneužívajú. Cez takú chybu sa dá dostať dnu aj bez hesla. Nech to čo najskôr overí správca."));
            else if (!cves.isEmpty()) a.add(new Answer(q4, "MOŽNO", HIGH, "Podľa verzie softvéru môže mať server známe chyby (" + cves.size() + "). Ak nie je aktualizovaný, útočník ich môže využiť na prienik. Nech to overí správca."));
            else if (r.hosts.isEmpty() || r.portsFailed) a.add(unknown(q4));
            else a.add(new Answer(q4, "NENAŠLI", OK, "Vo verejnej databáze nie sú pri serveri zapísané žiadne známe chyby. Aj tak ho pravidelne aktualizujte."));
        }

        if (!shodan) {
            String q4 = "Má server známe bezpečnostné chyby?";
            if (r.cveKev) a.add(new Answer(q4, "MOŽNO", CRIT, "Podľa verzie softvéru môže mať server chybu, ktorú útočníci už zneužili. Cez takú chybu sa niekedy dá dostať dnu aj bez hesla. Nech to čo najskôr overí správca."));
            else if (r.cveTotal > 0 && r.cveSerious == 0) a.add(new Answer(q4, "DROBNÉ", LOW, "K softvéru, ktorý web ukazuje, sú známe len menej vážne chyby (" + r.cveTotal + "). Odstráni ich aktualizácia na najnovšiu verziu."));
            else if (r.cveTotal > 0) a.add(new Answer(q4, "MOŽNO", HIGH, "Podľa verzie softvéru môže mať server známe chyby (" + r.cveTotal + "). Ak nie je opravený, útočník ich môže využiť na prienik. Nech to overí správca."));
            else if (r.cveFailed) a.add(unknown(q4));
            else if (r.cveAsked > 0) a.add(new Answer(q4, "NENAŠLI", OK, "K verzii softvéru, ktorú server ukazuje, sme nenašli známe chyby. Aj tak ho pravidelne aktualizujte."));
            else a.add(new Answer(q4, "NEVIDNO", INFO, "Server presnú verziu svojho softvéru neukazuje, čo je správne. Či je aktuálny, si overte u správcu."));
        }

        String qs = "Beží web na zastaranom softvéri?";
        if (r.webFailed || r.software == null) a.add(unknown(qs));
        else if (!r.outdated.isEmpty()) a.add(new Answer(qs, "MOŽNO", softSev, "Web prezrádza staršiu verziu: " + String.join(", ", r.outdated) + ". Do zastaraného softvéru sa útočníci dostávajú najľahšie. Nech to overí správca."));
        else if (r.software.isEmpty()) a.add(new Answer(qs, "NEVIDNO", INFO, "Web svoj softvér a verziu neukazuje, čo je správne. Či je aktuálny, si overte u správcu."));
        else if (r.softUnknown) a.add(unknown(qs));
        else a.add(new Answer(qs, "NIE", OK, "Softvér, ktorý web ukazuje, má ešte podporu výrobcu: " + String.join(", ", r.software) + "."));

        String q5 = "Dajú sa zneužiť zabudnuté adresy vášho webu?";
        if (orphan) a.add(new Answer(q5, "ÁNO", HIGH, "Adresa pod vašou doménou ukazuje na službu, ktorá už neexistuje. Ak ju obsadí podvodník, môže na nej zobraziť falošnú prihlasovaciu stránku pod vaším menom."));
        else if (old) a.add(new Answer(q5, "MOŽNO", LOW, "Našli sme adresy, ktoré vyzerajú ako testovacie alebo staré. Bývajú slabšie chránené a útočník ich skúša ako prvé. Overte, či ich ešte potrebujete."));
        else if (r.wildcard) a.add(new Answer(q5, "NEVIDNO", INFO, "DNS vašej domény odpovedá na každý názov, preto sa zabudnuté adresy zvonku nedajú rozoznať. Zoznam adries si pozrite u správcu domény."));
        else if (subsOk) a.add(new Answer(q5, "NENAŠLI", OK, "Medzi bežnými názvami sme nenašli zabudnutú adresu, ktorú by mohol niekto zneužiť."));
        else a.add(unknown(q5));

        String q6 = "Môže vám vypadnúť web alebo doména?";
        boolean onlyCert = expiry.length() > 0 && worst == MED;
        for (Finding f : r.findings) if (f.sev <= MED && f.area.equals("Doména")) onlyCert = false;
        if (onlyCert) a.add(new Answer(q6, "OVERTE SI", MED, expiry + "Certifikát sa zvyčajne obnoví sám pred koncom platnosti. Overte si to u hostingu. Keby sa neobnovil, návštevníci uvidia varovanie."));
        else if (expiry.length() > 0) a.add(new Answer(q6, "ÁNO", worst, expiry + "Ak to nevyriešite, návštevníci uvidia varovanie alebo prestane fungovať web aj pošta."));
        else if (certOk && regOk) a.add(new Answer(q6, "NIE", OK, "Certifikát teraz platí a registrácia domény nekončí v najbližších 60 dňoch."));
        else if (certOk) a.add(new Answer(q6, "OVERTE SI", INFO, "Certifikát teraz platí, ale dátum, dokedy máte zaplatenú doménu, nie je verejný. Pozrite si ho u registrátora a zapnite automatické predlžovanie."));
        else a.add(unknown(q6));
        return a;
    }
}
