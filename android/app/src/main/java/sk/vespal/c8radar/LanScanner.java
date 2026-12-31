package sk.vespal.c8radar;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URLDecoder;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Zariadenia vo vlastnej Wi-Fi sieti. Android appkám neukazuje MAC adresy, preto zariadenie
 * poznáme podľa toho, čo o sebe samo povie (UPnP, ONVIF, mDNS, úvodná stránka) a podľa služieb.
 */
class LanScanner {

    static class Device {
        final String ip;
        String name = "", type = "", info = "";
        boolean router, self, silent;
        final Set<Integer> ports = Collections.synchronizedSet(new TreeSet<>());

        Device(String ip) { this.ip = ip; }

        String label() {
            StringBuilder s = new StringBuilder(type.isEmpty() ? "neznáme zariadenie" : type);
            if (!name.isEmpty()) s.append(", ").append(name);
            return s.toString();
        }
    }

    private static String[] parts(String label) {
        for (String none : new String[]{"neznáme zariadenie", "neodpovedá, asi telefón alebo iné uzavreté zariadenie"})
            if (label.startsWith(none)) return new String[]{"", label.length() > none.length() + 2 ? label.substring(none.length() + 2) : ""};
        String[] p = label.split(", ", 2);
        return new String[]{p[0], p.length > 1 ? p[1] : ""};
    }

    /** Je to zrejme to isté zariadenie? Odpoveď sa občas stratí, preto chýbajúci údaj nie je zmena. */
    static boolean same(String before, String now) {
        String[] a = parts(before), b = parts(now);
        if (!a[0].isEmpty() && !b[0].isEmpty() && !a[0].equals(b[0])) return false;
        return a[1].isEmpty() || b[1].isEmpty() || a[1].contains(b[1].split(" ")[0]) || b[1].contains(a[1].split(" ")[0]);
    }

    /** Sokety musia ísť cez Wi-Fi, aj keď telefón používa mobilné dáta. */
    interface Binder {
        void bind(Socket s) throws IOException;
        void bind(DatagramSocket s) throws IOException;
    }

    interface Progress { void at(int done, int total); }

    private static final int[] PORTS = {443, 554, 37777, 34567, 9000, 8080, 445, 135, 139, 9100, 631, 8009, 8001, 3000, 5000, 1883, 22, 62078, 6668};
    private final Binder binder;

    LanScanner(Binder binder) { this.binder = binder; }

    List<Device> scan(String own, String gateway, Progress progress) throws InterruptedException {
        String base = own.substring(0, own.lastIndexOf('.') + 1);
        final Map<Integer, Device> found = Collections.synchronizedMap(new TreeMap<>());
        List<String> todo = new ArrayList<>();
        for (int i = 1; i < 255; i++) if (!(base + i).equals(own)) todo.add(base + i);
        final int total = todo.size() * 2;
        final int[] done = {0};
        /* dva prechody: telefón v úspornom režime prvý dopyt často prepočuje */
        for (int pass = 0; pass < 2; pass++) {
            List<Callable<Void>> jobs = new ArrayList<>();
            for (String ip : todo)
                jobs.add(() -> {
                    /* systém hlási nedostupné adresy len obmedzene rýchlo, preto dopyty rozložíme v čase */
                    Thread.sleep((long) (Math.random() * 1000));
                    int state = probe(ip, 80, 5000);
                    if (state != GONE) {
                        Device d = new Device(ip);
                        d.silent = state == SILENT;
                        if (state == OPEN) d.ports.add(80);
                        found.put(last(ip), d);
                    }
                    synchronized (done) { progress.at(++done[0], total); }
                    return null;
                });
            run(100, jobs);
            List<String> rest = new ArrayList<>();
            for (String ip : todo) if (!found.containsKey(last(ip))) rest.add(ip);
            synchronized (done) { done[0] = pass == 0 ? total - rest.size() : total; }
            todo = rest;
        }
        /* tiché zariadenie musí potvrdiť aj druhý, pomalší pokus */
        List<Callable<Void>> confirm = new ArrayList<>();
        for (Device d : new ArrayList<>(found.values()))
            if (d.silent) confirm.add(() -> {
                Thread.sleep((long) (Math.random() * 1000));
                int state = probe(d.ip, 443, 5000);
                if (state == GONE) found.remove(last(d.ip));
                else if (state != SILENT) d.silent = false;
                return null;
            });
        run(20, confirm);
        /* niektoré routery odpovedajú za všetky adresy; vtedy tichým zariadeniam neveríme */
        int silent = 0;
        for (Device d : found.values()) if (d.silent) silent++;
        if (silent > 40) found.values().removeIf(d -> d.silent && !d.ip.equals(gateway));

        Device me = new Device(own);
        me.self = true;
        me.type = "tento telefón";
        if (gateway != null && gateway.startsWith(base) && !found.containsKey(last(gateway))) found.put(last(gateway), new Device(gateway));

        final Map<String, String> upnp = new LinkedHashMap<>(), onvif = new LinkedHashMap<>(), dahua = Collections.synchronizedMap(new LinkedHashMap<>());
        final Map<String, Mdns> mdns = new LinkedHashMap<>();
        List<Callable<Void>> ask = new ArrayList<>();
        ask.add(() -> { discoverUpnp(upnp); return null; });
        ask.add(() -> { discoverOnvif(onvif); return null; });
        ask.add(() -> { discoverMdns(mdns); return null; });
        ask.add(() -> { discoverDahua("239.255.255.251", 2500, dahua); return null; });
        run(4, ask);
        /* kto sa ohlásil sám, v sieti určite je, aj keď na prvý dopyt neodpovedal */
        Set<String> spoke = new TreeSet<>(upnp.keySet());
        spoke.addAll(onvif.keySet());
        spoke.addAll(mdns.keySet());
        spoke.addAll(dahua.keySet());
        for (String ip : spoke)
            if (ip.startsWith(base) && !ip.equals(own)) {
                Device d = found.get(last(ip));
                if (d == null) found.put(last(ip), new Device(ip));
                else d.silent = false;
            }

        List<Callable<Void>> details = new ArrayList<>();
        for (Device d : new ArrayList<>(found.values()))
            details.add(() -> {
                d.router = d.ip.equals(gateway);
                for (int p : PORTS) if (probe(d.ip, p, 700) == OPEN) d.ports.add(p);
                boolean camera = d.ports.contains(554) || d.ports.contains(37777) || onvif.containsKey(d.ip);
                if (camera && !dahua.containsKey(d.ip)) discoverDahua(d.ip, 900, dahua);
                String page = d.ports.contains(80) ? page(d.ip, 80) : "";
                if (page.isEmpty() && d.ports.contains(8080)) page = page(d.ip, 8080);
                String rtsp = d.ports.contains(554) ? talk(d.ip, 554, "DESCRIBE rtsp://" + d.ip + "/ RTSP/1.0\r\nCSeq: 1\r\n\r\n") : "";
                String ssh = d.ports.contains(22) ? talk(d.ip, 22, "") : "";
                String nb = d.router ? "" : netbios(d.ip);
                String host = ptr(d.ip, 5353, d.ip);
                if (host.isEmpty() && gateway != null && !d.router) host = ptr(gateway, 53, d.ip);
                if (host.isEmpty()) host = nb;
                describe(d, upnp.get(d.ip), onvif.get(d.ip), page, host, mdns.get(d.ip), dahua.get(d.ip), rtsp, ssh);
                if (!nb.isEmpty() && (d.type.isEmpty() || d.type.startsWith("neodpovedá"))) d.type = "počítač";
                return null;
            });
        run(16, details);
        found.put(last(own), me);
        List<Device> out = new ArrayList<>(found.values());
        Collections.sort(out, (a, b) -> a.router != b.router ? (a.router ? -1 : 1) : last(a.ip) - last(b.ip));
        return out;
    }

    private static int last(String ip) { return Integer.parseInt(ip.substring(ip.lastIndexOf('.') + 1)); }

    private static void run(int threads, List<Callable<Void>> jobs) throws InterruptedException {
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        try {
            pool.invokeAll(jobs);
        } finally {
            pool.shutdownNow();
        }
    }

    /* ---------- je tam niekto? ---------- */
    static final int GONE = 0, SILENT = 1, CLOSED = 2, OPEN = 3;

    /* Neexistujúcu adresu systém po asi 3 sekundách ohlási ako nedostupnú. Ak namiesto toho vyprší
       čas, zariadenie v sieti je, len neodpovedá. */
    int probe(String ip, int port, int ms) {
        try (Socket s = new Socket()) {
            binder.bind(s);
            s.connect(new InetSocketAddress(ip, port), ms);
            return OPEN;
        } catch (SocketTimeoutException e) {
            return SILENT;
        } catch (IOException e) {
            StringBuilder m = new StringBuilder();
            for (Throwable t = e; t != null; t = t.getCause()) m.append(t.getMessage()).append(' ');
            String x = m.toString().toLowerCase(Locale.ROOT);
            return x.contains("refused") || x.contains("reset") ? CLOSED : GONE;
        }
    }

    /* ---------- čo o sebe zariadenie povie ---------- */
    private String http(String ip, int port, String path) {
        return talk(ip, port, "GET " + path + " HTTP/1.0\r\nHost: " + ip + "\r\nConnection: close\r\n\r\n");
    }

    private String talk(String ip, int port, String say) {
        try (Socket s = new Socket()) {
            binder.bind(s);
            s.connect(new InetSocketAddress(ip, port), 1500);
            s.setSoTimeout(2000);
            if (!say.isEmpty()) s.getOutputStream().write(say.getBytes("US-ASCII"));
            InputStream in = s.getInputStream();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            long end = System.currentTimeMillis() + 4000;
            int n;
            try {
                while (out.size() < 65536 && System.currentTimeMillis() < end && (n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                    /* pri RTSP a SSH spojenie ostáva otvorené, stačí nám prvá odpoveď */
                    if (!say.startsWith("GET")) break;
                }
            } catch (SocketTimeoutException ignored) { }
            return out.toString("UTF-8");
        } catch (Exception e) {
            return "";
        }
    }

    private static String find(String s, String regex) {
        Matcher m = Pattern.compile(regex, Pattern.CASE_INSENSITIVE | Pattern.DOTALL).matcher(s);
        return m.find() ? clean(m.group(1)) : "";
    }

    static String clean(String s) {
        String x = s.replace("&amp;", "&").replace("&quot;", "\"").replace("&#39;", "'").replaceAll("<[^>]*>", " ").replaceAll("[\\p{C}\\s]+", " ").trim();
        return x.length() > 60 ? x.substring(0, 57) + "..." : x;
    }

    /* úvodná stránka; ak presmeruje inam na tom istom zariadení, pozrieme aj tú */
    private String page(String ip, int port) {
        String x = http(ip, port, "/");
        String to = find(x, "\\nlocation:\\s*(\\S+)");
        if (to.isEmpty()) to = find(x, "(?:location(?:\\.href)?\\s*=\\s*|url=)[\"']?([^\"'>;\\s]+)");
        to = to.replaceFirst("(?i)^http://" + Pattern.quote(ip) + "(:" + port + ")?", "");
        if (to.isEmpty() || to.contains("://") || to.endsWith("...") || to.startsWith("//")) return x;
        return x + "\n" + http(ip, port, to.startsWith("/") ? to : "/" + to);
    }

    /* ---------- mDNS (Bonjour): televízory, tlačiarne, Apple, reproduktory, inteligentná domácnosť ---------- */
    static class Mdns {
        String name = "", model = "", host = "";
        final Set<String> services = new TreeSet<>();
    }

    private static final String[] SERVICES = {"_googlecast", "_airplay", "_raop", "_androidtvremote2", "_ipp", "_printer", "_pdl-datastream", "_hap", "_companion-link",
            "_device-info", "_smb", "_workstation", "_spotify-connect", "_sonos", "_miio", "_http", "_rtsp", "_matter", "_esphomelib", "_shelly", "_hue", "_amzn-wplay", "_adb-tls-connect"};

    static byte[] mdnsQuery(int from, int to) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] head = {0, 0, 0, 0, 0, (byte) (to - from), 0, 0, 0, 0, 0, 0};
        o.write(head, 0, head.length);
        for (int i = from; i < to; i++) {
            for (String l : new String[]{SERVICES[i], "_tcp", "local"}) {
                o.write(l.length());
                for (char c : l.toCharArray()) o.write(c);
            }
            o.write(0);
            o.write(0);
            o.write(12);
            o.write(0x80);  // odpoveď priamo nám
            o.write(1);
        }
        return o.toByteArray();
    }

    static void readMdns(byte[] d, int length, Mdns m) {
        int questions = u16(d, 4), records = u16(d, 6) + u16(d, 8) + u16(d, 10), i = 12;
        for (int q = 0; q < questions; q++) i = skipName(d, i) + 4;
        for (int r = 0; r < records && i < length; r++) {
            String owner = readName(d, i);
            i = skipName(d, i);
            int type = u16(d, i), size = u16(d, i + 8), at = i + 10;
            i = at + size;
            if (i > length) return;
            Matcher srv = Pattern.compile("^(?:(.*)\\.)?(_[a-z0-9-]+)\\._(?:tcp|udp)\\.local$", Pattern.CASE_INSENSITIVE).matcher(owner);
            if (type == 1 && owner.endsWith(".local")) m.host = clean(owner.substring(0, owner.length() - 6));
            if (!srv.matches()) continue;
            String service = srv.group(2).toLowerCase(Locale.ROOT), instance = srv.group(1);
            if (type == 12) {
                instance = readName(d, at);
                int cut = instance.indexOf("." + srv.group(2));
                if (cut < 1) continue;
                instance = instance.substring(0, cut);
            }
            if (type != 12 && type != 16 && type != 33) continue;
            m.services.add(service);
            /* RAOP má pred menom číslo so zavináčom, Google Cast len kód; ten nahradí položka fn */
            if (instance != null && m.name.isEmpty() && !service.equals("_googlecast")) m.name = clean(instance.replaceFirst("^[0-9A-Fa-f]{12}@", ""));
            if (type != 16) continue;
            for (int p = at; p < at + size; p += (d[p] & 0xFF) + 1) {
                int n = d[p] & 0xFF;
                if (p + 1 + n > length) break;
                String kv = new String(d, p + 1, n, java.nio.charset.StandardCharsets.UTF_8);
                int eq = kv.indexOf('=');
                if (eq < 1) continue;
                String k = kv.substring(0, eq).toLowerCase(Locale.ROOT), v = clean(kv.substring(eq + 1));
                if (v.isEmpty()) continue;
                if (k.equals("fn") && service.equals("_googlecast")) m.name = v;
                if (k.equals("md") || k.equals("model") || k.equals("am") || k.equals("ty") || k.equals("rpmd")) if (m.model.isEmpty() || k.equals("ty")) m.model = v;
            }
        }
    }

    private static int u16(byte[] d, int i) { return (d[i] & 0xFF) << 8 | d[i + 1] & 0xFF; }

    private void discoverMdns(Map<String, Mdns> out) throws Exception {
        /* menšie balíky: staršie zariadenia dlhú otázku ignorujú */
        for (int from = 0; from < SERVICES.length; from += 6)
            ask("224.0.0.251", 5353, mdnsQuery(from, Math.min(SERVICES.length, from + 6)), 1300, (ip, d, n) -> {
                Mdns m = out.get(ip);
                if (m == null) out.put(ip, m = new Mdns());
                readMdns(d, n, m);
            });
    }

    /* ---------- NetBIOS: meno počítača s Windows alebo sieťového disku ---------- */
    static byte[] netbiosQuery() {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] head = {0x43, 0x38, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20, 'C', 'K'};
        o.write(head, 0, head.length);
        for (int i = 0; i < 30; i++) o.write('A');
        byte[] tail = {0, 0, 0x21, 0, 1};
        o.write(tail, 0, tail.length);
        return o.toByteArray();
    }

    static String netbiosName(byte[] d, int length) {
        int i = skipName(d, 12);
        if (u16(d, 4) > 0) i = skipName(d, i + 4);
        i += 10;
        int count = d[i++] & 0xFF;
        for (int k = 0; k < count && i + 18 <= length; k++, i += 18) {
            boolean group = (d[i + 16] & 0x80) != 0;
            if (d[i + 15] == 0 && !group) return clean(new String(d, i, 15, java.nio.charset.StandardCharsets.ISO_8859_1));
        }
        return "";
    }

    private String netbios(String ip) {
        final String[] out = {""};
        ask(ip, 137, netbiosQuery(), 700, (from, d, n) -> {
            out[0] = netbiosName(d, n);
            throw new StopAsking();
        });
        return out[0];
    }

    /* ---------- kamery Dahua a Imou: rovnaký verejný dopyt, aký posiela ich vlastný program na hľadanie kamier ---------- */
    static byte[] dahuaQuery() {
        byte[] json = "{\"method\":\"DHDiscover.search\",\"params\":{\"mac\":\"\",\"uni\":1}}\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] p = new byte[32 + json.length];
        p[0] = 0x20;
        p[4] = 'D';
        p[5] = 'H';
        p[6] = 'I';
        p[7] = 'P';
        p[16] = p[24] = (byte) json.length;
        System.arraycopy(json, 0, p, 32, json.length);
        return p;
    }

    private void discoverDahua(String to, int ms, Map<String, String> out) {
        ask(to, 37810, dahuaQuery(), ms, (ip, d, n) -> {
            String x = new String(d, 0, n, "UTF-8");
            if (!x.contains("deviceInfo")) return;
            String type = find(x, "\"DeviceType\"\\s*:\\s*\"([^\"]*)\""), name = find(x, "\"MachineName\"\\s*:\\s*\"([^\"]*)\""), vendor = find(x, "\"Vendor\"\\s*:\\s*\"([^\"]*)\"");
            out.put(ip, vendor + "\t" + type + "\t" + name);
            if (ip.equals(to)) throw new StopAsking();
        });
    }

    private interface Reply { void on(String ip, byte[] data, int length) throws Exception; }

    private void ask(String to, int port, byte[] packet, int ms, Reply reply) {
        try (DatagramSocket s = new DatagramSocket()) {
            binder.bind(s);
            DatagramPacket out = new DatagramPacket(packet, packet.length, InetAddress.getByName(to), port);
            s.send(out);
            s.send(out);
            long end = System.currentTimeMillis() + ms;
            byte[] buf = new byte[16384];
            for (long left; (left = end - System.currentTimeMillis()) > 0; ) {
                s.setSoTimeout((int) left);
                DatagramPacket in = new DatagramPacket(buf, buf.length);
                s.receive(in);
                try {
                    reply.on(in.getAddress().getHostAddress(), buf, in.getLength());
                } catch (StopAsking e) {
                    return;
                } catch (Exception ignored) { }
            }
        } catch (IOException ignored) { }
    }

    private static class StopAsking extends RuntimeException { }

    private void discoverUpnp(Map<String, String> out) throws Exception {
        final Map<String, String> where = new LinkedHashMap<>();
        byte[] q = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: upnp:rootdevice\r\n\r\n".getBytes("US-ASCII");
        ask("239.255.255.250", 1900, q, 3000, (ip, d, n) -> {
            String l = find(new String(d, 0, n, "UTF-8"), "\\nlocation:\\s*(\\S+)");
            if (!where.containsKey(ip)) where.put(ip, l);
        });
        for (Map.Entry<String, String> e : where.entrySet()) {
            try {
                URI u = URI.create(e.getValue());
                /* popis čítame len z toho istého zariadenia, nie z cudzej adresy */
                if (!e.getKey().equals(u.getHost())) continue;
                String x = http(e.getKey(), u.getPort() > 0 ? u.getPort() : 80, u.getRawPath().isEmpty() ? "/" : u.getRawPath());
                String name = find(x, "<friendlyName>(.*?)</friendlyName>"), maker = find(x, "<manufacturer>(.*?)</manufacturer>"),
                        model = find(x, "<modelName>(.*?)</modelName>"), kind = find(x, "<deviceType>(.*?)</deviceType>");
                out.put(e.getKey(), name + "\t" + maker + "\t" + model + "\t" + kind);
            } catch (RuntimeException ignored) { }
        }
    }

    private void discoverOnvif(Map<String, String> out) throws Exception {
        String q = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><e:Envelope xmlns:e=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:w=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\" xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\"><e:Header><w:MessageID>uuid:"
                + java.util.UUID.randomUUID() + "</w:MessageID><w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To><w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>";
        ask("239.255.255.250", 3702, q.getBytes("UTF-8"), 3000, (ip, d, n) -> {
            String x = new String(d, 0, n, "UTF-8");
            String name = find(x, "onvif\\.org/name/([^\\s<]+)"), hw = find(x, "onvif\\.org/hardware/([^\\s<]+)");
            out.put(ip, clean(URLDecoder.decode((name + " " + hw).replace("+", "%2B"), "UTF-8")));
        });
    }

    /* meno zariadenia: opačný DNS dopyt (PTR) na zariadenie samotné alebo na router */
    static byte[] ptrQuery(String ip) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        byte[] head = {0x43, 0x38, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};
        o.write(head, 0, head.length);
        String[] p = ip.split("\\.");
        for (String l : new String[]{p[3], p[2], p[1], p[0], "in-addr", "arpa"}) {
            o.write(l.length());
            for (char c : l.toCharArray()) o.write(c);
        }
        o.write(0);
        o.write(0);
        o.write(12);
        o.write(0);
        o.write(1);
        return o.toByteArray();
    }

    private static int skipName(byte[] d, int i) {
        while (d[i] != 0) {
            if ((d[i] & 0xC0) == 0xC0) return i + 2;
            i += (d[i] & 0xFF) + 1;
        }
        return i + 1;
    }

    private static String readName(byte[] d, int i) {
        StringBuilder s = new StringBuilder();
        for (int hops = 0; d[i] != 0 && hops < 40; hops++) {
            if ((d[i] & 0xC0) == 0xC0) {
                i = (d[i] & 0x3F) << 8 | d[i + 1] & 0xFF;
                continue;
            }
            int n = d[i] & 0xFF;
            if (s.length() > 0) s.append('.');
            s.append(new String(d, i + 1, n, java.nio.charset.StandardCharsets.UTF_8));
            i += n + 1;
        }
        return s.toString();
    }

    static String ptrAnswer(byte[] d, int length) {
        if (length < 12) return "";
        int questions = (d[4] & 0xFF) << 8 | d[5] & 0xFF, answers = (d[6] & 0xFF) << 8 | d[7] & 0xFF, i = 12;
        for (int q = 0; q < questions; q++) i = skipName(d, i) + 4;
        for (int a = 0; a < answers && i < length; a++) {
            i = skipName(d, i);
            int type = (d[i] & 0xFF) << 8 | d[i + 1] & 0xFF, size = (d[i + 8] & 0xFF) << 8 | d[i + 9] & 0xFF;
            if (type == 12) return clean(readName(d, i + 10).replaceFirst("(?i)\\.(local|lan|home|localdomain|fritz\\.box)$", ""));
            i += 10 + size;
        }
        return "";
    }

    private String ptr(String server, int port, String ip) {
        final String[] out = {""};
        ask(server, port, ptrQuery(ip), 700, (from, d, n) -> {
            if (!from.equals(server)) return;
            out[0] = ptrAnswer(d, n);
            throw new StopAsking();
        });
        return out[0].endsWith("in-addr.arpa") ? "" : out[0];
    }

    /* ---------- čo to asi je ---------- */
    private static final String[][] BRANDS = {{"tp-?link|archer|deco", "TP-Link"}, {"tenda", "Tenda"}, {"imou", "Imou"}, {"dahua", "Dahua"}, {"reolink", "Reolink"},
            {"hikvision|hik-|dnvrs-webs|app-webs", "Hikvision"}, {"samsung", "Samsung"}, {"\\blg\\b|webos", "LG"}, {"xiaomi|redmi|miio", "Xiaomi"}, {"sony|bravia", "Sony"}, {"philips", "Philips"},
            {"hewlett|\\bhp\\b|laserjet|deskjet|officejet", "HP"}, {"canon", "Canon"}, {"epson", "Epson"}, {"brother", "Brother"}, {"synology", "Synology"}, {"mikrotik|routeros", "MikroTik"},
            {"\\basus", "ASUS"}, {"mercusys", "Mercusys"}, {"d-link", "D-Link"}, {"zyxel", "Zyxel"}, {"openwrt", "OpenWrt"}, {"shelly", "Shelly"}, {"tasmota", "Tasmota"}, {"tuya", "Tuya"}, {"lenovo", "Lenovo"}, {"\\bdell\\b", "Dell"}, {"panasonic", "Panasonic"}, {"\\btcl\\b", "TCL"}, {"hisense", "Hisense"}, {"roku", "Roku"}, {"qnap", "QNAP"}, {"bosch", "Bosch"}, {"ezviz", "EZVIZ"}, {"netgear", "NETGEAR"}, {"ubiquiti|unifi", "Ubiquiti"}, {"huawei", "Huawei"}, {"\\bzte\\b", "ZTE"}, {"google|chromecast", "Google"}, {"sonos", "Sonos"}, {"iphone|ipad|macbook|apple", "Apple"}};

    /* do tela stránky sa pozeráme len po značkách, ktoré tam nemôžu byť náhodou (apple alebo google bývajú na každom webe) */
    private static final String PAGE_BRANDS = "tp-?link|tplink|tenda|reolink|dahua|imou|hikvision|mikrotik|routeros|synology|netgear|ubiquiti|unifi|asuswrt|openwrt|huawei|zyxel|mercusys|d-link|shelly|tasmota|esphome|home assistant";

    private static boolean has(String s, String regex) { return Pattern.compile(regex).matcher(s).find(); }

    private static String brandIn(String s) {
        for (String[] b : BRANDS) if (has(s, b[0])) return b[1];
        return "";
    }

    static void describe(Device d, String upnp, String onvif, String page, String host, Mdns mdns, String dahua, String rtsp, String ssh) {
        String[] u = upnp == null ? new String[]{"", "", "", ""} : upnp.split("\t", -1), dh = dahua == null ? new String[]{"", "", ""} : dahua.split("\t", -1);
        Mdns m = mdns == null ? new Mdns() : mdns;
        String title = find(page, "<title[^>]*>(.*?)</title>"), realm = find(page + "\n" + rtsp, "realm=\"([^\"]*)\""), server = find(page + "\n" + rtsp, "\\nserver:\\s*([^\\r\\n]*)");
        String kind = u[3].toLowerCase(Locale.ROOT), body = page.toLowerCase(Locale.ROOT);
        String said = String.join(" ", u[0], u[1], u[2], onvif == null ? "" : onvif, title, realm, server, host, m.name, m.model, m.host, dh[0], dh[1], ssh).toLowerCase(Locale.ROOT);

        String brand = brandIn(said);
        if (brand.isEmpty()) {
            Matcher b = Pattern.compile(PAGE_BRANDS).matcher(body);
            if (b.find()) brand = brandIn(b.group());
        }
        boolean camera = onvif != null || dahua != null || d.ports.contains(554) || d.ports.contains(37777) || d.ports.contains(34567) || m.services.contains("_rtsp");
        if (camera && brand.isEmpty()) {
            if (dahua != null || d.ports.contains(37777) || has(realm.toLowerCase(Locale.ROOT), "^login to ")) brand = "Dahua alebo Imou";
            else if (d.ports.contains(9000) || has(said, "bc streaming media")) brand = "Reolink";
        }
        if (brand.isEmpty() && has(m.model, "^(iPhone|iPad|Mac|AppleTV|Watch|AudioAccessory|J\\d+)")) brand = "Apple";

        if (d.router) d.type = "router";
        else if (camera) d.type = "kamera";
        else if (d.ports.contains(9100) || d.ports.contains(631) || kind.contains("printer") || m.services.contains("_ipp") || m.services.contains("_printer") || m.services.contains("_pdl-datastream")) d.type = "tlačiareň";
        else if (has(said, "sonos|speaker|soundbar|nest mini|google home|audioaccessory|homepod|echo dot")) d.type = "reproduktor";
        else if (m.services.contains("_googlecast") || m.services.contains("_androidtvremote2") || d.ports.contains(8009) || kind.contains("mediarenderer") || has(said, "\\btv\\b|bravia|webos|tizen|appletv") || d.ports.contains(8001) && brand.equals("Samsung")) d.type = "televízor alebo prehrávač";
        else if (has(said, "synology|qnap|diskstation|\\bnas\\b")) d.type = "sieťový disk";
        else if (kind.contains("internetgateway") || kind.contains("wlanaccesspoint") || has(brand, "^(Tenda|TP-Link|MikroTik|NETGEAR|Ubiquiti|Mercusys|D-Link|Zyxel|OpenWrt)$") && d.ports.contains(80)) d.type = "router alebo Wi-Fi zosilňovač";
        else if (m.services.contains("_hap") || m.services.contains("_matter") || m.services.contains("_esphomelib") || m.services.contains("_shelly") || m.services.contains("_miio") || m.services.contains("_hue") || d.ports.contains(1883) || d.ports.contains(6668) || has(said, "shelly|tasmota|esp-|esp32|esp8266|tuya|smart plug")) d.type = "inteligentná domácnosť";
        else if (has(said, "iphone|ipad")) d.type = "iPhone alebo iPad";
        else if (has(said, "macbook|imac|mac mini") || has(m.model, "^Mac")) d.type = "počítač Mac";
        else if (d.ports.contains(62078)) d.type = "iPhone alebo iPad";
        else if (has(said, "android|galaxy|redmi|pixel|\\bpoco\\b|oneplus|honor") || m.services.contains("_adb-tls-connect")) d.type = "asi telefón";
        else if (has(said, "xbox|playstation|\\bps[45]\\b|nintendo")) d.type = "herná konzola";
        else if (d.ports.contains(445) || d.ports.contains(135) || d.ports.contains(139) || has(said, "desktop-|laptop-|notebook")) d.type = "počítač";
        else if (has(said, "raspberry|raspbian")) d.type = "malý počítač Raspberry Pi";
        else if (d.silent) d.type = "neodpovedá, asi telefón alebo iné uzavreté zariadenie";

        String best = "";
        for (String x : new String[]{u[0], m.name, host, m.host, dh[1], onvif, title, realm})
            if (x != null && !x.isEmpty() && !has(x.toLowerCase(Locale.ROOT), "^(web service|index|login|home|document|untitled|general.*|.*\\b(error|not found|forbidden|unauthorized|moved).*|[0-9a-f-]{16,}|login to .*|bc streaming media)$")) { best = x; break; }
        if (brand.isEmpty()) d.name = best;
        else d.name = best.toLowerCase(Locale.ROOT).contains(brand.toLowerCase(Locale.ROOT)) ? best : best.isEmpty() ? brand : brand + " (" + best + ")";
        String model = !dh[1].isEmpty() ? dh[1] : !u[2].isEmpty() ? u[2] : m.model;
        if (!model.isEmpty() && !d.name.contains(model)) d.info = "model " + model;
    }
}
