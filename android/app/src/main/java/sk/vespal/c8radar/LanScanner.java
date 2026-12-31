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

    /** Sokety musia ísť cez Wi-Fi, aj keď telefón používa mobilné dáta. */
    interface Binder {
        void bind(Socket s) throws IOException;
        void bind(DatagramSocket s) throws IOException;
    }

    interface Progress { void at(int done, int total); }

    private static final int[] PORTS = {443, 554, 37777, 34567, 445, 135, 9100, 631, 8009, 62078};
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

        final Map<String, String> upnp = new LinkedHashMap<>(), onvif = new LinkedHashMap<>();
        List<Callable<Void>> ask = new ArrayList<>();
        ask.add(() -> { discoverUpnp(upnp); return null; });
        ask.add(() -> { discoverOnvif(onvif); return null; });
        run(2, ask);

        List<Callable<Void>> details = new ArrayList<>();
        for (Device d : new ArrayList<>(found.values()))
            details.add(() -> {
                d.router = d.ip.equals(gateway);
                for (int p : PORTS) if (probe(d.ip, p, 700) == OPEN) d.ports.add(p);
                String title = d.ports.contains(80) ? title(d.ip) : "";
                String host = ptr(d.ip, 5353, d.ip);
                if (host.isEmpty() && gateway != null && !d.router) host = ptr(gateway, 53, d.ip);
                describe(d, upnp.get(d.ip), onvif.get(d.ip), title, host);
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
        try (Socket s = new Socket()) {
            binder.bind(s);
            s.connect(new InetSocketAddress(ip, port), 1500);
            s.setSoTimeout(2000);
            s.getOutputStream().write(("GET " + path + " HTTP/1.0\r\nHost: " + ip + "\r\nConnection: close\r\n\r\n").getBytes("US-ASCII"));
            InputStream in = s.getInputStream();
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            long end = System.currentTimeMillis() + 4000;
            int n;
            try {
                while (out.size() < 65536 && System.currentTimeMillis() < end && (n = in.read(buf)) > 0) out.write(buf, 0, n);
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

    private String title(String ip) { return find(http(ip, 80, "/"), "<title[^>]*>(.*?)</title>"); }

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
            {"hikvision|hik-", "Hikvision"}, {"samsung", "Samsung"}, {"\\blg\\b|webos", "LG"}, {"xiaomi|redmi|miio", "Xiaomi"}, {"sony|bravia", "Sony"}, {"philips", "Philips"},
            {"hewlett|\\bhp\\b|laserjet|deskjet|officejet", "HP"}, {"canon", "Canon"}, {"epson", "Epson"}, {"brother", "Brother"}, {"synology", "Synology"}, {"mikrotik|routeros", "MikroTik"},
            {"asus", "ASUS"}, {"netgear", "NETGEAR"}, {"ubiquiti|unifi", "Ubiquiti"}, {"huawei", "Huawei"}, {"zte", "ZTE"}, {"google|chromecast", "Google"}, {"sonos", "Sonos"}, {"iphone|ipad|macbook|apple", "Apple"}};

    static void describe(Device d, String upnp, String onvif, String title, String host) {
        String[] u = upnp == null ? new String[]{"", "", "", ""} : upnp.split("\t", -1);
        String all = (u[0] + " " + u[1] + " " + u[2] + " " + (onvif == null ? "" : onvif) + " " + title + " " + host).toLowerCase(Locale.ROOT), kind = u[3].toLowerCase(Locale.ROOT);
        String brand = "";
        for (String[] b : BRANDS) if (Pattern.compile(b[0]).matcher(all).find()) { brand = b[1]; break; }
        if (d.ports.contains(37777) && brand.isEmpty()) brand = "Dahua";

        if (d.router) d.type = "router";
        else if (onvif != null || d.ports.contains(554) || d.ports.contains(37777) || d.ports.contains(34567)) d.type = "kamera";
        else if (d.ports.contains(9100) || d.ports.contains(631) || kind.contains("printer")) d.type = "tlačiareň";
        else if (d.ports.contains(8009) || kind.contains("mediarenderer") || Pattern.compile("\\btv\\b|bravia|webos").matcher(all).find()) d.type = "televízor alebo prehrávač";
        else if (d.ports.contains(62078) || all.contains("iphone") || all.contains("ipad")) d.type = "iPhone alebo iPad";
        else if (all.contains("android") || Pattern.compile("galaxy|redmi|pixel").matcher(all).find()) d.type = "asi telefón";
        else if (d.ports.contains(445) || d.ports.contains(135)) d.type = "počítač";
        else if (kind.contains("internetgateway") || kind.contains("wlanaccesspoint")) d.type = "router alebo Wi-Fi zosilňovač";
        else if (d.silent) d.type = "neodpovedá, asi telefón alebo iné uzavreté zariadenie";

        String best = !u[0].isEmpty() ? u[0] : !host.isEmpty() ? host : onvif != null && !onvif.isEmpty() ? onvif : title;
        if (brand.isEmpty()) d.name = best;
        else d.name = best.toLowerCase(Locale.ROOT).contains(brand.toLowerCase(Locale.ROOT)) ? best : best.isEmpty() ? brand : brand + " (" + best + ")";
        if (!u[2].isEmpty() && !d.name.contains(u[2])) d.info = "model " + u[2];
    }
}
