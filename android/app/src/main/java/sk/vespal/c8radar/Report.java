package sk.vespal.c8radar;

import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.graphics.pdf.PdfDocument;
import android.text.Layout;
import android.text.StaticLayout;
import android.text.TextPaint;
import android.text.TextUtils;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/** Report na tlač: strany A4 kreslené priamo v Androide. */
final class Report {
    static final int W = 595, H = 842;
    private static final int M = 42, BOTTOM = H - 48, INK = 0xFF0F172A, BODY = 0xFF334155, GREY = 0xFF64748B, LINE = 0xFFE2E8F0, VIOLET = 0xFF7C3AED;
    /* tmavšie odtiene, aby boli čitateľné na bielom papieri */
    private static final int[] SEV = {0xFFDC2626, 0xFFB45309, 0xFFC2410C, 0xFF0E7490, 0xFF64748B, 0xFF15803D};

    interface Pages { Canvas next(int number); }

    private final Scanner.Result r;
    private final Typeface regular, semi, title;
    private final Date when;
    private final String contact;
    private Pages pages;
    private Canvas c;
    private int page, total;
    private float y;

    Report(Scanner.Result r, Date when, String contact, Typeface regular, Typeface semi, Typeface title) {
        this.r = r;
        this.when = when;
        this.contact = contact;
        this.regular = regular;
        this.semi = semi;
        this.title = title;
    }

    static String fileName(String domain) { return "RadarC8-report-" + domain + ".pdf"; }

    byte[] pdf() throws IOException {
        int n = draw(k -> new Canvas(), 0);
        PdfDocument doc = new PdfDocument();
        PdfDocument.Page[] open = new PdfDocument.Page[1];
        draw(k -> {
            if (open[0] != null) doc.finishPage(open[0]);
            open[0] = doc.startPage(new PdfDocument.PageInfo.Builder(W, H, k).create());
            return open[0].getCanvas();
        }, n);
        doc.finishPage(open[0]);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            doc.writeTo(out);
        } finally {
            doc.close();
        }
        return out.toByteArray();
    }

    /** Nakreslí všetky strany a vráti ich počet. */
    int draw(Pages target, int total) {
        pages = target;
        this.total = total;
        page = 0;
        newPage();
        head();
        section("Čo vám hrozí");
        for (Scanner.Answer a : Scanner.summary(r)) item(a.chip, a.sev, a.question, a.text, null, null);
        section("Kde beží web a pošta");
        item(null, 0, Scanner.serverTitle(r), r.serverText, null, null);
        section("Výsledky kontroly");
        for (Scanner.Finding f : r.findings) item(Scanner.SEV_LABEL[f.sev], f.sev, f.title, f.area + " · " + f.shown(), f.locked() ? f.lead() : f.fix, f);
        servers();
        if (r.webUrl != null && r.software != null) {
            section("Čo web o sebe prezrádza");
            item(null, 0, r.webUrl, r.software.isEmpty() ? "Softvér ani verziu neukazuje, to je správne." : String.join("\n", r.software), null, null);
        }
        if (!r.looks.isEmpty()) {
            section("Podobné domény");
            for (Scanner.Look l : r.looks) text(l.domain + "  –  " + l.why + ", web: " + (l.web ? "áno" : "nie") + ", e-mail: " + (l.mail ? "áno" : "nie"), 9.5f, BODY, regular, 0, 3);
        }
        contact();
        return page;
    }

    private void newPage() {
        page++;
        c = pages.next(page);
        y = M;
        Paint p = paint(GREY, 8, regular);
        c.drawText("RadarC8 · " + r.domain + " · " + date() + L.t(" · Výsledok je orientačný."), M, H - 24, p);
        String n = L.t("Strana ") + page + (total > 0 ? L.t(" z ") + total : "");
        c.drawText(n, W - M - p.measureText(n), H - 24, p);
    }

    private String date() { return new SimpleDateFormat("d. M. yyyy H:mm", Locale.ROOT).format(when); }

    private static TextPaint paint(int color, float size, Typeface face) {
        TextPaint p = new TextPaint(Paint.ANTI_ALIAS_FLAG | Paint.SUBPIXEL_TEXT_FLAG);
        p.setColor(color);
        p.setTextSize(size);
        p.setTypeface(face);
        return p;
    }

    private void room(float h) { if (y + h > BOTTOM) newPage(); }

    /* odsek textu; keď sa nezmestí, pokračuje na ďalšej strane */
    private void text(String s, float size, int color, Typeface face, float indent, float after) {
        StaticLayout l = layout(s, paint(color, size, face), W - 2 * M - indent);
        int line = 0;
        while (line < l.getLineCount()) {
            if (y + l.getLineBottom(line) - l.getLineTop(line) > BOTTOM) newPage();
            int from = line;
            float top = l.getLineTop(from);
            while (line < l.getLineCount() && y + l.getLineBottom(line) - top <= BOTTOM) line++;
            c.save();
            c.translate(M + indent, y - top);
            c.clipRect(-2, top, W, l.getLineBottom(line - 1));
            l.draw(c);
            c.restore();
            y += l.getLineBottom(line - 1) - top;
        }
        y += after;
    }

    private static StaticLayout layout(String s, TextPaint p, float width) {
        s = L.t(s);
        return StaticLayout.Builder.obtain(s, 0, s.length(), p, Math.round(width)).setAlignment(Layout.Alignment.ALIGN_NORMAL).setLineSpacing(0, 1.15f).setIncludePad(false).build();
    }

    private float height(String s, float size, Typeface face) { return layout(s, paint(INK, size, face), W - 2 * M).getHeight() + 2; }

    private void section(String s) {
        y += 10;
        room(70);
        text(s, 15, INK, title, 0, 6);
    }

    private float chip(String s, int color, float x, float top) {
        s = L.t(s);
        Paint p = paint(0xFFFFFFFF, 7.5f, semi), b = new Paint(Paint.ANTI_ALIAS_FLAG);
        b.setColor(color);
        float w = p.measureText(s) + 12;
        c.drawRoundRect(new RectF(x, top, x + w, top + 14), 4, 4, b);
        c.drawText(s, x + 6, top + 10, p);
        return w;
    }

    private void item(String chip, int sev, String head, String body, String fix, Scanner.Finding f) {
        /* položku držíme pokope; ak je dlhšia ako strana, rozdelí sa */
        boolean locked = f != null && f.locked();
        String how = fix == null ? null : L.t("Ako opraviť: " + fix);
        /* zamknutá oprava: čitateľný je len prvý riadok, strana je širšia ako telefón, preto len polovica */
        if (locked && how != null) how = TextUtils.ellipsize(how, paint(INK, 9.5f, regular), (W - 2 * M) / 2f, TextUtils.TruncateAt.END).toString();
        float h = 17 + (chip != null ? 18 : 0) + height(head, 11, semi);
        if (body != null && !body.isEmpty()) h += height(body, 9.5f, regular);
        if (how != null) h += height(how, 9.5f, regular);
        if (locked) h += 42;
        else if (f != null && f.recValue != null) h += 34 + height(f.recValue, 9, Typeface.MONOSPACE);
        room(h < BOTTOM - M ? h : 48);
        Paint line = new Paint();
        line.setColor(LINE);
        c.drawRect(M, y, W - M, y + 0.8f, line);
        y += 8;
        if (chip != null) {
            chip(chip, SEV[sev], M, y);
            y += 18;
        }
        text(head, 11, INK, semi, 0, 2);
        if (body != null && !body.isEmpty()) text(body, 9.5f, BODY, regular, 0, 2);
        if (how != null) text(how, 9.5f, INK, regular, 0, 2);
        if (locked) lock();
        else if (f != null && f.recValue != null) record(f);
        y += 7;
    }

    /* zvyšok postupu je zakrytý */
    private void lock() {
        room(42);
        Paint b = new Paint(Paint.ANTI_ALIAS_FLAG);
        b.setColor(LINE);
        y += 4;
        c.drawRoundRect(new RectF(M, y, W - M - 30, y + 7), 3.5f, 3.5f, b);
        c.drawRoundRect(new RectF(M, y + 12, W - M - 150, y + 19), 3.5f, 3.5f, b);
        y += 23;
        text("Celý postup máme pripravený. Napíšte nám: " + contact, 9.5f, VIOLET, semi, 0, 2);
    }

    private void record(Scanner.Finding f) {
        String name = f.recName.equals("@") ? "@ (" + r.domain + ")" : f.recName + " (" + f.recName + "." + r.domain + ")";
        StaticLayout a = layout("DNS záznam · Typ: " + f.recType + " · Názov: " + name, paint(GREY, 8.5f, regular), W - 2 * M - 20),
                v = layout(f.recValue, paint(INK, 9, Typeface.MONOSPACE), W - 2 * M - 20);
        float h = a.getHeight() + v.getHeight() + 17;
        room(h + 4);
        y += 3;
        Paint b = new Paint(Paint.ANTI_ALIAS_FLAG);
        b.setColor(0xFFF1F5F9);
        c.drawRoundRect(new RectF(M, y, W - M, y + h), 6, 6, b);
        c.save();
        c.translate(M + 10, y + 7);
        a.draw(c);
        c.translate(0, a.getHeight() + 3);
        v.draw(c);
        c.restore();
        y += h + 2;
    }

    private void head() {
        /* znak a názov */
        Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
        p.setColor(0xFF0891B2);
        p.setStyle(Paint.Style.STROKE);
        p.setStrokeWidth(1.8f);
        c.drawCircle(M + 11, y + 11, 10, p);
        c.drawCircle(M + 11, y + 11, 5.5f, p);
        c.drawLine(M + 11, y + 11, M + 18, y + 4, p);
        c.drawText("RadarC8", M + 30, y + 17, paint(INK, 17, title));
        Paint right = paint(GREY, 9.5f, regular);
        String d = date();
        c.drawText(d, W - M - right.measureText(d), y + 15, right);
        y += 36;
        text("Bezpečnostný report", 24, INK, title, 0, 12);

        /* skóre */
        int score = r.score(), color = score >= 80 ? SEV[Scanner.OK] : score >= 55 ? 0xFFD97706 : SEV[Scanner.CRIT];
        float cx = M + 42, cy = y + 42;
        p.setStrokeWidth(9);
        p.setColor(LINE);
        c.drawCircle(cx, cy, 36, p);
        p.setColor(color);
        p.setStrokeCap(Paint.Cap.ROUND);
        if (score > 0) c.drawArc(new RectF(cx - 36, cy - 36, cx + 36, cy + 36), -90, 3.6f * score, false, p);
        Paint n = paint(INK, 20, title);
        String s = score + "%";
        c.drawText(s, cx - n.measureText(s) / 2, cy + 7, n);
        float top = y, x = 100;
        text(r.domain, 19, INK, title, x, 1);
        text(score >= 80 ? "Dobré zabezpečenie" : score >= 55 ? "Zvýšené riziko" : "Vysoké riziko", 14, color, title, x, 3);
        text((score >= 80 ? "Základ je v poriadku, treba doladiť drobnosti." : score >= 55 ? "Niečo dôležité chýba." : "Treba konať, chýbajú dôležité ochrany.") + (Scanner.shodan ? "" : " Otvorené porty v tomto čísle nie sú."), 9.5f, BODY, regular, x, 7);
        float at = M + x;
        for (int k : new int[]{Scanner.CRIT, Scanner.HIGH, Scanner.MED, Scanner.LOW, Scanner.OK})
            if (r.count(k) > 0) at += chip(r.count(k) + "× " + Scanner.SEV_LABEL[k], SEV[k], at, y) + 5;
        y = Math.max(y + 18, top + 90);

        /* semafor */
        int[] from = {0, 55, 80, 100}, col = {0xFFDC2626, 0xFFF59E0B, 0xFF16A34A};
        String[] lab = {"pod 55 %", "55–79 %", "od 80 %"};
        float w = W - 2 * M;
        p.setStyle(Paint.Style.FILL);
        y += 12;
        for (int i = 0; i < 3; i++) {
            float a = M + w * from[i] / 100 + (i > 0 ? 1.5f : 0), b = M + w * from[i + 1] / 100 - (i < 2 ? 1.5f : 0);
            p.setColor(col[i]);
            p.setAlpha(score >= from[i] && (i == 2 || score < from[i + 1]) ? 255 : 60);
            c.drawRoundRect(new RectF(a, y, b, y + 8), 4, 4, p);
            c.drawText(L.t(lab[i]), a, y + 19, paint(GREY, 8, regular));
        }
        float m = Math.max(M + 5, Math.min(W - M - 5, M + w * score / 100));
        android.graphics.Path arrow = new android.graphics.Path();
        arrow.moveTo(m - 5, y - 9);
        arrow.lineTo(m + 5, y - 9);
        arrow.lineTo(m, y - 2);
        arrow.close();
        p.setColor(INK);
        p.setAlpha(255);
        c.drawPath(arrow, p);
        y += 28;
    }

    private void servers() {
        if (r.hosts.isEmpty()) return;
        section("Server: porty a zraniteľnosti");
        for (Scanner.Host h : r.hosts) {
            StringBuilder ports = new StringBuilder();
            for (int k : h.ports) ports.append(ports.length() > 0 ? ", " : "").append(k).append(Scanner.RISKY.containsKey(k) ? " (rizikový)" : "");
            List<String> v = h.vulns.subList(0, Math.min(40, h.vulns.size()));
            item(null, 0, h.ip, "Otvorené porty: " + (h.ports.isEmpty() ? "–" : ports) + "\nZnáme zraniteľnosti: " + (h.vulns.isEmpty() ? "žiadne" : h.vulns.size() + " – " + String.join(", ", v) + (h.vulns.size() > v.size() ? " a ďalšie" : "")), null, null);
        }
    }

    private void contact() {
        String t = Scanner.shodan ? "Neviete si rady? Poradíme pri oprave zadarmo." : "Neviete si rady? Opravíme to za Vás.";
        room(90);
        y += 12;
        Paint b = new Paint(Paint.ANTI_ALIAS_FLAG);
        b.setColor(VIOLET);
        b.setStyle(Paint.Style.STROKE);
        b.setStrokeWidth(1.5f);
        c.drawRoundRect(new RectF(M, y, W - M, y + 44), 8, 8, b);
        c.drawText(L.t(t), M + 14, y + 19, paint(INK, 11.5f, semi));
        c.drawText("RadarC8 · " + contact, M + 14, y + 34, paint(BODY, 9.5f, regular));
        y += 54;
        text("Report je určený pre majiteľa domény, bez súhlasu RadarC8 ho nemožno použiť na platené služby. Prevádzkuje VESPAL s. r. o."
                + (Scanner.shodan ? "" : " This product uses data from the NVD API but is not endorsed or certified by the NVD."), 8, GREY, regular, 0, 0);
    }
}
