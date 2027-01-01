package sk.vespal.c8radar;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.os.SystemClock;
import android.view.View;

import java.util.ArrayList;
import java.util.List;

/** Radar s otáčajúcim sa lúčom a guličkami za nálezy. */
public class RadarView extends View {
    private final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final List<Integer> dots = new ArrayList<>();
    private boolean allOk;

    public RadarView(Context c) {
        super(c);
        setContentDescription("Radar");
    }

    void show(Scanner.Result r) {
        dots.clear();
        allOk = false;
        if (r != null) {
            synchronized (r.findings) {
                for (Scanner.Finding f : r.findings) if (f.sev <= Scanner.MED && dots.size() < 14) dots.add(f.sev);
            }
            allOk = dots.isEmpty() && r.spoof != null && !r.portsFailed && !r.webFailed && (!Scanner.shodan || !r.hosts.isEmpty());
        }
        invalidate();
    }

    @Override
    protected void onDraw(Canvas canvas) {
        float size = Math.min(getWidth(), getHeight());
        float cx = getWidth() / 2f, cy = getHeight() / 2f, k = size / 400f;
        long t = SystemClock.uptimeMillis();
        int beam = allOk ? 0xFF4ADE80 : 0xFF22D3EE;

        p.setStyle(Paint.Style.FILL);
        p.setColor(0xFF0F172A);
        canvas.drawCircle(cx, cy, 190 * k, p);
        p.setStyle(Paint.Style.STROKE);
        p.setStrokeWidth(2 * k);
        p.setColor(0xFF1E3A4C);
        for (int r : new int[]{190, 135, 80}) canvas.drawCircle(cx, cy, r * k, p);
        canvas.drawLine(cx - 190 * k, cy, cx + 190 * k, cy, p);
        canvas.drawLine(cx, cy - 190 * k, cx, cy + 190 * k, p);

        float angle = (t % 4000) * 0.09f;
        RectF oval = new RectF(cx - 190 * k, cy - 190 * k, cx + 190 * k, cy + 190 * k);
        p.setStyle(Paint.Style.FILL);
        p.setColor(beam & 0x2AFFFFFF);
        canvas.drawArc(oval, angle - 45, 45, true, p);
        p.setStyle(Paint.Style.STROKE);
        p.setStrokeWidth(3 * k);
        p.setColor(beam);
        double a = Math.toRadians(angle);
        canvas.drawLine(cx, cy, cx + (float) Math.cos(a) * 190 * k, cy + (float) Math.sin(a) * 190 * k, p);

        for (int i = 0; i < dots.size(); i++) {
            int sev = dots.get(i);
            int color = sev == Scanner.CRIT ? 0xFFF87171 : sev == Scanner.HIGH ? 0xFFFBBF24 : 0xFFF97316;
            float radius = (sev == Scanner.CRIT ? 20 : sev == Scanner.HIGH ? 15 : 10) * k;
            float dist = (sev == Scanner.CRIT ? 65 : sev == Scanner.HIGH ? 110 : 150) * k;
            double d = Math.toRadians(i * 137.5 + 35);
            float x = cx + (float) Math.cos(d) * dist, y = cy + (float) Math.sin(d) * dist;
            float wave = ((t + i % 4 * 450) % 1800) / 1800f;
            p.setStyle(Paint.Style.STROKE);
            p.setStrokeWidth(5 * k);
            p.setColor(color);
            p.setAlpha((int) (200 * (1 - wave)));
            canvas.drawCircle(x, y, radius * (1 + wave), p);
            p.setStyle(Paint.Style.FILL);
            p.setColor(color);
            canvas.drawCircle(x, y, radius, p);
        }
        p.setStyle(Paint.Style.FILL);
        p.setColor(beam);
        canvas.drawCircle(cx, cy, 8 * k, p);
        postInvalidateDelayed(33);
    }
}
