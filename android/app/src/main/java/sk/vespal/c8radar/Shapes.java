package sk.vespal.c8radar;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.os.SystemClock;
import android.util.TypedValue;
import android.view.View;
import android.view.ViewGroup;

/** Malé kreslené prvky rovnaké ako na webe. */
final class Shapes {
    private Shapes() { }

    /** Blikajúca červená bodka v nápise hore. */
    /** Malá vlajka jazyka; vybraná má pod sebou čiaru. */
    static class Flag extends View {
        private final boolean uk;
        private final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path shield = new Path(), hills = new Path();
        private final float d;

        Flag(Context c, boolean uk) {
            super(c);
            this.uk = uk;
            d = c.getResources().getDisplayMetrics().density;
            setClickable(true);
            setFocusable(true);
            shield.moveTo(20, 11); shield.lineTo(44, 11); shield.lineTo(44, 32);
            shield.cubicTo(44, 42, 38, 47, 32, 50); shield.cubicTo(26, 47, 20, 42, 20, 32); shield.close();
            hills.moveTo(21, 40); hills.cubicTo(24, 36, 27, 36, 29, 39); hills.cubicTo(30, 36, 34, 36, 35, 39);
            hills.cubicTo(37, 36, 40, 36, 43, 40); hills.cubicTo(41, 44, 37, 47, 32, 49); hills.cubicTo(27, 47, 23, 44, 21, 40); hills.close();
        }

        @Override
        protected void onDraw(Canvas canvas) {
            float fw = 22 * d, fh = uk ? 11 * d : 14.7f * d, x = (getWidth() - fw) / 2, y = (getHeight() - fh) / 2 - 2 * d;
            canvas.save();
            canvas.translate(x, y);
            canvas.clipRect(0, 0, fw, fh);
            p.setStyle(Paint.Style.FILL);
            if (uk) {
                canvas.scale(fw / 60f, fh / 30f);
                canvas.drawColor(0xFF012169);
                p.setStyle(Paint.Style.STROKE);
                p.setColor(0xFFFFFFFF); p.setStrokeWidth(6);
                canvas.drawLine(0, 0, 60, 30, p); canvas.drawLine(60, 0, 0, 30, p);
                p.setColor(0xFFC8102E); p.setStrokeWidth(2);
                canvas.drawLine(0, 0, 60, 30, p); canvas.drawLine(60, 0, 0, 30, p);
                p.setColor(0xFFFFFFFF); p.setStrokeWidth(10);
                canvas.drawLine(30, 0, 30, 30, p); canvas.drawLine(0, 15, 60, 15, p);
                p.setColor(0xFFC8102E); p.setStrokeWidth(6);
                canvas.drawLine(30, 0, 30, 30, p); canvas.drawLine(0, 15, 60, 15, p);
            } else {
                canvas.scale(fw / 90f, fh / 60f);
                p.setColor(0xFFFFFFFF); canvas.drawRect(0, 0, 90, 20, p);
                p.setColor(0xFF0B4EA2); canvas.drawRect(0, 20, 90, 40, p);
                p.setColor(0xFFEE1C25); canvas.drawRect(0, 40, 90, 60, p);
                canvas.drawPath(shield, p);
                p.setStyle(Paint.Style.STROKE); p.setStrokeWidth(2); p.setColor(0xFFFFFFFF);
                canvas.drawPath(shield, p);
                p.setStyle(Paint.Style.FILL);
                canvas.drawRect(31, 15, 33, 40, p); canvas.drawRect(25.5f, 21, 38.5f, 23, p); canvas.drawRect(24, 27, 40, 29, p);
                p.setColor(0xFF0B4EA2); canvas.drawPath(hills, p);
            }
            canvas.restore();
            if (isSelected()) {
                p.setStyle(Paint.Style.FILL);
                p.setColor(0xFF22D3EE);
                float lw = 16 * d, ly = y + fh + 4 * d;
                canvas.drawRoundRect(new RectF((getWidth() - lw) / 2, ly, (getWidth() + lw) / 2, ly + 2 * d), d, d, p);
            }
        }
    }

    static class Blink extends View {
        private final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);

        Blink(Context c) { super(c); }

        @Override
        protected void onDraw(Canvas canvas) {
            double phase = (SystemClock.uptimeMillis() % 1000) / 1000.0 * 2 * Math.PI;
            p.setColor(0xFFF87171);
            p.setAlpha((int) (255 * (0.575 + 0.425 * Math.cos(phase))));
            canvas.drawCircle(getWidth() / 2f, getHeight() / 2f, Math.min(getWidth(), getHeight()) / 2f, p);
            postInvalidateDelayed(33);
        }
    }

    /** Znak RadarC8. */
    static class Logo extends View {
        private final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);

        Logo(Context c) { super(c); }

        @Override
        protected void onDraw(Canvas canvas) {
            float k = Math.min(getWidth(), getHeight()) / 24f;
            p.setColor(0xFF22D3EE);
            p.setStyle(Paint.Style.STROKE);
            p.setStrokeCap(Paint.Cap.ROUND);
            p.setStrokeWidth(2 * k);
            canvas.drawCircle(12 * k, 12 * k, 10 * k, p);
            canvas.drawCircle(12 * k, 12 * k, 6 * k, p);
            canvas.drawLine(12 * k, 12 * k, 19 * k, 5 * k, p);
            p.setStyle(Paint.Style.FILL);
            canvas.drawCircle(12 * k, 12 * k, 2.4f * k, p);
            /* červená bodka ako na ikone appky */
            p.setColor(0xFF0B1220);
            canvas.drawCircle(15.9f * k, 15.9f * k, 3.3f * k, p);
            p.setColor(0xFFEF4444);
            canvas.drawCircle(15.9f * k, 15.9f * k, 2.7f * k, p);
        }
    }

    /** Semafor: kde na stupnici 0 – 100 % firma práve je. */
    static class Scale extends View {
        private static final int[] FROM = {0, 55, 80, 100}, COLORS = {0xFFF87171, 0xFFFBBF24, 0xFF4ADE80};
        private static final String[] LABELS = {"pod 55 %", "55–79 %", "od 80 %"};
        private final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path arrow = new Path();
        private final int score;
        private final float d, size;

        Scale(Context c, int score, Typeface face) {
            super(c);
            this.score = score;
            d = c.getResources().getDisplayMetrics().density;
            /* pri veľkom písme v telefóne by sa popisy prekrývali */
            size = Math.min(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, 12, c.getResources().getDisplayMetrics()), 14 * d);
            p.setTypeface(face);
            p.setTextSize(size);
            setContentDescription(L.t("Skóre " + score + " percent na stupnici: pod 55 vysoké riziko, 55 až 79 zvýšené riziko, od 80 dobré zabezpečenie"));
        }

        @Override
        protected void onMeasure(int w, int h) {
            setMeasuredDimension(MeasureSpec.getSize(w), Math.round(32 * d + size));
        }

        @Override
        protected void onDraw(Canvas canvas) {
            float w = getWidth(), top = 14 * d, high = 12 * d, r = 6 * d;
            for (int i = 0; i < 3; i++) {
                float a = w * FROM[i] / 100 + (i > 0 ? 2 * d : 0), b = w * FROM[i + 1] / 100 - (i < 2 ? 2 * d : 0);
                boolean here = score >= FROM[i] && (i == 2 || score < FROM[i + 1]);
                p.setColor(COLORS[i]);
                p.setAlpha(here ? 255 : 72);
                canvas.drawRoundRect(a, top, b, top + high, r, r, p);
                p.setColor(0xFF94A3B8);
                canvas.drawText(L.t(LABELS[i]), a, top + high + 5 * d + size * 0.9f, p);
            }
            float x = Math.max(8 * d, Math.min(w - 8 * d, w * score / 100));
            arrow.reset();
            arrow.moveTo(x - 7 * d, d);
            arrow.lineTo(x + 7 * d, d);
            arrow.lineTo(x, 11 * d);
            arrow.close();
            p.setColor(0xFFF8FAFC);
            canvas.drawPath(arrow, p);
        }
    }

    /** Krúžok so skóre. */
    static class Ring extends View {
        private final Paint p = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final int score, color;
        private final Typeface face;

        Ring(Context c, int score, int color, Typeface face) {
            super(c);
            this.score = score;
            this.color = color;
            this.face = face;
            setContentDescription(L.t("Skóre " + score + " percent"));
        }

        @Override
        protected void onDraw(Canvas canvas) {
            float k = Math.min(getWidth(), getHeight()) / 120f;
            RectF r = new RectF(10 * k, 10 * k, 110 * k, 110 * k);
            p.setStyle(Paint.Style.STROKE);
            p.setStrokeWidth(12 * k);
            p.setColor(0xFF1E293B);
            canvas.drawArc(r, 0, 360, false, p);
            p.setStrokeCap(Paint.Cap.ROUND);
            p.setColor(color);
            if (score > 0) canvas.drawArc(r, -90, 3.6f * score, false, p);
            p.setStyle(Paint.Style.FILL);
            p.setTypeface(face);
            p.setFontFeatureSettings("'kern' 0");  // číslice sa nesmú dotýkať
            p.setLetterSpacing(0.03f);
            p.setColor(0xFFF8FAFC);
            String n = String.valueOf(score);
            p.setTextSize(32 * k);
            float w = p.measureText(n);
            p.setTextSize(18 * k);
            float x = 60 * k - (w + 2 * k + p.measureText("%")) / 2;
            canvas.drawText("%", x + w + 2 * k, 71 * k, p);
            p.setTextSize(32 * k);
            canvas.drawText(n, x, 71 * k, p);
        }
    }

    /** Štítky vedľa seba, čo sa nezmestí, ide do ďalšieho riadku. */
    static class Flow extends ViewGroup {
        private final int gap;

        Flow(Context c, int gap) {
            super(c);
            this.gap = gap;
        }

        private int place(int width, boolean apply) {
            int x = 0, y = 0, row = 0;
            for (int i = 0; i < getChildCount(); i++) {
                View v = getChildAt(i);
                int w = v.getMeasuredWidth(), h = v.getMeasuredHeight();
                if (x > 0 && x + w > width) {
                    x = 0;
                    y += row + gap;
                    row = 0;
                }
                if (apply) v.layout(x, y, x + w, y + h);
                x += w + gap;
                row = Math.max(row, h);
            }
            return y + row;
        }

        @Override
        protected void onMeasure(int ws, int hs) {
            int width = MeasureSpec.getSize(ws);
            for (int i = 0; i < getChildCount(); i++)
                getChildAt(i).measure(MeasureSpec.makeMeasureSpec(width, MeasureSpec.AT_MOST), MeasureSpec.makeMeasureSpec(0, MeasureSpec.UNSPECIFIED));
            setMeasuredDimension(width, place(width, false));
        }

        @Override
        protected void onLayout(boolean changed, int l, int t, int r, int b) {
            place(r - l, true);
        }
    }
}
