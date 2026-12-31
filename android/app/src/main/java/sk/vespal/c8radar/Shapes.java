package sk.vespal.c8radar;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.graphics.Typeface;
import android.os.SystemClock;
import android.view.View;
import android.view.ViewGroup;

/** Malé kreslené prvky rovnaké ako na webe. */
final class Shapes {
    private Shapes() { }

    /** Blikajúca červená bodka v nápise hore. */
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
            setContentDescription("Skóre " + score + " percent");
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
