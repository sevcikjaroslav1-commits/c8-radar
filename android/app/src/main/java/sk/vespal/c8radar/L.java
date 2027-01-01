package sk.vespal.c8radar;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Jazyk appky. Všetko sa počíta po slovensky, preklad do angličtiny sa robí až pri zobrazení
 * podľa slovníka assets/en.tsv: najprv celý text, potom jeho časti od najdlhšej.
 */
final class L {
    private L() { }

    static boolean en;
    private static final Map<String, String> EXACT = new HashMap<>();
    private static final List<String[]> PARTS = new ArrayList<>();
    private static final List<Pattern> WORDS = new ArrayList<>();

    static void init(Context c) {
        SharedPreferences p = c.getSharedPreferences("jazyk", Context.MODE_PRIVATE);
        String lang = p.getString("lang", "");
        if (lang.isEmpty()) {
            String sys = Locale.getDefault().getLanguage();
            lang = sys.equals("sk") || sys.equals("cs") ? "sk" : "en";
        }
        en = lang.equals("en");
        if (!EXACT.isEmpty()) return;
        try (BufferedReader r = new BufferedReader(new InputStreamReader(c.getAssets().open("en.tsv"), StandardCharsets.UTF_8))) {
            String line;
            while ((line = r.readLine()) != null) {
                int tab = line.indexOf('\t');
                if (tab <= 0) continue;
                String sk = line.substring(0, tab).replace("\\n", "\n"), e = line.substring(tab + 1).replace("\\n", "\n");
                EXACT.put(sk, e);
                PARTS.add(new String[]{sk, e});
            }
        } catch (Exception ignored) { }
        /* dlhšie časti skôr, aby sa krátke slovo nezamenilo vnútri dlhšej vety */
        Collections.sort(PARTS, (a, b) -> b[0].length() - a[0].length());
        for (String[] x : PARTS) {
            /* jedno slovo len ako celé slovo, nie vnútri názvu domény či iného slova */
            boolean word = !x[0].trim().contains(" ") && x[0].trim().equals(x[0]);
            WORDS.add(word ? Pattern.compile("(?<![\\p{L}\\p{N}._/@-])" + Pattern.quote(x[0]) + "(?![\\p{L}\\p{N}_/@-]|\\.[\\p{L}\\p{N}])") : null);
        }
    }

    static void set(Context c, boolean english) {
        en = english;
        c.getSharedPreferences("jazyk", Context.MODE_PRIVATE).edit().putString("lang", english ? "en" : "sk").apply();
    }

    static String t(CharSequence text) {
        if (text == null) return null;
        String s = text.toString();
        if (!en || s.isEmpty()) return s;
        String e = EXACT.get(s);
        if (e != null) return e;
        for (int i = 0; i < PARTS.size(); i++) {
            String[] x = PARTS.get(i);
            if (!s.contains(x[0])) continue;
            Pattern w = WORDS.get(i);
            s = w == null ? s.replace(x[0], x[1]) : w.matcher(s).replaceAll(Matcher.quoteReplacement(x[1]));
        }
        return s;
    }
}
