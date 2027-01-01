package sk.vespal.c8radar;

import java.util.ArrayList;
import java.util.List;

/** Návody a rady – rovnaké ako na webe RadarC8. */
final class Texts {
    private Texts() { }

    /* {nadpis, krok, krok, ...} */
    private static final String[] MAIL = {"Ochrana e-mailu (SPF, DKIM, DMARC)",
            "Prihláste sa tam, kde spravujete DNS záznamy domény (registrátor, hosting alebo Cloudflare).",
            "SPF a DMARC pridajte ako TXT záznamy – hodnoty skopírujte z výsledkov vyššie. SPF smie byť len jeden.",
            "DKIM zapnite v nastaveniach poskytovateľa pošty (Google Workspace, Microsoft 365, hosting) a pridajte záznam, ktorý vám vygeneruje.",
            "DMARC začnite s p=none, sledujte reporty a až potom sprísnite na quarantine a neskôr reject.",
            "Pošlite skúšobný e-mail a skontrolujte, že prišiel a nespadol do spamu."};
    private static final String[] PORTS = {"Zatvorenie rizikových portov a záplatovanie servera",
            "Pri zdieľanom hostingu pošlite report poskytovateľovi – server spravuje on.",
            "Vo firewalle servera alebo routera zakážte prístup z internetu na porty zo zoznamu.",
            "Vzdialenú plochu, databázy a zdieľanie súborov sprístupňujte len cez VPN.",
            "Pozor: ak server spravujete na diaľku, najprv si overte iný prístup, aby ste sa nezamkli vonku.",
            "Aktualizujte systém, webový server a redakčný systém vrátane doplnkov."};
    private static final String[] WEB = {"Ochrana a aktualizácia webu",
            "Pred zmenou si spravte zálohu webu aj databázy.",
            "Na hostingu zapnite presmerovanie z HTTP na HTTPS.",
            "Aktualizujte redakčný systém, témy a pluginy. Nepoužívané odstráňte.",
            "V administrácii hostingu prepnite PHP na podporovanú verziu a hneď overte, že web, objednávky a formuláre fungujú.",
            "Ochranné hlavičky pridajte na serveri alebo cez Cloudflare, po jednej, a web po každej vyskúšajte.",
            "Ak server spravuje poskytovateľ hostingu, pošlite mu tento report."};
    private static final String[] SUBS = {"Zabudnuté a osirelé subdomény",
            "Spíšte si subdomény z výsledkov vyššie a ku každej zistite, na čo slúži a kto ju spravuje.",
            "Nepotrebnú službu vypnite a jej záznam (A alebo CNAME) zmažte z DNS.",
            "Pri osirelej subdoméne zmažte CNAME, ktorý ukazuje na neexistujúcu adresu, aby ju nemohol obsadiť niekto cudzí.",
            "Potrebné testovacie a administračné adresy chráňte silným heslom a dvojfaktorom alebo ich sprístupnite len cez VPN."};
    private static final String[] FAKE = {"Falošné domény",
            "Vyraďte domény, ktoré patria vám alebo známym partnerom.",
            "Pri podozrivej doméne si uložte snímky obrazovky a prijaté e-maily.",
            "Nahláste zneužitie registrátorovi domény (kontakt „abuse“ vo WHOIS) a pri .sk aj na SK-CERT.",
            "Upozornite zákazníkov, z akej adresy píšete, a že zmenu čísla účtu si majú overiť telefonicky."};
    private static final String[] CERT = {"Certifikát, registrácia domény a DNS",
            "U registrátora zapnite automatické predlžovanie domény a zámok proti prevodu.",
            "Na hostingu zapnite automatické obnovovanie SSL certifikátu.",
            "DNSSEC zapnite u registrátora, ak to vaša DNS služba podporuje.",
            "CAA záznam pridajte s hodnotou z výsledkov vyššie."};
    private static final String[] CLOUDFLARE = {"Ochrana webu cez Cloudflare (zadarmo)",
            "Založte si účet na cloudflare.com, pridajte svoju doménu a vyberte Free plán.",
            "Skontrolujte, že sa preniesli všetky DNS záznamy, najmä MX, SPF, DKIM a DMARC. Bez nich prestane chodiť pošta.",
            "Ak máte zapnutý DNSSEC, pred zmenou nameserverov ho u registrátora vypnite a po prepnutí ho zapnite cez Cloudflare.",
            "U registrátora zmeňte nameservery na tie, ktoré vám Cloudflare ukáže.",
            "Webové záznamy nechajte cez proxy (oranžový mrak), poštové záznamy bez proxy.",
            "V SSL/TLS nastavte režim Full (strict) a overte, že web aj pošta fungujú."};
    private static final String[] ACCOUNTS = {"Ochrana účtov a zálohy",
            "Zapnite dvojfaktorové overenie na pošte, u registrátora, hostingu a v administrácii webu.",
            "Každá služba nech má iné heslo, uložené v správcovi hesiel.",
            "Zálohujte web aj dáta, jednu kópiu držte mimo servera a občas skúste obnovu.",
            "Zrušte účty ľudí, ktorí už vo firme nepracujú."};

    static List<String[]> guides(Scanner.Result r) {
        boolean mail = false, ports = false, web = false, subs = false, fake = false, cert = false;
        synchronized (r.findings) {
            for (Scanner.Finding f : r.findings) {
                boolean bad = f.sev != Scanner.OK;
                boolean real = bad && f.sev != Scanner.INFO;
                if (bad && f.area.equals("E-mail")) mail = true;
                if (real && f.area.equals("Server")) ports = true;
                if (real && f.area.equals("Web")) web = true;
                if (bad && f.area.equals("Subdomény") && (f.sev != Scanner.INFO || f.title.contains("neexistujúcu"))) subs = true;
                if (bad && f.area.equals("Falošné domény")) fake = true;
                if (real && (f.area.equals("Certifikáty") || f.area.equals("Doména") || f.area.equals("DNS"))) cert = true;
            }
        }
        List<String[]> out = new ArrayList<>();
        if (mail) out.add(MAIL);
        if (ports) out.add(PORTS);
        if (web) out.add(WEB);
        if (subs) out.add(SUBS);
        if (fake) out.add(FAKE);
        if (cert) out.add(CERT);
        out.add(CLOUDFLARE);
        out.add(ACCOUNTS);
        return out;
    }

    static final String[][] PROTECT = {
            {"Aktualizácie", "Zapnite automatické aktualizácie v počítačoch a mobiloch.", "Aktualizujte web, pluginy a router.", "Nepoužívané pluginy a staré programy odstráňte.", "Na hostingu sa spýtajte, kto aktualizuje server."},
            {"Dvojité overenie", "Zapnite ho na e-maile, v banke, na hostingu a pri správe domény.", "Radšej aplikácia na kódy ako SMS.", "Každá služba má iné heslo, uložené v správcovi hesiel.", "Kód z mobilu nikomu nediktujte."},
            {"Zálohy", "Zálohujte web, databázu aj dôležité súbory, ideálne denne.", "Jednu kópiu majte mimo servera a odpojenú od siete.", "Raz za štvrťrok vyskúšajte, či sa dá záloha obnoviť."},
            {"Overenie platby", "Nové alebo zmenené číslo účtu overte telefonicky.", "Volajte na číslo, ktoré už poznáte, nie na to z e-mailu.", "Pri „súrnej“ platbe spomaľte a overte ju.", "Väčšie platby nech schvália dvaja ľudia."}};
}
