package sk.vespal.c8radar;

import java.util.ArrayList;
import java.util.List;

/** Návody a rady – rovnaké ako na webe RadarC8. */
final class Texts {
    private Texts() { }

    /* {nadpis, krok, krok, ...} */
    private static final String[] MAIL = {"Ochrana e-mailu (SPF, DKIM, DMARC)",
            "Prihláste sa tam, kde spravujete DNS záznamy domény (registrátor, hosting alebo Cloudflare).",
            "SPF a DMARC pridajte ako TXT záznamy – hodnoty sú vo výsledkoch vyššie. SPF smie byť len jeden.",
            "DKIM zapnite v nastaveniach poskytovateľa pošty (Google Workspace, Microsoft 365, hosting) a pridajte záznam, ktorý vám vygeneruje.",
            "Pri DMARC použite hodnotu z výsledkov vyššie. Ak je v nej p=none, pár týždňov sledujte reporty a potom prejdite na quarantine. Na reject až vtedy, keď kontrolou prechádzajú všetky vaše e-maily.",
            "Pošlite skúšobný e-mail a skontrolujte, že prišiel a nespadol do spamu."};
    private static final String[] PORTS = {"Zatvorenie rizikových portov a záplatovanie servera",
            "Pri zdieľanom hostingu pošlite report poskytovateľovi – server spravuje on.",
            "Vo firewalle servera alebo routera zakážte prístup z internetu na porty zo zoznamu.",
            "Vzdialenú plochu, databázy a zdieľanie súborov sprístupňujte len cez VPN.",
            "Pozor: ak server spravujete na diaľku, najprv si overte iný prístup, aby ste sa nezamkli vonku.",
            "Aktualizujte systém, webový server a redakčný systém vrátane doplnkov."};
    private static final String[] LOGINS = {"Prihlásenia a služby viditeľné z internetu",
            "Ku každej nájdenej adrese zistite, na čo slúži, kto ju používa a či ju ešte treba.",
            "Nepotrebnú službu vypnite a jej adresu zmažte z DNS.",
            "Správu routera, databázy a kamier sprístupnite len cez VPN, nikdy nie priamo z internetu.",
            "Na VPN, vzdialenej ploche a pošte zapnite dvojité overenie.",
            "Pozor: ak server spravujete na diaľku, najprv si overte iný prístup, aby ste sa nezamkli vonku.",
            "VPN, router aj server pravidelne aktualizujte."};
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

    /** Návod, ktorý patrí k oblasti nálezu. */
    static String[] guide(String area) {
        switch (area) {
            case "E-mail": return MAIL;
            case "Server": return PORTS;
            case "Služby": return LOGINS;
            case "Web": return WEB;
            case "Subdomény": return SUBS;
            case "Falošné domény": return FAKE;
            default: return ACCOUNTS;
        }
    }

    static boolean locked(String[] guide, Scanner.Result r) {
        synchronized (r.findings) {
            for (Scanner.Finding f : r.findings) if (f.locked() && guide(f.area) == guide) return true;
        }
        return false;
    }

    static List<String[]> guides(Scanner.Result r) {
        boolean mail = false, ports = false, logins = false, web = false, subs = false, fake = false, cert = false;
        synchronized (r.findings) {
            for (Scanner.Finding f : r.findings) {
                boolean bad = f.sev != Scanner.OK;
                boolean real = bad && f.sev != Scanner.INFO;
                if (bad && f.area.equals("E-mail")) mail = true;
                if (real && f.area.equals("Server")) ports = true;
                if (real && f.area.equals("Služby")) logins = true;
                if (real && f.area.equals("Web")) web = true;
                if (bad && f.area.equals("Subdomény") && (f.sev != Scanner.INFO || f.title.contains("neexistujúcu"))) subs = true;
                if (bad && f.area.equals("Falošné domény")) fake = true;
                if (real && (f.area.equals("Certifikáty") || f.area.equals("Doména") || f.area.equals("DNS"))) cert = true;
            }
        }
        List<String[]> out = new ArrayList<>();
        if (mail) out.add(MAIL);
        if (ports) out.add(PORTS);
        if (logins) out.add(LOGINS);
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

    /* rovnaké znenie ako podmienky.html na stránke */
    static final String TERMS_DATE = "Platí od 1. 1. 2027.";
    static final String[][] TERMS = {
            {"1. Čo je RadarC8", "RadarC8 je bezplatný nástroj na orientačnú kontrolu bezpečnosti domény. Prevádzkuje ho VESPAL s. r. o., kontakt: radarc8security@gmail.com. Používaním stránky alebo aplikácie súhlasíte s týmito podmienkami."},
            {"2. Na čo ho môžete používať", "Nástroj je určený najmä na kontrolu vlastnej domény alebo domény, o ktorú sa staráte. Výsledky nesmiete použiť na útok, vydieranie, obťažovanie ani na neoprávnený vstup do cudzích systémov. Nájdené chyby cudzej firmy nezverejňujte, upozornite radšej priamo ju."},
            {"3. Podnikanie a kopírovanie", "Bez nášho písomného súhlasu nesmiete nástroj ani jeho výsledky používať na poskytovanie platených služieb iným, kopírovať jeho kód, texty a vzhľad, vydávať ho za vlastný, ani ho hromadne alebo automaticky spúšťať. Report o vlastnej doméne môžete bez obmedzenia poslať svojmu správcovi, hostingu alebo zamestnancom."},
            {"4. Odkiaľ sú údaje", "Výsledky pochádzajú z verejných zdrojov: Google a Cloudflare DNS, crt.sh, RDAP, Shodan InternetDB, CISA KEV a endoflife.date. Aplikácia navyše otvorí verejnú úvodnú stránku domény ako bežný návštevník. Porty ani heslá sami neskúšame. Zdroje majú aj vlastné podmienky a niektoré povoľujú len nekomerčné použitie."},
            {"5. Presnosť výsledkov", "Výsledok je orientačný. Údaje môžu byť staršie, neúplné alebo nesprávne. Dobré skóre neznamená, že je doména bezpečná, a nízke skóre neznamená, že ju niekto napadol. Nástroj nenahrádza odborný bezpečnostný audit."},
            {"6. Rady a návody", "Pri vážnejších nálezoch môžeme ukázať len začiatok opravy. Pred každou zmenou si spravte zálohu a odložte pôvodné nastavenie. Ak si nie ste istí, obráťte sa na svojho správcu alebo hosting. Za zmeny, ktoré vykonáte, zodpovedáte vy. Zodpovednosť, ktorú zákon nedovoľuje vylúčiť, tým nie je dotknutá."},
            {"7. Dostupnosť a zmeny", "Nástroj poskytujeme zadarmo a bez záruky, že bude vždy dostupný. Podmienky môžeme zmeniť, platí znenie zverejnené na stránke RadarC8."},
            {"8. Kontakt", "Otázky alebo žiadosť o súhlas pošlite na radarc8security@gmail.com."}};

    /* rovnaké znenie ako sukromie.html na stránke */
    static final String PRIVACY_DATE = "Platia od 1. 1. 2027.";
    static final String[][] PRIVACY = {
            {"V skratke", "RadarC8 nemá prihlásenie, reklamy ani analytiku. Prevádzkuje ho VESPAL s. r. o., Horné Vestenice, Slovensko, a z aplikácie nedostáva žiadne údaje, kým nám sami nenapíšete."},
            {"Kontrola domény", "Názov domény, ktorú zadáte, pošle aplikácia verejným službám, aby zistila výsledok: Google DNS a Cloudflare DNS, registrom domén a adries (rdap.org, RIPE a príslušný register). Otvorí aj verejnú stránku tejto domény. Verziu nájdeného softvéru porovná so službami endoflife.date, CISA (cez GitHub) a NVD. Tieto služby pri tom technicky vidia vašu IP adresu a majú vlastné pravidlá. My doménu ani výsledok neukladáme."},
            {"Moja sieť", "Hľadanie zariadení v domácej sieti spúšťate sami a prebieha len medzi telefónom a vašou sieťou. Zoznam zariadení ani názvy, ktoré im dáte, z telefónu neodosielame. Používajte ho len na vlastnej sieti alebo so súhlasom majiteľa."},
            {"Čo ostáva v telefóne", "Názvy a označenia zariadení vo vašej sieti a posledný vytvorený report. Odinštalovaním aplikácie sa vymažú."},
            {"Report", "Report sa vytvorí v telefóne. Komu ho pošlete alebo kde ho vytlačíte, rozhodujete vy."},
            {"Keď nám napíšete", "Tlačidlo Opravíme to za Vás otvorí vašu e-mailovú aplikáciu. Správu odošlete sami. Vašu adresu a text použijeme len na odpoveď a vybavenie vašej žiadosti. Ak chcete správu vymazať, napíšte nám."},
            {"Povolenia", "Aplikácia používa len prístup na internet a informáciu o pripojení k sieti. Polohu, kontakty, fotky ani súbory nečíta."},
            {"Vaše práva a kontakt", "Môžete nás požiadať o prístup k údajom, ktoré ste nám poslali e-mailom, o ich opravu alebo vymazanie, a podať sťažnosť Úradu na ochranu osobných údajov SR. Kontakt: radarc8security@gmail.com."}};

    /* text podľa toho, či verzia používa Shodan */
    static String sources(String s) {
        if (L.en) return Scanner.shodan ? s.replace("endoflife.date, CISA (via GitHub) and NVD", "endoflife.date and CISA (via GitHub), the server address to Shodan InternetDB and the domain name to crt.sh")
                : s.replace(", crt.sh", "").replace(", Shodan InternetDB", "").replace("CISA KEV", "CISA KEV, NVD").replace("some allow only non-commercial use.", "some allow only non-commercial use. This product uses data from the NVD API but is not endorsed or certified by the NVD.").replace("the public home page of the domain", "the public home page of the domain and its public addresses");
        return Scanner.shodan ? s.replace("endoflife.date, CISA (cez GitHub) a NVD", "endoflife.date a CISA (cez GitHub), adresu servera so Shodan InternetDB a názov domény s crt.sh") : s.replace(", crt.sh", "").replace(", Shodan InternetDB", "").replace("CISA KEV", "CISA KEV, NVD").replace("niektoré povoľujú len nekomerčné použitie.", "niektoré povoľujú len nekomerčné použitie. This product uses data from the NVD API but is not endorsed or certified by the NVD.").replace("verejnú úvodnú stránku domény", "verejnú úvodnú stránku domény a jej verejných adries");
    }
}
