# Vydanie RadarC8 na Google Play (účet VESPAL s. r. o.)

Balík: **sk.vespal.radarc8** · Kategória: **Nástroje** · Zadarmo · Bez reklám

Na Google Play ide len verzia bez Shodanu (`RadarC8-GooglePlay.aab`). RadarC7S sa do obchodu nedáva.

## Záznam v obchode

**Názov (max. 30):** RadarC8

**Krátky popis (max. 80):**
Zistite, čo o vašej firme vidí hacker. Kontrola domény, e-mailu a webu zadarmo.

**Dlhý popis:**
RadarC8 skontroluje doménu vašej firmy a zrozumiteľne ukáže, čo by mohol využiť podvodník. Stačí zadať názov, napríklad vasafirma.sk.

Čo zistíte:
• Môže niekto posielať e-maily vo vašom mene? (SPF, DKIM, DMARC)
• Chýbajú webu základné ochrany?
• Beží web na zastaranom softvéri alebo so známymi chybami?
• Existujú domény podobné vašej, z ktorých môžu prísť falošné faktúry?
• Vidno z internetu firemné prihlásenia alebo zabudnuté adresy?
• Nekončí platnosť certifikátu alebo domény?

Čo dostanete:
• Skóre so semaforom a krátke odpovede, ktorým rozumie aj laik
• Pri drobnostiach celý postup opravy, pri vážnejších nálezoch jeho začiatok a možnosť napísať nám
• Report v PDF na tlač alebo zdieľanie so správcom
• Moja sieť: prehľad zariadení pripojených na vašu domácu Wi-Fi
• Rady, ako sa chrániť pred podvodmi

Bez registrácie a bez reklám. Kontrolované domény ani výsledky neukladáme.

Aplikácia používa verejne dostupné údaje a otvorí verejné stránky domény ako bežný návštevník. Otvorené porty ani heslá neskúša. Výsledok je orientačný a nenahrádza odborný bezpečnostný audit. Kontrolujte najmä vlastné domény a siete.

This product uses data from the NVD API but is not endorsed or certified by the NVD.

## Obsah aplikácie (formuláre)

| Formulár | Odpoveď |
|---|---|
| Zásady ochrany súkromia | `https://sevcikjaroslav1-commits.github.io/c8-radar/sukromie.html` |
| Reklamy | Nie |
| Prístup k aplikácii | Niektoré funkcie sú obmedzené. Názov pokynov: Správca. Pokyny: „Bežné funkcie fungujú bez prihlásenia. Režim správcu slúži prevádzkovateľovi a zobrazí celé návody na opravu: podržte logo RadarC8 hore 3 sekundy a zadajte heslo. / All regular features work without login. Operator mode shows full repair guides: hold the RadarC8 logo at the top for 3 seconds and enter the password.“ Heslo zadá majiteľ priamo do Play Console, používateľské meno: spravca |
| Hodnotenie obsahu | Všetky ostatné typy aplikácií, na všetky otázky Nie |
| Cieľová skupina | 18+ (aplikácia je pre firmy) |
| Reklamný identifikátor | Nie |
| Vládna, finančná, zdravotná aplikácia | Nie |

### Bezpečnosť údajov
Zadaný názov domény odchádza z telefónu k verejným službám (DNS, registre), preto odporúčame opatrnejšiu odpoveď:

| Otázka | Odpoveď |
|---|---|
| Zhromažďuje alebo zdieľa aplikácia údaje? | Áno |
| Sú údaje pri prenose šifrované? | Áno |
| Vytvára aplikácia účet? | Nie |
| Typ údajov | Aktivita v aplikácii → História vyhľadávania v aplikácii |
| Zhromažďované / zdieľané | Zhromažďované, nie zdieľané (odosiela ich používateľ sám, keď spustí kontrolu) |
| Spracúvané dočasne? | Áno |
| Povinné? | Áno, bez názvu domény sa kontrola nedá spustiť |
| Účel | Fungovanie aplikácie |

## Kontakt
E-mail: radarc8security@gmail.com · Web: https://sevcikjaroslav1-commits.github.io/c8-radar/

## Grafika
`store/ikona-512.png`, `store/google-play-1024x500.png`, `store/snimky/1 až 5`

## Poznámky k vydaniu
Prvé vydanie: kontrola domény, e-mailu a webu, skóre so semaforom, report v PDF a prehľad zariadení v domácej sieti.

## Podpis
V Settings → Secrets and variables → Actions sú dve heslá: `KEYSTORE_PASSWORD` (podpis) a `ADMIN_PASSWORD` (správca v appke). Podpisový kľúč si GitHub pri prvom zostavení vytvorí sám a odloží ho, zamknutý heslom, do konceptu vydania „PODPISOVY KLUC - NEMAZAT“. Ten sa nesmie zverejniť ani zmazať. V Releases potom pribudne `RadarC8-GooglePlay.aab`.
