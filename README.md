# RadarC8 – bezplatná kontrola domény

Prvá verzia systému včasného varovania RadarC8. Celá beží v prehliadači návštevníka – bez servera, bez databázy, bez Firebase. Úplne oddelené od Connect8.

## Čo kontroluje
- **Firemné služby, ktoré prezrádza DNS** – podľa názvov adries a SRV záznamov. Porty stránka nekontroluje.
- **Vlastný server alebo hosting** – odhad podľa verejných registrov adries (RDAP).
- **Registrácia domény** – dátum expirácie a zámok proti prevodu (RDAP).
- **PDF report** – tlačidlo „Stiahnuť report (PDF)“ (tlač prehliadača → Uložiť ako PDF).
- **Hotové DNS záznamy** – pri chýbajúcom SPF, DMARC, CAA vygeneruje správny záznam s tlačidlom Kopírovať.
- **Falošné domény** – vygeneruje desiatky podobných variantov (preklepy, 0 namiesto o, iné koncovky…) a zistí, ktoré sú zaregistrované a či majú e-mailový server.
- **Ochrana e-mailu** – SPF, DMARC, DKIM (bežné selektory).
- **DNS** – DNSSEC, CAA.
- **HTTPS** – či sa prehliadač s webom bezpečne spojí.

Výsledok: skóre 0–100, zoznam problémov od najzávažnejšieho a návod na opravu.

Odkaz s doménou sa dá zdieľať: `.../?d=vasafirma.sk` spustí kontrolu automaticky.

## RadarC8 Shield
Návody na opravu pod výsledkami. Tlačidlo „Opravíme to za vás“ je vypnuté. Zapína sa v `index.html`: `const SHIELD = { offer: true, email: '...' };` (až po zápise živnosti).

## Moje pripojenie
Tlačidlo zistí verejnú IP (api.ipify.org) a komu patrí (RDAP). Pod ním je zoznam na zabezpečenie Wi-Fi.

## Subdomény
Hľadá zabudnuté (test, dev, old, admin…) a osirelé (CNAME na neexistujúci cieľ) subdomény: zo zoznamu bežných názvov a zo záznamov pošty.

## Zdroje dát (všetky zadarmo)
- Google DNS-over-HTTPS (`dns.google`), záloha Cloudflare (`cloudflare-dns.com`)
- rdap.org – registračné údaje domény

## Nasadenie na GitHub Pages
1. Na GitHube vytvor nový **verejný** repozitár `c8-radar`.
2. Nahraj `index.html` a `README.md` (Add file → Upload files → Commit).
3. Settings → Pages → Source: *Deploy from a branch* → Branch: `main`, priečinok `/ (root)` → Save.
4. Po 1–2 minútach beží na `https://<účet>.github.io/c8-radar/`.

Žiadne heslá ani API kľúče tento projekt nepotrebuje.

## Ďalšie kroky (neskôr)
- Hodinové sledovanie cez GitHub Actions + upozornenia na Telegram
- Vlastný Firebase projekt (Spark, zadarmo) len pre Radar

## Práva
© 2026 VESPAL s. r. o. Všetky práva vyhradené. Kód je verejne viditeľný len preto, aby stránka mohla bežať na GitHub Pages. Kopírovanie a použitie bez písomného súhlasu nie je dovolené. Podmienky: `podmienky.html`.

## Aplikácie pre Android
- **RadarC8** (`-Pshodan=false`) – bez Shodanu, hlavná appka.
- **RadarC7S** – so Shodanom, len nekomerčne.
