package sk.vespal.c8radar;
import android.graphics.*; import android.view.View; import java.io.*; import java.lang.reflect.*; import java.util.*;
import org.junit.Test; import org.junit.runner.RunWith; import org.robolectric.*; import org.robolectric.annotation.*;
@RunWith(RobolectricTestRunner.class) @GraphicsMode(GraphicsMode.Mode.NATIVE) @Config(sdk = 34, qualifiers = "w360dp-h800dp-xhdpi")
public class NahladTest {
  static Scanner.Finding f(int s,String a,String t,String d,String fix){ Scanner.Finding x=new Scanner.Finding(s,a,t,d); x.fix=fix; return x; }
  static void save(Bitmap b,String n) throws Exception { new File("build/nahlad").mkdirs(); try(FileOutputStream o=new FileOutputStream("build/nahlad/"+n)){ b.compress(Bitmap.CompressFormat.PNG,100,o);} }
  @Test public void kresli() throws Exception {
    MainActivity m=Robolectric.buildActivity(MainActivity.class).setup().get();
    Scanner.Result r=new Scanner.Result(); r.domain="strechystavebniny.sk"; r.spoof="yes"; r.server="hosted"; r.serverText="Web aj pošta bežia u poskytovateľa. O server sa stará on. Porty riešte s ním."; r.webUrl="https://www.strechystavebniny.sk/"; r.software=Arrays.asList("WordPress 6.0.19 – podporované","jQuery 3.6.0 – podporované"); r.webBad=1; r.servicesDone=true;
    r.findings.add(f(0,"E-mail","Chýba DMARC: ktokoľvek môže písať vo vašom mene","Prijímajúce servery nevedia, čo robiť s podvrhnutými e-mailmi z vašej domény. Adresa v rua= dostáva reporty – použite existujúcu schránku alebo časť rua= vynechajte.",null).rec("TXT","_dmarc","v=DMARC1; p=quarantine; rua=mailto:dmarc@strechystavebniny.sk"));
    r.findings.add(f(2,"E-mail","SPF je príliš mierny","Súčasný záznam: v=spf1 a mx include:_spf.m1.websupport.sk ?all",null).rec("TXT","@","v=spf1 a mx include:_spf.m1.websupport.sk ~all"));
    r.findings.add(f(2,"Web","Web funguje aj bez šifrovania (HTTP)","Kto otvorí adresu bez https, ostane na nešifrovanej stránke. V cudzej Wi-Fi sa dá taká stránka odpočúvať alebo zmeniť.","Zapnite na hostingu presmerovanie z HTTP na HTTPS, často je to jedno tlačidlo."));
    for(String t:new String[]{"DNSSEC nie je zapnutý","Chýba CAA záznam","Chýba ochrana HSTS","Chýbajú doplnkové ochrany webu (3 z 3)","WordPress 6.0.19 má 2 známe chyby, žiadna nie je vážna"}) r.findings.add(f(3,"DNS",t,"Ukážkový text nálezu, ktorý vysvetľuje, prečo je to dôležité a čo sa môže stať.","Postup opravy v jednej alebo dvoch vetách."));
    for(int i=0;i<6;i++) r.findings.add(f(5,"Certifikáty","SSL certifikát je platný","Certifikát platí do 1. 3. 2027 (59 dní).",null));
    Method render=MainActivity.class.getDeclaredMethod("render",Scanner.Result.class); render.setAccessible(true); render.invoke(m,r);
    Field rf=MainActivity.class.getDeclaredField("results"); rf.setAccessible(true); View v=(View)rf.get(m);
    v.measure(View.MeasureSpec.makeMeasureSpec(656,View.MeasureSpec.EXACTLY),View.MeasureSpec.makeMeasureSpec(0,View.MeasureSpec.UNSPECIFIED)); v.layout(0,0,656,v.getMeasuredHeight());
    Bitmap b=Bitmap.createBitmap(656,1500,Bitmap.Config.ARGB_8888); Canvas c=new Canvas(b); c.drawColor(0xFF0B1220); v.draw(c); save(b,"obrazovka.png");
    Typeface[] t=new Typeface[3]; String[] n={"regular","semi","title"}; for(int i=0;i<3;i++){ Field x=MainActivity.class.getDeclaredField(n[i]); x.setAccessible(true); t[i]=(Typeface)x.get(m);} 
    Report rep=new Report(r,new Date(),"radarc8security@gmail.com",t[0],t[1],t[2]); List<Bitmap> pages=new ArrayList<>();
    int total=rep.draw(k->new Canvas(),0);
    rep.draw(k->{ Bitmap p=Bitmap.createBitmap(Report.W*2,Report.H*2,Bitmap.Config.ARGB_8888); p.eraseColor(-1); pages.add(p); Canvas q=new Canvas(p); q.scale(2,2); return q; },total);
    for(int i=0;i<pages.size();i++) save(pages.get(i),"strana"+(i+1)+".png");
    try { byte[] d=rep.pdf(); try(FileOutputStream o=new FileOutputStream("build/nahlad/report.pdf")){o.write(d);} } catch(Throwable e){ System.out.println("PDF "+e); }
  }
}
