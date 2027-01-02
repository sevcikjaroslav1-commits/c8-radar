import os, re, subprocess, time, xml.etree.ElementTree as ET
PKG='sk.vespal.c8radar.bez'; os.makedirs('out',exist_ok=True); log=open('out/log.txt','w')
def sh(*a,**k): return subprocess.run(['adb','shell',*a],capture_output=True,text=True,timeout=90).stdout
def say(*a): print(*a,flush=True); print(*a,file=log,flush=True)
def nodes():
    for _ in range(4):
        sh('uiautomator','dump','/sdcard/u.xml'); x=sh('cat','/sdcard/u.xml')
        if '<hierarchy' in x:
            return [n.attrib for n in ET.fromstring(x[x.index('<hierarchy'):]).iter('node')]
        time.sleep(1)
    return []
def mid(n): a=list(map(int,re.findall(r'\d+',n['bounds']))); return (a[0]+a[2])//2,(a[1]+a[3])//2
def find(t,l=None): return next((n for n in (l or nodes()) if t in n.get('text','') ),None)
def tap(n): x,y=mid(n); sh('input','tap',str(x),str(y)); time.sleep(1.2)
def shot(name):
    open(f'out/{name}.png','wb').write(subprocess.run(['adb','exec-out','screencap','-p'],capture_output=True).stdout); say('snímka',name)
def up(d=1100): sh('input','swipe','540','1800','540',str(1800-d),'900'); time.sleep(1.5)
def texts(): return [n['text'] for n in nodes() if n.get('text')]
time.sleep(40); sh('settings','put','global','hide_error_dialogs','1'); sh('settings','put','global','sysui_demo_allowed','1')
w=find('Wait')
if w: tap(w)
for c in ('enter','clock -e hhmm 1000','battery -e level 100 -e plugged false','network -e wifi show -e level 4 -e fully true -e mobile hide','notifications -e visible false'): sh('am','broadcast','-a','com.android.systemui.demo','-e','command',*c.split())
# obrázky do obchodu po slovensky: prepnúť vlajkou
sh('am','force-stop',PKG); sh('monkey','-p',PKG,'-c','android.intent.category.LAUNCHER','1'); time.sleep(6)
n=next((x for x in nodes() if x.get('content-desc')=='Slovensky'),None)
if n: tap(n); time.sleep(4)
say('SK zapnuté:',bool(find('Skontrolovať zadarmo')))
def check(domain,tag):
    sh('am','force-stop',PKG); sh('monkey','-p',PKG,'-c','android.intent.category.LAUNCHER','1'); time.sleep(6)
    if tag=='c8': shot('1-uvod')
    l=nodes(); e=next(n for n in l if n['class'].endswith('EditText')); tap(e); sh('input','text',domain); time.sleep(1); sh('input','keyevent','KEYCODE_ENTER'); time.sleep(2)
    b=find('Skontrolovať zadarmo')
    if b and not find('%'): tap(b)
    t0=time.time()
    while time.time()-t0<150:
        time.sleep(4)
        if find('Orientačné skóre'): break
    say(domain,'čas',round(time.time()-t0),'s'); time.sleep(2); shot(f'2-{tag}-skore'); seen=[]
    for i in range(14):
        for t in texts():
            if t not in seen: seen.append(t)
        if i<13: up()
        if i in (0,1,2,3,4,5): shot(f'3-{tag}-{i+1}')
        if find('Podmienky používania'): break
    say('\n'.join(seen)); say('=======')
check('connect8.eu','c8')
# report
for _ in range(20):
    sh('input','swipe','540','700','540','2000','250')
time.sleep(2); up(900); n=find('Report (PDF)')
if n: tap(n); time.sleep(8); shot('5-report'); say('OKNO TLAČE', sh('dumpsys','window','displays').count('printspooler'), texts()[:20]); sh('input','keyevent','4'); time.sleep(2)
n=find('Zdieľať')
if n: tap(n); time.sleep(3); shot('6-zdielat'); say('ZDIEĽANIE',texts()[:12]); sh('input','keyevent','4')
check('vespal.sk','vespal')
n=find('RadarC8Security')
for _ in range(14):
    if n: break
    sh('input','swipe','540','900','540','1700','500'); time.sleep(1); n=find('RadarC8Security')
if n:
    tap(n); up(900); shot('4-navody'); 
    for k in ('pošt','Pošt','SPF','hlavičk','web'):
        g=next((x for x in nodes() if k in x.get('text','') and len(x['text'])<60),None)
        if g: tap(g); up(600); shot('4-navod-otvoreny'); say('NAVOD',texts()); break
def top():
    for _ in range(22): sh('input','swipe','540','700','540','2000','200')
    time.sleep(2)
def pdf(name):
    top(); up(900); n=find('Report (PDF)')
    if n: tap(n); time.sleep(8); shot(name); sh('input','keyevent','4'); time.sleep(2)
pdf('7-report-zamknuty')
top(); n=find('RadarC8'); x,y=mid(n)
sh('input','swipe',str(x),str(y),str(x),str(y),'1000'); time.sleep(1); say('krátke podržanie, dialóg:',bool(find('Odomknúť')))
def unlock(p):
    sh('input','swipe',str(x),str(y),str(x),str(y),'3800'); time.sleep(1); say('dialóg:',bool(find('Odomknúť')))
    e=next((n for n in nodes() if n['class'].endswith('EditText') and n.get('password')=='true'),None); tap(e); sh('input','text',p); time.sleep(1); tap(find('Odomknúť') or find('ODOMKNÚŤ')); time.sleep(5)
unlock('zleheslo12345'); say('po zlom hesle:',bool(find('Správca')))
unlock('skusobneheslo1'); say('po správnom hesle:',bool(find('Správca'))); shot('8-spravca')
for i in range(6):
    up(); shot(f'9-odomknute-{i+1}')
pdf('10-report-cely')
sh('am','force-stop',PKG); sh('monkey','-p',PKG,'-c','android.intent.category.LAUNCHER','1'); time.sleep(6); say('po reštarte:',bool(find('Správca')))
say('PÁDY',subprocess.run(['adb','logcat','-d','-s','AndroidRuntime:E'],capture_output=True,text=True).stdout[-2500:])
