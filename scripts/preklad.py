import os, re, subprocess, time, xml.etree.ElementTree as ET
PKG='sk.vespal.c8radar.bez'; os.makedirs('out',exist_ok=True); log=open('out/log.txt','w')
def sh(*a): return subprocess.run(['adb','shell',*a],capture_output=True,text=True,timeout=90).stdout
def say(*a): print(*a,flush=True); print(*a,file=log,flush=True)
def nodes():
    for _ in range(4):
        sh('uiautomator','dump','/sdcard/u.xml'); x=sh('cat','/sdcard/u.xml')
        if '<hierarchy' in x: return [n.attrib for n in ET.fromstring(x[x.index('<hierarchy'):]).iter('node')]
        time.sleep(1)
    return []
def mid(n): a=list(map(int,re.findall(r'\d+',n['bounds']))); return (a[0]+a[2])//2,(a[1]+a[3])//2
def find(t,l=None): return next((n for n in (l or nodes()) if t in n.get('text','') or t==n.get('content-desc','')),None)
def tap(n):
    if n is None: return
    sh('input','tap',*map(str,mid(n))); time.sleep(1.5)
def shot(name): open(f'out/{name}.png','wb').write(subprocess.run(['adb','exec-out','screencap','-p'],capture_output=True).stdout)
def up(d=1100): sh('input','swipe','540','1800','540',str(1800-d),'900'); time.sleep(1.2)
def top():
    for _ in range(25): sh('input','swipe','540','700','540','2000','150')
    time.sleep(1.5)
SEEN=[]
SKRE=re.compile(r'[áäčďéíĺľňóôŕšťúýžÁČĎÉÍĽŇÓŠŤÚÝŽ]|\b(sa|je|na|alebo|nie|sme|pre|ako)\b')
def grab():
    for n in nodes():
        for t in (n.get('text',''),n.get('content-desc','')):
            if t and t not in SEEN:
                SEEN.append(t)
                if SKRE.search(t): say('!!',t)
def scroll_all(tag,k=18,open_folds=True):
    for i in range(k):
        if open_folds:
            for n in nodes():
                if n.get('text','').endswith('▼'): tap(n); break
        grab()
        if i<8: shot(f'{tag}-{i+1}')
        if find('Terms of use') and find('Privacy') and i>3: break
        up()
time.sleep(40); sh('settings','put','global','hide_error_dialogs','1')
sh('am','force-stop',PKG); sh('monkey','-p',PKG,'-c','android.intent.category.LAUNCHER','1'); time.sleep(6)
shot('en-0-uvod'); grab(); say('hlavička EN:',[n.get('text') for n in nodes() if n.get('text')][:8])
def check(domain,tag):
    top(); l=nodes(); e=next(n for n in l if n['class'].endswith('EditText')); tap(e); sh('input','keyevent','KEYCODE_MOVE_END')
    for _ in range(30): sh('input','keyevent','KEYCODE_DEL')
    sh('input','text',domain); time.sleep(1); sh('input','keyevent','KEYCODE_ENTER'); time.sleep(2)
    t0=time.time()
    while time.time()-t0<150:
        time.sleep(4)
        if find('Indicative score') or find('Orientačné skóre'): break
    say(domain,'čas',round(time.time()-t0)); time.sleep(2); scroll_all(tag)
check('vespal.sk','en-vespal')
# report
top(); up(900); n=find('Report (PDF)')
if n: tap(n); time.sleep(8); shot('en-report'); sh('input','keyevent','4'); time.sleep(2)
# podmienky a súkromie
for name in ('Terms of use','Privacy'):
    top()
    for _ in range(25):
        n=find(name)
        if n: break
        up()
    if n:
        tap(n); time.sleep(2)
        for i in range(6): grab(); shot(f'en-{name[:5]}-{i}'); sh('input','swipe','540','1500','540','700','500'); time.sleep(1)
        c=find('Close')
        if c: tap(c)
check('connect8.eu','en-connect8')
# moja sieť
top()
for _ in range(25):
    n=find('📶 My network')
    if n: break
    up()
if n:
    tap(n); time.sleep(2); s=find('Search')
    if s: tap(s)
    time.sleep(45); grab(); shot('en-siet'); sh('input','keyevent','4'); time.sleep(2)
# prepnutie na slovenčinu
top(); sk=find('Slovensky'); say('vlajka SK:',bool(sk))
if sk:
    tap(sk); time.sleep(4); shot('sk-po-prepnuti'); t=[n.get('text') for n in nodes() if n.get('text')]
    say('po prepnutí:',t[:12])
    top(); en=find('English')
    if en: tap(en)
    time.sleep(4); shot('en-spat'); say('späť EN:',[n.get('text') for n in nodes() if n.get('text')][:6])
SK=re.compile(r'[áäčďéíĺľňóôŕšťúýžÁČĎÉÍĽŇÓŠŤÚÝŽ]|\b(sa|je|na|alebo|nie|sme|pre|ako)\b')
say('===== VŠETKY TEXTY'); [say(x) for x in SEEN]
say('===== PODOZRIVÉ (slovenčina v EN)'); [say('!!',x) for x in SEEN if SK.search(x)]
say('PÁDY',subprocess.run(['adb','logcat','-d','-s','AndroidRuntime:E'],capture_output=True,text=True).stdout[-2500:])
