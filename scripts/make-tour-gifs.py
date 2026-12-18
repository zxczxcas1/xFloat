# Анимированные туры для README из снимков docs/img/screens:
#   python3 scripts/make-tour-gifs.py docs/img/tour [signin ai servers]
# Переход — фирменная кривая сайта cubic-bezier(.6,0,.2,1), золотая кромка.
import sys,os,subprocess
from PIL import Image,ImageDraw,ImageFont,ImageFilter
R=os.path.dirname(os.path.dirname(os.path.abspath(__file__))); SH=R+'/docs/img/screens'
OUT=sys.argv[1]; FPS=15; W=1100
GOLD=(214,180,104); BG=(14,14,16)
def bez(t,x1=.6,y1=0,x2=.2,y2=1):
    lo,hi=0.,1.
    for _ in range(30):
        m=(lo+hi)/2; x=3*(1-m)**2*m*x1+3*(1-m)*m*m*x2+m**3
        lo,hi=(m,hi) if x<t else (lo,m)
    m=(lo+hi)/2; return 3*(1-m)**2*m*y1+3*(1-m)*m*m*y2+m**3
font=ImageFont.truetype(R+'/app/assets/fonts/GolosText.ttf',27)
try: font.set_variation_by_axes([600])
except Exception: pass
TOURS={
 'signin':[('01-secrets',{'ru':'Секреты: папки, поиск, вход в один клик','en':'Secrets: folders, search, one-click sign-in'}),
           ('02-record',{'ru':'Запись: вход, 2FA, пасскей, проверка','en':'A record: login, 2FA, passkey, checks'}),
           ('09-touch',{'ru':'Критичное — только касанием ключа','en':'Critical secrets — only with a key touch'})],
 'ai':[('04-ai',{'ru':'ИИ-агенты: доступ только к выданному, на срок','en':'AI agents: only granted records, for a set time'}),
       ('11-ai-journal',{'ru':'Каждое действие агента — в журнале','en':'Every agent action is in the journal'}),
       ('08-readiness',{'ru':'Готовность: что сделать в первую очередь','en':'Readiness: what to fix first'})],
 'hero':[('@gate-insert',{'ru':'Вставьте ключ — и всё открыто','en':'Insert the key — and you are in'}),
          ('01-secrets',{'ru':'Банк, госуслуги, семья, работа — всё на ключе','en':'Bank, government, family, work — all on the key'}),
          ('02-record',{'ru':'Вход в один клик: пароль, 2FA, пасскей','en':'One-click sign-in: password, 2FA, passkey'}),
          ('09-touch',{'ru':'Критичное — только касанием ключа','en':'Critical secrets — only with a key touch'}),
          ('03-servers',{'ru':'Серверы: SSH без пароля, проверка доступа','en':'Servers: SSH without passwords, access checks'}),
          ('04-ai',{'ru':'ИИ-агенты пользуются паролями, но не видят их','en':'AI agents use passwords but never see them'}),
          ('11-ai-journal',{'ru':'Каждое действие агента — в журнале','en':'Every agent action is in the journal'}),
          ('05-comm',{'ru':'Telegram и почта: «да» с телефона','en':'Telegram and mail: say «yes» from your phone'}),
          ('08-readiness',{'ru':'Готовность: слабые и старые пароли','en':'Readiness: weak and old passwords'}),
          ('06-keys',{'ru':'Основной и резервный ключ — доступ не потерять','en':'Main and backup key — never lose access'}),
          ('07-sync',{'ru':'Синхронизация через ваш git — только шифр','en':'Sync through your own git — ciphertext only'}),
          ('13-secrets-light',{'ru':'Тёмная и светлая тема','en':'Dark and light themes'})],
 'servers':[('03-servers',{'ru':'Серверы: какие входы ещё работают','en':'Servers: which logins still work'}),
            ('06-keys',{'ru':'Основной и резервный ключ','en':'Main and backup key'}),
            ('07-sync',{'ru':'Синхронизация через ваш git, только шифр','en':'Sync through your own git, ciphertext only'})],
}
ANIM=R+'/app/build/anim'   # кадры из marketing_shots_test (XFLOAT_ANIM=1)
def fit(im): im=im.convert('RGB'); return im.resize((W,round(im.height*W/im.width)),Image.LANCZOS)
def load(n,lang):
    if n.startswith('@'):
        # Живая сцена: кадры 15 к/с; «нет ключа» коротко, долгое «проверяем» — мимо.
        d=f'{ANIM}/{n[1:]}.{lang}'; sel=list(range(10,62))+list(range(86,105))
        return [fit(Image.open(f'{d}/{i:04d}.png')) for i in sel]
    return fit(Image.open(f'{SH}/{n}.{lang}.jpg'))
def caption(fr,text,a,prog,H):
    d=ImageDraw.Draw(fr,'RGBA'); tw=d.textlength(text,font=font)
    x,y=26,H-80; d.rounded_rectangle((x,y,x+tw+66,y+52),26,fill=(10,10,12,int(215*a)),outline=(*GOLD,int(160*a)),width=2)
    d.ellipse((x+21,y+20,x+33,y+32),fill=(*GOLD,int(255*a)))
    d.text((x+46,y+10),text,font=font,fill=(240,236,226,int(255*a)))
    d.rectangle((0,H-5,int(W*prog),H),fill=GOLD)
def tour(key,lang):
    hold,tr=int((2.3 if key=='hero' else 2.4)*FPS),int((.9 if key=='hero' else .8)*FPS)
    sc=[]
    for n,c in TOURS[key]:
        v=load(n,lang); sc.append((v if isinstance(v,list) else [v]*hold, c[lang]))
    H=max(seq[0].height for seq,_ in sc); frames=[]; total=sum(len(seq)+tr for seq,_ in sc)
    def base(im): f=Image.new('RGB',(W,H),BG); f.paste(im,(0,(H-im.height)//2)); return f
    k=0
    for i,(seq,cap) in enumerate(sc):
        nseq,ncap=sc[(i+1)%len(sc)]; im=seq[-1]; nxt=nseq[0]
        for j,cur in enumerate(seq):
            f=base(cur); a=min(1,j/6); caption(f,cap,a,k/total,H); frames.append(f); k+=1
        for j in range(tr):
            t=bez((j+1)/tr); old=base(im); new=base(nxt)
            # old slides left & dims, new slides in from right with gold edge
            f=Image.new('RGB',(W,H),BG)
            o=old.point(lambda v:int(v*(1-.55*t))); f.paste(o,(int(-W*.25*t),0))
            x=int(W*(1-t)); f.paste(new.crop((0,0,W-x,H)),(x,0))
            d=ImageDraw.Draw(f); d.rectangle((x-3,0,x,H),fill=GOLD) if 0<x<W else None
            caption(f,cap if t<.5 else ncap,abs(1-2*t),k/total,H); frames.append(f); k+=1
    if key=='hero':
        # Анимированный WebP: полный цвет (GIF режет до 256 — золото и
        # тени полосили), плавные 15 к/с и меньше места.
        out=f'{OUT}/{key}.{lang}.webp'
        frames[0].save(out,save_all=True,append_images=frames[1:],duration=round(1000/FPS),loop=0,quality=82,method=5)
        print(out,os.path.getsize(out)//1024,'KB'); return
    d=f'{OUT}/{key}.{lang}'; os.makedirs(d,exist_ok=True)
    for n,f in enumerate(frames): f.save(f'{d}/{n:04d}.png')
    gif=f'{OUT}/{key}.{lang}.gif'
    sw,mc=(760,112) if key=='hero' else (800,160)
    vf=f'scale={sw}:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors={mc}:stats_mode=diff[p];[b][p]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle'
    subprocess.run(['ffmpeg','-v','error','-y','-framerate',str(FPS),'-i',f'{d}/%04d.png','-vf',vf,'-loop','0',gif],check=True)
    for n in os.listdir(d): os.remove(f'{d}/{n}')
    os.rmdir(d); print(gif,os.path.getsize(gif)//1024,'KB')
for key in (sys.argv[2:] or TOURS):
    for lang in ('ru','en'): tour(key,lang)
