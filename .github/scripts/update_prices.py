#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# update_prices.py · 저장: 2026-12-25 03:07 KST · [v136] 대한양계협회 홈 시세를 실행한 날이 아니라 표에 적힌 날짜(예: 12/24)로 저장
"""
다봄(ekapepia) 축산물 산지가격 통합 자동수집.
한 파일 prices.json 에 축종별 섹션을 넣는다. 외부 라이브러리 없이 표준 라이브러리만.

수집 축종:
  - 소(cow)   : 기존 top-level data (호환 유지). producer.do 금일행 9항목.
  - 돼지(pig) : species.pig. producer.do 금일행 '농가수취 평균' 원/kg(탕박).
  - 계란(egg) : species.egg. distrPrice.do 날짜행 산지/도매/소비자(특란 원/30개).
  - 육계(chicken): species.chicken. distrPrice.do 날짜행 산지(생계유통 대)/도매(10호)/소매 원/kg.
  - 병아리(chick): species.chick. egg/chick.do 월별 '산란계 초생추' 원/수.

다봄은 1~2일 지연 발행. 당일 값이 '-' 이면 건너뛴다(값 있는 날만 저장, idempotent).
distrPrice/chick 페이지는 최근 구간을 한 번에 보여주므로, 보이는 날짜·월을 모두 upsert 한다.
"""
import re, json, os, sys, urllib.request, urllib.parse, http.cookiejar, html as H
from html.parser import HTMLParser
from datetime import datetime, timezone, timedelta

PRICE_FILE = os.environ.get("PRICE_FILE", "data/cattle_price/prices.json")
BASE = "https://www.ekapepia.com/v3/price/livestock/"
KST = datetime.now(timezone(timedelta(hours=9)))

# 소 — 기존과 동일
COW_KEYS = ['largeCow600kg','femaleCalf4to5','maleCalf4to5','femaleCalf6to7',
            'maleCalf6to7','hanwooAverage600kg','hanwooSteer600kg',
            'hanwooBull600kg','beefCattleAverage600kg']
LOOKBACK = 8   # 소·돼지: 오늘부터 거슬러 최근 발행일 찾기

def fetch(path):
    req = urllib.request.Request(BASE + path, headers={'User-Agent': 'Mozilla/5.0'})
    with urllib.request.urlopen(req, timeout=25) as r:
        return r.read().decode('utf-8', 'ignore')

def em(cell):
    """셀 안 <em>숫자</em> → int. 없으면 첫 숫자. '-'/0 → None."""
    m = re.search(r'<em>\s*([\d,]+)\s*</em>', cell)
    if not m:
        txt = H.unescape(re.sub(r'<[^>]+>', ' ', cell))
        nums = re.findall(r'[0-9][0-9,]*', txt)
        if not nums:
            return None
        v = int(nums[0].replace(',', ''))
        return v or None
    v = int(m.group(1).replace(',', ''))
    return v or None

def first_table(h, marker):
    for tm in re.finditer(r'<table[^>]*>(.*?)</table>', h, re.S):
        if marker in tm.group(1):
            return tm.group(1)
    return ""

def data_rows(table):
    """(th라벨, [td원본셀...]) 목록."""
    out = []
    for rm in re.finditer(r'<tr[^>]*>(.*?)</tr>', table, re.S):
        tds = re.findall(r'<td[^>]*>.*?</td>', rm.group(1), re.S)
        thm = re.search(r'<th[^>]*>(.*?)</th>', rm.group(1), re.S)
        lbl = re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', '', thm.group(1))).strip() if thm else ""
        out.append((lbl, tds))
    return out

def md_to_ymd(label):
    """'12월 23일' → 'YYYY-MM-DD'(연도는 현재 기준 추정)."""
    m = re.search(r'(\d{1,2})\s*월\s*(\d{1,2})\s*일', label)
    if not m:
        return None
    mo, dy = int(m.group(1)), int(m.group(2))
    yr = KST.year - 1 if mo > KST.month else KST.year
    return f"{yr:04d}-{mo:02d}-{dy:02d}"

def ym(label):
    """'26년 11월' → 'YYYY-MM'."""
    m = re.search(r'(\d{2})\s*년\s*(\d{1,2})\s*월', label)
    if not m:
        return None
    return f"20{int(m.group(1)):02d}-{int(m.group(2)):02d}"

# ---------------- 소 ----------------
def collect_cow(doc):
    url = "cow/producer.do?searchDate={}"
    found = {}
    for i in range(LOOKBACK):
        d = (KST - timedelta(days=i)).strftime('%Y-%m-%d')
        t = fetch(url.format(d))
        m = re.search(r'금일.*?</tr>', t, re.S)
        if not m:
            continue
        tds = re.split(r'<td', m.group(0))[1:]
        if len(tds) < 9:
            continue
        vals = [em('<td' + td) for td in tds[:9]]
        if any(v is not None for v in vals):
            found[d] = dict(zip(COW_KEYS, vals))
            if len(found) >= 3:
                break
    data = doc.setdefault('data', {})
    for d, pr in found.items():
        data[d] = {"prices": {k: {"price": pr[k], "previousPrice": None} for k in COW_KEYS}}
    _recompute(data, COW_KEYS)
    if data:
        doc['latestDate'] = sorted(data)[-1]
    return len(found)

# ---------------- 돼지 ----------------
def collect_pig(doc):
    url = "pig/producer.do?searchDate={}"
    found = {}
    for i in range(LOOKBACK):
        d = (KST - timedelta(days=i)).strftime('%Y-%m-%d')
        t = fetch(url.format(d))
        tbl = first_table(t, "금일")
        for lbl, tds in data_rows(tbl):
            if lbl.startswith("금일") and tds:
                v = em(tds[0])            # 농가수취 평균(원/kg)
                if v is not None:
                    found[d] = {"avg": v}
                break
        if len(found) >= 3:
            break
    sp = _species(doc, "pig", "돼지", "원/kg", "daily",
                  [["avg", "농가수취 평균"]], note="탕박 전국평균")
    for d, pr in found.items():
        sp['data'][d] = {"prices": {"avg": {"price": pr["avg"], "previousPrice": None}}}
    _recompute(sp['data'], ["avg"])
    if sp['data']:
        sp['latestDate'] = sorted(sp['data'])[-1]
    return len(found)

# ------------- 계란 / 육계 (distrPrice: 날짜행 한번에) -------------
def collect_distr(doc, key, label, unit, items, idx):
    """items=[(code,name)], idx=[각 code의 td 인덱스]."""
    page = {"egg": "egg/distrPrice.do", "chicken": "chicken/distrPrice.do"}[key]
    t = fetch(page)
    tbl = first_table(t, "산지")
    sp = _species(doc, key, label, unit, "daily", [[c, n] for c, n in items])
    codes = [c for c, _ in items]
    n = 0
    for lbl, tds in data_rows(tbl):
        d = md_to_ymd(lbl)
        if not d or len(tds) < max(idx) + 1:
            continue
        rec = sp['data'].setdefault(d, {"prices": {}})["prices"]
        hit = False
        for c, ix in zip(codes, idx):
            v = em(tds[ix])
            if v is not None:
                rec[c] = {"price": v, "previousPrice": None}
                hit = True
            else:
                rec.setdefault(c, {"price": None, "previousPrice": None})
        if hit:
            n += 1
    _recompute(sp['data'], codes)
    if sp['data']:
        sp['latestDate'] = sorted(sp['data'])[-1]
    return n

# ---------------- 병아리(월별) ----------------
def collect_chick(doc):
    t = fetch("egg/chick.do")
    sp = _species(doc, "chick", "병아리(산란계 초생추)", "원/수", "monthly",
                  [["layer", "산란계 초생추"]])
    n = 0
    tbl = first_table(t, "초생추")
    for lbl, tds in data_rows(tbl):
        mo = ym(lbl)
        if not mo or not tds:
            continue
        v = em(tds[0])
        if v is not None:
            sp['data'][mo] = {"prices": {"layer": {"price": v, "previousPrice": None}}}
            n += 1
    _recompute(sp['data'], ["layer"])
    if sp['data']:
        sp['latestDate'] = sorted(sp['data'])[-1]
    return n

# ---------------- 한국육계협회(chicken.or.kr) ----------------
#  별도 섹션(kpc_*). 다봄(ekapepia) 섹션과 병행 — 추이 비교용.
#  페이지(UTF-8): price_2025.php(육계생계 대/중/소+병아리+종계노계),
#                 price01_2025.php(닭고기 냉장벌크 호별=공장도 + 삼계 호별).
#  sdate/edate GET 으로 기간조회 가능(백필은 backfill_kpc.py).
KPC_BASE = "https://chicken.or.kr/ch_price/"

def kpc_fetch(page, sdate=None, edate=None):
    url = KPC_BASE + page
    if sdate and edate:
        url += "?sdate=%s&edate=%s" % (sdate, edate)
    req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0', 'Referer': 'https://chicken.or.kr/'})
    try:
        with urllib.request.urlopen(req, timeout=25) as r:
            return r.read().decode('utf-8', 'ignore')
    except urllib.error.URLError as e:
        # 공개 가격자료 읽기 — 일부 환경에서 CA 미비로 SSL 검증 실패 시 미검증으로 재시도
        import ssl
        if isinstance(getattr(e, 'reason', None), ssl.SSLError):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with urllib.request.urlopen(req, timeout=25, context=ctx) as r:
                return r.read().decode('utf-8', 'ignore')
        raise

def kpc_rows(htmltext):
    """날짜행만 추출: {YYYY-MM-DD: [값...]} (일자·요일 제외한 값 리스트). '평균'행 제외."""
    out = {}
    for tm in re.finditer(r'<table[^>]*>(.*?)</table>', htmltext, re.S):
        for rm in re.finditer(r'<tr[^>]*>(.*?)</tr>', tm.group(1), re.S):
            cells = [re.sub(r'\s+', ' ', re.sub(r'<[^>]+>', '', c)).strip()
                     for c in re.findall(r'<t[dh][^>]*>(.*?)</t[dh]>', rm.group(1), re.S)]
            if len(cells) < 3:
                continue
            m = re.match(r'^(20\d\d-\d\d-\d\d)$', cells[0])
            if not m:
                continue
            vals = []
            for c in cells[2:]:
                mm = re.search(r'[0-9][0-9,]*', c)
                v = int(mm.group(0).replace(',', '')) if mm else None
                vals.append(v or None)
            out[m.group(1)] = vals
    return out

def kpc_upsert(doc, key, label, unit, items, colmap, pagerows):
    sp = _species(doc, key, label, unit, "daily", [[c, n] for c, n in items], note="한국육계협회 발표")
    codes = [c for c, _ in items]
    n = 0
    for d, vals in pagerows.items():
        rec = sp['data'].setdefault(d, {"prices": {}})["prices"]
        hit = False
        for c in codes:
            ix = colmap[c]
            v = vals[ix] if ix < len(vals) else None
            if v is not None:
                hit = True
            rec[c] = {"price": v, "previousPrice": None}
        if hit:
            n += 1
    _recompute(sp['data'], codes)
    if sp['data']:
        sp['latestDate'] = sorted(sp['data'])[-1]
    return n

def collect_kpc(doc, sdate=None, edate=None):
    r = {}
    live = kpc_rows(kpc_fetch("price_2025.php", sdate, edate))
    r['kpc_live'] = kpc_upsert(doc, "kpc_live", "육계 생계(운반비포함)", "원/kg",
        [("l", "대"), ("m", "중"), ("s", "소")], {"l": 0, "m": 1, "s": 2}, live)
    r['kpc_chick'] = kpc_upsert(doc, "kpc_chick", "병아리(육계·일별)", "원/수",
        [("chick", "병아리")], {"chick": 3}, live)
    fac = kpc_rows(kpc_fetch("price01_2025.php", sdate, edate))
    r['kpc_factory'] = kpc_upsert(doc, "kpc_factory", "닭고기 공장도(냉장·벌크)", "원/kg",
        [("h56", "5-6호"), ("h78", "7-8호"), ("h910", "9-10호"), ("h11", "11호"), ("h12", "12호"), ("h1316", "13-16호")],
        {"h56": 0, "h78": 1, "h910": 2, "h11": 3, "h12": 4, "h1316": 5}, fac)
    r['kpc_samgye'] = kpc_upsert(doc, "kpc_samgye", "삼계", "원/수",
        [("h35", "35호"), ("h40", "40호"), ("h4555", "45~55호"), ("h60", "60호"), ("h65", "65호")],
        {"h35": 6, "h40": 7, "h4555": 8, "h60": 9, "h65": 10}, fac)
    return r

# ---------------- 대한양계협회(poultry.or.kr) ----------------
#  별도 섹션(acpa_*). 한국육계협회(kpc_*)와 병행 — 추이 비교용.
#  육계생계(acpa_live): 지역(서울·부산·대구·광주·전주)×등급(대/중/소).
#    - 회원 로그인(POULTRY_ID/POULTRY_PW Secret) 시: 일일 육계시세(daily_price_info_table.php) 전국 수집.
#      데이터 적으면(<700일) 2년치 백필(limit=730), 이후 최근분만(limit=30).
#    - 로그인 없거나 실패 시: 홈 공개표(서울 대표)만 수집.
#  병아리(acpa_chick): 홈 공개표(회원표엔 병아리 없음).
ACPA_HOME = "https://www.poultry.or.kr/"
ACPA_DAILY = "https://www.poultry.or.kr/bbs/daily_price_info_table.php"
ACPA_MONTH = "https://www.poultry.or.kr/bbs/month_price_info_table.php"
ACPA_INFO  = "https://www.poultry.or.kr/bbs/price_info_table.php"  # 병아리/성계육/중추/토종닭(월별)
ACPA_REGIONS = [("se", "서울"), ("cc", "충청"), ("bs", "부산"), ("dg", "대구"), ("gj", "광주"), ("jj", "전주")]
ACPA_GRADES = [("l", "대"), ("m", "중"), ("s", "소")]
ACPA_EGG_GRADES = [("wang", "왕란"), ("teuk", "특란"), ("dae", "대란"), ("jung", "중란"), ("so", "소란")]
# 월별표 region 파라미터: 1서울 2충청 3부산 4대구 5광주 6전주
ACPA_MREG = [(1, "se"), (2, "cc"), (3, "bs"), (4, "dg"), (5, "gj"), (6, "jj")]
_REGION_BY_NAME = {n: c for c, n in ACPA_REGIONS}

def acpa_fetch(url=ACPA_HOME, opener=None):
    req = urllib.request.Request(url, headers={'User-Agent': 'Mozilla/5.0', 'Referer': ACPA_HOME})
    r = (opener.open(req, timeout=30) if opener else urllib.request.urlopen(req, timeout=30))
    return r.read().decode('utf-8', 'ignore')

class _RowParser(HTMLParser):
    """닫히지 않은 <td>/<tr>도 브라우저처럼 처리(poultry 표는 날짜 셀 </td> 누락)."""
    def __init__(self):
        super().__init__(); self.rows = []; self.cur = None; self.cell = None
    def _flush_cell(self):
        if self.cell is not None and self.cur is not None:
            self.cur.append(' '.join(''.join(self.cell).split()))
        self.cell = None
    def _flush_row(self):
        self._flush_cell()
        if self.cur is not None:
            self.rows.append(self.cur)
        self.cur = None
    def handle_starttag(self, tag, attrs):
        if tag == 'tr':
            self._flush_row(); self.cur = []
        elif tag in ('td', 'th'):
            if self.cur is None: self.cur = []
            self._flush_cell()          # 안 닫힌 이전 셀 먼저 저장
            self.cell = []
    def handle_endtag(self, tag):
        if tag in ('td', 'th'):
            self._flush_cell()
        elif tag == 'tr':
            self._flush_row()
    def handle_data(self, d):
        if self.cell is not None: self.cell.append(d)

def _num(s):
    if not s or s == '-': return None
    m = re.search(r'[0-9][0-9,]*', s)
    return int(m.group(0).replace(',', '')) if m else None

def acpa_home_date(table):
    """홈 '금일 육계시세' 표에 적힌 날짜(예: '12/24') → 'YYYY-MM-DD'. 없으면 None.
    예약 실행이 늦어 자정을 넘기거나 휴일이면 표 날짜와 실행한 날이 다르다. 실행한 날을 쓰면 안 된다."""
    txt = H.unescape(re.sub(r'<[^>]+>', ' ', table))
    m = re.search(r'(?<![\d,/.])(\d{1,2})\s*/\s*(\d{1,2})(?![\d,/.])', txt)
    if not m:
        return None
    mo, dy = int(m.group(1)), int(m.group(2))
    for yr in (KST.year, KST.year - 1):      # 1월 초에 12/31이 보이면 작년으로 본다
        try:
            d = datetime(yr, mo, dy, tzinfo=KST.tzinfo)
        except ValueError:
            continue
        if d <= KST:
            return d.strftime('%Y-%m-%d')
    return None

def acpa_login():
    """POULTRY_ID/POULTRY_PW 있으면 로그인 opener 반환, 아니면 None. 자격증명은 로그에 안 찍음."""
    mid = os.environ.get('POULTRY_ID'); pw = os.environ.get('POULTRY_PW')
    if not (mid and pw):
        return None
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    hdr = {'User-Agent': 'Mozilla/5.0', 'Referer': 'https://www.poultry.or.kr/bbs/login.php'}
    try:
        op.open(urllib.request.Request('https://www.poultry.or.kr/bbs/login.php', headers=hdr), timeout=25).read()
        data = urllib.parse.urlencode({'mb_id': mid, 'mb_password': pw}).encode()
        op.open(urllib.request.Request('https://www.poultry.or.kr/bbs/login_check.php', data=data, headers=hdr), timeout=25).read()
        t = acpa_fetch(ACPA_DAILY + '?limit=5', op)
        ok = ('로그아웃' in t) or ('logout.php' in t)
        print('[acpa] login verify:', 'OK' if ok else 'FAIL', '(resp %d bytes)' % len(t))
        return op if ok else None
    except Exception as e:
        print('[acpa] login error:', type(e).__name__, str(e)[:120])
        return None

def acpa_member_daily(op, limit):
    """회원 일일 육계시세 전국 파싱 → {date: {code: price}} (code=지역_등급)."""
    t = acpa_fetch("%s?date=%s&limit=%d" % (ACPA_DAILY, KST.strftime('%Y-%m-%d'), limit), op)
    p = _RowParser(); p.feed(t)
    out = {}; cur = None
    for cells in p.rows:
        if not cells:
            continue
        dm = re.match(r'^(\d{4}-\d{2}-\d{2})', cells[0])
        if dm:
            cur = dm.group(1)
            region = cells[1] if len(cells) > 1 else None
            base = 2
        elif cells[0] in _REGION_BY_NAME:
            region = cells[0]; base = 1
        else:
            continue
        if cur is None or region not in _REGION_BY_NAME:
            continue
        rc = _REGION_BY_NAME[region]
        rec = out.setdefault(cur, {})
        for gi, (gc, _) in enumerate(ACPA_GRADES):
            ix = base + gi * 2
            rec["%s_%s" % (rc, gc)] = _num(cells[ix]) if ix < len(cells) else None
    return out

def acpa_month(op, months):
    """월별표(region=1~6) 일별시세현황 → 육계(지역_등급)+계란(지역_등급) 수집.
    반환: (live{date:{code:price}}, egg{date:{code:price}}). 월별표라 충청·계란까지 포함."""
    live, egg = {}, {}
    for reg, rc in ACPA_MREG:
        for (y, m) in months:
            try:
                t = acpa_fetch("%s?region=%d&year=%d&month=%d" % (ACPA_MONTH, reg, y, m), op)
            except Exception:
                continue
            p = _RowParser(); p.feed(t)
            for cells in p.rows:
                if len(cells) < 9 or not re.match(r'^\d{1,2}$', cells[0]):
                    continue
                day = int(cells[0])
                if day < 1 or day > 31:
                    continue
                date = "%d-%02d-%02d" % (y, m, day)
                # cells: [일, 왕,특,대,중,소, 대,중,소]
                for i, (gc, _) in enumerate(ACPA_EGG_GRADES):
                    v = _num(cells[1 + i])
                    if v is not None:
                        egg.setdefault(date, {})["%s_%s" % (rc, gc)] = v
                for i, (gc, _) in enumerate(ACPA_GRADES):
                    v = _num(cells[6 + i])
                    if v is not None:
                        live.setdefault(date, {})["%s_%s" % (rc, gc)] = v
    return live, egg

def acpa_info_chick(op, months):
    """병아리/성계육/중추/토종닭 월별표 → 병아리(육용실용계) {date: price}.
    조사일 행: [조사일(YYYY-MM-DD), 육용종계, 육용실용계, ...]. 병아리=육용실용계=cells[2]."""
    out = {}
    for (y, m) in months:
        try:
            t = acpa_fetch("%s?year=%d&month=%d" % (ACPA_INFO, y, m), op)
        except Exception:
            continue
        p = _RowParser(); p.feed(t)
        for cells in p.rows:
            if len(cells) < 3:
                continue
            dm = re.match(r'^(\d{4}-\d{2}-\d{2})', cells[0])
            if not dm:
                continue
            v = _num(cells[2])
            if v is not None:
                out[dm.group(1)] = v
    return out

def collect_acpa(doc):
    r = {}
    # --- 육계생계(지역×등급) ---
    sp = _species(doc, "acpa_live", "육계 생계(대한양계협회)", "원/kg", "daily", [],
                  note="대한양계협회 기준시세")
    data = sp['data']
    # 레거시 단일코드(l/m/s) 정리 → 서울(se_*)로 승계
    for d, day in data.items():
        pr = day.get('prices', {})
        for g in ('l', 'm', 's'):
            if g in pr:
                pr.setdefault('se_' + g, {}).update({'price': pr[g].get('price')})
                del pr[g]
    # 회원 로그인 시 전국 수집(백필 포함)
    print('[acpa] creds present:', bool(os.environ.get('POULTRY_ID')), bool(os.environ.get('POULTRY_PW')))
    op = acpa_login()
    n = 0
    month_egg = {}
    if op:
        # 일일표(5지역 육계): 전국 미보유면 2년 백필, 있으면 최근분
        has_region = any('bs_l' in day.get('prices', {}) for day in data.values())
        limit = 30 if has_region else 730
        member = acpa_member_daily(op, limit)
        for d, codes in member.items():
            rec = data.setdefault(d, {"prices": {}})["prices"]
            for code, v in codes.items():
                rec[code] = {"price": v, "previousPrice": None}
            n += 1
        print('[acpa] member fetched days:', n, '(limit %d)' % limit, '최신', max(member) if member else '없음')
        # 회원표가 들어온 기간인데 회원표에 없는 날짜(휴일 등)는 홈 값을 잘못된 날짜로 저장한 것이다. 지운다
        if member:
            cd = doc.get('species', {}).get('acpa_chick', {}).get('data', {})
            for d in [x for x in data if min(member) <= x <= max(member) and x not in member]:
                if 'prevYear' in data[d].get('prices', {}).get('se_l', {}):      # 홈에서 온 값만
                    print('[acpa] 회원표에 없는 날짜 삭제:', d)
                    del data[d]
                    if 'prevYear' in cd.get(d, {}).get('prices', {}).get('chick', {}):
                        del cd[d]
        # 월별표(6지역 육계+계란, 충청 포함): 계란 미보유면 2년 백필, 있으면 현재+직전월
        egg_sp = doc.get('species', {}).get('acpa_egg', {})
        has_egg = bool(egg_sp.get('data'))
        if has_egg:
            y, m = KST.year, KST.month
            pm = (y, m - 1) if m > 1 else (y - 1, 12)
            months = [pm, (y, m)]
        else:
            months = [(yy, mm) for yy in range(2023, KST.year + 1)
                      for mm in range(1, 13)
                      if not (yy == 2023 and mm < 12) and not (yy == KST.year and mm > KST.month)]
        mlive, month_egg = acpa_month(op, months)
        for d, codes in mlive.items():
            rec = data.setdefault(d, {"prices": {}})["prices"]
            for code, v in codes.items():
                rec[code] = {"price": v, "previousPrice": None}
        print('[acpa] month fetched: 육계 %d일 · 계란 %d일 (months %d)' % (len(mlive), len(month_egg), len(months)),
              '최신 육계', max(mlive) if mlive else '없음', '· 계란', max(month_egg) if month_egg else '없음')
    # 홈 공개표의 최신 서울값(회원표는 약 2주 늦게 올라와 최신 보정). 전일/전월/전년은 표 값 그대로.
    # 날짜는 표에 적힌 날짜를 쓴다. 날짜를 못 읽으면 홈 값을 저장하지 않는다(틀린 날짜로 저장하지 않게).
    home = first_table(acpa_fetch(), "육계시세")
    today = acpa_home_date(home)
    print('[acpa] home date:', today or '못 읽음 — 홈 시세 저장 안 함')
    if today:
        # 예전에 실행한 날로 잘못 저장한 값 정리: 홈 표보다 뒤 날짜는 있을 수 없다
        for key in ('acpa_live', 'acpa_chick'):
            dd = doc.get('species', {}).get(key, {}).get('data', {})
            for d in [x for x in dd if x > today]:
                print('[acpa] 잘못된 날짜 삭제:', key, d)
                del dd[d]
    hrows = {lbl: [em(tds[0]), em(tds[1]), em(tds[2]), em(tds[3])]
             for lbl, tds in data_rows(home) if lbl in ("대", "중", "소") and len(tds) >= 4}
    today_home = {}
    if today and any(v[0] is not None for v in hrows.values()):
        rec = data.setdefault(today, {"prices": {}})["prices"]
        for gc, gn in ACPA_GRADES:
            if hrows.get(gn) and hrows[gn][0] is not None:
                v = hrows[gn]
                today_home["se_" + gc] = {"price": v[0], "previousPrice": v[1],
                                          "prevMonth": v[2], "prevYear": v[3]}
                rec["se_" + gc] = dict(today_home["se_" + gc])
    # 데이터 있는 지역×등급만 items(서울·대구·전주=대중소, 부산·광주=대만 등 자동)
    present = set()
    for day in data.values():
        present.update(k for k, vv in day.get('prices', {}).items() if vv.get('price') is not None)
    sp['items'] = [["%s_%s" % (rc, gc), "%s %s" % (rn, gn)]
                   for rc, rn in ACPA_REGIONS for gc, gn in ACPA_GRADES
                   if ("%s_%s" % (rc, gc)) in present]
    codes_all = [it[0] for it in sp['items']]
    _recompute(data, codes_all)
    # 오늘 서울은 홈 표의 실제 전일/전월/전년 보존(_recompute 덮어쓰기 복원)
    if today_home and today in data:
        data[today]["prices"].update({k: dict(v) for k, v in today_home.items()})
    if data:
        sp['latestDate'] = sorted(data)[-1]
    r['acpa_live'] = n if op else 0
    # --- 병아리(acpa_chick): 월별표(육용실용계) 과거이력 + 홈표 '오늘' 보정 ---
    hb = home
    brows = {lbl: [em(tds[0]), em(tds[1]), em(tds[2]), em(tds[3])]
             for lbl, tds in data_rows(hb) if lbl == "병아리" and len(tds) >= 4}
    spc = _species(doc, "acpa_chick", "병아리(대한양계협회)", "원/수", "daily",
                   [["chick", "병아리"]], note="대한양계협회 기준시세")
    cdata = spc['data']
    # 월별표 병아리(육용실용계) 이력: 미보유면 2년 백필, 있으면 현재+직전월
    if op:
        has_hist = sum(1 for d in cdata if 'chick' in cdata[d].get('prices', {})) > 3
        if has_hist:
            y, m = KST.year, KST.month
            pm = (y, m - 1) if m > 1 else (y - 1, 12)
            cmonths = [pm, (y, m)]
        else:
            cmonths = [(yy, mm) for yy in range(2023, KST.year + 1)
                       for mm in range(1, 13)
                       if not (yy == 2023 and mm < 12) and not (yy == KST.year and mm > KST.month)]
        hist = acpa_info_chick(op, cmonths)
        for d, v in hist.items():
            cdata.setdefault(d, {"prices": {}})["prices"]["chick"] = {"price": v, "previousPrice": None}
        print('[acpa] 병아리 이력 fetched:', len(hist), '일 (months %d)' % len(cmonths), '최신', max(hist) if hist else '없음')
    # 홈표 '오늘'(회원표보다 최신). 전일/전월/전년은 홈 값 보존
    chick_today = None
    if today and "병아리" in brows and brows["병아리"][0] is not None:
        v = brows["병아리"]
        chick_today = {"price": v[0], "previousPrice": v[1], "prevMonth": v[2], "prevYear": v[3]}
        cdata.setdefault(today, {"prices": {}})["prices"]["chick"] = dict(chick_today)
    _recompute(cdata, ["chick"])
    if chick_today and today in cdata:
        cdata[today]["prices"]["chick"] = dict(chick_today)
    if cdata:
        spc['latestDate'] = sorted(cdata)[-1]
    r['acpa_chick'] = len(cdata)
    # --- 계란(acpa_egg) 6지역 전등급(월별표) ---
    spe = _species(doc, "acpa_egg", "계란(대한양계협회)", "원/10개", "daily", [],
                   note="대한양계협회 기준시세")
    edata = spe['data']
    for d, codes in month_egg.items():
        rec = edata.setdefault(d, {"prices": {}})["prices"]
        for code, v in codes.items():
            rec[code] = {"price": v, "previousPrice": None}
    epresent = set()
    for day in edata.values():
        epresent.update(k for k, vv in day.get('prices', {}).items() if vv.get('price') is not None)
    spe['items'] = [["%s_%s" % (rc, gc), "%s %s" % (rn, gn)]
                    for rc, rn in ACPA_REGIONS for gc, gn in ACPA_EGG_GRADES
                    if ("%s_%s" % (rc, gc)) in epresent]
    _recompute(edata, [it[0] for it in spe['items']])
    if edata:
        spe['latestDate'] = sorted(edata)[-1]
    r['acpa_egg'] = len(month_egg)
    return r

# ---------------- 공통 ----------------
def _species(doc, key, label, unit, freq, items, note=""):
    sp = doc.setdefault('species', {}).setdefault(key, {})
    sp['label'] = label
    sp['unit'] = unit
    sp['freq'] = freq
    sp['items'] = items
    if note:
        sp['note'] = note
    sp.setdefault('data', {})
    return sp

def _recompute(data, keys):
    """previousPrice(직전 수록 시점 가격) 재계산. 날짜 정렬은 _sort_section 이 담당."""
    prev = {k: None for k in keys}
    for ds in sorted(data.keys()):
        pr = data[ds]['prices']
        for k in keys:
            if k not in pr:
                pr[k] = {"price": None, "previousPrice": None}
            pr[k]['previousPrice'] = prev[k]
            if pr[k].get('price') is not None:
                prev[k] = pr[k]['price']

def _sort_section(data):
    return {ds: data[ds] for ds in sorted(data.keys())}

def main():
    doc = json.load(open(PRICE_FILE, encoding='utf-8'))
    doc['_안내'] = ("축산물 산지가격 통합 파일(다봄 실측). 소는 top-level data, "
                   "그 외 축종은 species.<축종>.data 에 저장. 단위는 축종마다 다름.")
    r = {}
    r['cow'] = collect_cow(doc)
    r['pig'] = collect_pig(doc)
    r['egg'] = collect_distr(doc, "egg", "계란(산란계)", "원/30개",
                             [("origin", "산지가격"), ("wholesale", "도매가격"),
                              ("consumer", "소비자가격")], idx=[0, 2, 4])
    r['chicken'] = collect_distr(doc, "chicken", "육계", "원/kg",
                                 [("origin", "산지(생계유통 대)"), ("wholesale", "도매(10호)"),
                                  ("retail", "소매")], idx=[0, 2, 4])
    r['chick'] = collect_chick(doc)
    r.update(collect_kpc(doc))   # 한국육계협회: kpc_live·kpc_chick·kpc_factory·kpc_samgye
    r.update(collect_acpa(doc))  # 대한양계협회: acpa_live·acpa_chick

    # 섹션별 날짜 정렬 적용
    doc['data'] = _sort_section(doc.get('data', {}))
    for k, sp in doc.get('species', {}).items():
        sp['data'] = _sort_section(sp.get('data', {}))
        sp['updatedAt'] = KST.strftime('%Y-%m-%dT%H:%M:%S+09:00')
    doc['updatedAt'] = KST.strftime('%Y-%m-%dT%H:%M:%S+09:00')

    json.dump(doc, open(PRICE_FILE, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)
    print("[ok] 반영:", r)
    for k in ['pig', 'egg', 'chicken', 'chick', 'kpc_live', 'kpc_chick', 'kpc_factory', 'kpc_samgye', 'acpa_live', 'acpa_egg', 'acpa_chick']:
        sp = doc['species'].get(k, {})
        print(f"  {k}: {len(sp.get('data', {}))}건, 최신 {sp.get('latestDate')}")
    print(f"  cow: {len(doc['data'])}일, 최신 {doc.get('latestDate')}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
