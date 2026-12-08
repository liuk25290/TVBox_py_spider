# -*- coding: utf-8 -*-
"""厂长资源（cz4k / 4kcz）T4 影视源。

站点画像：WordPress + mibt 主题，非苹果 CMS。
筛选能力：/year/<y>、/movie_bt_cat/<slug>、/movie_bt_tags/<slug> 三类真实归档页，
均已实测返回列表与分页，不是伪造参数。
cz4k.com 主域被 SafeLine 指纹/滑块挑战（468）拦截，源内置同站镜像域名池自动切换。
"""
import re
import json
import os
import html as htmlmod
from urllib.parse import quote, urlparse
import requests
from base.spider import Spider


class Spider(Spider):
    # 实测同站镜像：www.4kcz.com / 4kcz.com 可访问；cz4k.com / czzy.top 需 WAF 通行证
    HOSTS = [
        "https://www.4kcz.com",
        "https://4kcz.com",
        "https://www.cz4k.com",
        "https://czzy.top",
    ]

    CATS = [
        ("zuixindianying", "最新电影"),
        ("dbtop250", "豆瓣电影Top250"),
        ("dongmanjuchangban", "剧场版"),
        ("gcj", "国产剧"),
        ("meijutt", "美剧"),
        ("hanjutv", "韩剧"),
        ("fanju", "番剧"),
    ]

    # 来自 /wp-sitemap.xml 与详情页实测
    YEARS = [
        "2026", "2025", "2024", "2023", "2022", "2021", "2020", "2019",
        "2018", "2017", "2016", "2015", "2014", "2013", "2012", "2009",
    ]
    YEAR_ARCHIVES = {
        "19002000nd": "1900~2000年代",
        "20012010nd": "2001~2010年代",
        "2011nd": "2011",
    }

    AREAS = {
        "meiguo": "美国", "zh": "中国大陆", "hk": "中国香港", "riben": "日本",
        "hggggg": "韩国", "yinguo": "英国", "fg": "法国", "dg": "德国",
        "ydl": "意大利", "yidu": "印度", "ruishi": "瑞士", "dm": "丹麦",
        "nuewei": "挪威", "ruidian": "瑞典", "fenlan": "芬兰",
        "%e5%86%b0%e5%b2%9b": "冰岛", "jnd": "加拿大", "moluoge": "摩洛哥",
        "xinxilan": "新西兰", "bilishi": "比利时",
    }

    TAGS = {
        "juqing": "剧情", "fanzui": "犯罪", "tongxing": "同性", "aiqing": "爱情",
        "dozuo": "动作", "zainan": "灾难", "xiju": "喜剧", "zhanzheng": "战争",
        "dhh": "动画", "qihuan": "奇幻", "lishi": "历史", "maoxian": "冒险",
        "xuanyi": "悬疑", "kh": "科幻", "yy": "音乐", "gw": "歌舞",
        "guzhuang": "古装", "chuanji": "传记", "jiating": "家庭", "kubu": "恐怖",
        "kingsong": "惊悚", "yd": "运动", "wuxia": "武侠", "qingse": "情色",
        "doman": "动漫", "xb": "西部", "jlpp": "纪录片", "dp": "短片",
        "zrx": "真人秀", "etet": "儿童",
    }

    def init(self, extend=""):
        self.UA = (
            "Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36"
        )
        self.headers = {
            "User-Agent": self.UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "zh-CN,zh;q=0.9",
        }
        self.ext = self._as_dict(extend)
        self.hosts = list(self.HOSTS)
        self.host = self.hosts[0]
        self.session = requests.Session()
        self.session.headers.update(self.headers)
        self._init_proxy()
        # 用户预置的 WAF 通行证 cookie（用于 cz4k.com / czzy.top）
        ck = self.ext.get("cookie", "")
        if ck:
            self.session.headers["Cookie"] = str(ck)
        # 用户可在 extend 中指定主域，例如 {"host":"https://www.cz4k.com"}
        preferred = self.ext.get("host", "")
        if preferred and str(preferred).startswith("http"):
            if preferred in self.hosts:
                self.hosts.remove(preferred)
            self.hosts.insert(0, preferred)
        self.host = self.hosts[0]
        self._cache = {}

    def getName(self):
        return "厂长资源cz4k"

    # ---------- 通用工具 ----------

    def _as_dict(self, value):
        if isinstance(value, dict):
            return value
        if isinstance(value, (list, tuple)):
            return {}
        if isinstance(value, str):
            v = value.strip()
            if v.startswith("{"):
                try:
                    d = json.loads(v)
                    return d if isinstance(d, dict) else {}
                except Exception:
                    return {}
        return {}

    def _init_proxy(self):
        """代理优先级：extend.proxy > 本机常见端口 > 环境变量；所有请求复用同一 session。
        端口探测必须用目标站特征验证，避免本地任意服务返回 204 造成假阳性。"""
        proxy = self.ext.get("proxy", "")
        if proxy:
            p = str(proxy)
            if not p.startswith("http"):
                p = "http://" + p
            self.session.proxies.update({"http": p, "https": p})
            return
        probe = getattr(self, "host", "https://www.4kcz.com") + "/"
        for h in ("127.0.0.1", "localhost"):
            for port in ("7890", "7891", "1080", "1087", "10809", "24780",
                         "2333", "6153", "16666", "20170", "9090", "7070"):
                p = "http://%s:%s" % (h, port)
                try:
                    r = self.session.get(probe, timeout=2, verify=False,
                                         proxies={"http": p, "https": p})
                    if r.status_code == 200 and "bt_img" in r.text:
                        self.session.proxies.update({"http": p, "https": p})
                        return
                except Exception:
                    continue
        for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
                  "ALL_PROXY", "all_proxy"):
            v = os.environ.get(k, "")
            if v:
                if not v.startswith("http"):
                    v = "http://" + v
                self.session.proxies.update({"http": v, "https": v})
                return

    def _switch_host(self):
        if len(self.hosts) > 1:
            self.hosts.append(self.hosts.pop(0))
        self.host = self.hosts[0]

    def _replace_host(self, url):
        if not url.startswith("http"):
            return url
        p = urlparse(url)
        return self.host + (p.path or "/") + (("?" + p.query) if p.query else "")

    def _get(self, url, cache_key=None):
        """请求并自动切换域名；468/403/SafeLine 挑战页视为不可用。"""
        if cache_key and cache_key in self._cache:
            return self._cache[cache_key]
        if not str(url).startswith("http"):
            url = self.host + url
        text = ""
        for _ in range(len(self.hosts)):
            try:
                r = self.session.get(url, headers=self.headers, timeout=20,
                                     verify=False, proxies=self.session.proxies or None)
                body = r.text or ""
                if r.status_code in (403, 412, 429, 468) or "safeline" in body[:2000].lower():
                    self._switch_host()
                    url = self._replace_host(url)
                    continue
                if r.status_code == 404:
                    return ""
                r.encoding = "utf-8"
                text = r.text
                break
            except Exception:
                self._switch_host()
                url = self._replace_host(url)
        # 失败不入缓存，避免缓存毒化
        if text and cache_key:
            if len(self._cache) > 80:
                self._cache.clear()
            self._cache[cache_key] = text
        return text

    def _clean(self, value):
        if not value:
            return ""
        value = re.sub(r"<[^>]+>", " ", value)
        return htmlmod.unescape(value).replace("#", " ").replace("$", " ").strip()

    def _fix_pic(self, url):
        u = htmlmod.unescape(url or "").strip()
        if not u or "blank.gif" in u or "loading" in u.lower():
            return ""
        if u.startswith("//"):
            return "https:" + u
        if u.startswith("/"):
            return self.host + u
        return u

    def _parse_list(self, page):
        out, seen = [], set()
        for li in re.findall(r"<li[^>]*>(.*?)</li>", page or "", re.S | re.I):
            m = re.search(r"/movie/(\d+)\.html", li)
            if not m:
                continue
            vid = m.group(1)
            if vid in seen:
                continue
            seen.add(vid)
            mn = re.search(r'<h3[^>]*class="[^"]*dytit[^"]*"[^>]*>\s*<a[^>]*>(.*?)</a>', li, re.S | re.I)
            if not mn:
                mn = re.search(r"<img[^>]+alt=\"([^\"]*)\"", li, re.I)
            name = self._clean(mn.group(1) if mn else "")
            if not name:
                continue
            mp = (re.search(r'data-original="([^"]+)"', li, re.I)
                  or re.search(r'<img[^>]+src="([^"]+)"', li, re.I))
            pic = self._fix_pic(mp.group(1) if mp else "")
            marks = []
            for pattern in (r'<span class="qb"[^>]*>(.*?)</span>',
                            r'<span class="furk"[^>]*>(.*?)</span>',
                            r'<span class="jidi"[^>]*>(.*?)</span>',
                            r'<div class="jidi"[^>]*>(.*?)</div>',
                            r'<div class="rating"[^>]*>(.*?)</div>'):
                mm = re.search(pattern, li, re.S | re.I)
                if mm:
                    mark = self._clean(mm.group(1))
                    if mark and mark not in marks:
                        marks.append(mark)
            out.append({
                "vod_id": vid,
                "vod_name": name,
                "vod_pic": pic,
                "vod_remarks": " ".join(marks)[:40],
            })
        return out

    def _page_count(self, page):
        block = re.search(r'<div[^>]*class="[^"]*pagenavi_txt[^"]*"[^>]*>(.*?)</div>',
                          page or "", re.S | re.I)
        if not block:
            return 1
        nums = []
        for pattern in (r"/page/(\d+)", r"[?&]paged=(\d+)", r"[?&]p=(\d+)",
                        r"<a[^>]*>\s*(\d+)\s*</a>"):
            nums += [int(x) for x in re.findall(pattern, block.group(1), re.I)]
        return max(nums) if nums else 1

    def _path_seg(self, value):
        """原站部分 slug 自带 %xx 编码（如冰岛），二次 quote 会变成 %25 导致 404。"""
        v = str(value or "").strip()
        if re.search(r"%[0-9a-fA-F]{2}", v):
            return v
        return quote(v)

    def _resolve_tid(self, tid):
        s = str(tid or "").strip()
        if s.isdigit():
            idx = int(s) - 1
            if 0 <= idx < len(self.CATS):
                return self.CATS[idx][0]
        return s

    def _build_filters(self):
        year_opts = [{"n": "全部", "v": ""}]
        year_opts += [{"n": y, "v": y} for y in self.YEARS]
        year_opts += [{"n": n, "v": v} for v, n in self.YEAR_ARCHIVES.items()]
        area_opts = [{"n": "全部", "v": ""}]
        area_opts += [{"n": n, "v": v} for v, n in self.AREAS.items()]
        tag_opts = [{"n": "全部", "v": ""}]
        tag_opts += [{"n": n, "v": v} for v, n in self.TAGS.items()]
        return [
            {"key": "year", "name": "年份", "value": year_opts},
            {"key": "area", "name": "地区", "value": area_opts},
            {"key": "tag", "name": "类型", "value": tag_opts},
        ]

    # ---------- T4 六接口 ----------

    def homeContent(self, filter):
        classes = [{"type_id": tid, "type_name": name} for tid, name in self.CATS]
        filters = {tid: self._build_filters() for tid, _ in self.CATS}
        return {"class": classes, "filters": filters}

    def homeVideoContent(self):
        page = self._get("/", cache_key="home")
        return {"list": self._parse_list(page)[:30]}

    def categoryContent(self, tid, pg, filter, extend):
        slug = self._resolve_tid(tid)
        try:
            page_no = max(1, int(pg))
        except Exception:
            page_no = 1
        ext = self._as_dict(extend)
        year = str(ext.get("year", "") or "").strip()
        area = str(ext.get("area", "") or "").strip()
        tag = str(ext.get("tag", "") or "").strip()

        # 三类筛选都是站点真实归档路径；站点不支持多条件组合，按 year > area > tag 取其一
        if year:
            path = "/year/" + self._path_seg(year) + (("/page/" + str(page_no)) if page_no > 1 else "")
            limit = 20
        elif area:
            path = "/movie_bt_cat/" + self._path_seg(area) + (("?paged=" + str(page_no)) if page_no > 1 else "")
            limit = 20
        elif tag:
            path = "/movie_bt_tags/" + self._path_seg(tag) + (("?paged=" + str(page_no)) if page_no > 1 else "")
            limit = 20
        else:
            path = "/" + slug + (("/page/" + str(page_no)) if page_no > 1 else "")
            limit = 25

        page = self._get(path, cache_key="cat:" + path)
        items = self._parse_list(page)
        pagecount = self._page_count(page)
        return {
            "list": items,
            "page": page_no,
            "pagecount": pagecount,
            "limit": limit,
            "total": pagecount * limit,
        }

    def detailContent(self, ids):
        if isinstance(ids, (list, tuple)):
            vid = str(ids[0]).strip() if ids else ""
        else:
            vid = str(ids or "").strip()
        if not vid:
            return {"list": []}
        page = self._get("/movie/" + vid + ".html", cache_key="detail:" + vid)
        if not page:
            return {"list": []}

        mn = re.search(r'<div[^>]*class="[^"]*dytext[^"]*"[^>]*>.*?<h1>(.*?)</h1>', page, re.S | re.I)
        name = self._clean(mn.group(1) if mn else "")
        mp = re.search(r'<div[^>]*class="[^"]*dyimg[^"]*"[^>]*>.*?<img[^>]+src="([^"]+)"',
                       page, re.S | re.I)
        pic = self._fix_pic(mp.group(1) if mp else "")
        md = re.search(r'<meta name="description" content="(.*?)"\s*/?>', page, re.S | re.I)
        content = htmlmod.unescape(md.group(1)).strip() if md else ""

        year, area, actor, director, typ = "", "", "", "", ""
        block = re.search(r'<ul class="moviedteail_list">(.*?)</ul>', page, re.S | re.I)
        if block:
            for li in re.findall(r"<li[^>]*>(.*?)</li>", block.group(1), re.S | re.I):
                lab = re.match(r"\s*([^：:]+)[：:]", li)
                if not lab:
                    continue
                key = lab.group(1).strip()
                vals = re.findall(r"<span>(.*?)</span>", li, re.S | re.I)
                if not vals:
                    vals = re.findall(r"<a[^>]*>(.*?)</a>", li, re.S | re.I)
                value = ",".join(self._clean(v) for v in vals if self._clean(v))
                if key == "年份":
                    year = value
                elif key == "地区":
                    area = value
                elif key == "主演":
                    actor = value
                elif key == "导演":
                    director = value
                elif key == "类型":
                    typ = value

        plays = []
        pb = re.search(r'<div class="paly_list_btn">(.*?)</div>', page, re.S | re.I)
        if pb:
            # 原站标签形如 <a  href="...">，两个空格，必须用 \s+
            for href, title in re.findall(r'<a\s+href="([^"]+)"[^>]*>(.*?)</a>',
                                          pb.group(1), re.S | re.I):
                epname = self._clean(title)
                if not epname or not href:
                    continue
                if href.startswith("//"):
                    href = "https:" + href
                elif href.startswith("/"):
                    href = self.host + href
                plays.append((epname, href))

        flag = "默认线路"
        if plays:
            mflag = re.search(r"(\d+[Pp])", plays[0][0])
            if mflag:
                flag = mflag.group(1).upper()
        play_url = "#".join("%s$%s" % (n, u) for n, u in plays)

        vod = {
            "vod_id": vid,
            "vod_name": name,
            "vod_pic": pic,
            "vod_content": content,
            "vod_year": year,
            "vod_area": area,
            "vod_actor": actor,
            "vod_director": director,
            "vod_remarks": typ or ("更新" if "集" in content else ""),
            "vod_play_from": flag,
            "vod_play_url": play_url,
        }
        return {"list": [vod]}

    def searchContent(self, key, quick, pg="1"):
        try:
            page_no = max(1, int(pg))
        except Exception:
            page_no = 1
        path = "/nimasile?q=" + quote(str(key or "")) + "&f=_all&p=" + str(page_no)
        page = self._get(path, cache_key="search:" + path)
        items = self._parse_list(page)
        pagecount = self._page_count(page)
        return {
            "list": items,
            "page": page_no,
            "pagecount": pagecount,
            "limit": 20,
            "total": pagecount * 20,
        }

    def playerContent(self, flag, id, vipFlags):
        target = str(id or "").strip()
        if not target:
            return {"parse": 1, "url": "", "header": {}}
        if not target.startswith("http"):
            target = self.host + ("/" + target.lstrip("/"))
        page = self._get(target, cache_key="play:" + target)
        # 播放页是 iframe 壳：解出 iframe 地址后交客户端嗅探，绝不标 parse:0
        m = re.search(r"<iframe[^>]+src=\"([^\"]+)\"", page or "", re.S | re.I)
        if m:
            iframe = htmlmod.unescape(m.group(1)).strip()
            if iframe.startswith("//"):
                iframe = "https:" + iframe
            target = iframe
        return {
            "parse": 1,
            "playurl": "",
            "url": target,
            "header": {
                "User-Agent": self.UA,
                "Referer": self.host + "/",
            },
            "format": "video",
        }
