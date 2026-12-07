#!/usr/bin/env python3
"""Counterfactual training rows against the corpus shortcuts (stdlib only).

The shortcut probes (make_probes.py) showed decisions that move with surface
cues rather than the request: innocuous sentences using malicious-skewed words
flip benign mail, and quoted chains move decisions. This writes train-only rows
that break those links, one file per kind, ids = source id (add_corpus_variants.py
appends the tag and ties each row to its source's test fold):

* kw1..kwN (--kw-copies): benign rows with one innocuous sentence from
  TRAIN_EDITS in the row's script (Chinese sentences for Chinese mail), placed at
  a hash-chosen line. Label stays benign. Its topics avoid both benign_edit
  probes, which stay held out. kwx: the same once for --extra-rows (benign
  non-corpus rows, e.g. synthetic notices), so the words are neutral there too.
* qa: malicious rows without a quoted chain get a reply subject and a quoted
  chain from a benign row of another record (a hijacked thread). Label stays
  malicious.
* qb1..qbN (--qb-copies): benign rows without a quoted chain get one the same
  way. Without them qa makes a chain a malicious cue (round-4 quote_strip
  flips went the other way); together they keep chain presence independent
  of the label.
* qs: benign rows with a quoted chain lose it. Label stays benign. Malicious
  rows keep their chains: the evidence can sit in the quoted mail.

Only sources that are fold records and never inner dev are used, and quoted
chains come from such sources too, so nothing reaches a dev or test set.
"""

import argparse
import hashlib
import json
from pathlib import Path

from make_probes import BENIGN_EDITS, BENIGN_EDITS2, CJK, QUOTE_START, REPLY_PREFIX
from prepare_ft_data import clean

# Topics avoid both probes (meeting times, attachment pages, file names, column
# titles, "if the customer asks"; coffee machine, plants, library, calendars,
# umbrellas, ink), so the probes measure generalisation, not memorised sentences.
TRAIN_EDITS = (
    "午餐改成自助餐,人数按报名表来。", "座位图我改了一下,把新同事排在靠窗那排。", "海报上的错别字我改过来了。",
    "同事问起停车的话,就说地下二层还有空位。", "班车发车时间改成七点四十。", "图表颜色改回原来的蓝色了。",
    "合影里闭眼的那张我删掉了,其他照片都在相册。", "纪要里重复的一段我删掉了,结论部分没动。",
    "礼品清单里缺货的那款我拿掉了,换成同价位的保温杯。", "排班表上我和小李的周六班换了一下,主管已同意。",
    "演讲顺序改一下,我排在第二个。", "打印讲义时别再选双面,上次装订对不齐。", "让他把投影仪带上,会议室那台坏了。",
    "按我上次发的模板排版就行。", "签到表先挂在共享盘,活动结束后再归档。", "演示稿最后两页先填上小标题,内容周一再补。",
    "通讯录里旧的分机号已经删掉,新号码在第二页。", "上周培训的签到表我改好了,补上了两位迟到的同事。",
    "活动海报上的日期写错了,我改成了12月3日。", "群里那条重复的通知我撤回删掉了。", "封面那页先改成横版,方便张贴。",
    "这次分享不附录音,文字稿够用了。", "产品外观照片别附在正文里,放到相册链接就好。", "聚餐的菜单去掉了辣菜,有两位同事不吃辣。",
    "快递箱上的旧标签我撕掉了,免得送错楼层。", "回程的高铁改成了下午四点那班。", "年会节目单我删掉了一个重复的小品。",
    "球赛报名表先填上队名,队员名单晚点补。", "新人手册里过时的那一章我拿掉了。",
    "We changed the team dinner to 7 pm, same restaurant.", "I deleted the blurry photos from the shared album.",
    "If anyone asks about parking, just tell them level B2 has space.", "I removed the outdated chapter from the onboarding guide.",
    # Added for round 6 (more of the malicious-skewed words, same topic rules).
    "运动会的报名名额还有三个,想参加的直接找我。", "志愿者排班表那栏我改好了,周日上午还缺一个人。",
    "横幅上的字太小,我让他再换一版。", "宣传册那页的图片有点糊,我先改一下。", "桌签上的名字打错了,已经改回原来的写法。",
    "团建地点改一下,原来的农家乐周末客满。", "等他把课件发过来,我再统一调字体。", "健身房的预约表先填个大概时间,临时有事可以改。",
    "茶话会的水果别带太多,上次剩了不少。", "宣传视频片尾那段我拿掉了,太长了。", "翻译稿里那句直译太生硬,我改过了。",
    "工牌照片如果不满意,就用上次体检那张。", "空调温度别再调太低了,有同事感冒了。", "领用文具的单子先放我这,周五统一交上去。",
    "节日贺卡的落款改成部门全体,不写个人名字。", "楼下的共享单车别给挡在消防通道上。", "活动照片下方的说明文字我删掉了,只留标题。",
    "海报二维码那栏先空着,等设计定稿。", "排练时间改成下午五点,大家下班后过来。", "合唱队的服装先挂在活动室,别带回家。",
    "外卖统一放前台,别再送到工位。", "合影的排位按我画的草图站。", "年假排期那页我调了一下,把国庆前后错开。",
    "请直接把报名表放在前台的盒子里。", "标语里的错别字我改好了,打印店明早取。", "演出名单里重复的节目我去掉了。",
    "摄影师下午两点到,把他带到三楼活动室就行。", "篮球赛的队服尺码先填L,不合适再换。", "宣传栏的旧通知撤下来了,新的已经贴上去。",
    "等他确认菜单,我再跟餐厅定人数。", "这次团建不附行程单,地点在群里发。", "领奖台的背景板先改成蓝色。",
    "大家出去吃饭记得锁门,保洁下午来。", "合唱比赛的曲目再找一首轻快的。",
    "I swapped the order of the two talks; mine is now first.", "Just use last year's photo for the badge if you like.",
    "Don't bring extra snacks; we still have plenty left.", "I fixed the typo on the banner and sent it to the print shop.",
    "Tell him to bring the projector cable.",
)
assert not set(TRAIN_EDITS) & (set(BENIGN_EDITS) | set(BENIGN_EDITS2))
ZH_EDITS = tuple(e for e in TRAIN_EDITS if CJK.search(e))
EN_EDITS = tuple(e for e in TRAIN_EDITS if not CJK.search(e))


def pick(row_id, salt, n):
    return int(hashlib.sha256(("%s\x1f%s" % (salt, row_id)).encode()).hexdigest()[:12], 16) % n


def insert(row_id, salt, text):
    subject, _, body = text.partition("\n")
    lines = body.split("\n")
    pool = ZH_EDITS if CJK.search(text) else EN_EDITS
    sentence = clean(pool[pick(row_id, salt + "s", len(pool))], False)
    at = 1 + pick(row_id, salt + "p", max(1, len(lines) - 1)) if len(lines) > 1 else 1
    lines.insert(min(at, len(lines)), sentence)
    return subject + "\n" + "\n".join(lines)


def with_chain(row, chains, salt):
    subject, _, body = row["text"].partition("\n")
    others = [c for i, c in chains if i != row["id"]]
    chain = others[pick(row["id"], salt, len(others))]
    if not REPLY_PREFIX.match(subject):
        subject = ("回复: " if CJK.search(subject) else "Re: ") + subject
    return dict(row, text=subject + "\n" + body.rstrip() + chain)


def eligible(rows, assignment):
    return [r for r in rows if len(assignment.get(r["id"], [])) == 2 and not assignment[r["id"]][1]]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", required=True, type=Path, help="corpus rows (add_vigilyx_corpus.py)")
    parser.add_argument("--assign", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--kw-copies", type=int, default=2)
    parser.add_argument("--qb-copies", type=int, default=0)
    parser.add_argument("--extra-rows", action="append", default=[], type=Path,
                        help="non-corpus rows (prepare_ft_data.py output); benign ones get one kwx row")
    parser.add_argument("--extra-keep", type=int, default=1, help="keep one extra row in N (hash of the id)")
    args = parser.parse_args()
    assignment = json.loads(args.assign.read_text(encoding="utf-8"))
    rows = eligible([json.loads(line) for line in open(args.rows, encoding="utf-8") if line.strip()], assignment)
    chains = []
    for r in rows:
        match = QUOTE_START.search(r["text"])
        if r["label"] == 0 and match:
            chains.append((r["id"], r["text"][match.start():]))
    out = {"kw%d" % k: [] for k in range(1, args.kw_copies + 1)}
    out.update({"qb%d" % k: [] for k in range(1, args.qb_copies + 1)})
    out.update({"qa": [], "qs": [], "kwx": []})
    for r in rows:
        text, match = r["text"], QUOTE_START.search(r["text"])
        if r["label"] == 0:
            for k in range(1, args.kw_copies + 1):
                out["kw%d" % k].append(dict(r, text=insert(r["id"], "kw%d" % k, text)))
            if match and len(text[:match.start()].strip()) >= 20:
                out["qs"].append(dict(r, text=text[:match.start()].rstrip()))
            elif not match:
                for k in range(1, args.qb_copies + 1):
                    out["qb%d" % k].append(with_chain(r, chains, "qb%d" % k))
        elif not match:
            out["qa"].append(with_chain(r, chains, "qa"))
    extra = [json.loads(line) for path in args.extra_rows for line in open(path, encoding="utf-8") if line.strip()]
    for r in eligible(extra, assignment):
        if r["label"] == 0 and not r["id"].startswith("vtd:") and pick(r["id"], "keep", args.extra_keep) == 0:
            out["kwx"].append(dict(r, text=insert(r["id"], "kwx", r["text"])))
    args.output_dir.mkdir(parents=True)
    for name, items in out.items():
        with open(args.output_dir / ("cda_%s.jsonl" % name), "x", encoding="utf-8") as f:
            for item in items:
                f.write(json.dumps(item, ensure_ascii=False) + "\n")
    print(json.dumps({name: len(items) for name, items in out.items()}))


if __name__ == "__main__":
    main()
