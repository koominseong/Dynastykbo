# -*- coding: utf-8 -*-
"""타석 단위 경기 시뮬레이션 (v0.43).

정규시즌 한 경기를 타석 단위로 진행해 실제 박스스코어를 만든다.
- 타석 결과: 볼넷·삼진·홈런·3루타·2루타·안타·범타(땅볼/뜬공). 타자의 컨택·장타·선구·주루와
  투수의 구위·제구·구종, 투구 수에 따른 피로가 확률에 반영된다.
- 주자 진루, 도루, 병살, 희생플라이, 득점·타점, 자책점(책임 투수 기준)을 기록한다.
- 선발은 체력에 따른 투구 수 한도까지, 이후 상황(점수 차·이닝)에 따라 추격조·필승조·마무리를 쓴다.
- 승·패·세이브·홀드를 KBO 공식 기록 방식에 가깝게 판정한다.

목표 리그 평균(KBO 최근 시즌 수준): 타율 .265 전후, 경기당 팀 득점 4.6~5.0, 홈런 팀 경기당 0.8,
삼진율 19%, 볼넷률 9%, 평균자책점 4.3 전후. 수치는 게임 밸런스용 기본안이다.
"""
import math
import random

PITCHERS = ("SP", "RP", "CP")

# 평균 타자 vs 평균 투수의 타석당 결과 확률 (나머지는 범타)
BASE_RATES = {"BB": 0.090, "K": 0.192, "HR": 0.019, "3B": 0.004, "2B": 0.046, "1B": 0.156}
SKILL_MID = 65.0


def skill(p, key):
    return float((p.get("skills") or {}).get(key, p.get("ovr", 60)))


def factor(value, scale, sign=1):
    """능력치가 평균(65)에서 벗어난 만큼 확률 배수를 만든다. scale이 작을수록 영향이 크다."""
    return math.exp(sign * (value - SKILL_MID) / scale)


def edge(diff, scale, lo=0.4, hi=2.6):
    """타자 능력 - 투수 능력 차이를 확률 배수로. 상·하한을 둬 극단적인 기록이 나오지 않게 한다."""
    diff = 22.0 * math.tanh(diff / 22.0)    # 능력 차이가 클수록 효과가 덜 늘어난다(.400 타자·0점대 투수 방지)
    return max(lo, min(hi, math.exp(diff / scale)))


def pa_rates(bat, pit, pitcher_tired, env):
    """타석 하나의 결과 확률. env: {"bb_mult","k_mult","off_mult"} 리그·규정·팀 보정.
    능력치 차이 24(리그 최상급 vs 평균)일 때 대략: 안타 확률 ×1.35, 홈런 ×2.7, 삼진 ×0.55, 볼넷 ×1.6."""
    con, pw, eye, spd = skill(bat, "컨택"), skill(bat, "장타"), skill(bat, "선구"), skill(bat, "주루")
    stuff, ctrl, arsenal = skill(pit, "구위"), skill(pit, "제구"), skill(pit, "구종")
    pitch = (stuff * 0.6 + arsenal * 0.4)
    tired = 1.0 + pitcher_tired            # 투구 수 한도를 넘기면 피안타·볼넷이 늘어난다
    off = env.get("off_mult", 1.0)
    r = {
        "BB": BASE_RATES["BB"] * edge(eye - ctrl, 50) * tired * env.get("bb_mult", 1.0),
        "K": BASE_RATES["K"] * edge(pitch - (con * 0.75 + eye * 0.25), 38) / tired * env.get("k_mult", 1.0),
        "HR": BASE_RATES["HR"] * edge(pw - stuff, 16) * tired * off,
        "3B": BASE_RATES["3B"] * edge(spd - SKILL_MID, 15),
        "2B": BASE_RATES["2B"] * edge((pw + con) / 2 - pitch, 80) * tired * off,
        "1B": BASE_RATES["1B"] * edge(con - pitch, 110) * edge(spd - SKILL_MID, 160) * tired * off,
    }
    total = sum(r.values())
    if total > 0.72:                       # 극단값 보호: 범타가 최소 28%는 남도록
        r = {k: v * 0.72 / total for k, v in r.items()}
    return r


def pick_outcome(rates):
    x = random.random()
    for k in ("BB", "K", "HR", "3B", "2B", "1B"):
        x -= rates[k]
        if x < 0:
            return k
    return "OUT"


def new_bat_line():
    return {"PA": 0, "AB": 0, "H": 0, "2B": 0, "3B": 0, "HR": 0, "R": 0, "RBI": 0, "BB": 0, "BSO": 0, "SB": 0, "CS": 0}


def new_pit_line():
    return {"OUTS": 0, "HA": 0, "RA": 0, "ER": 0, "BBA": 0, "SO": 0, "HRA": 0, "PC": 0, "GS": 0, "BF": 0}


class PitchingStaff:
    """한 팀의 경기 중 투수 운용."""

    def __init__(self, starter, bullpen):
        self.starter = starter
        self.bullpen = list(bullpen)
        self.used = []
        self.current = None
        self.lines = {}
        self.entry = {}          # pid -> (그 팀의 리드 점수차, 진입 이닝)
        self.limit = 0
        self.change(starter, 0, 1, starter=True)

    def change(self, p, lead, inning, starter=False):
        self.current = p
        self.used.append(p)
        self.lines.setdefault(p["id"], new_pit_line())
        if starter:
            self.lines[p["id"]]["GS"] = 1
            stamina = skill(p, "체력")
            fresh = max(0.0, 1.0 - max(0, int(p.get("fatigue", 0)) - 30) / 100.0)
            self.limit = int(max(65, min(112, 82 + (stamina - 60) * 0.75)) * (0.85 + 0.15 * fresh))
        else:
            long_man = p.get("position") == "SP"
            self.limit = random.randint(28, 45) if long_man else random.randint(15, 26)
        self.entry[p["id"]] = (lead, inning)
        if p in self.bullpen:
            self.bullpen.remove(p)

    def tired(self):
        pc = self.lines[self.current["id"]]["PC"]
        over = max(0, pc - self.limit)
        return min(0.20, over / 80.0)

    def choose_reliever(self, lead, inning):
        """점수차·이닝에 맞는 투수: 9회 이후 세이브 상황은 마무리, 7~8회 접전은 필승조, 나머지는 추격조."""
        if not self.bullpen:
            return None
        rested = [p for p in self.bullpen if int(p.get("fatigue", 0)) < 65] or self.bullpen
        closers = [p for p in rested if p.get("position") == "CP"]
        ranked = sorted(rested, key=lambda p: int(p.get("ovr", 0)), reverse=True)
        save_spot = 1 <= lead <= 3
        if inning >= 9 and (save_spot or lead == 0):
            return (closers or ranked)[0]
        if inning >= 7 and -1 <= lead <= 3:
            setup = [p for p in ranked if p.get("position") != "CP"]
            return (setup or ranked)[0]
        mop = [p for p in ranked if p.get("position") != "CP"]
        pool = mop[len(mop) // 2:] or mop or ranked
        return random.choice(pool[:4])


def simulate_game(home, away, env, max_innings=11, extra_runner=False):
    """home/away: {"team", "lineup":[9명], "bench":[...], "staff": PitchingStaff, "env": {...}}
    반환: 점수, 이닝 수, 타자·투수 기록, 결정(W/L/SV/HLD) 투수 ID."""
    sides = {"home": home, "away": away}
    score = {"home": 0, "away": 0}
    bat_lines = {"home": {}, "away": {}}
    order_idx = {"home": 0, "away": 0}
    go_ahead = None          # (리드를 잡은 쪽, 그쪽 투수, 상대 투수) — 마지막으로 리드가 바뀐 순간
    leader = None
    inning = 1
    log = []

    def lead_for(side):
        other = "home" if side == "away" else "away"
        return score[side] - score[other]

    def note_score(bat_side):
        nonlocal leader, go_ahead
        now = "home" if score["home"] > score["away"] else "away" if score["away"] > score["home"] else None
        if now != leader:
            if now is not None:
                pit_side = "home" if now == "away" else "away"
                go_ahead = (now, sides[now]["staff"].current["id"], sides[pit_side]["staff"].current["id"])
            leader = now

    def half(bat_side):
        pit_side = "home" if bat_side == "away" else "away"
        offense, defense = sides[bat_side], sides[pit_side]
        staff = defense["staff"]
        lineup = offense["lineup"]
        outs = 0
        bases = [None, None, None]   # (타자 ID, 책임 투수 ID, 자책 여부)
        if extra_runner and inning >= 10:
            prev = lineup[(order_idx[bat_side] - 1) % len(lineup)]
            bases[1] = (prev["id"], staff.current["id"], False)
        runs_this_half = 0

        def score_runner(runner, batter_line=None, rbi=True):
            nonlocal runs_this_half
            rid, resp, earned = runner
            score[bat_side] += 1
            runs_this_half += 1
            bat_lines[bat_side].setdefault(rid, new_bat_line())["R"] += 1
            if batter_line is not None and rbi:
                batter_line["RBI"] += 1
            pl = staff.lines.setdefault(resp, new_pit_line())
            pl["RA"] += 1
            if earned and random.random() < 0.93:
                pl["ER"] += 1
            note_score(bat_side)

        while outs < 3:
            # 투수 교체: 한도를 크게 넘기거나 선발이 무너지면 이닝 중에도 바꾼다
            line = staff.lines[staff.current["id"]]
            if (line["PC"] > staff.limit + 12) or (line["GS"] and line["RA"] >= 6 and line["OUTS"] < 18):
                rel = staff.choose_reliever(lead_for(pit_side), inning)
                if rel:
                    staff.change(rel, lead_for(pit_side), inning)
            pitcher = staff.current
            pl = staff.lines[pitcher["id"]]
            batter = lineup[order_idx[bat_side] % len(lineup)]
            order_idx[bat_side] += 1
            bl = bat_lines[bat_side].setdefault(batter["id"], new_bat_line())

            # 도루: 1루 주자, 2루가 비었을 때
            if bases[0] and not bases[1] and outs < 2:
                runner_p = offense["by_id"].get(bases[0][0])
                if runner_p:
                    spd = skill(runner_p, "주루")
                    if random.random() < max(0.015, 0.065 + (spd - 65) * 0.006):
                        rl = bat_lines[bat_side].setdefault(runner_p["id"], new_bat_line())
                        if random.random() < max(0.45, min(0.88, 0.70 + (spd - 65) * 0.008)):
                            rl["SB"] += 1; bases[1], bases[0] = bases[0], None
                        else:
                            rl["CS"] += 1; bases[0] = None; outs += 1
                            pl["OUTS"] += 1
                            if outs >= 3:
                                order_idx[bat_side] -= 1   # 이 타자는 다음 이닝 첫 타자
                                break

            rates = pa_rates(batter, pitcher, staff.tired(), offense["env"])
            res = pick_outcome(rates)
            bl["PA"] += 1; pl["BF"] += 1
            pl["PC"] += random.randint(2, 4) + (2 if res in ("BB", "K") else 0) + offense["env"].get("pc_add", 0)
            entry = (batter["id"], pitcher["id"], True)
            if res == "BB":
                bl["BB"] += 1; pl["BBA"] += 1
                if bases[0]:
                    if bases[1]:
                        if bases[2]:
                            score_runner(bases[2], bl)
                        bases[2] = bases[1]
                    bases[1] = bases[0]
                bases[0] = entry
            elif res == "K":
                bl["AB"] += 1; bl["BSO"] += 1; pl["SO"] += 1; pl["OUTS"] += 1; outs += 1
            elif res == "HR":
                bl["AB"] += 1; bl["H"] += 1; bl["HR"] += 1; pl["HA"] += 1; pl["HRA"] += 1
                for b in (2, 1, 0):
                    if bases[b]: score_runner(bases[b], bl); bases[b] = None
                score_runner(entry, bl)
            elif res == "3B":
                bl["AB"] += 1; bl["H"] += 1; bl["3B"] += 1; pl["HA"] += 1
                for b in (2, 1, 0):
                    if bases[b]: score_runner(bases[b], bl); bases[b] = None
                bases[2] = entry
            elif res == "2B":
                bl["AB"] += 1; bl["H"] += 1; bl["2B"] += 1; pl["HA"] += 1
                for b in (2, 1):
                    if bases[b]: score_runner(bases[b], bl); bases[b] = None
                if bases[0]:
                    if random.random() < 0.42: score_runner(bases[0], bl)
                    else: bases[2] = bases[0]
                    bases[0] = None
                bases[1] = entry
            elif res == "1B":
                bl["AB"] += 1; bl["H"] += 1; pl["HA"] += 1
                if bases[2]: score_runner(bases[2], bl); bases[2] = None
                if bases[1]:
                    if random.random() < 0.60: score_runner(bases[1], bl)
                    else: bases[2] = bases[1]
                    bases[1] = None
                if bases[0]:
                    if not bases[2] and random.random() < 0.28: bases[2] = bases[0]
                    else: bases[1] = bases[0]
                    bases[0] = None
                bases[0] = entry
            else:
                # 범타: 땅볼 55%, 뜬공 45%
                ground = random.random() < 0.55
                if ground and bases[0] and outs < 2 and random.random() < 0.24:
                    # 병살: 1루 주자와 타자 아웃, 다른 주자는 한 베이스씩
                    bl["AB"] += 1; pl["OUTS"] += 2; outs += 2
                    bases[0] = None
                    if outs < 3:
                        if bases[2]: score_runner(bases[2], bl, rbi=False); bases[2] = None
                        if bases[1]: bases[2] = bases[1]; bases[1] = None
                elif not ground and bases[2] and outs < 2 and random.random() < 0.55:
                    # 희생플라이: 타수 없음, 타점 인정
                    pl["OUTS"] += 1; outs += 1
                    score_runner(bases[2], bl); bases[2] = None
                else:
                    bl["AB"] += 1; pl["OUTS"] += 1; outs += 1
                    if outs < 3 and ground:
                        if bases[2] and random.random() < 0.45: score_runner(bases[2], bl); bases[2] = None
                        if bases[1] and not bases[2]: bases[2] = bases[1]; bases[1] = None
            # 끝내기: 9회 이후 말 공격에서 홈팀이 앞서면 즉시 종료
            if bat_side == "home" and inning >= 9 and score["home"] > score["away"]:
                return runs_this_half
        return runs_this_half

    while True:
        log.append(("away", inning, half("away")))
        if inning >= 9 and score["home"] > score["away"]:
            break                                    # 9회 이후 홈팀 리드: 말 공격 없음
        log.append(("home", inning, half("home")))
        if inning >= 9 and score["home"] != score["away"]:
            break
        if inning >= max_innings:
            break                                    # 무승부
        # 다음 이닝 시작 전 투수 교체 판단 (양 팀)
        inning += 1
        for side in ("home", "away"):
            st = sides[side]["staff"]
            line = st.lines[st.current["id"]]
            relief_done = (not line["GS"]) and line["OUTS"] >= (6 if st.current.get("position") == "SP" else 3)
            if line["PC"] >= st.limit or relief_done or (inning >= 9 and line["GS"] and 1 <= lead_for(side) <= 3):
                rel = st.choose_reliever(lead_for(side), inning)
                if rel:
                    st.change(rel, lead_for(side), inning)

    # ---- 결정 투수 ----
    decisions = {}
    winner = "home" if score["home"] > score["away"] else "away" if score["away"] > score["home"] else None
    if winner and go_ahead:
        loser = "home" if winner == "away" else "away"
        wst, lst = sides[winner]["staff"], sides[loser]["staff"]
        w_id, l_id = go_ahead[1], go_ahead[2]
        wline = wst.lines.get(w_id, {})
        if wline.get("GS") and wline.get("OUTS", 0) < 15:
            # 선발이 5이닝을 못 채우면 가장 효과적인 구원 투수에게 승리
            relievers = [p for p in wst.used if not wst.lines[p["id"]]["GS"]]
            if relievers:
                w_id = max(relievers, key=lambda p: (wst.lines[p["id"]]["OUTS"] - 3 * wst.lines[p["id"]]["RA"]))["id"]
        decisions[w_id] = "W"
        decisions[l_id] = "L"
        final = wst.used[-1]
        if final["id"] != w_id:
            lead_in, inn_in = wst.entry.get(final["id"], (0, 9))
            outs = wst.lines[final["id"]]["OUTS"]
            if (1 <= lead_in <= 3 and outs >= 1) or outs >= 9:
                decisions[final["id"]] = "SV"
        for side_name, st in ((winner, wst), (loser, lst)):
            for p in st.used[:-1] if st is wst else st.used:
                pid = p["id"]
                if pid in decisions or st.lines[pid]["GS"]:
                    continue
                lead_in, _ = st.entry.get(pid, (0, 0))
                idx = st.used.index(p)
                nxt = st.used[idx + 1] if idx + 1 < len(st.used) else None
                lead_out = st.entry.get(nxt["id"], (None,))[0] if nxt else None
                if 1 <= lead_in <= 3 and lead_out is not None and lead_out >= 1 and st.lines[pid]["OUTS"] >= 1:
                    decisions[pid] = "HLD"

    return {"score": dict(score), "innings": inning, "bat": bat_lines,
            "pit": {"home": sides["home"]["staff"].lines, "away": sides["away"]["staff"].lines},
            "used": {"home": [p["id"] for p in sides["home"]["staff"].used], "away": [p["id"] for p in sides["away"]["staff"].used]},
            "decisions": decisions, "tie": winner is None}
