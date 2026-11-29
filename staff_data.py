# -*- coding: utf-8 -*-
"""코칭스태프·프런트 후보 데이터 (v0.43).

※ 게임용 데이터이며 검증이 필요하다.
- 이름은 실제 KBO에서 선수·지도자·프런트로 활동한 인물이다.
- clubs는 '널리 알려진 대표 인연 구단'만 적었다(주로 선수 시절 대표 구단, 감독·단장으로 오래 이끈 구단).
  전신 구단은 현재 구단으로 묶었다: 해태→KIA, OB→두산, 빙그레→한화, MBC 청룡→LG, SK→SSG, 넥센·히어로즈→키움.
  확실하지 않은 인연은 넣지 않았으므로 빈 목록인 인물도 있다.
- 현재 소속·직책을 나타내는 자료가 아니다. 틀린 부분은 이 파일만 고치면 시너지 계산에 그대로 반영된다.
- roles는 게임 안에서 맡을 수 있는 보직(적성)이고, 실제 경력과 다를 수 있다.
"""

LG, KIA, SAMSUNG, DOOSAN, LOTTE = "LG 트윈스", "KIA 타이거즈", "삼성 라이온즈", "두산 베어스", "롯데 자이언츠"
HANWHA, SSG, NC, KT, KIWOOM = "한화 이글스", "SSG 랜더스", "NC 다이노스", "KT 위즈", "키움 히어로즈"

M, P, H, D, F = "감독", "투수 코치", "타격 코치", "수비·주루 코치", "육성 총괄"
SC, FS, PR, GA = "고교 스카우트 팀장", "외국인 스카우트 팀장", "홍보팀 팀장", "단장 보좌"

STAFF_PEOPLE = [
    # ---- 감독 적성 ----
    {"name": "염경엽", "clubs": [KIWOOM, LG], "roles": [M, D, GA]},
    {"name": "김경문", "clubs": [DOOSAN, NC], "roles": [M]},
    {"name": "이범호", "clubs": [KIA], "roles": [M, H]},
    {"name": "이강철", "clubs": [KIA, KT], "roles": [M, P]},
    {"name": "박진만", "clubs": [SAMSUNG], "roles": [M, D]},
    {"name": "김태형", "clubs": [DOOSAN], "roles": [M]},
    {"name": "이승엽", "clubs": [SAMSUNG], "roles": [M, H]},
    {"name": "류지현", "clubs": [LG], "roles": [M, D]},
    {"name": "김원형", "clubs": [SSG], "roles": [M, P]},
    {"name": "류중일", "clubs": [SAMSUNG], "roles": [M, D]},
    {"name": "선동열", "clubs": [KIA], "roles": [M, P]},
    {"name": "김성한", "clubs": [KIA], "roles": [M, H]},
    {"name": "홍원기", "clubs": [KIWOOM], "roles": [M, D]},
    {"name": "강인권", "clubs": [NC], "roles": [M]},
    {"name": "이호준", "clubs": [NC], "roles": [M, H]},
    {"name": "이숭용", "clubs": [], "roles": [M, H]},
    {"name": "조성환", "clubs": [LOTTE], "roles": [M, D]},
    {"name": "한용덕", "clubs": [HANWHA], "roles": [M, P]},
    # ---- 투수 코치 적성 ----
    {"name": "송진우", "clubs": [HANWHA], "roles": [P]},
    {"name": "정민철", "clubs": [HANWHA], "roles": [P, GA]},
    {"name": "구대성", "clubs": [HANWHA], "roles": [P]},
    {"name": "손민한", "clubs": [LOTTE], "roles": [P]},
    {"name": "염종석", "clubs": [LOTTE], "roles": [P]},
    {"name": "주형광", "clubs": [LOTTE], "roles": [P]},
    {"name": "배영수", "clubs": [SAMSUNG], "roles": [P]},
    {"name": "권오준", "clubs": [SAMSUNG], "roles": [P]},
    {"name": "정재훈", "clubs": [DOOSAN], "roles": [P]},
    {"name": "박철순", "clubs": [DOOSAN], "roles": [P, F]},
    {"name": "이상훈", "clubs": [LG], "roles": [P]},
    {"name": "김용수", "clubs": [LG], "roles": [P]},
    {"name": "봉중근", "clubs": [LG], "roles": [P]},
    {"name": "서재응", "clubs": [KIA], "roles": [P]},
    {"name": "채병용", "clubs": [SSG], "roles": [P]},
    {"name": "정대현", "clubs": [SSG], "roles": [P]},
    {"name": "정민태", "clubs": [], "roles": [P]},
    {"name": "조웅천", "clubs": [], "roles": [P]},
    {"name": "최일언", "clubs": [], "roles": [P]},
    # ---- 타격 코치 적성 ----
    {"name": "장종훈", "clubs": [HANWHA], "roles": [H, F]},
    {"name": "김태균", "clubs": [HANWHA], "roles": [H]},
    {"name": "이대호", "clubs": [LOTTE], "roles": [H]},
    {"name": "박정태", "clubs": [LOTTE], "roles": [H, D]},
    {"name": "양준혁", "clubs": [SAMSUNG], "roles": [H]},
    {"name": "김한수", "clubs": [SAMSUNG], "roles": [H]},
    {"name": "박용택", "clubs": [LG], "roles": [H, PR]},
    {"name": "이병규", "clubs": [LG], "roles": [H]},
    {"name": "김재현", "clubs": [LG, SSG], "roles": [H]},
    {"name": "김동주", "clubs": [DOOSAN], "roles": [H]},
    {"name": "안경현", "clubs": [DOOSAN], "roles": [H, D]},
    {"name": "이종범", "clubs": [KIA], "roles": [H, D]},
    {"name": "장성호", "clubs": [KIA], "roles": [H]},
    {"name": "박정권", "clubs": [SSG], "roles": [H]},
    {"name": "이진영", "clubs": [], "roles": [H]},
    # ---- 수비·주루 코치 적성 ----
    {"name": "진갑용", "clubs": [SAMSUNG], "roles": [D]},
    {"name": "박한이", "clubs": [SAMSUNG], "roles": [D, H]},
    {"name": "조인성", "clubs": [LG], "roles": [D]},
    {"name": "박경완", "clubs": [SSG], "roles": [D, M]},
    {"name": "손시헌", "clubs": [DOOSAN], "roles": [D]},
    {"name": "이종욱", "clubs": [DOOSAN], "roles": [D]},
    {"name": "박재상", "clubs": [SSG], "roles": [D]},
    {"name": "정근우", "clubs": [SSG], "roles": [D]},
    {"name": "이순철", "clubs": [KIA], "roles": [D]},
    {"name": "김종국", "clubs": [KIA], "roles": [D]},
    {"name": "박경수", "clubs": [KT], "roles": [D]},
    {"name": "김민재", "clubs": [], "roles": [D]},
    {"name": "정수성", "clubs": [], "roles": [D]},
    # ---- 프런트·육성·스카우트 적성 ----
    {"name": "차명석", "clubs": [LG], "roles": [GA, F, SC]},
    {"name": "김태룡", "clubs": [DOOSAN], "roles": [GA, SC]},
    {"name": "손혁", "clubs": [KIWOOM], "roles": [GA, F, P]},
    {"name": "민훈기", "clubs": [], "roles": [FS, PR]},
    {"name": "박종훈", "clubs": [], "roles": [GA, F]},
    {"name": "김용희", "clubs": [], "roles": [F, SC, GA]},
    {"name": "윤석환", "clubs": [], "roles": [SC, F]},
    {"name": "김진섭", "clubs": [], "roles": [SC, FS]},
    {"name": "양상문", "clubs": [], "roles": [F, P, M]},
    {"name": "이종운", "clubs": [], "roles": [F, SC]},
    {"name": "서용빈", "clubs": [LG], "roles": [F, SC, PR]},
    {"name": "홍성흔", "clubs": [DOOSAN], "roles": [PR, D]},
    {"name": "송승준", "clubs": [LOTTE], "roles": [FS, PR]},
    {"name": "조동화", "clubs": [SSG], "roles": [SC, D]},
]

STAFF_PEOPLE_BY_NAME = {p["name"]: p for p in STAFF_PEOPLE}

# 시너지 규칙 (게임 기본안)
SYNERGY_HOMETOWN = 3        # 우리 구단과 인연이 있는 스태프: 그 사람의 실무 능력(전문성) +3
SYNERGY_MANAGER_LINK = 2    # 감독과 같은 구단 인연이 있는 코치: +2 (감독의 철학을 잘 이해)
SYNERGY_GROUP_MIN = 3       # 같은 구단 인연 스태프가 3명 이상이면 '사단' 시너지
