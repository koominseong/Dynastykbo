from flask import Flask, render_template, request, redirect, url_for, flash, session, g
from datetime import datetime, timedelta
import base64
import hashlib
import random
import json
import os
import re
import math
import secrets
import uuid
from urllib.parse import urlencode, urlsplit

import requests
from werkzeug.middleware.proxy_fix import ProxyFix

from storage import make_store, StorageError, SaveConflict, save_rev

app = Flask(__name__)
# Render는 프록시 뒤에서 앱을 실행한다. 프록시가 알려주는 https·호스트 정보를 믿어야
# 구글 로그인 뒤 돌아올 주소(/auth/callback)를 https://<배포 주소>로 정확히 만들 수 있다.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

DATA_DIR = os.environ.get("DATA_DIR", os.path.join(os.path.dirname(__file__), "data"))
os.makedirs(DATA_DIR, exist_ok=True)
STATE_FILE = os.path.join(DATA_DIR, "state.json")

# ==============================
# 로그인·저장 설정 (환경변수)
#   SUPABASE_URL              예: https://xxxx.supabase.co
#   SUPABASE_PUBLISHABLE_KEY  구글 로그인 요청에 쓰는 공개 키 (sb_publishable_... 또는 기존 anon 키)
#   SUPABASE_SECRET_KEY       테이블 읽기·쓰기에 쓰는 서버 전용 키 (sb_secret_... 또는 기존 service_role 키)
#   SECRET_KEY                Flask 세션 쿠키 서명 키 (운영에서는 필수)
#   PUBLIC_BASE_URL           (선택) 배포 주소를 직접 지정. 예: https://dynastykbo.onrender.com
#   DEV_LOGIN=1               (선택, 로컬 개발 전용) Supabase 없이 임시 계정으로 로그인하는 버튼을 켠다
# ==============================
SUPABASE_URL = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
SUPABASE_PUBLISHABLE_KEY = (os.environ.get("SUPABASE_PUBLISHABLE_KEY") or os.environ.get("SUPABASE_ANON_KEY") or "").strip()
store = make_store(DATA_DIR)
GOOGLE_LOGIN_READY = bool(SUPABASE_URL and SUPABASE_PUBLISHABLE_KEY and store.kind == "supabase")
DEV_LOGIN_ENABLED = os.environ.get("DEV_LOGIN", "0") == "1" and not GOOGLE_LOGIN_READY

_secret = os.environ.get("SECRET_KEY", "")
if GOOGLE_LOGIN_READY and not _secret:
    raise RuntimeError("운영 환경에서는 SECRET_KEY 환경변수를 반드시 설정해야 합니다. (세션 쿠키 서명 키)")
app.secret_key = _secret or "dev-secret-local-only"
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = os.environ.get("COOKIE_SECURE", "1" if GOOGLE_LOGIN_READY else "0") == "1"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=30)

def log_auth_event(email, event, result, user_id=None):
    """로그인 기록 저장. 기록 실패가 로그인 자체를 막지 않도록 예외는 서버 로그에만 남긴다."""
    try:
        store.log_auth_event(user_id, email or "", event, result)
    except Exception:
        app.logger.exception("Could not persist authentication event")

PUBLIC_ENDPOINTS = {"index", "login", "login_google", "auth_callback", "login_dev", "logout", "static"}

@app.before_request
def require_login_for_game():
    if request.endpoint and request.endpoint not in PUBLIC_ENDPOINTS and not session.get("user_id"):
        return redirect(url_for("login", next=request.path))

@app.errorhandler(SaveConflict)
def save_conflict(exc):
    # 같은 세이브를 다른 요청이 먼저 바꿨다. 이번 요청의 변경은 버리고, 최신 세이브로 화면을 다시 연다.
    app.logger.warning("Save conflict for user %s on %s", session.get("user_id"), request.path)
    flash("다른 탭이나 중복 클릭으로 세이브가 먼저 변경되어 이번 작업은 반영되지 않았습니다. 최신 상태를 확인한 뒤 다시 시도해 주세요.", "error")
    if request.method == "GET":
        return redirect(safe_next(request.full_path.rstrip("?")) or url_for("office"))
    back = safe_next(urlsplit(request.referrer or "").path) if request.referrer and urlsplit(request.referrer).netloc == request.host else ""
    return redirect(back or url_for("office"))

@app.errorhandler(StorageError)
def storage_error(exc):
    # 저장소 장애를 '세이브 없음'으로 처리하면 새 게임이 기존 세이브를 덮어쓸 수 있으므로 화면을 멈춘다.
    app.logger.exception("Storage failure")
    return ("<!doctype html><meta charset='utf-8'><title>저장소 연결 오류</title>"
            "<p>저장소(Supabase)에 연결하지 못했습니다. 세이브 데이터는 변경되지 않았습니다. 잠시 후 새로고침해 주세요.</p>"), 503

@app.context_processor
def inject_auth_user():
    return {"auth_username": session.get("username"), "auth_user_id": session.get("user_id")}

RULES = [
    {"id":"R-01","name":"장기 등록 외국인 선수 슬롯 면제","category":"외국인 선수","change":"동일 구단에서 5시즌 이상 등록한 외국인 선수 1명을 외국인 선수 보유 한도 산정에서 제외한다.","trigger":"외국인 선수 제도의 안정성 논의 또는 장기 등록 선수 비중 증가.","prob":45,"effective":"통과 다음 시즌부터. 자격은 시즌 종료 시점 누적 등록 시즌으로 판정.","transition":"기준 충족 선수 중 구단당 최대 1명.","impact":"장기 재계약에 유리하나 외국인 선수 발굴력이 좋은 구단에 추가 이점.","implementation":"선수별 구단 등록 시즌 이력과 면제 슬롯 상태를 저장한다."},
    {"id":"R-02","name":"신인 드래프트 로터리픽 도입","category":"신인 드래프트","change":"최종 순위 하위 3개 구단의 1라운드 지명 순서를 추첨으로 정한다. 기본 추첨 확률은 동일하다.","trigger":"상·하위권 전력 격차 확대 또는 최하위 구단의 장기 침체.","prob":50,"effective":"통과 다음 드래프트부터.","transition":"이미 확정된 지명권에는 적용하지 않고 2라운드 이후는 기존 순서를 따른다.","impact":"최하위 팀의 지명권 독점은 줄지만 1순위 지명을 보장하지 않는다.","implementation":"추첨 대상, 확률, 결과 기록을 저장한다."},
    {"id":"R-03","name":"연고 지역 신인 우선 지명 부활","category":"신인 드래프트","change":"구단별 지정 연고 지역 출신 선수 1명을 일반 드래프트 전에 우선 지명할 수 있다.","trigger":"지역 팬덤 강화 또는 연고지 유망주 유출 논의.","prob":40,"effective":"통과 다음 드래프트부터.","transition":"연고 지역 판정은 대상자 공개 전에 고정. 포기 시 권리 소멸을 기본으로 한다.","impact":"지역 정체성이 강화되나 지역별 유망주 풀 차이가 격차를 만들 수 있다.","implementation":"선수 출신 지역과 구단 연고지 매핑이 필요하다."},
    {"id":"R-04","name":"지역 연고 선수 추가 지명 라운드","category":"신인 드래프트","change":"일반 드래프트 8~11라운드에 지역 연고 선수 전용 추가 지명 라운드를 둔다. 일반 지명권과 별도다.","trigger":"지역 선수 육성 정책 또는 퓨처스 뎁스 강화 요구.","prob":40,"effective":"통과 다음 드래프트부터.","transition":"이미 지명된 선수는 지역 라운드에서 제외한다.","impact":"지역 유망주 발굴에 도움이 되나 선수단·육성 비용 증가.","implementation":"지역 라운드 자격과 미사용 지명권 처리 규칙이 필요하다."},
    {"id":"R-05","name":"샐러리캡 하한 도입·조정","category":"재정·샐러리캡","change":"산정 대상 총연봉이 샐러리캡 상한의 80% 미만이면 개선 계획 제출 의무를 둔다. 1시즌 유예를 기본으로 한다.","trigger":"지나친 저비용 운영 또는 선수 투자 격차 확대.","prob":45,"effective":"통과 후 1시즌 유예를 거쳐 시행.","transition":"기존 장기 계약은 유지하고 해당 시즌 산정 기준을 따른다.","impact":"선수단 투자를 유도하지만 리빌딩 구단의 재정 유연성 감소.","implementation":"하한 비율, 유예 기간, 미달 조치를 설정값으로 둔다."},
    {"id":"R-06","name":"1군 등록 인원 확대","category":"선수단 등록","change":"게임의 기존 등록 한도에서 1군 등록 가능 인원을 2명 확대한다. 경기 출전 가능 인원은 별도 설정할 수 있다.","trigger":"피로·부상 부담 증가 또는 일정 과밀.","prob":60,"effective":"통과 다음 시즌 개막일부터.","transition":"시즌 중 소급 확대하지 않는다.","impact":"불펜·대타·백업 운영이 유연해지지만 선수층이 두꺼운 팀에 유리할 수 있다.","implementation":"등록 한도와 경기 출전 한도를 분리한다."},
    {"id":"R-07","name":"FA 자격 취득 기준 변경","category":"FA·계약","change":"FA 자격 취득에 필요한 누적 등록 기준을 1시즌 단축한다. FA 보상 규정은 별도 안건이다.","trigger":"선수 권리 확대 또는 FA 시장 진입 시점 논쟁.","prob":40,"effective":"통과 후 자격을 새로 쌓는 선수부터 적용하는 것을 기본으로 한다.","transition":"시행 직전 자격 취득 예정 선수의 소급 적용 여부를 명시한다.","impact":"선수의 FA 진입이 빨라지고 구단의 장기 계약 결정을 앞당긴다.","implementation":"자격 기준 버전과 선수별 누적 등록 기록을 보존한다."},
    {"id":"R-08","name":"연장전·비디오 판독 규정 변경","category":"경기 규칙","change":"연장전 최대 이닝, 무승부 처리, 비디오 판독 횟수·대상 중 한 항목을 선택해 변경한다.","trigger":"경기 시간 증가, 판정 논란 또는 무승부 빈도 변화.","prob":50,"effective":"통과 다음 시즌부터.","transition":"정규시즌·포스트시즌 적용 범위를 명시한다.","impact":"경기 결과, 감독 작전, 불펜 소모 및 경기 시간 변화.","implementation":"연장전과 비디오 판독 설정을 분리 관리한다."},
    {"id":"R-09","name":"포스트시즌 진출 구단 확대","category":"포스트시즌","change":"포스트시즌 진출 팀을 5개에서 6개로 확대하고 추가 팀은 와일드카드 라운드에 참가한다.","trigger":"시즌 후반 중위권 경쟁 조기 소멸 또는 흥행 확대 요구.","prob":55,"effective":"통과 다음 시즌부터.","transition":"진출 팀 수와 대진표·홈 어드밴티지·경기 수를 함께 확정한다.","impact":"더 많은 팀이 시즌 후반까지 경쟁하나 순위별 이점 재설계 필요.","implementation":"포스트시즌 진출 조건과 대진 생성기를 변경한다."},
    {"id":"R-10","name":"연장전 승부치기 도입","category":"경기 규칙","change":"정규이닝 종료 후 연장 10회부터 2루 주자를 둔 상태로 공격을 시작한다.","trigger":"경기 시간과 투수 소모의 지속적 증가.","prob":55,"effective":"통과 다음 시즌부터. 정규시즌 우선 적용.","transition":"포스트시즌 적용 여부를 별도로 설정한다.","impact":"경기 시간·득점 가능성 증가, 희생번트·대타 작전 가치 변화.","implementation":"주자 배치, 득점 기록, 투수 자책점 처리 기준을 정의한다."},
    {"id":"R-11","name":"투구 시간 제한 도입","category":"경기 규칙","change":"투수의 투구 간격과 타자의 준비 시간에 제한을 둔다. 위반 시 규정된 볼·스트라이크 페널티를 적용한다.","trigger":"경기 평균 시간이 목표치를 지속 초과할 때.","prob":60,"effective":"통과 다음 시즌부터. 첫 시즌은 적응 기간.","transition":"적응 기간에는 경고 중심, 이후 정식 페널티 적용.","impact":"경기 템포 개선 가능. 적응이 낮은 투수에게 제구·운영 불이익 가능.","implementation":"타이머, 위반 조건, 위반 이력, 페널티를 관리한다."},
    {"id":"R-12","name":"아시아 쿼터 제도 변경","category":"외국인 선수","change":"아시아 쿼터 보유 한도를 1명 확대하거나 계약·교체 조건을 완화한다. 한 안건에서는 한 종류만 변경한다.","trigger":"아시아권 선수 시장 확대 또는 외국인 선수 제도 논의.","prob":45,"effective":"통과 다음 시즌부터.","transition":"기존 계약 유지, 신규 등록·재계약부터 적용.","impact":"스카우팅 선택지 확대와 인건비·선수단 구성 변화.","implementation":"일반 외국인 슬롯과 아시아 쿼터 슬롯을 분리 관리한다."},
    {"id":"R-13","name":"부상자 명단 및 대체 등록","category":"선수단 등록·부상","change":"장기 부상 선수를 별도 부상자 명단에 올리고 대체 선수 1명을 임시 등록한다. 최소 등재 기간 기본값은 15일.","trigger":"장기 부상으로 인한 엔트리 손실 또는 선수 보호 요구 증가.","prob":65,"effective":"통과 다음 시즌부터.","transition":"시행 전 부상은 새 명단으로 소급 전환하지 않는다.","impact":"부상으로 인한 엔트리 손실 완화. 선수층이 두꺼운 팀에 유리할 수 있음.","implementation":"등재일, 최소 기간, 복귀 제한, 대체 선수 상태를 추적한다."},
    {"id":"R-14","name":"신인·육성 선수 등록 규정 변경","category":"신인·육성","change":"육성 선수 정식 전환 절차 또는 신인의 1군 등록 제한 중 하나를 조정한다.","trigger":"유망주 성장 기회 부족 또는 육성 제도 형평성 논란.","prob":50,"effective":"통과 다음 시즌부터.","transition":"기존 계약·등록 상태 유지, 시행일 이후 신청부터 적용.","impact":"콜업·퓨처스 운영 유연성 증가, 1군 등록 경쟁 변화.","implementation":"선수 신분, 전환 조건, 등록 가능 시점과 제한을 정의한다."},
    {"id":"R-15","name":"FA 등급 및 보상 규정 변경","category":"FA·계약","change":"FA 등급 산정 또는 원소속 구단 보상 기준 중 하나를 변경한다. 기본 후보는 보호 선수 범위 또는 보상금 기준 조정.","trigger":"FA 시장 과열 또는 보상 부담 논쟁.","prob":45,"effective":"통과 다음 FA 시장부터.","transition":"이미 협상이 시작된 FA 계약에는 소급 적용하지 않는다.","impact":"FA 영입 비용, 보호 선수 전략, 선수 이동 가능성 변화.","implementation":"등급 산식과 보상 테이블을 규정 버전별로 보관한다."},
    {"id":"R-16","name":"샐러리캡 상한·초과 제재 변경","category":"재정·샐러리캡","change":"샐러리캡 상한을 5% 인상·인하하거나 초과 제재를 한 단계 강화·완화한다. 한 번에 하나만 변경한다.","trigger":"고액 연봉 지출 집중, 재정 격차 또는 제도의 실효성 문제.","prob":50,"effective":"통과 다음 시즌부터.","transition":"기존 다년 계약은 유지하고 새 규정 시행 시점에 제재 적용.","impact":"FA·고액 선수 영입, 연봉 협상과 장기 예산에 영향.","implementation":"상한, 산입 대상, 제재 단계를 분리해 버전 관리한다."},
    {"id":"R-17","name":"최저 연봉 인상","category":"선수 보수","change":"선수 최저 연봉을 기존 기준에서 10% 인상한다.","trigger":"선수 처우 개선 요구 또는 리그 수익 증가.","prob":60,"effective":"통과 다음 시즌부터.","transition":"기존 계약이 새 최저 기준보다 낮으면 시행 시즌부터 기준액까지 보정한다.","impact":"저연봉 선수 소득 증가, 선수단 규모가 큰 구단의 인건비 부담 증가.","implementation":"최저 기준과 계약 연도, 보정 비용을 재정 계산에 반영한다."},
    {"id":"R-18","name":"저연봉 선수 기용 인센티브","category":"경쟁 균형·선수 기용","change":"저연봉 선수 또는 신인이 출전 기준을 충족하면 구단에 육성 보너스 또는 리그 지원금을 지급한다. 감독에게 출전을 강제하지 않는다.","trigger":"신인 출전 비중 감소 또는 고액 연봉자 중심 기용.","prob":35,"effective":"통과 다음 시즌부터.","transition":"대상과 출전 기준을 시즌 시작 전에 공지하며 단순 등록만으로 보상하지 않는다.","impact":"신인 육성 유인 증가. 기준 맞추기용 형식적 출전 위험.","implementation":"연봉 구간, 신인 자격, 출전 기준, 보상 상한과 지급 주체를 정의한다."},
    {"id":"R-19","name":"트레이드 마감일 도입","category":"선수 이동","change":"정규시즌 트레이드는 7월 31일까지만 할 수 있다. 시즌이 끝난 뒤(포스트시즌 종료 이후)에는 다시 허용한다.","trigger":"시즌 막판 전력 몰아주기 논란.","prob":55,"effective":"통과 다음 시즌부터.","transition":"마감 전에 합의된 거래는 유효하다.","impact":"후반기 전력 보강이 막혀 시즌 중반의 판단이 중요해진다.","implementation":"트레이드 제안·수락 시 경기 날짜를 확인한다."},
    {"id":"R-20","name":"외국인 선수 보유 한도 확대","category":"외국인 선수","change":"일반 외국인 선수 보유 한도를 3명에서 4명으로 늘린다.","trigger":"외국인 선수 부상 공백 장기화, 리그 경쟁력 강화 요구.","prob":40,"effective":"통과 다음 시즌부터.","transition":"기존 계약은 유지한다. 합계 금액 상한은 그대로다.","impact":"외국인 스카우팅이 좋은 구단에 유리하고 국내 선수 출전 기회는 줄어든다.","implementation":"외국인 보유 한도 계산에 +1."},
    {"id":"R-21","name":"자동 투구 판정 시스템(ABS) 확대","category":"경기 규칙","change":"스트라이크·볼 판정을 자동 판정 시스템으로 하고 존을 조정한다.","trigger":"판정 논란 반복.","prob":60,"effective":"통과 다음 시즌부터.","transition":"시범경기 기간 적응 후 정규시즌 적용.","impact":"볼넷이 약 12% 줄고 삼진이 약 6% 늘어 투수에게 유리해진다.","implementation":"경기 시뮬레이션의 볼넷·삼진 확률 보정."},
    {"id":"R-22","name":"신인 계약금 상한","category":"신인 드래프트","change":"1라운드 신인 계약금 상한을 2억원(게임 금액 2억)으로 낮추고 라운드별 상한도 20% 줄인다.","trigger":"신인 계약금 과열, 구단 재정 부담.","prob":45,"effective":"통과 다음 드래프트부터.","transition":"이미 지명된 선수의 계약은 유지한다.","impact":"드래프트 비용이 줄어든다.","implementation":"지명 계약금 계산에 상한 적용."},
    {"id":"R-23","name":"C등급 FA 보상 폐지","category":"FA·계약","change":"C등급 FA를 영입할 때 원소속 구단에 주던 보상금을 없앤다.","trigger":"베테랑 FA 미계약 증가.","prob":50,"effective":"통과 다음 FA 시장부터.","transition":"이미 계약한 FA에는 소급하지 않는다.","impact":"베테랑 FA의 이적이 쉬워진다.","implementation":"FA 보상 계산에서 C등급 제외."},
    {"id":"R-24","name":"시즌 중 외국인 교체 횟수 확대","category":"외국인 선수","change":"시즌 중 일반 외국인 선수 교체 허용 횟수를 2회에서 3회로 늘린다.","trigger":"외국인 선수 부상·부진 대응 요구.","prob":50,"effective":"통과 다음 시즌부터.","transition":"교체 횟수는 시즌마다 새로 센다.","impact":"외국인 선수 부진의 위험이 줄어든다.","implementation":"교체 허용 횟수 +1."},
    {"id":"R-25","name":"입장 수입 리그 분배","category":"재정·샐러리캡","change":"홈 경기 입장권 수입의 10%를 리그가 모아 10개 구단에 똑같이 나눈다.","trigger":"구단 간 수입 격차 확대.","prob":40,"effective":"통과 다음 시즌부터.","transition":"매주 정산한다.","impact":"인기 구단 수입이 조금 줄고 비인기 구단 수입이 는다.","implementation":"주간 재정 정산에 분배 거래를 추가한다."},
    {"id":"R-26","name":"더블헤더 폐지","category":"경기 규칙","change":"우천 취소 경기를 더블헤더로 편성하지 않고 휴식일이나 시즌 말에 편성한다.","trigger":"선수 혹사·부상 우려.","prob":45,"effective":"통과 다음 시즌부터.","transition":"이미 편성된 더블헤더는 유지한다.","impact":"선수 피로는 줄지만 시즌 종료가 늦어질 수 있다.","implementation":"재편성 규칙에서 더블헤더를 뺀다."},
    {"id":"R-27","name":"FA 계약 연봉 상한","category":"FA·계약","change":"FA 계약의 연평균 연봉을 경쟁균형세 상한의 8%로 제한한다.","trigger":"대형 FA 몸값 과열.","prob":35,"effective":"통과 다음 FA 시장부터.","transition":"기존 계약에는 소급하지 않는다.","impact":"대형 FA 영입 비용이 줄고 자금력 차이의 영향이 작아진다.","implementation":"FA 제안 연봉에 상한을 둔다."},
    {"id":"R-28","name":"올스타 휴식기 확대","category":"일정","change":"올스타 휴식기를 4일에서 6일로 늘린다.","trigger":"여름철 체력 부담, 부상 증가.","prob":50,"effective":"통과 다음 시즌부터.","transition":"정규시즌 경기 수는 그대로 두고 종료일이 이틀 늦어진다.","impact":"휴식기 동안 선수 피로가 더 많이 회복된다.","implementation":"일정 편성과 휴식기 피로 회복량을 조정한다."}
]

# ==============================
# 연도별 KBO 규정 데이터 (규칙서 18. 규정은 코드에 하드코딩하지 않고 데이터로 관리)
# 값은 2026년 KBO 규정 공개 자료 기준이며, 실제 공식 규정집과 대조 검증이 필요하다(규칙서 '검증 필요').
# 시즌별 항목이 없으면 가장 가까운 이전 연도의 값을 사용한다. 게임 내 가상 개정안(R-xx)은
# 이 기준값 위에 효과를 덧씌우는 방식으로 적용한다.
# ==============================
KBO_RULE_DATA = {
    2026: {
        "roster_total": 68,            # 소속선수 정원
        "active_register": 29,         # 1군 등록 인원
        "active_play": 28,             # 1군 경기 출전 가능 인원
        "expanded_from_month": 9,      # 확대 엔트리 시작 월 (9월 1일)
        "expanded_register_bonus": 5,  # 확대 엔트리 추가 인원 (검증 필요)
        "doubleheader_bonus": 2,       # 더블헤더 특별 엔트리
        "foreign_general": 3,          # 일반 외국인 보유
        "asia_quota": 1,               # 아시아쿼터 보유
        "min_salary": 3000,            # 최저 연봉(만원)
        "salary_cap": 1372874,         # 경쟁균형세 상한(만원), 상위 40명 연봉 합산 (검증 필요)
        "salary_cap_top_n": 40,
        "cap_penalty_rates": [0.5, 1.0, 1.5],  # 1회/2회 연속/3회 연속 초과 시 초과분 대비 벌금 비율
        "fa_service_years": 8,         # FA 자격 누적 등록 시즌 (고졸 기준, 대졸 7)
        "fa_window_days": 21,          # 게임 내 FA 시장 기간(기본안)
        "draft_rounds": 11,            # 신인 드래프트 라운드
        "draft_pool_size": 150,
        "rookie_contract_years": 3,    # 게임 내 신인 계약 기간(기본안)
        "postseason_teams": 5,
        "regular_games": 144,
        "games_per_opponent": 16,
        "rule_event_probability": 0.30,  # 오프시즌 규정 개정안 등장 확률(규칙서 15.2 초기 밸런스)
        "rain_out_probability": 0.012,   # 경기당 우천 취소 확률(기본안)
        "doubleheader_allowed_months": (4, 5),  # 더블헤더 편성 가능 월 (2026: 4월 12일~5월 31일)
    }
}

# ==============================
# 금액 환산 (v0.40)
# 게임 속 국내 선수 연봉은 실제 KBO 연봉의 약 1/5 크기다. 그래서 실제 규정의 금액(경쟁균형세 상한·하한,
# 외국인 선수 계약 상한)도 같은 비율 0.2를 곱해 게임 금액으로 바꿔 쓴다.
#   경쟁균형세 상한(실제): 2026년 143억 9,723만원, 2027년 151억 1,709만원, 2028년 158억 7,294만원 (2025-09 KBO 이사회)
#   하한(실제): 2027년 도입 60억 6,538만원, 매년 5% 인상
#   제재: 상한 초과분의 30%(1회) / 50%(2회 연속) / 100%(3회 연속, 이때만 다음 드래프트 1라운드 지명권 9단계 하락)
#         하한 미달분의 30% / 50% / 100% (유소년 발전기금)
#   산정: 외국인·신인을 뺀 연봉 상위 40명. 7시즌 이상 등록 선수 1명(예외 선수)은 연봉의 50%만 산입.
#   외국인: 신규 계약 상한 100만 달러, 구단 외국인 3명 합계 상한 400만 달러(합계 금액은 검증 필요),
#           아시아쿼터 신규 20만 달러, 아시아쿼터 교체 연 1회. 1만 달러 = 실제 약 1,400만원으로 환산.
# ==============================
SALARY_SCALE = 0.2
USD_10K_TO_GAME = int(1400 * SALARY_SCALE)      # 1만 달러 = 게임 금액 280만원
_CAP_REAL = {2026: 1439723, 2027: 1511709, 2028: 1587294}       # 만원
_FLOOR_REAL_2027 = 606538
for _year in (2027, 2028):
    KBO_RULE_DATA[_year] = dict(KBO_RULE_DATA[2026])
for _year, _real in _CAP_REAL.items():
    KBO_RULE_DATA[_year]["salary_cap"] = int(_real * SALARY_SCALE)
    KBO_RULE_DATA[_year]["cap_penalty_rates"] = [0.3, 0.5, 1.0]
    KBO_RULE_DATA[_year]["floor_penalty_rates"] = [0.3, 0.5, 1.0]
    KBO_RULE_DATA[_year]["foreign_new_cap_usd"] = 100      # 만 달러
    KBO_RULE_DATA[_year]["foreign_total_cap_usd"] = 400    # 만 달러, 일반 외국인 3명 합계 (검증 필요)
    KBO_RULE_DATA[_year]["asia_new_cap_usd"] = 20          # 만 달러
    KBO_RULE_DATA[_year]["asia_replacements"] = 1          # 아시아쿼터 교체 연 1회
KBO_RULE_DATA[2026]["salary_floor"] = 0
KBO_RULE_DATA[2027]["salary_floor"] = int(_FLOOR_REAL_2027 * SALARY_SCALE)
KBO_RULE_DATA[2028]["salary_floor"] = int(_FLOOR_REAL_2027 * 1.05 * SALARY_SCALE)

def rule_data(season, key):
    """해당 시즌 규정값. 없으면 가장 가까운 이전 연도 값을 쓴다."""
    season = int(season)
    years = sorted(KBO_RULE_DATA)
    chosen = years[0]
    for y in years:
        if y <= season:
            chosen = y
    return KBO_RULE_DATA[chosen][key]

# 규칙서 2는 '유사한 이름으로 변형'이지만 사용자 요청(2026-10-11)으로 2군까지 전 선수 실명을 사용한다.
# False로 바꾸면 display_name_for()로 변형된 이름을 쓴다.
USE_REAL_PLAYER_NAMES = True

STATE_DEFAULT = {
    "season": 2027,
    "event_history": [],
    "active_rules": [],
    "next_event_id": 1,
    "last_event_season": None
}

def load_state():
    # Rule proposals/history are scoped to the active user's game save, not shared globally.
    game = get_game() if session.get("user_id") else None
    if game and isinstance(game.get("rule_state"), dict):
        state = game["rule_state"]
        for key, value in STATE_DEFAULT.items():
            state.setdefault(key, value.copy() if isinstance(value, list) else value)
        state["season"] = game.get("season", state.get("season", 2027))
        return state
    if not os.path.exists(STATE_FILE):
        save_state(STATE_DEFAULT.copy())
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            state = json.load(f)
    except (json.JSONDecodeError, OSError):
        state = STATE_DEFAULT.copy()
        save_state(state)
    for key, value in STATE_DEFAULT.items():
        state.setdefault(key, value.copy() if isinstance(value, list) else value)
    return state

def save_state(state):
    game = get_game() if session.get("user_id") else None
    if game:
        game["rule_state"] = state
        game["rule_state"]["season"] = game.get("season", state.get("season", 2027))
        save_game(game)
        return
    temp = STATE_FILE + ".tmp"
    with open(temp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=2)
    os.replace(temp, STATE_FILE)

def rule_by_id(rule_id):
    return next((r for r in RULES if r["id"] == rule_id), None)

def eligible_rules(state):
    active_ids = {r["rule_id"] for r in state["active_rules"]}
    recently_proposed = set()
    for event in state["event_history"][-3:]:
        for item in event.get("proposals", []):
            recently_proposed.add(item["rule_id"])
    return [r for r in RULES if r["id"] not in active_ids and r["id"] not in recently_proposed]

def calc_pass_probability(rule, stance, state):
    p = rule["prob"]
    if stance == "찬성":
        p += 8
    elif stance == "반대":
        p -= 8
    # Bound within agreed 25–75% range.
    return max(25, min(75, p))


# ==============================
# Dynasty game engine (playable MVP)
# ==============================
TEAM_INFO = {
    "LG 트윈스": {"abbr":"LG", "strength":78, "budget":525000, "fans":88, "color":"#c8102e"},
    "KT 위즈": {"abbr":"KT", "strength":74, "budget":450000, "fans":68, "color":"#111111"},
    "SSG 랜더스": {"abbr":"SSG", "strength":76, "budget":490000, "fans":75, "color":"#ce0e2d"},
    "NC 다이노스": {"abbr":"NC", "strength":72, "budget":410000, "fans":63, "color":"#1d467d"},
    "두산 베어스": {"abbr":"두산", "strength":75, "budget":450000, "fans":78, "color":"#131230"},
    "KIA 타이거즈": {"abbr":"KIA", "strength":79, "budget":510000, "fans":90, "color":"#ea0029"},
    "롯데 자이언츠": {"abbr":"롯데", "strength":70, "budget":430000, "fans":86, "color":"#041e42"},
    "삼성 라이온즈": {"abbr":"삼성", "strength":73, "budget":460000, "fans":80, "color":"#074ca1"},
    "한화 이글스": {"abbr":"한화", "strength":68, "budget":400000, "fans":77, "color":"#ff6600"},
    "키움 히어로즈": {"abbr":"키움", "strength":66, "budget":360000, "fans":55, "color":"#820024"},
}
POSITIONS = ["C", "1B", "2B", "3B", "SS", "LF", "CF", "RF", "DH"]

# 2026시즌 종료 시점 KBO 10구단 소속선수 실명 데이터 (구단당 68명, rosters_2026.py).
import sys as _sys
if os.path.dirname(os.path.abspath(__file__)) not in _sys.path:
    _sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rosters_2026 import REAL_ROSTERS_2026, FOREIGN_NATIONALITY
REAL_ROSTERS = {team: [(row[0], row[1]) for row in rows] for team, rows in REAL_ROSTERS_2026.items()}
START_SEASON = 2027

def realistic_salary(ovr, age, foreign=False, rookie=False):
    """2026 KBO 연봉 분포를 게임 단위(만원)로 축소한 추정치. 최저 3,000만원, 최고 수준 약 4억대, 외국인은 별도 체계."""
    if rookie:
        return 3000
    base = 3000 + max(0, ovr - 50) ** 2 * 12
    if age >= 33: base = int(base * 0.9)
    if foreign: base = int(base * 1.6) + 10000
    return max(3000, int(base) // 100 * 100)

NAME_A = ["강", "김", "박", "이", "최", "정", "조", "윤", "장", "임", "한", "오", "신", "서", "권", "황", "안", "송", "전", "문", "배", "유", "남", "백", "고", "차", "노", "주", "하", "민"]
NAME_B = ["도윤", "시우", "준서", "하준", "지호", "예준", "현우", "우진", "건우", "서준", "민재", "지훈", "태윤", "성민", "준혁", "승현", "정우", "동현", "재윤", "유찬", "민규", "승우", "지환", "태민", "현준", "수현", "은찬", "시온", "주원", "정민"]
def save_game(game, force=False):
    """현재 로그인한 계정의 세이브(계정당 1개)를 저장한다.
    이 요청에서 읽은 개정 번호(g.save_rev)를 함께 보내, 그 사이 다른 요청(다른 탭·연타·다른 워커)이
    먼저 저장했으면 SaveConflict로 멈춘다. 그러지 않으면 마지막에 쓴 요청이 앞선 변경을 통째로 지운다.
    force=True는 새 게임 시작처럼 기존 세이브를 의도적으로 교체할 때만 쓴다."""
    user_id = session.get("user_id")
    if not user_id:
        raise StorageError("로그인하지 않은 상태에서는 세이브를 저장할 수 없습니다.")
    expected = None if force or "save_rev" not in g else g.save_rev
    g.save_rev = store.save_game(user_id, game, expected_rev=expected)
    g.game_cache = game

def get_game():
    # 세이브의 주인은 브라우저가 보낸 값이 아니라 서버 세션의 로그인 계정으로 결정한다.
    # 한 요청 안에서는 저장소를 한 번만 읽는다(Supabase 왕복 횟수 절감).
    user_id = session.get("user_id")
    if not user_id:
        return None
    if "game_cache" in g:
        return g.game_cache
    game = store.load_game(user_id)   # 읽기 실패는 StorageError로 올라간다 (세이브 없음과 구분)
    g.game_cache = game
    if game is None:
        session.pop("game_id", None)
        return None
    g.save_rev = save_rev(game)
    session["game_id"] = game.get("game_id")
    game.setdefault("real_names_migrated_v1", True)
    # One-time migration only. Never auto-refill a roster after the user releases players.
    if not game.get("roster_capacity_migrated_v1"):
        expanded = False
        prior_releases = any(p.get("release_reason") for p in game.get("free_agents", []))
        for club, roster in game.get("rosters", {}).items():
            while len(roster) < 68 and not prior_releases:
                idx = len(roster)
                roster.append(new_player(club, idx, TEAM_INFO.get(club, {}).get("strength", 68), future=True))
                expanded = True
        game["roster_capacity_migrated_v1"] = True
        if expanded:
            for club, roster in game.get("rosters", {}).items():
                if club in game.get("finances", {}):
                    game["finances"][club]["payroll"] = sum(int(p.get("salary", 0)) for p in roster)
            game.setdefault("reports", []).insert(0, "선수단 규정 업데이트: 구단별 소속선수 정원을 최대 68명으로 설정했습니다.")
        save_game(game)
    if not game.get("migrated_v031"):
        migrate_v031(game)
        save_game(game)
    if not game.get("migrated_v034"):
        migrate_v034(game)
        save_game(game)
    return game

def migrate_v031(game):
    """v0.31 세이브 보정: 선수 이름 변형, 누적 등록 시즌 추정, 누락 필드 기본값."""
    real_names = {name for roster in REAL_ROSTERS.values() for name, _ in roster}
    variant_to_real = {display_name_for(n): n for n in real_names}
    def fix_name(p):
        if USE_REAL_PLAYER_NAMES and p.get("name") in variant_to_real and p.get("name") not in real_names:
            p["name"] = variant_to_real[p["name"]]
        elif not USE_REAL_PLAYER_NAMES and p.get("name") in real_names:
            p["name"] = display_name_for(p["name"])
    for club, roster in game.get("rosters", {}).items():
        for p in roster:
            fix_name(p)
            if not p.get("seasons_registered") and p.get("status") == "1군":
                p["seasons_registered"] = max(0, int(p.get("age", 25)) - 20 - random.randint(0, 2))
            p.setdefault("stats", new_stats())
    for p in game.get("free_agents", []):
        fix_name(p)
    if game.get("fan_interest", 0) <= 35 and game.get("team") in TEAM_INFO:
        game["fan_interest"] = TEAM_INFO[game["team"]]["fans"]
    for club in game.get("teams", []):
        fin = game.setdefault("finances", {}).setdefault(club, {})
        fin.setdefault("ledger", {})
        fin.setdefault("budget", TEAM_INFO.get(club, {}).get("budget", 400000))
        fin.setdefault("transactions", [])
        diff = int(fin.get("cash", 0)) - sum(int(t.get("amount", 0)) for t in fin["transactions"])
        if diff:
            # 구버전 세이브는 일부 거래가 장부에 없었다. 보정 거래를 넣어 장부로 현금 잔액을 재현할 수 있게 한다 (규칙서 10.1).
            fin["transactions"].append({"date": f"{game.get('season', 2027)}-01-01", "type": "장부 보정", "amount": diff, "note": "v0.31 업데이트: 구버전 미기록 거래 합계 보정"})
        fin["payroll"] = sum(int(p.get("salary", 0)) for p in game.get("rosters", {}).get(club, []))
    for s_ in list(game.get("staff", {}).values()) + list(game.get("staff_pool", [])):
        if int(s_.get("salary", 0)) < 1500:
            s_["salary"] = int(s_.get("salary", 200)) * 20   # 구버전 소액 단위 → 만원 단위 재조정
    game.setdefault("released_players", [])
    game.setdefault("retired_players", [])
    game.setdefault("hall_of_fame", [])
    game.setdefault("career_records", {})
    game.setdefault("postponed_games", [])
    game.setdefault("cap_violations", {})
    game["migrated_v031"] = True

def potential_gap(age):
    """잠재력 = 현재 능력 + 여유분. 대부분은 작고 소수만 크다(지수 분포). 나이가 많을수록 여유분이 작다."""
    mean = 12.0 if age <= 22 else 8.0 if age <= 25 else 5.0 if age <= 28 else 2.0
    gap = int(random.expovariate(1/mean))
    if age >= 27: gap = min(gap, 8)
    if age >= 30: gap = min(gap, 3)
    return min(22, gap)

def new_player(team, idx, strength, future=False):
    seed = random.randint(1000, 9999)
    real_rows = REAL_ROSTERS_2026.get(team, [])
    is_real = idx < len(real_rows) and not future
    min_salary_val = rule_data(2026, "min_salary")
    if is_real:
        name, pos, birth, ovr, note = real_rows[idx]
        if not USE_REAL_PLAYER_NAMES:
            name = display_name_for(name)
        age = START_SEASON - int(birth)
        pitcher = pos in ("SP", "RP", "CP")
        foreign = note in ("F", "AQ")
        rookie = note == "R"
        skill_names = (["구위", "제구", "구종", "체력", "위기관리"] if pitcher else ["컨택", "장타", "선구", "주루", "수비", "송구"])
        skills = {key: max(0, min(100, ovr + random.randint(-10, 10))) for key in skill_names}
        # 2군(퓨처스)은 1군 주전급(OVR 62 이상) 밖의 선수. 외국인은 개막 엔트리 기준 1군.
        status = "1군" if (ovr >= 62 or foreign) else "퓨처스"
        seasons_registered = 0 if rookie else max(0, min(age - 19, int((ovr - 40) / 3) + random.randint(-1, 1)))
        player = {
            "id": f"P{seed}{idx}{random.randint(10,99)}", "name": name, "team": team,
            "nationality": FOREIGN_NATIONALITY.get(name, "해외") if foreign else "대한민국",
            "is_foreign": foreign, "foreign_type": ("아시아" if note == "AQ" else ("일반" if foreign else None)),
            "position": pos, "age": age, "ovr": ovr, "skills": skills,
            "potential": max(ovr, min(96, ovr + potential_gap(age) + (4 if rookie else 0))),
            "development_report": "신인 · 스카우트 관찰 중" if rookie else "스카우트 평가 필요", "seasons_registered": seasons_registered,
            "salary": realistic_salary(ovr, age, foreign, rookie),
            "status": status, "condition": random.randint(70, 100), "fatigue": random.randint(0, 15),
            "injury": None, "injury_days": 0, "rehab_score": 0, "morale": random.randint(55, 85),
            "contract_years": 1 if foreign else (3 if rookie else (random.randint(2, 4) if ovr >= 75 else random.randint(1, 4))),
            "contract": {"years": None, "salary_by_year": [], "guaranteed": True, "bonuses": [], "team_option": False, "player_option": False},
            "stats": new_stats(),
            "real_player": True, "rookie": rookie,
        }
        return player
    # 실명 데이터 밖의 슬롯(드래프트·육성 생성 선수): 가상 이름
    name = make_fictional_name(team, seed, idx)
    if idx < 12:
        pos = "SP" if idx < 5 else ("CP" if idx == 5 else "RP")
    else:
        pos = POSITIONS[(idx - 12) % len(POSITIONS)]
    pitcher = pos in ("SP", "RP", "CP")
    age = random.randint(19, 23) if future else random.randint(22, 36)
    base = strength + random.randint(-17, 15) - (5 if age < 21 else 0) - (max(0, age-32)*2)
    if future:
        base -= 13
    ovr = max(35 if future else 42, min(91, base + random.randint(-5, 5)))
    skill_names = (["구위", "제구", "구종", "체력", "위기관리"] if pitcher
                   else ["컨택", "장타", "선구", "주루", "수비", "송구"])
    skills = {key: max(0, min(100, ovr + random.randint(-16, 16))) for key in skill_names}
    seasons_registered = 0 if future else max(0, age - 20 - random.randint(0, 2))
    player = {
        "id": f"P{seed}{idx}{random.randint(10,99)}", "name":name, "team":team, "nationality":"대한민국", "is_foreign":False, "foreign_type":None,
        "position":pos, "age":age, "ovr":ovr, "skills":skills,
        "potential":max(ovr, min(96, ovr+potential_gap(age))),
        "development_report":"스카우트 평가 필요", "seasons_registered":seasons_registered,
        "salary":random.randint(min_salary_val, 9000) if age < 29 else random.randint(7000, 28000),
        "status":"퓨처스" if future else "1군", "condition":random.randint(65,100), "fatigue":random.randint(0,20),
        "injury":None, "injury_days":0, "rehab_score":0, "morale":random.randint(55,85),
        "contract_years":random.randint(1,4), "contract":{"years":None,"salary_by_year":[],"guaranteed":True,"bonuses":[],"team_option":False,"player_option":False},
        "stats":new_stats()
    }
    return player

FICTIONAL_GIVEN_NAMES = ["도윤","시우","준서","하준","지호","예준","현우","우진","건우","서준","민재","지훈","태윤","성민","준혁","승현","정우","동현","재윤","유찬","민규","승우","지환","태민","현준","수현","은찬","시온","주원","정민","재민","윤호","승민","찬우","민호","지후"]
FICTIONAL_FAMILY_NAMES = ["강","김","박","이","최","정","조","윤","장","임","한","오","신","서","권","황","안","송","전","문","배","유","남","백","고","차","노","주","하","민"]

KOREAN_FAMILY_NAMES = set(FICTIONAL_FAMILY_NAMES) | {"류","양","원","구","허","곽","손","나","염","홍","천","도","엄","채","심","변","설","표","진","탁","추","함","성","육","봉"}
# 모음 치환표(자연스러운 음절만 나오도록 흔한 모음끼리 짝지음): ㅏ↔ㅓ, ㅗ↔ㅜ, ㅐ↔ㅔ, ㅑ↔ㅕ, ㅛ↔ㅠ, ㅡ→ㅜ, ㅣ→ㅔ 등
_VOWEL_SHIFT = {0:4, 4:0, 8:13, 13:8, 18:13, 20:5, 1:5, 5:1, 2:6, 6:2, 12:17, 17:12, 3:7, 7:3, 9:0, 10:5, 11:8, 14:4, 15:5, 16:20, 19:20}

def _shift_syllable_vowel(ch):
    code = ord(ch)
    if not (0xAC00 <= code <= 0xD7A3):
        return ch
    base = code - 0xAC00
    cho, jung, jong = base // 588, (base % 588) // 28, base % 28
    jung = _VOWEL_SHIFT.get(jung, (jung + 1) % 21)
    return chr(0xAC00 + cho * 588 + jung * 28 + jong)

def display_name_for(real_name):
    """규칙서 2(확정): 실명을 그대로 쓰지 않고 구별 가능한 유사 이름으로 변형한다.
    한국 이름은 성(姓)을 바꾸고, 외국인 이름은 첫 음절 모음을 바꾼다. 같은 실명은 항상 같은 변형 이름이 된다."""
    import hashlib
    taken = {name for roster in REAL_ROSTERS.values() for name, _ in roster}
    digest = int(hashlib.md5(real_name.encode("utf-8")).hexdigest(), 16)
    if 2 <= len(real_name) <= 3 and real_name[0] in KOREAN_FAMILY_NAMES:
        families = [f for f in FICTIONAL_FAMILY_NAMES if f != real_name[0] and f != real_name[1]]
        for k in range(len(families)):
            candidate = families[(digest + k) % len(families)] + real_name[1:]
            if candidate not in taken:
                return candidate
    # 외국인 이름: 2음절은 끝 음절, 3음절 이상은 첫 음절의 모음을 바꾼다.
    if len(real_name) <= 2:
        candidate = real_name[:-1] + _shift_syllable_vowel(real_name[-1])
    else:
        candidate = _shift_syllable_vowel(real_name[0]) + real_name[1:]
    if candidate in taken or candidate == real_name:
        candidate = real_name[0] + _shift_syllable_vowel(real_name[1]) + real_name[2:] if len(real_name) > 1 else candidate + "리"
    return candidate

def make_fictional_name(team, seed, idx):
    # Deterministic within the generated player ID, and avoid using the current KBO roster names.
    taken = {name for roster in REAL_ROSTERS.values() for name, _ in roster}
    rng = random.Random(f"{team}-{seed}-{idx}")
    for _ in range(200):
        candidate = rng.choice(FICTIONAL_FAMILY_NAMES) + rng.choice(FICTIONAL_GIVEN_NAMES)
        if candidate not in taken:
            return candidate
    return f"신인{seed}"

def build_schedule(teams, season=2027, long_break=False):
    """규칙서 4(확정): 구단당 144경기, 상대별 16경기(홈 8·원정 8), 홈·원정 시리즈, 월요일 휴식.
    KBO 편성 원칙을 따라 9개 상대와 3연전 4회 + 2연전 2회(= 16경기)를 치른다.
    화~목 / 금~일 3연전이 기본 틀이며, 2연전 뒤에는 이동·휴식일을 둔다."""
    wheel = list(teams)
    base_rounds = []
    for rnd in range(9):
        pairings = []
        for i in range(5):
            a, b = wheel[i], wheel[9-i]
            home, away = (a, b) if (rnd+i) % 2 == 0 else (b, a)
            pairings.append((home, away))
        base_rounds.append(pairings)
        wheel = [wheel[0], wheel[-1], *wheel[1:-1]]

    # 6 cycles over the 9 pairing rounds: cycles 0-3 are 3-game series, cycles 4-5 are 2-game series.
    # Home/away flips every cycle, so each pairing gets home series of 3+3+2 and away series of 3+3+2.
    rng = random.Random(season)
    series_plan = []
    for cycle in range(6):
        order = list(range(9))
        rng.shuffle(order)
        for rnd in order:
            series_plan.append((rnd, 3 if cycle < 4 else 2, cycle % 2 == 1))

    schedule = []
    # 개막은 3월 마지막 주 금요일 전후로 맞춘다 (실제 개막일은 연도별 검증 필요).
    current_date = datetime(season, 3, 26)
    while current_date.weekday() != 4:
        current_date += timedelta(days=1)
    allstar_done = False
    for series_no, (rnd, length, flipped) in enumerate(series_plan, start=1):
        # 올스타 휴식기 (KBO: 7월 둘째 주 전후 목~월 휴식, 토요일 올스타전). 시리즈가 바뀌는 시점에 넣는다.
        if not allstar_done and ((current_date >= datetime(season, 7, 9) and current_date.weekday() in (3, 4)) or current_date >= datetime(season, 7, 16)):
            while current_date.weekday() == 0:
                current_date += timedelta(days=1)
            break_from = current_date
            asg = current_date + timedelta(days=(5 - current_date.weekday()) % 7)      # 그 주(또는 다음) 토요일
            resume = asg + timedelta(days=5 if long_break else 3)                       # 토 → 화요일 재개 (R-28: 목요일)
            schedule.append({"date": asg.strftime("%Y-%m-%d"), "series_no": None, "game_no": None, "games": [], "allstar": True,
                             "break_from": break_from.strftime("%Y-%m-%d"), "break_to": (resume - timedelta(days=1)).strftime("%Y-%m-%d")})
            current_date = resume
            allstar_done = True
        for game_no in range(1, length + 1):
            while current_date.weekday() == 0:  # Monday league-wide rest day
                current_date += timedelta(days=1)
            fixtures = []
            for home, away in base_rounds[rnd]:
                if flipped:
                    home, away = away, home
                fixtures.append({"home": home, "away": away, "played": False,
                                 "series_no": series_no, "game_no": game_no})
            schedule.append({"date": current_date.strftime("%Y-%m-%d"),
                             "series_no": series_no, "game_no": game_no, "games": fixtures})
            current_date += timedelta(days=1)
        if length == 2:
            current_date += timedelta(days=1)  # travel/rest day keeps the Tue-Thu / Fri-Sun rhythm
    return schedule

def team_games_played(game, team):
    st = game["standings"].get(team, {})
    return int(st.get("W", 0)) + int(st.get("L", 0)) + int(st.get("D", 0))

def regular_season_complete(game):
    """모든 구단이 정규시즌 경기 수를 채웠는지 (연기 경기 포함)."""
    target = rule_data(game.get("season", 2027), "regular_games")
    return game.get("day_index", 0) >= len(game.get("schedule", [])) and all(team_games_played(game, t) >= target for t in game.get("teams", []))

def create_game(team):
    game_id=uuid.uuid4().hex[:20]
    teams=list(TEAM_INFO)
    rosters={}
    standings={}
    finances={}
    for name,info in TEAM_INFO.items():
        roster=[]
        # rosters_2026.py의 실명 데이터만으로 시작한다. v0.36부터 외국인 선수를 뺐기 때문에 구단당 64명이고,
        # 정원 68명까지 남는 자리는 가상 선수로 채우지 않고 비워 둔다(외국인 영입·자유계약·드래프트로 채운다).
        real_count = len(REAL_ROSTERS_2026.get(name, []))
        for i in range(real_count or 68):
            roster.append(new_player(name, i, info["strength"], future=(i>=real_count)))
        rosters[name]=roster
        standings[name]={"W":0,"L":0,"D":0,"RS":0,"RA":0,"streak":"-"}
        finances[name]={"budget":info["budget"],"cash":info["budget"],"payroll":sum(x["salary"] for x in roster),"ledger":{},"transactions":[{"date":"2027-01-01","type":"기초 예산","amount":info["budget"],"note":"시즌 시작 운영 자금"}]}
    schedule=build_schedule(teams, 2027)
    staff = {}
    for role, base_skill, salary in STAFF_ROLE_BASELINE:
        staff[role] = {"id": uuid.uuid4().hex[:12], "role":role, "name":pick_staff_person({"staff": staff}, role), "grade":staff_grade(base_skill), "skills":{"전문성":base_skill,"리더십":max(40,min(95,base_skill+random.randint(-10,10))),"협업":random.randint(45,90)}, "salary":salary, "contract_years":random.randint(1,3), "age":random.randint(35,60), "health":random.randint(75,100), "career_seasons":random.randint(2,20)}
    game={"schema_version":3,"ruleset_version":"Dynasty-2026-v0.5","game_id":game_id,"team":team,"season":2027,"week":0,"day_index":0,"teams":teams,"rosters":rosters,"standings":standings,"finances":finances,"schedule":schedule,"game_log":[],"season_history":[],"phase":"정규시즌","fa_days_left":0,"trade_offers":[],"next_trade_id":1,"reports":["2027시즌 단장 업무가 시작되었습니다. 선수단과 예산을 확인하세요."],"free_agents":[],"fa_offers":[],"fa_market_generated":False,"staff":staff,"rule_state":{"season":2027,"event_history":[],"active_rules":[],"next_event_id":1,"last_event_season":None},"processed_week_ids":[],"ledger_version":2,"event_ids_processed":[],"weekly_reports":[],"career_records":{},"club_history":[],"fan_interest":TEAM_INFO[team]["fans"],"team_morale":65,"manager_rating":70,"owner_trust":65,"owner_bad_reviews":0,"manager_name":"초대 단장","manager_start_season":2027,"manager_history":[],"manager_fired":False,"injury_list":[],"draft_pool":[],"postseason":None,"season_budget_snapshot":{},"foreign_pool":[],"foreign_market_generated":False,"foreign_signings":[],"retired_players":[],"hall_of_fame":[],"postponed_games":[],"cap_violations":{},"migrated_v031":True,"real_names_migrated_v1":True,"roster_capacity_migrated_v1":True,"released_players":[]}
    # 구단별 초기 1군 등록 인원을 규정 한도에 맞춘다.
    for club in teams:
        ai_manage_roster(game, club, fill_only=True)
    # FA 시장은 기존 선수 계약 만료로만 구성한다. 임의 생성 FA는 만들지 않는다.
    # 단장 단톡방에 게임 시작 시 타 구단의 초기 트레이드 제안을 생성한다.
    create_initial_trade_offers(game)
    save_game(game, force=True)   # 계정의 기존 세이브를 새 게임으로 교체 (개정 번호 확인 없이)
    return game

def find_player(game, team, player_id):
    return next((p for p in game["rosters"].get(team, []) if p["id"] == player_id), None)

def add_trade_message(offer, speaker, message):
    offer.setdefault("thread", []).append({"speaker": speaker, "message": message,
        "time": datetime.now().strftime("%m-%d %H:%M")})

def create_initial_trade_offers(game):
    user_team = game["team"]
    rivals = [t for t in game["teams"] if t != user_team]
    random.shuffle(rivals)
    for rival in rivals[:4]:
        ours = [p for p in game["rosters"][user_team] if p["status"] == "1군" and not p.get("injury")]
        theirs = [p for p in game["rosters"][rival] if p["status"] == "1군" and not p.get("injury")]
        if not ours or not theirs:
            continue
        # Similar-value offers feel more plausible than random superstar swaps.
        their_player = random.choice(theirs)
        candidates = sorted(ours, key=lambda p: abs(p["ovr"] - their_player["ovr"]))[:min(5, len(ours))]
        our_player = random.choice(candidates)
        offer = {"id": game["next_trade_id"], "from_team": rival, "to_team": user_team,
            "give_player_ids": [their_player["id"]], "want_player_ids": [our_player["id"]],
            "give_player_names": [their_player["name"]], "want_player_names": [our_player["name"]],
            "status": "pending", "kind": "incoming", "created_week": 0,
            "thread": []}
        game["next_trade_id"] += 1
        add_trade_message(offer, rival + " 단장", f"{their_player['name']} 선수와 {our_player['name']} 선수의 1:1 트레이드를 제안합니다. 전력 보강 차원에서 검토 부탁드립니다.")
        game["trade_offers"].append(offer)

def trade_players(game, offer):
    from_team, to_team = offer["from_team"], offer["to_team"]
    giving = [find_player(game, from_team, pid) for pid in offer["give_player_ids"]]
    receiving = [find_player(game, to_team, pid) for pid in offer["want_player_ids"]]
    if not giving or not receiving or any(p is None for p in giving + receiving):
        return False, "트레이드 대상 선수를 찾을 수 없어 거래를 취소했습니다."
    def foreign_snapshot(club):
        general, asia = foreign_slot_counts(game, club)
        return general, asia, foreign_cap_status(game, club)["total"]
    foreign_before = {club: foreign_snapshot(club) for club in (from_team, to_team)}
    for player in giving:
        game["rosters"][from_team].remove(player)
        game["rosters"][to_team].append(player)
        player["team"] = to_team
    for player in receiving:
        game["rosters"][to_team].remove(player)
        game["rosters"][from_team].append(player)
        player["team"] = from_team
    def rollback():
        for player in giving:
            game["rosters"][to_team].remove(player); game["rosters"][from_team].append(player); player["team"] = from_team
        for player in receiving:
            game["rosters"][from_team].remove(player); game["rosters"][to_team].append(player); player["team"] = to_team
    total_limit = roster_total_limit(game)
    if len(game["rosters"][from_team]) > total_limit or len(game["rosters"][to_team]) > total_limit:
        rollback()
        return False, f"소속선수 정원({total_limit}명)을 초과해 거래를 취소했습니다."
    # 외국인 보유 한도와 일반 외국인 합계 금액 상한. foreign_sign()과 같은 규정을 트레이드에도 적용한다.
    # 원래부터 한도를 넘은 구단(구버전 세이브 등)이 거래 자체를 못 하게 되지 않도록, 거래로 상태가 '나빠질 때'만 막는다.
    general_limit, asia_limit = foreign_limits(game)
    foreign_cap = int(rule_data(game.get("season", 2027), "foreign_total_cap_usd"))
    for club in (from_team, to_team):
        g_before, a_before, usd_before = foreign_before[club]
        g_after, a_after, usd_after = foreign_snapshot(club)
        problem = None
        if g_after > general_limit and g_after > g_before:
            problem = f"{club}의 일반 외국인 보유 한도({general_limit}명)를 넘습니다"
        elif a_after > asia_limit and a_after > a_before:
            problem = f"{club}의 아시아쿼터 한도({asia_limit}명)를 넘습니다"
        elif usd_after > foreign_cap and usd_after > usd_before:
            problem = f"{club}의 일반 외국인 합계 상한({foreign_cap}만 달러)을 넘습니다(거래 후 {usd_after}만 달러)"
        if problem:
            rollback()
            return False, f"트레이드 후 {problem}. 거래를 취소했습니다."
    recalc_payroll(game, from_team); recalc_payroll(game, to_team)
    names_out = ", ".join(p["name"] for p in giving)
    names_in = ", ".join(p["name"] for p in receiving)
    for team, note in ((from_team, f"트레이드: {names_in} 영입 / {names_out} 이적"), (to_team, f"트레이드: {names_out} 영입 / {names_in} 이적")):
        record_transaction(game, team, "트레이드", 0, note, None, "트레이드")
        enforce_active_limit(game, team, announce=(team == game.get("team")))
    game.setdefault("transfer_log", []).append({"season": game["season"], "week": game.get("week", 0), "from": from_team, "to": to_team, "out": [p["id"] for p in giving], "in": [p["id"] for p in receiving]})
    game["reports"].insert(0, f"트레이드 성사: {from_team} ↔ {to_team} · {names_out} / {names_in}")
    return True, f"트레이드 성사: {names_out} ↔ {names_in}"

def active_rule_ids(game):
    """Return rules whose effective season has arrived; keep effects data-driven."""
    state = game.get("rule_state", {})
    season = int(game.get("season", 2027))
    return {r.get("rule_id") for r in state.get("active_rules", [])
            if r.get("status") == "시행 중" and int(r.get("effective_season", 9999)) <= season}

def rule_is_active(game, rule_id):
    return rule_id in active_rule_ids(game)

def current_game_date(game):
    sched = game.get("schedule") or []
    idx = min(int(game.get("day_index", 0)), max(0, len(sched) - 1))
    if sched:
        try:
            return datetime.strptime(sched[idx]["date"], "%Y-%m-%d")
        except (KeyError, ValueError):
            pass
    return datetime(int(game.get("season", 2027)), 3, 1)

def roster_limit(game):
    """1군 등록 한도. 연도별 KBO 규정 데이터 + 확대 엔트리 + 가상 개정안(R-06) 효과."""
    season = game.get("season", 2027)
    limit = int(rule_data(season, "active_register"))
    if current_game_date(game).month >= int(rule_data(season, "expanded_from_month")):
        limit += int(rule_data(season, "expanded_register_bonus"))
    if rule_is_active(game, "R-06"):
        limit += 2
    return limit

def roster_total_limit(game):
    return int(rule_data(game.get("season", 2027), "roster_total"))

def foreign_limits(game):
    season = game.get("season", 2027)
    general = int(rule_data(season, "foreign_general")) + (1 if rule_is_active(game, "R-20") else 0)
    asia = int(rule_data(season, "asia_quota")) + (1 if rule_is_active(game, "R-12") else 0)
    return general, asia

def min_salary(game):
    base = int(rule_data(game.get("season", 2027), "min_salary"))
    return int(base * 1.10) if rule_is_active(game, "R-17") else base

def fa_service_requirement(game):
    base = int(rule_data(game.get("season", 2027), "fa_service_years"))
    return max(1, base - 1) if rule_is_active(game, "R-07") else base

def draft_round_count(game):
    """R-03(연고 우선 지명)·R-04(지역 연고 추가 라운드)는 지명 기회를 한 라운드씩 늘리는 방식으로 반영한다
    (게임에 출신 지역 데이터가 없어 지역 판정 대신 추가 라운드로 단순화)."""
    return int(rule_data(game.get("season", 2027), "draft_rounds")) + (1 if rule_is_active(game, "R-03") else 0) + (1 if rule_is_active(game, "R-04") else 0)

def postseason_team_count(game):
    return 6 if rule_is_active(game, "R-09") else int(rule_data(game.get("season", 2027), "postseason_teams"))

def salary_cap(game, team=None):
    """경쟁균형세 상한(게임 금액). 2028년까지는 규정 값, 그 뒤는 2028년 값 유지. R-16 시행 시 5% 인상."""
    base = int(rule_data(game.get("season", 2027), "salary_cap"))
    if rule_is_active(game, "R-16"):
        return int(base * 1.05)
    return base

def salary_floor(game):
    """경쟁균형세 하한(게임 금액). 2027년 도입, 매년 5% 인상."""
    season = int(game.get("season", 2027))
    base = int(rule_data(season, "salary_floor"))
    if season > 2028:
        base = int(base * (1.05 ** (season - 2028)))
    return base

def cap_exempt(game, p):
    """경쟁균형세 산정에서 빠지는 선수: 외국인(아시아쿼터 포함)과 신인(직전 드래프트 지명 선수, 시작 명단의 신인)."""
    season = int(game.get("season", 2027))
    return bool(p.get("is_foreign")) or int(p.get("draft_season", 0) or 0) >= season - 1 or (p.get("rookie") and season <= START_SEASON)

def cap_payroll(game, team, extra_salary=0):
    """경쟁균형세 산정 금액: 외국인·신인을 뺀 연봉 상위 40명 합계. 7시즌 이상 등록한 선수 중 연봉이 가장 높은 1명은
    예외 선수로 보고 연봉의 50%만 넣는다. extra_salary는 지금 영입하려는 선수의 연봉(영입 후 금액을 미리 볼 때)."""
    top_n = int(rule_data(game.get("season", 2027), "salary_cap_top_n"))
    eligible = [p for p in game["rosters"].get(team, []) if not cap_exempt(game, p)]
    salaries = sorted([int(p.get("salary", 0)) for p in eligible] + ([int(extra_salary)] if extra_salary else []), reverse=True)[:top_n]
    total = sum(salaries)
    veterans = [int(p.get("salary", 0)) for p in eligible if int(p.get("seasons_registered", 0)) >= 7]
    if veterans and max(veterans) in salaries:
        total -= max(veterans) // 2
    return total

def cap_outlook(game, team, extra_salary=0):
    """상한·하한 대비 현재 위치와, 이대로 시즌을 시작하면 낼 제재금."""
    cap = salary_cap(game, team); floor = salary_floor(game); now = cap_payroll(game, team, extra_salary)
    over_streak = int(game.get("cap_violations", {}).get(team, 0)); under_streak = int(game.get("floor_violations", {}).get(team, 0))
    rates = rule_data(game.get("season", 2027), "cap_penalty_rates"); frates = rule_data(game.get("season", 2027), "floor_penalty_rates")
    over = max(0, now - cap); under = max(0, floor - now)
    return {"cap": cap, "floor": floor, "now": now, "over": over, "under": under,
            "over_fine": int(over * rates[min(over_streak, len(rates) - 1)]), "under_fine": int(under * frates[min(under_streak, len(frates) - 1)]),
            "over_rate": int(rates[min(over_streak, len(rates) - 1)] * 100), "under_rate": int(frates[min(under_streak, len(frates) - 1)] * 100)}

def cap_warning_text(game, team, extra_salary=0):
    o = cap_outlook(game, team, extra_salary)
    if o["over"]:
        return f" 주의: 이 계약 후 경쟁균형세 산정 금액이 {o['now']:,}만원으로 상한 {o['cap']:,}만원을 {o['over']:,}만원 넘습니다. 이대로 다음 시즌을 시작하면 초과분의 {o['over_rate']}%인 {o['over_fine']:,}만원을 제재금으로 냅니다."
    return ""

def active_roster(game, team):
    return [p for p in game["rosters"][team] if p["status"]=="1군"]

def active_count_for_limit(game, team):
    """등록 한도 계산용 1군 인원. R-13(부상자 명단) 시행 시 부상 선수는 한도에서 제외."""
    players = active_roster(game, team)
    if rule_is_active(game, "R-13"):
        return sum(1 for p in players if not p.get("injury"))
    return len(players)

def ai_manage_roster(game, team, fill_only=False):
    """감독·코치가 1군 엔트리를 구성한다 (규칙서 3 스프링캠프·13 감독 자율성).
    AI 구단은 매주, 사용자 구단은 시즌 개막 시에만 호출된다(이후 콜업·말소는 단장 결정)."""
    roster = game["rosters"].get(team, [])
    limit = roster_limit(game)
    if not fill_only:
        for p in roster:
            if p.get("status") == "1군" and p.get("injury") and int(p.get("injury_days", 0)) > 10 and not rule_is_active(game, "R-13"):
                p["status"] = "퓨처스"
    def active(): return [p for p in roster if p.get("status") == "1군"]
    while active_count_for_limit(game, team) < limit:
        pool = [p for p in roster if p.get("status") == "퓨처스" and not p.get("injury")]
        if not pool: break
        cur = active()
        sp = sum(1 for p in cur if p["position"] == "SP"); pit = sum(1 for p in cur if p["position"] in ("SP","RP","CP")); c = sum(1 for p in cur if p["position"] == "C")
        if sp < 5 and any(p["position"] == "SP" for p in pool): pick = max((p for p in pool if p["position"] == "SP"), key=lambda p: p["ovr"])
        elif c < 2 and any(p["position"] == "C" for p in pool): pick = max((p for p in pool if p["position"] == "C"), key=lambda p: p["ovr"])
        elif pit < 13 and any(p["position"] in ("RP","CP","SP") for p in pool): pick = max((p for p in pool if p["position"] in ("RP","CP","SP")), key=lambda p: p["ovr"])
        else: pick = max(pool, key=lambda p: p["ovr"])
        pick["status"] = "1군"
    enforce_active_limit(game, team, announce=False)

def enforce_active_limit(game, team, announce=True):
    """엔트리 위반 시 OVR이 낮은 선수부터 퓨처스로 내린다 (규칙서 7: 위반 차단·경고)."""
    limit = roster_limit(game)
    demoted = []
    while active_count_for_limit(game, team) > limit:
        candidates = sorted([p for p in active_roster(game, team) if not (rule_is_active(game, "R-13") and p.get("injury"))], key=lambda p: int(p.get("ovr", 0)))
        if not candidates:
            break
        candidates[0]["status"] = "퓨처스"
        demoted.append(candidates[0]["name"])
    if demoted and announce:
        game.setdefault("reports", []).insert(0, f"엔트리 규정 적용({team}): 1군 등록 한도 {limit}명 초과로 {', '.join(demoted)} 선수를 퓨처스로 내렸습니다.")
    return demoted

def record_transaction(game, team, tx_type, amount, note, date=None, category=None):
    """규칙서 10.1·18: 모든 수입·지출은 거래 내역으로 저장하고 시즌별 장부에 분류한다."""
    fin = game["finances"][team]
    amount = int(amount)
    fin["cash"] = int(fin.get("cash", 0)) + amount
    if date is None:
        date = current_game_date(game).strftime("%Y-%m-%d")
    fin.setdefault("transactions", []).append({"date": date, "type": tx_type, "amount": amount, "note": note})
    season_key = str(game.get("season", 2027))
    ledger = fin.setdefault("ledger", {}).setdefault(season_key, {})
    cat = category or tx_type
    ledger[cat] = int(ledger.get(cat, 0)) + amount
    return amount

def compact_old_transactions(game, keep_from_season):
    """keep_from_season 이전 시즌의 거래 내역을 시즌별 합계 1건으로 줄인다(세이브 크기 억제).
    합계를 그대로 남기므로 '현금 = 거래 내역 합계'는 유지되고, 항목별 금액은 시즌별 장부(ledger)에 남아 있다."""
    for club, fin in game.get("finances", {}).items():
        txs = fin.get("transactions", [])
        keep, old = [], {}
        for t in txs:
            try:
                year = int(str(t.get("date", ""))[:4])
            except ValueError:
                year = keep_from_season - 1
            if year >= keep_from_season:
                keep.append(t)
            else:
                bucket = old.setdefault(year, {"amount": 0, "count": 0})
                bucket["amount"] += int(t.get("amount", 0))
                bucket["count"] += int(t.get("summary_count", 1))
        if not old:
            continue
        summary = [{"date": f"{year}-12-31", "type": "지난 시즌 거래 요약", "amount": b["amount"], "summary_count": b["count"],
                    "note": f"{year}시즌 거래 {b['count']}건 합계 (항목별 금액은 시즌별 장부에 보관)"} for year, b in sorted(old.items())]
        fin["transactions"] = summary + keep

def recalc_payroll(game, team):
    fin = game["finances"][team]
    fin["payroll"] = sum(int(p.get("salary", 0)) for p in game["rosters"].get(team, []))
    return fin["payroll"]

def player_contract_years(p):
    return int(p.get("contract_years", 1) or 1)

def player_ovr(player): return int(player.get("ovr",50))

def staff_effect(game, team, role, key="전문성"):
    """스태프 능력 효과 (0 기준, -1.0~+1.0 범위로 정규화). 사용자 구단만 실제 스태프 데이터를 가진다."""
    if team != game.get("team"):
        return 0.0
    staff = game.get("staff", {}).get(role)
    if not staff:
        return -0.3
    value = int(staff.get("skills", {}).get(key, 60))
    if key == "전문성":
        value += staff_synergy(game)["bonus"].get(role, 0)      # 친정·감독 인연 시너지
    return max(-1.0, min(1.0, (value - 65) / 30))

def team_strength(game, team):
    """선수단 능력(타격·투수) + 컨디션·피로·사기·부상 + 감독 전술 보정. 보정은 상한을 둬 전력 차이를 뒤집지 못한다 (규칙서 4.1·13)."""
    active = [p for p in active_roster(game, team) if not p.get("injury")]
    if not active:
        return 40.0, {"bat": 40, "pit": 40, "fatigue": 0, "morale": 65}
    batting = [p["ovr"] for p in active if p["position"] not in ("SP","RP","CP")]
    pitching = [p["ovr"] for p in active if p["position"] in ("SP","RP","CP")]
    bat = sum(batting)/max(1,len(batting)); pit = sum(pitching)/max(1,len(pitching))
    fatigue = sum(p.get("fatigue",0) for p in active)/len(active)
    condition = sum(p.get("condition",80) for p in active)/len(active)
    morale = game.get("team_morale_by_team", {}).get(team, 65)
    manager = staff_effect(game, team, "감독") * 1.5   # 감독 전술 효과 상한 ±1.5
    strength = bat*.48 + pit*.52 - fatigue*.06 + (condition-80)*.05 + (morale-65)*.035 + manager
    return strength, {"bat": round(bat,1), "pit": round(pit,1), "fatigue": round(fatigue,1), "morale": morale}

def explain_result(home, away, hs, as_, hinfo, ainfo, hrun, arun, extra):
    """규칙서 4.1: 경기 결과 로그에 주요 원인을 남긴다."""
    winner, loser = (home, away) if hrun > arun else (away, home)
    winfo, linfo = (hinfo, ainfo) if hrun > arun else (ainfo, hinfo)
    reasons = []
    if abs(hrun - arun) >= 5:
        reasons.append("타선 폭발")
    if winfo["pit"] - linfo["pit"] >= 4:
        reasons.append("선발·불펜 우위")
    if linfo["fatigue"] - winfo["fatigue"] >= 8:
        reasons.append(f"{loser} 피로 누적")
    if winfo["morale"] - linfo["morale"] >= 8:
        reasons.append(f"{winner} 팀 분위기")
    if extra:
        reasons.append("승부치기")
    if abs(hrun - arun) <= 1:
        reasons.append("접전 · 경기별 변동성")
    if not reasons:
        reasons.append("전력 차이 반영")
    return ", ".join(reasons)

def reschedule_postponed(game, fixture, rain_date):
    """우천 취소 경기 재편성 (규칙서 4 확정): 양 팀이 모두 쉬는 휴식일에 우선 편성하고,
    없으면 더블헤더(허용 기간 내) 또는 시즌 말 추가 편성일을 둔다."""
    season = int(game.get("season", 2027))
    home, away = fixture["home"], fixture["away"]
    schedule = game["schedule"]
    start = int(game.get("day_index", 0)) + 1
    makeup = {"home": home, "away": away, "played": False, "series_no": fixture.get("series_no"), "game_no": fixture.get("game_no"), "makeup": True, "postponed_from": rain_date}
    by_date = {day["date"]: i for i, day in enumerate(schedule)}
    rain_dt = datetime.strptime(rain_date, "%Y-%m-%d")
    blocked = set()       # 올스타 휴식기에는 재편성하지 않는다
    for day in schedule:
        if day.get("allstar"):
            d0 = datetime.strptime(day["break_from"], "%Y-%m-%d"); d1 = datetime.strptime(day["break_to"], "%Y-%m-%d")
            while d0 <= d1: blocked.add(d0.strftime("%Y-%m-%d")); d0 += timedelta(days=1)
    last_date = datetime.strptime(schedule[-1]["date"], "%Y-%m-%d")
    dh_months = rule_data(season, "doubleheader_allowed_months")
    # KBO 2026 더블헤더 조건: 허용 기간 내 토요일 경기 취소 시 일요일 더블헤더
    if rain_dt.weekday() == 5 and dh_months[0] <= rain_dt.month <= dh_months[1] and not rule_is_active(game, "R-26"):
        sunday = (rain_dt + timedelta(days=1)).strftime("%Y-%m-%d")
        idx = by_date.get(sunday)
        if idx is not None and idx >= start and any({g["home"], g["away"]} == {home, away} for g in schedule[idx]["games"]):
            makeup["doubleheader"] = True; makeup["kind"] = "더블헤더"
            schedule[idx]["games"].append(makeup)
            return makeup
    # 휴식일 우선 재편성: 양 팀이 모두 쉬는 가장 빠른 날 (월요일 제외)
    cursor = rain_dt + timedelta(days=1)
    while cursor <= last_date + timedelta(days=21):
        key = cursor.strftime("%Y-%m-%d")
        if cursor.weekday() != 0 and key not in blocked:
            if key in by_date:
                idx = by_date[key]
                if idx >= start:
                    busy = {t for g in schedule[idx]["games"] for t in (g["home"], g["away"])}
                    if home not in busy and away not in busy:
                        schedule[idx]["games"].append(makeup); makeup["kind"] = "휴식일 편성"
                        return makeup
            else:
                new_day = {"date": key, "series_no": fixture.get("series_no"), "game_no": fixture.get("game_no"), "games": [makeup], "makeup_day": True}
                insert_at = next((i for i, d in enumerate(schedule) if d["date"] > key), len(schedule))
                if insert_at >= start:
                    schedule.insert(insert_at, new_day); makeup["kind"] = "휴식일 편성" if cursor <= last_date else "시즌 말 편성"
                    return makeup
        cursor += timedelta(days=1)
    new_day = {"date": (last_date + timedelta(days=1)).strftime("%Y-%m-%d"), "series_no": None, "game_no": None, "games": [makeup], "makeup_day": True}
    schedule.append(new_day); makeup["kind"] = "시즌 말 편성"
    return makeup

def recover_injury_one_day(game, team, p):
    """부상 선수 1명의 하루치 재활. 1군·퓨처스 구분 없이 구단 경기일마다 1번 호출한다."""
    p["injury_days"] = max(0, int(p.get("injury_days", 1))-1)
    p["rehab_score"] = min(100, int(p.get("rehab_score", 0))+random.randint(4,10))
    if p["injury_days"] == 0 and p["rehab_score"] >= 75:
        p["injury"] = None; p["rehab_score"] = 0
        p.setdefault("injury_history", []).append({"season":game["season"],"days":0})
        if team == game.get("team"):
            game["reports"].insert(0, f"재활 복귀: {p['name']} 선수의 회복 평가가 기준을 충족했습니다.")

# ---- 경기 기록 (v0.43): sim_engine으로 타석 단위 경기 진행, KBO 공식 기록 항목 누적 ----
BAT_KEYS = ("PA", "AB", "H", "2B", "3B", "HR", "R", "RBI", "BB", "BSO", "SB", "CS")
PIT_KEYS = ("GS", "W", "L", "SV", "HLD", "OUTS", "HA", "HRA", "BBA", "SO", "RA", "ER")
PITCHER_POS = ("SP", "RP", "CP")
LINEUP_POSITIONS = ("C", "1B", "2B", "3B", "SS", "LF", "CF", "RF")

def new_stats():
    """시즌 개인 기록. 타자: 타석·타수·안타·2루타·3루타·홈런·득점·타점·볼넷·삼진(BSO)·도루·도루자.
    투수: 경기(G)·선발·승·패·세이브·홀드·아웃카운트(OUTS, 이닝=OUTS/3)·피안타·피홈런·볼넷·탈삼진(SO)·실점·자책.
    IP는 화면 호환용으로 OUTS/3 값을 함께 둔다."""
    s = {"G": 0, "IP": 0.0}
    for k in BAT_KEYS + PIT_KEYS: s[k] = 0
    return s

def ensure_stats(p):
    st = p.setdefault("stats", new_stats())
    for k, v in new_stats().items(): st.setdefault(k, v)
    return st

def stat_ip_text(outs):
    """KBO 표기 이닝: 150 1/3."""
    outs = int(outs or 0)
    whole, rem = divmod(outs, 3)
    return f"{whole}" + (f" {rem}/3" if rem else "")

def batting_rates(st):
    st = st or {}
    ab = int(st.get("AB", 0)); h = int(st.get("H", 0)); bb = int(st.get("BB", 0)); pa = int(st.get("PA", 0)) or (ab + bb)
    tb = h + int(st.get("2B", 0)) + 2 * int(st.get("3B", 0)) + 3 * int(st.get("HR", 0))
    avg = h / ab if ab else 0.0; obp = (h + bb) / pa if pa else 0.0; slg = tb / ab if ab else 0.0
    return {"AVG": avg, "OBP": obp, "SLG": slg, "OPS": obp + slg, "TB": tb, "PA": pa}

def pitching_rates(st):
    st = st or {}
    outs = int(st.get("OUTS", 0)) or int(round(float(st.get("IP", 0) or 0) * 3))
    ip = outs / 3
    w, l = int(st.get("W", 0)), int(st.get("L", 0))
    return {"ERA": (int(st.get("ER", 0)) * 9 / ip) if ip else None, "WHIP": ((int(st.get("HA", 0)) + int(st.get("BBA", 0))) / ip) if ip else None,
            "IP": ip, "OUTS": outs, "IP_TEXT": stat_ip_text(outs), "WPCT": (w / (w + l)) if (w + l) else None}

def fmt_rate(v, digits=3):
    """타율 표기: .312 (1 이상이면 1.025)."""
    if v is None: return "-"
    s = f"{v:.{digits}f}"
    return s[1:] if s.startswith("0.") else s

app.jinja_env.globals.update(batting_rates=batting_rates, pitching_rates=pitching_rates, stat_ip_text=stat_ip_text, fmt_rate=fmt_rate)

def skill_of(p, key):
    return int((p.get("skills") or {}).get(key, p.get("ovr", 60)))

def build_lineup(game, team):
    """감독의 선발 라인업: 포지션별 최고 OVR(피로가 크면 휴식) + 지명타자. 타순은 출루형 1·2번, 강타자 3~5번."""
    hitters = [p for p in active_roster(game, team) if p["position"] not in PITCHER_POS and not p.get("injury")]
    def rest(p): return int(p.get("fatigue", 0)) > 70 or random.random() < 0.05
    chosen = []
    for pos in LINEUP_POSITIONS:
        cands = sorted([p for p in hitters if p["position"] == pos and p not in chosen], key=lambda p: int(p.get("ovr", 0)), reverse=True)
        if len(cands) > 1 and rest(cands[0]): cands = cands[1:] + cands[:1]
        if cands: chosen.append(cands[0])
    leftovers = sorted([p for p in hitters if p not in chosen], key=lambda p: int(p.get("ovr", 0)), reverse=True)
    while len(chosen) < 9 and leftovers:
        chosen.append(leftovers.pop(0))
    if len(chosen) < 9:   # 야수가 모자라면 투수까지 타석에 선다 (정상 운영에서는 생기지 않음)
        extra = sorted([p for p in active_roster(game, team) if p not in chosen and not p.get("injury")], key=lambda p: int(p.get("ovr", 0)), reverse=True)
        chosen += extra[:9 - len(chosen)]
    if not chosen:
        chosen = active_roster(game, team)[:9] or game["rosters"][team][:9]
    by_power = sorted(chosen, key=lambda p: skill_of(p, "장타") * 1.4 + skill_of(p, "컨택"), reverse=True)
    middle = by_power[:3]
    by_obp = sorted([p for p in chosen if p not in middle], key=lambda p: skill_of(p, "선구") + skill_of(p, "컨택") + skill_of(p, "주루") * 0.5, reverse=True)
    top = by_obp[:2]
    rest_ = sorted([p for p in chosen if p not in middle and p not in top], key=lambda p: int(p.get("ovr", 0)), reverse=True)
    return top + middle + rest_

def pick_starter(game, team):
    """5인 선발 로테이션. 선발 투수가 5명보다 적으면 체력이 좋은 불펜 투수가 대체 선발로 나선다. 피로가 큰 투수는 건너뛴다."""
    pitchers = [p for p in active_roster(game, team) if p["position"] in PITCHER_POS and not p.get("injury")]
    if not pitchers:
        pitchers = [p for p in active_roster(game, team) if not p.get("injury")] or active_roster(game, team) or game["rosters"][team]
    sps = sorted([p for p in pitchers if p["position"] == "SP"], key=lambda p: int(p.get("ovr", 0)), reverse=True)[:5]
    if len(sps) < 5:
        spot = sorted([p for p in pitchers if p not in sps and p["position"] != "CP"], key=lambda p: skill_of(p, "체력") + int(p.get("ovr", 0)), reverse=True)
        sps += spot[:5 - len(sps)]
    if not sps: sps = pitchers[:1]
    rot = game.setdefault("rotation_index", {})
    idx = int(rot.get(team, 0))
    for k in range(len(sps)):
        cand = sps[(idx + k) % len(sps)]
        if int(cand.get("fatigue", 0)) < 55 or k == len(sps) - 1:
            rot[team] = (idx + k + 1) % len(sps)
            return cand, sps
    return sps[0], sps

def team_env(game, team, strength_info):
    """규정·팀 상태 보정. 선수 능력은 타석마다 직접 반영되므로 여기서는 사기·컨디션·감독 전술만 작게 넣는다."""
    hs, info = strength_info
    intangible = hs - (info["bat"] * .48 + info["pit"] * .52)          # 피로·컨디션·사기·감독 효과
    env = {"off_mult": max(0.9, min(1.1, 1 + intangible * 0.012)), "bb_mult": 1.0, "k_mult": 1.0, "pc_add": 0}
    if rule_is_active(game, "R-21"):        # ABS 자동 볼판정: 볼넷 감소, 삼진 증가
        env["bb_mult"] *= 0.88; env["k_mult"] *= 1.06
    if rule_is_active(game, "R-11"):        # 투구 시간 제한: 투구 수 소폭 감소
        env["pc_add"] = -1
    return env

def apply_box_score(game, side, box, roster_by_id):
    """박스스코어를 선수 시즌 기록에 더한다."""
    for pid, line in box["bat"][side].items():
        p = roster_by_id.get(pid)
        if not p: continue
        st = ensure_stats(p); st["G"] += 1
        for k in BAT_KEYS: st[k] += int(line.get(k, 0))
    for pid, line in box["pit"][side].items():
        p = roster_by_id.get(pid)
        if not p: continue
        st = ensure_stats(p)
        if pid not in box["bat"][side]: st["G"] += 1
        st["GS"] += int(line.get("GS", 0))
        for k in ("OUTS", "HA", "HRA", "BBA", "SO", "RA", "ER"): st[k] += int(line[k])
        st["IP"] = round(st["OUTS"] / 3, 2)
        dec = box["decisions"].get(pid)
        if dec: st[dec] += 1
        # 투구 수만큼 피로 누적: 선발은 크게, 불펜은 연투 여부에 영향
        p["fatigue"] = min(100, int(p.get("fatigue", 0)) + int(line["PC"] * (0.55 if line.get("GS") else 1.1)))

def simulate_one(game, fixture):
    import sim_engine
    home,away=fixture["home"],fixture["away"]
    day_date = game["schedule"][game["day_index"]]["date"]
    hstr=team_strength(game,home); astr=team_strength(game,away)
    hs,hinfo=hstr; as_,ainfo=astr
    sides = {}
    roster_maps = {}
    for side, team, strength in (("home", home, hstr), ("away", away, astr)):
        starter, rotation = pick_starter(game, team)
        bullpen = [p for p in active_roster(game, team) if p["position"] in PITCHER_POS and not p.get("injury") and p is not starter and p not in rotation]
        if len(bullpen) < 3:   # 불펜이 모자라면 오늘 선발이 아닌 선발 투수도 불펜으로
            bullpen += [p for p in rotation if p is not starter and int(p.get("fatigue", 0)) < 40]
        roster_maps[team] = {p["id"]: p for p in game["rosters"][team]}
        sides[side] = {"team": team, "lineup": build_lineup(game, team), "staff": sim_engine.PitchingStaff(starter, bullpen),
                       "env": team_env(game, team, strength), "by_id": roster_maps[team]}
    max_inn = 12 if rule_is_active(game, "R-08") else 11
    box = sim_engine.simulate_game(sides["home"], sides["away"], None, max_innings=max_inn, extra_runner=rule_is_active(game, "R-10"))
    hrun, arun = box["score"]["home"], box["score"]["away"]
    extra = box["innings"] > 9
    for team,rs,ra in ((home,hrun,arun),(away,arun,hrun)):
        st=game["standings"][team]; st["RS"]+=rs; st["RA"]+=ra
        if rs>ra: st["W"]+=1; st["streak"]="W"
        elif rs<ra: st["L"]+=1; st["streak"]="L"
        else: st["D"]+=1; st["streak"]="D"
    for side, team in (("home", home), ("away", away)):
        apply_box_score(game, side, box, roster_maps[team])
        pitched = set(box["used"][side])
        played = set(box["bat"][side])
        for p in active_roster(game,team):
            if p["position"] in PITCHER_POS and p["id"] not in pitched:
                p["fatigue"] = max(0, int(p.get("fatigue", 0)) - random.randint(8, 13))   # 하루 휴식 회복
            elif p["position"] not in PITCHER_POS:
                p["fatigue"] = min(100, max(0, int(p.get("fatigue", 0)) + (random.randint(1, 3) if p["id"] in played else -random.randint(4, 8))))
            p["condition"]=max(35,min(100,int(p.get("condition",80))+random.randint(-5,4)))
            if p["id"] in played:
                hits = box["bat"][side].get(p["id"], {}).get("H", 0)
                p["morale"]=max(30,min(95,int(p.get("morale",65))+(1 if hits>=2 else 0)))
            if p.get("injury"):
                recover_injury_one_day(game, team, p)
            elif p["id"] in played or p["id"] in pitched:
                # 부상 위험: 나이, 누적 부하(피로), 부상 이력, 컨디션 (규칙서 6 확정). 그날 뛴 선수만.
                risk = 0.0030 + max(0, p["fatigue"]-60)*0.0005 + max(0, p["age"]-31)*0.0006 + len(p.get("injury_history", []))*0.0008 + max(0, 60-p["condition"])*0.0003
                if random.random() < risk:
                    p["injury"]=random.choice(["근육 피로 손상","햄스트링 염좌","팔꿈치 염증","손목 타박","발목 염좌","옆구리 근육 손상","어깨 염증"]); p["injury_days"]=random.randint(7,45); p["rehab_score"]=random.randint(0,20)
                    p.setdefault("injury_history", []).append({"season":game["season"],"days":p["injury_days"],"diagnosis":p["injury"]})
                    game.setdefault("injury_list",[]).append({"player_id":p["id"],"player_name":p["name"],"team":team,"diagnosis":p["injury"],"days":p["injury_days"],"status":"재활 중","season":game["season"]})
        # 1군에서 빠진(퓨처스로 내려간) 부상 선수도 같은 속도로 재활이 진행되어야 한다.
        for p in game["rosters"].get(team, []):
            if p.get("status") != "1군" and p.get("injury"):
                recover_injury_one_day(game, team, p)
    fixture["played"]=True
    names = {}
    for t in (home, away): names.update({pid: p["name"] for pid, p in roster_maps[t].items()})
    dec = {v: names.get(k, "") for k, v in box["decisions"].items() if v in ("W", "L", "SV")}
    record={"date":day_date,"home":home,"away":away,"home_score":hrun,"away_score":arun,
            "reason":explain_result(home,away,hs,as_,hinfo,ainfo,hrun,arun,extra),
            "innings": box["innings"], "winning_pitcher": dec.get("W"), "losing_pitcher": dec.get("L"), "save_pitcher": dec.get("SV")}
    if fixture.get("makeup"): record["makeup"]=fixture.get("kind","재편성")
    game["game_log"].append(record)
    return record

# ---- 올스타전 (v0.43) ----
# KBO 올스타전은 드림 올스타(삼성·롯데·두산·SSG·KT)와 나눔 올스타(LG·KIA·한화·NC·키움)의 맞대결이다.
ALLSTAR_LEAGUES = {"드림 올스타": ("삼성 라이온즈", "롯데 자이언츠", "두산 베어스", "SSG 랜더스", "KT 위즈"),
                   "나눔 올스타": ("LG 트윈스", "KIA 타이거즈", "한화 이글스", "NC 다이노스", "키움 히어로즈")}
ALLSTAR_SLOTS = [("C", 2), ("1B", 2), ("2B", 2), ("3B", 2), ("SS", 2), ("OF", 6), ("DH", 2), ("SP", 5), ("RP", 5), ("CP", 2)]

def allstar_vote_score(game, p, club):
    """팬 투표 + 선수단 투표를 흉내 낸 점수: 전반기 기록 기여 + 능력치 + 팬 관심(인기 구단 가산)."""
    st = dict(new_stats()); st.update(p.get("stats") or {})
    row = {"pitcher": p["position"] in PITCHER_POS, "st": st, "bat": batting_rates(st), "pit": pitching_rates(st)}
    fans = game.get("fan_interest_by_team", {}).get(club, TEAM_INFO.get(club, {}).get("fans", 60))
    return award_score(row, None) + int(p.get("ovr", 50)) * 0.25 + fans * 0.05 + random.uniform(0, 3)

def select_allstars(game):
    squads = {}
    for league, clubs in ALLSTAR_LEAGUES.items():
        pool = [(club, p) for club in clubs for p in game["rosters"].get(club, []) if p.get("status") == "1군" and not p.get("injury")]
        chosen = []
        for slot, count in ALLSTAR_SLOTS:
            positions = ("LF", "CF", "RF") if slot == "OF" else (slot,)
            cands = sorted([(c, p) for c, p in pool if p["position"] in positions and p not in [x[1] for x in chosen]],
                           key=lambda cp: allstar_vote_score(game, cp[1], cp[0]), reverse=True)
            if slot == "DH" and len(cands) < count:   # 지명타자 자리는 남은 야수 중 타격이 좋은 선수
                cands += sorted([(c, p) for c, p in pool if p["position"] not in PITCHER_POS and p not in [x[1] for x in chosen] and (c, p) not in cands],
                                key=lambda cp: skill_of(cp[1], "장타") + skill_of(cp[1], "컨택"), reverse=True)
            chosen += cands[:count]
        squads[league] = chosen
    return squads

def play_allstar(game, day):
    """올스타전 진행: 선발 → 경기(기록은 시즌 기록에 넣지 않음) → MVP → 홈런 더비. 선수 사기·팬 관심·리그 배분금 반영."""
    import copy, sim_engine
    season = game["season"]
    if (game.get("allstar") or {}).get("season") == season:
        return
    squads = select_allstars(game)
    sides = {}
    rosters = {}
    for side, league in (("home", "드림 올스타"), ("away", "나눔 올스타")):
        players = [copy.deepcopy(p) for _, p in squads[league]]
        for p in players: p["fatigue"] = 0
        hitters = [p for p in players if p["position"] not in PITCHER_POS]
        pitchers = [p for p in players if p["position"] in PITCHER_POS]
        sps = sorted([p for p in pitchers if p["position"] == "SP"], key=lambda p: -int(p.get("ovr", 0)))
        starter = sps[0] if sps else pitchers[0]
        lineup = sorted(hitters, key=lambda p: -int(p.get("ovr", 0)))[:9]
        rosters[side] = {p["id"]: p for p in players}
        staff = sim_engine.PitchingStaff(starter, [p for p in pitchers if p is not starter])
        staff.limit = 22     # 올스타전: 투수마다 1~2이닝씩
        sides[side] = {"team": league, "lineup": lineup, "staff": staff, "env": {"off_mult": 1.05}, "by_id": rosters[side]}
    box = sim_engine.simulate_game(sides["home"], sides["away"], None, max_innings=9)
    hs, as_ = box["score"]["home"], box["score"]["away"]
    winner = "드림 올스타" if hs > as_ else "나눔 올스타" if as_ > hs else None
    win_side = "home" if hs > as_ else "away" if as_ > hs else random.choice(["home", "away"])
    best, best_score = None, -1
    for pid, line in box["bat"][win_side].items():
        sc = line["H"] * 2 + line["HR"] * 4 + line["RBI"] * 1.5 + line["R"] + random.random()
        if sc > best_score:
            best, best_score = (pid, line), sc
    team_of = {p["id"]: c for lg in squads.values() for c, p in lg}
    name_of = {p["id"]: p["name"] for lg in squads.values() for _, p in lg}
    mvp = None
    if best:
        pid, line = best
        mvp = {"id": pid, "name": name_of.get(pid), "team": team_of.get(pid), "line": f"{line['AB']}타수 {line['H']}안타" + (f" {line['HR']}홈런" if line["HR"] else "") + (f" {line['RBI']}타점" if line["RBI"] else "")}
    # 홈런 더비: 장타력 상위 8명, 예선 10아웃·결승 7아웃 방식 간이판
    sluggers = sorted([(c, p) for lg in squads.values() for c, p in lg if p["position"] not in PITCHER_POS], key=lambda cp: -skill_of(cp[1], "장타"))[:8]
    def swings(p, outs):
        hr, out = 0, 0
        prob = max(0.25, min(0.75, 0.35 + (skill_of(p, "장타") - 65) * 0.012))
        while out < outs:
            if random.random() < prob: hr += 1
            else: out += 1
        return hr
    prelim = sorted([(swings(p, 10), c, p) for c, p in sluggers], key=lambda x: -x[0])
    final = sorted([(swings(p, 7), c, p) for _, c, p in prelim[:2]], key=lambda x: -x[0]) if len(prelim) >= 2 else []
    derby = {"prelim": [{"name": p["name"], "team": c, "hr": n} for n, c, p in prelim],
             "final": [{"name": p["name"], "team": c, "hr": n} for n, c, p in final],
             "winner": ({"name": final[0][2]["name"], "team": final[0][1]} if final else None)}
    selected_ids = {p["id"] for lg in squads.values() for _, p in lg}
    recover = 35 if rule_is_active(game, "R-28") else 20        # 휴식기 피로 회복 (R-28 시행 시 더 크게)
    for club in game["teams"]:
        for p in game["rosters"][club]:
            p["fatigue"] = max(0, int(p.get("fatigue", 0)) - recover)
    for club in game["teams"]:
        n = 0
        for p in game["rosters"][club]:
            if p["id"] in selected_ids:
                p["morale"] = min(95, int(p.get("morale", 65)) + 3); n += 1
                p.setdefault("allstar_seasons", []).append(season)
        fi = game.setdefault("fan_interest_by_team", {})
        fi[club] = min(100, int(fi.get(club, TEAM_INFO[club]["fans"])) + min(2, n // 3))
        record_transaction(game, club, "올스타전 배분금", 1500 + n * 150, f"{season} 올스타전 수익 배분 (선발 {n}명)", day["date"], "중계")
    result = {"season": season, "date": day["date"],
              "squads": {lg: [{"name": p["name"], "team": c, "position": p["position"], "ovr": p.get("ovr")} for c, p in squads[lg]] for lg in squads},
              "score": {"드림 올스타": hs, "나눔 올스타": as_}, "winner": winner, "innings": box["innings"], "mvp": mvp, "derby": derby,
              "break_from": day.get("break_from"), "break_to": day.get("break_to")}
    game["allstar"] = result
    ai_midseason_extensions(game)
    game.setdefault("allstar_history", []).append({"season": season, "winner": winner, "score": result["score"], "mvp": mvp, "derby_winner": derby["winner"]})
    mine = [p["name"] for c, p in [x for lg in squads.values() for x in lg] if c == game["team"]]
    game.setdefault("reports", []).insert(0, f"{season} 올스타전: " + (f"{winner} 승리 ({hs}:{as_})" if winner else f"무승부 ({hs}:{as_})") +
                                       (f" · MVP {mvp['name']}({mvp['team']})" if mvp else "") + (f" · 홈런 더비 우승 {derby['winner']['name']}" if derby["winner"] else "") +
                                       (f" · 우리 구단 선발 {len(mine)}명: {', '.join(mine[:6])}" if mine else " · 우리 구단 선발 선수 없음"))

@app.route("/allstar")
def allstar_page():
    game = require_game()
    if not game: return redirect(url_for("start_game"))
    asg_day = next((d for d in game.get("schedule", []) if d.get("allstar")), None)
    current = game.get("allstar") if (game.get("allstar") or {}).get("season") == game["season"] else None
    preview = None
    if not current and game.get("phase") == "정규시즌":
        preview = {lg: [{"name": p["name"], "team": c, "position": p["position"], "ovr": p.get("ovr")} for c, p in sq] for lg, sq in select_allstars(game).items()}
    return render_template("allstar.html", game=game, team=game["team"], current=current, preview=preview, asg_day=asg_day,
                           history=list(reversed(game.get("allstar_history", []))), leagues=ALLSTAR_LEAGUES)

def advance_week_game(game):
    if game.get("phase", "정규시즌") != "정규시즌":
        return []
    played=[]
    resolve_ai_foreign_market(game)   # 다른 구단의 외국인 계약은 개막 첫 주를 진행할 때 확정된다
    # 한 번의 진행 = 달력상 1주 (규칙서 4 확정). 저장 후 재실행 시 중복 처리를 막는다 (규칙서 17·18).
    week_id = f"{game['season']}-{game['week']+1}"
    if week_id in game.setdefault("processed_week_ids", []):
        return []
    rain_prob = float(rule_data(game["season"], "rain_out_probability"))
    for team in game["teams"]:
        if team != game["team"] or game.get("settings", {}).get("auto_roster", True):
            ai_manage_roster(game, team)
    if game["day_index"] < len(game["schedule"]):
        # 주는 화요일 시작~다음 월요일 종료로 본다 (KBO 주간 리듬).
        start_date = datetime.strptime(game["schedule"][game["day_index"]]["date"], "%Y-%m-%d")
        week_end = start_date + timedelta(days=((1 - start_date.weekday()) % 7) or 7)
    else:
        week_end = None
    while game["day_index"]<len(game["schedule"]):
        day=game["schedule"][game["day_index"]]
        if week_end and datetime.strptime(day["date"], "%Y-%m-%d") >= week_end:
            break
        if day.get("allstar"):
            play_allstar(game, day)
        for fixture in list(day["games"]):
            if fixture.get("played"):
                continue
            if random.random() < rain_prob and not fixture.get("makeup"):
                fixture["played"]=True; fixture["rained_out"]=True
                makeup=reschedule_postponed(game, fixture, day["date"])
                game.setdefault("postponed_games",[]).append({"date":day["date"],"home":fixture["home"],"away":fixture["away"],"rescheduled_to":makeup.get("kind"),"season":game["season"]})
                if game["team"] in (fixture["home"],fixture["away"]):
                    game["reports"].insert(0,f"우천 취소: {day['date']} {fixture['away']} @ {fixture['home']} 경기가 취소되어 {makeup.get('kind')}으로 재편성되었습니다.")
                continue
            played.append(simulate_one(game,fixture))
        game["day_index"]+=1
    game["week"]+=1
    game.setdefault("processed_week_ids", []).append(week_id)
    season_done = game["day_index"] >= len(game["schedule"])
    if season_done:
        game["phase"] = "시즌 종료"
        game["reports"].insert(0, f"{game['season']} 정규시즌 {rule_data(game['season'],'regular_games')}경기가 모두 끝났습니다. 포스트시즌 메뉴에서 플레이오프를 진행하세요.")
    ai_sign_waiver_players(game)
    # 성장·노화 (규칙서 6): 나이·잠재력·출전·코치·육성 환경 반영, 주간 변동은 소폭.
    syn_growth = staff_synergy(game)["growth"]
    for team in game["teams"]:
        hit_coach = staff_effect(game, team, "타격 코치"); pit_coach = staff_effect(game, team, "투수 코치"); farm = staff_effect(game, team, "육성 총괄")
        for p in game["rosters"][team]:
            pitcher = p["position"] in ("SP","RP","CP")
            coach = pit_coach if pitcher else hit_coach
            if not p.get("injury") and p["age"] < 29:
                base = 0.18 if p["status"]=="퓨처스" else 0.07
                if p["status"]=="퓨처스": base += farm*0.06
                if rule_is_active(game, "R-14") and int(p.get("draft_season") or 0) >= game["season"] - 1: base += 0.04   # R-14: 신인 육성 지원
                if team == game["team"]: base += syn_growth                                   # 스태프 '사단' 시너지
                base += coach*0.03
                if random.random() < max(0.02, base):
                    ceiling = int(p.get("potential", p["ovr"]))
                    if p["ovr"] < ceiling:
                        p["ovr"] = min(ceiling, p["ovr"] + 1)
                        for skill in p.get("skills", {}): p["skills"][skill] = min(100, p["skills"][skill] + (1 if random.random()<0.35 else 0))
                        p["development_report"] = "최근 훈련에서 소폭 성장"
            elif p["age"] >= 31 and random.random() < min(0.25, 0.03 + (p["age"]-31)*0.02):
                p["ovr"] = max(25, p["ovr"] - 1)
                # 능력별 하락 시기 차이: 주루·구위가 먼저, 선구·제구는 늦게 (규칙서 6 확정)
                skills = p.get("skills", {})
                early = [k for k in skills if k in ("주루","수비","구위","체력")]
                late = [k for k in skills if k in ("선구","제구","위기관리","컨택")]
                target = random.choice(early) if early and (p["age"] < 35 or random.random()<0.7) else (random.choice(late) if late else None)
                if target: skills[target] = max(0, skills[target]-1)
                p["development_report"] = "연령에 따른 기량 저하 징후"
            p["fatigue"]=max(0,p.get("fatigue",0)-random.randint(5,12))
            p["condition"]=min(100,p.get("condition",80)+random.randint(4,12))
    # 재정 (규칙서 10.1): 수입원별·지출원별 거래 내역 저장
    week_games = {t: {"home":0, "games":0} for t in game["teams"]}
    for rec in played:
        week_games[rec["home"]]["home"] += 1; week_games[rec["home"]]["games"] += 1; week_games[rec["away"]]["games"] += 1
    week_date = game["schedule"][max(0,game["day_index"]-1)]["date"]
    for team in game["teams"]:
        fin=game["finances"][team]
        st=game["standings"][team]; total=st["W"]+st["L"]+st["D"]; pct=st["W"]/max(1,total)
        fans=game.setdefault("fan_interest_by_team",{}).setdefault(team, TEAM_INFO[team]["fans"])
        homes=week_games[team]["home"]
        pr_boost = 1 + staff_effect(game, team, "홍보팀 팀장")*0.08
        gate=int(homes*(1200+fans*30+pct*1500)*pr_boost)
        merch=int(homes*(150+fans*6)*pr_boost)
        sponsor=int((2500+fans*20)*pr_boost)
        broadcast=2000
        staff_cost=int(sum(int(s.get("salary",0)) for s in game.get("staff",{}).values())/24) if team==game["team"] else 1800
        payroll_cost=int(fin["payroll"]/24)
        operations=int(4200+homes*250)
        if homes: record_transaction(game, team, "입장권 수입", gate, f"홈 {homes}경기 입장권·시즌권", week_date, "입장권")
        if homes: record_transaction(game, team, "상품 판매", merch, f"홈 {homes}경기 상품 판매", week_date, "상품")
        record_transaction(game, team, "스폰서·광고", sponsor, "주간 스폰서십·광고 수입", week_date, "스폰서")
        record_transaction(game, team, "중계·리그 배분금", broadcast, "주간 중계권·리그 배분", week_date, "중계")
        record_transaction(game, team, "선수 연봉", -payroll_cost, f"연봉 총액 {fin['payroll']:,}만원의 주간 분할 지급", week_date, "선수 연봉")
        record_transaction(game, team, "스태프 연봉", -staff_cost, "프런트·코칭스태프 주간 분할 지급", week_date, "스태프 연봉")
        record_transaction(game, team, "운영비", -operations, f"구장 운영·이동·훈련 ({week_games[team]['games']}경기)", week_date, "운영비")
        if rule_is_active(game, "R-25") and gate:
            share = int(gate * 0.10)
            record_transaction(game, team, "입장 수입 리그 분배(납부)", -share, "홈 입장권 수입의 10% 리그 분배 (R-25)", week_date, "리그 분배")
            league_pool = game.setdefault("_gate_pool_week", {"date": week_date, "amount": 0})
            league_pool["amount"] += share
        if rule_is_active(game, "R-18"):
            young = [p for p in active_roster(game, team) if int(p.get("salary", 0)) <= min_salary(game) * 2 and int(p.get("age", 30)) <= 25 and int((p.get("stats") or {}).get("G", 0)) >= 10]
            if young:
                record_transaction(game, team, "저연봉 선수 기용 지원금", 120 * len(young), f"25세 이하 저연봉 1군 선수 {len(young)}명 출전 (R-18)", week_date, "리그 지원")
    pool = game.pop("_gate_pool_week", None)
    if pool and pool["amount"]:
        each = pool["amount"] // len(game["teams"])
        for team in game["teams"]:
            record_transaction(game, team, "입장 수입 리그 분배(수령)", each, "리그 입장 수입 분배금 (R-25)", pool["date"], "리그 분배")
    # 사기·팀 분위기·팬 관심 (규칙서 12·13): 연승·연패, 성적, 리더십 반영, 영향 상한
    for team in game["teams"]:
        st=game["standings"][team]
        total=st["W"]+st["L"]+st["D"]
        pct=st["W"]/max(1,total)
        game.setdefault("team_morale_by_team",{}).setdefault(team,65)
        current=game["team_morale_by_team"][team]
        leadership = staff_effect(game, team, "감독", "리더십")
        delta=(1 if pct>=.55 else -1 if pct<.40 else 0)+(1 if st.get("streak")=="W" and random.random()<0.3 else 0)-(1 if st.get("streak")=="L" and random.random()<0.3 else 0)
        if leadership>0.3 and delta<0 and random.random()<0.5: delta=0
        if team == game["team"]:
            syn = staff_synergy(game)
            if syn["morale"] and delta <= 0 and random.random() < min(0.6, 0.2 * syn["morale"]): delta += 1     # 사단 시너지: 분위기 유지
            if len(syn["hometown"]) >= 2 and random.random() < 0.2:                                          # 친정 레전드: 팬 관심
                game.setdefault("fan_interest_by_team",{})[team] = min(100, game["fan_interest_by_team"].get(team, TEAM_INFO[team]["fans"]) + 1)
        current=max(30,min(90,current+delta))
        game["team_morale_by_team"][team]=current
        game.setdefault("fan_interest_by_team",{}).setdefault(team, TEAM_INFO[team]["fans"])
        game["fan_interest_by_team"][team]=max(20,min(100,game["fan_interest_by_team"][team]+(1 if pct>=.55 else -1 if pct<.35 else 0)))
    own=game["team"]; own_st=game["standings"][own]
    game["team_morale"]=game["team_morale_by_team"].get(own,65)
    game["fan_interest"]=game["fan_interest_by_team"].get(own,TEAM_INFO[own]["fans"])
    own_players=game["rosters"][own]
    injured=[p for p in own_players if p.get("injury")]
    prospects=sorted([p for p in own_players if p.get("status")=="퓨처스"],key=lambda p:p.get("ovr",0),reverse=True)[:3]
    # 콜업 추천: 퓨처스 선수 중 1군 같은 포지션 최저 OVR보다 높은 선수 (규칙서 7)
    callups=[]
    active=active_roster(game,own)
    for p in prospects:
        same=[a for a in active if a["position"]==p["position"]]
        if same and p["ovr"] > min(a["ovr"] for a in same) and not p.get("injury"):
            callups.append(f"{p['name']}({p['position']}, OVR {p['ovr']}) 콜업 검토: 1군 동일 포지션 최저 OVR {min(a['ovr'] for a in same)}")
    pending_trades=[o for o in game.get("trade_offers",[]) if o.get("status")=="pending" and o.get("to_team")==own]
    week_tx=[t for t in game["finances"][own]["transactions"] if t.get("date")==week_date]
    income=sum(t["amount"] for t in week_tx if t["amount"]>0); expense=-sum(t["amount"] for t in week_tx if t["amount"]<0)
    ranking=sorted(game["teams"],key=lambda t:(game["standings"][t]["W"]/max(1,sum(game["standings"][t][k] for k in ("W","L","D"))),game["standings"][t]["W"]),reverse=True)
    top_batters=sorted([p for p in active if p["position"] not in ("SP","RP","CP") and p["stats"]["AB"]>0],key=lambda p:p["stats"]["H"]/max(1,p["stats"]["AB"]),reverse=True)[:3]
    report={"id":f"WR-{game['season']}-{game['week']}","season":game["season"],"week":game["week"],"team":own,
      "record":{"W":own_st["W"],"L":own_st["L"],"D":own_st["D"]},"rank":ranking.index(own)+1,"games_processed":len([r for r in played if own in (r["home"],r["away"])]),
      "injuries":[{"name":p["name"],"diagnosis":p.get("injury"),"days":p.get("injury_days",0),"rehab":p.get("rehab_score",0)} for p in injured],
      "prospects":[{"name":p["name"],"ovr":p["ovr"],"report":p.get("development_report","관찰 중")} for p in prospects],
      "top_batters":[{"name":p["name"],"avg":round(p["stats"]["H"]/max(1,p["stats"]["AB"]),3),"hr":p["stats"]["HR"]} for p in top_batters],
      "income":income,"expense":expense,"pending_trades":len(pending_trades),
      "cash":game["finances"][own]["cash"],"payroll":game["finances"][own]["payroll"],
      "morale":game.get("team_morale_by_team",{}).get(own,65),"fan_interest":game.get("fan_interest_by_team",{}).get(own,60),
      "recommendations":[]}
    if injured: report["recommendations"].append(f"부상 선수 {len(injured)}명: 재활 평가와 퓨처스 대체 자원을 확인하세요.")
    if game["finances"][own]["cash"] < 0: report["recommendations"].append("현금 잔액이 음수입니다. 신규 계약과 선택적 지출을 재검토하세요. (근거: 주간 지출이 수입을 초과)")
    if expense > income: report["recommendations"].append(f"이번 주 적자 {expense-income:,}만원: 연봉 비중이 높습니다. 트레이드·방출로 연봉 조정을 검토하세요.")
    report["recommendations"].extend(callups)
    if pending_trades: report["recommendations"].append(f"미응답 트레이드 제안 {len(pending_trades)}건이 단장 단톡에 있습니다.")
    if prospects and not callups: report["recommendations"].append(f"퓨처스 유망주 {prospects[0]['name']}({prospects[0]['ovr']} OVR)의 성장 추이를 관찰하세요.")
    game.setdefault("weekly_reports",[]).append(report)
    game["weekly_reports"]=game["weekly_reports"][-60:]
    game["reports"].insert(0,f"{game['season']}시즌 {game['week']}주차 완료: 리그 {len(played)}경기 처리. 성적·부상/재활·퓨처스 후보·재정·팀 분위기 주간 보고를 생성했습니다.")
    game["reports"]=game["reports"][:80]
    return played

def audit_game_state(game):
    """Lightweight integrity audit; not a substitute for full season testing."""
    issues = []
    teams = game.get("teams", [])
    if len(teams) != 10:
        issues.append(f"리그 구단 수가 10개가 아닙니다: {len(teams)}")
    target = int(rule_data(game.get("season", 2027), "regular_games"))
    per_team = {t: 0 for t in teams}
    home_count = {t: 0 for t in teams}
    for day in game.get("schedule", []):
        for g in day.get("games", []):
            if g.get("rained_out") and not g.get("makeup"):
                continue
            per_team[g["home"]] = per_team.get(g["home"], 0) + 1
            per_team[g["away"]] = per_team.get(g["away"], 0) + 1
            home_count[g["home"]] = home_count.get(g["home"], 0) + 1
    for t in teams:
        if per_team.get(t) != target:
            issues.append(f"{t} 편성 경기 수가 {target}이 아닙니다: {per_team.get(t)}")
        if abs(home_count.get(t, 0) - target // 2) > 1:
            issues.append(f"{t} 홈 경기 수 불균형: {home_count.get(t)}")
    player_ids = []
    total_limit = roster_total_limit(game)
    for club, roster in game.get("rosters", {}).items():
        if len(roster) > total_limit:
            issues.append(f"{club} 소속선수 {len(roster)}명이 정원 {total_limit}명을 초과")
        active = active_count_for_limit(game, club)
        if active > roster_limit(game):
            issues.append(f"{club} 1군 등록 {active}명이 한도 {roster_limit(game)}명을 초과")
        fin = game.get("finances", {}).get(club, {})
        if fin and fin.get("payroll") != sum(int(p.get("salary", 0)) for p in roster):
            issues.append(f"{club} 연봉 총액이 선수단 연봉 합계와 다릅니다")
        if fin and fin.get("transactions") and abs(sum(int(t.get("amount", 0)) for t in fin["transactions"]) - int(fin.get("cash", 0))) > 1:
            issues.append(f"{club} 현금 잔액이 거래 내역 합계와 다릅니다 (장부 재현 불가)")
        for player in roster:
            player_ids.append(player.get("id"))
            if player.get("team") != club:
                issues.append(f"{club}/{player.get('name')} 소속 구단 필드 불일치")
            if not (0 <= int(player.get("ovr", 0)) <= 100):
                issues.append(f"{club}/{player.get('name')} 능력치 범위 오류")
            if int(player.get("contract_years", 0)) < 0:
                issues.append(f"{club}/{player.get('name')} 계약 기간 음수")
    for p in game.get("free_agents", []) + game.get("waiver_pool", []):
        player_ids.append(p.get("id"))
    if len(player_ids) != len(set(player_ids)):
        issues.append("선수 ID 중복 (선수단·FA 명단·자유계약 명단)")
    return issues


@app.route("/system/audit")
def system_audit():
    game = get_game()
    if not game:
        flash("게임 세이브가 없습니다.", "error")
        return redirect(url_for("start_game"))
    findings = audit_game_state(game)
    items = ([{"name":"문제 발견","description":x} for x in findings] if findings else
             [{"name":"기초 무결성 검사 통과","description":"구단 수, 구단별 144경기·홈 경기 균형, 선수 ID, 소속·1군 정원, 연봉 총액, 현금-장부 일치, 능력치 범위, 계약 기간을 검사했습니다."}])
    return render_template("module.html", game=game, title="세이브 정합성 점검",
        description="기초 데이터 무결성 검사입니다. 공식 규정 완전성이나 전체 게임 밸런스 검증을 의미하지 않습니다.", items=items)


def require_game():
    game=get_game()
    if not game:
        flash("먼저 새 게임을 시작하고 구단을 선택하세요.","error")
        return None
    if game.get("game_status") == "종료" and request.endpoint not in {"owner_review", "index", "new_game_route", "logout", "static"}:
        flash("이 커리어는 종료되었습니다. 최종 점수를 확인하거나 새 커리어를 시작하세요.", "error")
        return None
    return game


def calculate_final_career_score(game, reason="커리어 종료"):
    """종료 시 0~1000점 종합 평가. 결과는 세이브에 고정 저장한다."""
    team = game.get("team")
    st = game.get("standings", {}).get(team, {})
    wins, losses, draws = (int(st.get(k, 0)) for k in ("W", "L", "D"))
    played = wins + losses + draws
    history = game.get("season_history", [])
    if played == 0 and history:
        # 새 시즌 개막 직후 종료: 직전 완료 시즌 성적으로 평가한다.
        last = history[-1]; rec = last.get("user_team_record", {})
        wins, losses, draws = int(rec.get("W", 0)), int(rec.get("L", 0)), int(rec.get("D", 0))
        played = wins + losses + draws
        rank = int(last.get("user_team_finish", 10))
    else:
        rank = league_ranking(game).index(team) + 1 if team in game.get("teams", []) else 10
    win_pct = wins / played if played else 0.5
    seasons = max(1, len(history) + (1 if played else 0))
    championships = sum(1 for h in history if h.get("champion") == team)
    current_ps = game.get("postseason") or {}
    if current_ps.get("champion") == team and current_ps.get("season") == game.get("season") and not any(h.get("season") == game.get("season") for h in history):
        championships += 1
    playoffs = sum(1 for h in history if h.get("user_team_finish", 10) <= 5)
    if rank <= 5 and played and not any(h.get("season") == game.get("season") for h in history) and game.get("day_index", 0) >= len(game.get("schedule", [])):
        playoffs += 1
    cash = int(game.get("finances", {}).get(team, {}).get("cash", 0))
    payroll = int(game.get("finances", {}).get(team, {}).get("payroll", 0))
    # 구성 점수 합계 1,000점: 성적 400, 우승 200, 지속성 100, 재정 150, 육성/운영 100, 구단주 신뢰 50
    performance = round(win_pct * 250 + max(0, (11-rank)/10) * 150)
    trophy = min(200, championships * 100 + playoffs * 15)
    longevity = min(100, seasons * 10)
    finance = 150 if cash >= 0 else max(0, 150 + round(cash / 1000))
    if payroll > 0 and cash < 0:
        finance = max(0, finance - 15)
    development = int(min(100, max(0, int(game.get("team_morale", 65)) * 0.5 + int(game.get("fan_interest", 60)) * 0.5)))
    trust = max(0, min(50, int(game.get("owner_trust", 65)) // 2))
    total = int(max(0, min(1000, performance + trophy + longevity + finance + development + trust)))
    if total >= 850: grade = "전설적인 단장"
    elif total >= 700: grade = "명장"
    elif total >= 550: grade = "성공적인 커리어"
    elif total >= 400: grade = "평범한 커리어"
    elif total >= 250: grade = "아쉬운 커리어"
    else: grade = "재건에 실패한 커리어"
    return {
        "total_score": total, "grade": grade, "reason": reason,
        "season": int(game.get("season", 2027)), "team": team,
        "rank": rank, "wins": wins, "losses": losses, "draws": draws,
        "win_pct": round(win_pct, 3), "seasons_managed": seasons,
        "championships": championships, "playoff_appearances": playoffs,
        "components": {
            "성적": performance, "우승·포스트시즌": trophy,
            "장기 운영": longevity, "재정": finance,
            "육성·팬 관심": development, "구단주 신뢰": trust
        }
    }


def league_ranking(game, standings=None):
    standings = standings or game["standings"]
    def key(t):
        st = standings[t]; total = st.get("W",0)+st.get("L",0)+st.get("D",0)
        return (st.get("W",0)/max(1,total), st.get("W",0), st.get("RS",0)-st.get("RA",0))
    return sorted(game["teams"], key=key, reverse=True)

def compute_owner_review(game):
    """규칙서 16: 성적·재정 건전성·유망주 개발·구단 목표(사전 목표) 종합. 서버에서만 계산한다."""
    team = game["team"]; st = game["standings"][team]
    wins, losses = int(st.get("W", 0)), int(st.get("L", 0))
    played = wins + losses + int(st.get("D", 0))
    win_pct = wins / played if played else 0.5
    rank = league_ranking(game).index(team) + 1
    owner_trust = int(game.get("owner_trust", 65))
    fin = game.get("finances", {}).get(team, {})
    reasons = []
    goal = club_goal(game)
    score = 50 + round((win_pct - 0.5) * (60 if goal == "리빌딩" else 100))
    if goal == "우승 도전":
        score += 10 if rank <= 2 else (-8 if rank >= 7 else 0)
        if rank >= 7: reasons.append("우승 도전 목표 대비 하위권 성적 감점")
    elif goal == "리빌딩":
        score += 6 if rank <= 5 else 0
        prospects = [p for p in game["rosters"][team] if p.get("age", 30) <= 25 and int(p.get("ovr", 0)) >= 62]
        score += min(15, len(prospects) * 2)
        if prospects: reasons.append(f"리빌딩 목표: 유망주 {len(prospects)}명 성장 가산 (단기 순위 비중 축소)")
    else:
        score += 6 if rank <= 3 else (-8 if rank >= 8 else 0)
    score += max(-10, min(10, (owner_trust - 60) // 3))
    cash = int(fin.get("cash", 0))
    season_ledger = fin.get("ledger", {}).get(str(game.get("season")), {})
    net = sum(season_ledger.values()) if season_ledger else 0
    score += 5 if cash > 0 else -8
    if net < 0 and cash < 0: score -= 4
    rep_count = int(game.get("finance_reputation", {}).get(team, 0))
    if rep_count: score -= min(10, rep_count * 3); reasons.append(f"모기업 특별 지원 {rep_count}회 · 재정 평판 감점")
    score = max(0, min(100, score))
    if rank <= 3: reasons.append("상위권 성적 가산")
    if rank >= 8: reasons.append("하위권 성적 감점")
    if cash <= 0: reasons.append("현금흐름 위험 감점")
    if net < 0: reasons.append(f"시즌 누적 적자 {abs(net):,}만원")
    if owner_trust < 40: reasons.append("구단주 신뢰도 위험")
    verdict = "신임" if score >= 45 else "해임 경고"
    return {"score": score, "rank": rank, "wins": wins, "losses": losses, "verdict": verdict, "reasons": reasons, "owner_trust": owner_trust, "goal": goal}

def club_goal(game):
    """구단 사전 목표: 직전 시즌 순위와 전력으로 결정 (규칙서 16: 평가 기준은 구단 목표 반영)."""
    goals = game.setdefault("club_goals", {})
    key = str(game.get("season"))
    if key not in goals:
        history = game.get("season_history", [])
        last_rank = history[-1].get("user_team_finish", 5) if history else None
        strength = TEAM_INFO[game["team"]]["strength"]
        if (last_rank is not None and last_rank <= 3) or strength >= 76: goals[key] = "우승 도전"
        elif (last_rank is not None and last_rank >= 8) or strength <= 68: goals[key] = "리빌딩"
        else: goals[key] = "포스트시즌 진출"
    return goals[key]

def apply_owner_review(game, review):
    """평가 기록 저장과 해임 판정. 시즌당 1회만 반영한다."""
    reviews = game.setdefault("owner_reviews", [])
    if any(r.get("season") == game["season"] for r in reviews):
        return False
    score = int(review["score"])
    reviews.append({"season": game["season"], "score": score, "verdict": review["verdict"], "goal": review.get("goal"), "date": datetime.now().isoformat(timespec="seconds")})
    game["owner_trust"] = max(0, min(100, int(game.get("owner_trust",65)) + (5 if score >= 65 else (-8 if score < 45 else 0))))
    game.setdefault("manager_history", [])
    if score < 45:
        game["owner_bad_reviews"] = int(game.get("owner_bad_reviews", 0)) + 1
        if game["owner_bad_reviews"] == 1:
            game.setdefault("reports", []).insert(0, "구단주 경고: 평가 점수가 기준 미달입니다. 다음 시즌에도 개선이 없으면 해임됩니다.")
    else:
        game["owner_bad_reviews"] = 0
    if game["owner_bad_reviews"] >= 2 and not game.get("manager_fired"):
        game["manager_fired"] = True
        reason = "구단주 평가 2회 연속 기준 미달에 따른 해임"
        game["manager_history"].append({"name":game.get("manager_name","초대 단장"),"team":game["team"],"start_season":game.get("manager_start_season",2027),"end_season":game["season"],"reason":reason,"fired_at":datetime.now().isoformat(timespec="seconds")})
        game["game_status"] = "종료"
        game["game_end"] = {"reason": reason, "season": game["season"], "ended_at": datetime.now().isoformat(timespec="seconds")}
        game["game_end"]["score"] = calculate_final_career_score(game, reason)
        game.setdefault("reports", []).insert(0, f"게임 오버: {game.get('manager_name','초대 단장')} 단장 해임 · 최종 종합 점수 {game['game_end']['score']['total_score']}/1000점")
    return True

@app.template_filter("rc")
def rating_class(value):
    """능력치 숫자에 색 등급을 붙인다: 80 이상 파랑, 70대 초록, 60대 연두, 50대 주황, 50 미만 빨강."""
    try:
        v = int(value)
    except (TypeError, ValueError):
        return "r-none"
    return "r80" if v >= 80 else "r70" if v >= 70 else "r60" if v >= 60 else "r50" if v >= 50 else "r40"

@app.context_processor
def inject_globals():
    state = load_state()
    game = get_game()
    off_key = offseason_step_key(game) if game else None
    out = {"nav_fa_round": FA_ROUNDS.get(fa_round(game)) if game else None, "nav_off_step": dict((k, l) for k, l, _, _ in OFFSEASON_STEPS).get(off_key), "current_season": game["season"] if game else state["season"], "active_rule_count": len(state["active_rules"]), "nav_team": game["team"] if game else session.get("team"), "game_phase": game.get("phase", "정규시즌") if game else None}
    if game and game.get("team") in game.get("standings", {}):
        # 상단 상태 표시줄: 구단 색, 현재 날짜, 순위·전적, 현금
        team = game["team"]
        d = current_game_date(game)
        out.update({"nav_release_pending": (sum(1 for x in (game.get("release_review") or {}).get("proposals", []) if x.get("decision") is None) if (game.get("release_review") or {}).get("season") == game.get("season") else None) if game.get("phase") in RELEASE_REVIEW_PHASES else 0, "nav_color": TEAM_INFO.get(team, {}).get("color"), "nav_record": game["standings"][team],
                    "nav_rank": league_ranking(game).index(team) + 1, "nav_cash": int(game["finances"][team].get("cash", 0)),
                    "nav_date": f"{d.month}월 {d.day}일" if game.get("phase") == "정규시즌" else ""})
    return out

@app.route("/")
def index():
    state = load_state()
    game = get_game() if session.get("user_id") else None
    return render_template("landing.html", state=state, selected_team=game.get("team") if game else None, saved_game=game)

# ==============================
# 로그인: 구글 계정 전용 (Supabase Auth, PKCE 방식)
#  1) /login/google  : 임의의 code_verifier를 만들어 세션에 보관하고, 그 해시(code_challenge)와 함께
#                      Supabase의 구글 로그인 주소로 보낸다.
#  2) 구글 로그인 후 Supabase가 /auth/callback?code=... 로 돌려보낸다.
#  3) /auth/callback : code와 세션의 code_verifier를 Supabase에 보내 사용자 정보를 받는다.
#                      받은 사용자 ID(UUID)만 Flask 세션에 저장하고 Supabase 토큰은 보관하지 않는다.
# ==============================
def public_base_url():
    return (os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/") or request.url_root.rstrip("/"))

def safe_next(target):
    """로그인 뒤 돌아갈 주소는 이 사이트 안의 경로만 허용한다.
    브라우저는 '\\'를 '/'로 바꿔 읽으므로 '/\\evil.com'도 외부 주소(//evil.com)가 된다. 백슬래시와 제어 문자는 거부한다."""
    if not target or not target.startswith("/") or target.startswith("//"):
        return ""
    if "\\" in target or any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in target):
        return ""
    parts = urlsplit(target)
    if parts.scheme or parts.netloc:
        return ""
    return target

def finish_login(user_id, email, display_name):
    next_target = safe_next(session.get("login_next", ""))
    session.clear()
    session.permanent = True
    session["user_id"] = user_id
    session["username"] = display_name or email or "단장"
    session["email"] = email
    store.upsert_profile(user_id, email, display_name)
    log_auth_event(email, "로그인", "성공", user_id)
    if next_target:
        return redirect(next_target)
    return redirect(url_for("office") if get_game() else url_for("start_game"))

@app.route("/login")
def login():
    if session.get("user_id"):
        return redirect(url_for("office"))
    next_target = safe_next(request.args.get("next", ""))
    if next_target:
        session["login_next"] = next_target
    return render_template("auth.html", google_ready=GOOGLE_LOGIN_READY, dev_login=DEV_LOGIN_ENABLED)

@app.route("/login/google")
def login_google():
    if not GOOGLE_LOGIN_READY:
        flash("구글 로그인이 아직 설정되지 않았습니다. 서버 환경변수(SUPABASE_URL, SUPABASE_PUBLISHABLE_KEY, SUPABASE_SECRET_KEY)를 확인하세요.", "error")
        return redirect(url_for("login"))
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    session["pkce_verifier"] = verifier
    query = urlencode({"provider": "google", "redirect_to": public_base_url() + url_for("auth_callback"),
                       "code_challenge": challenge, "code_challenge_method": "s256"})
    return redirect(f"{SUPABASE_URL}/auth/v1/authorize?{query}")

@app.route("/auth/callback")
def auth_callback():
    verifier = session.pop("pkce_verifier", None)
    code = request.args.get("code", "")
    if request.args.get("error") or not code:
        log_auth_event("", "로그인", "실패")
        flash("구글 로그인이 취소되었거나 실패했습니다. 다시 시도해 주세요." + (f" ({request.args.get('error_description','')[:120]})" if request.args.get("error_description") else ""), "error")
        return redirect(url_for("login"))
    if not verifier or not GOOGLE_LOGIN_READY:
        flash("로그인 요청 정보가 만료되었습니다. 로그인을 시작한 브라우저에서 다시 시도해 주세요.", "error")
        return redirect(url_for("login"))
    try:
        res = requests.post(f"{SUPABASE_URL}/auth/v1/token", params={"grant_type": "pkce"},
                            json={"auth_code": code, "code_verifier": verifier},
                            headers={"apikey": SUPABASE_PUBLISHABLE_KEY, "Authorization": f"Bearer {SUPABASE_PUBLISHABLE_KEY}"}, timeout=15)
        payload = res.json() if res.status_code < 400 else {}
    except (requests.RequestException, ValueError):
        payload = {}
    user = payload.get("user") or {}
    app_meta = user.get("app_metadata") or {}
    is_google = app_meta.get("provider") == "google" or "google" in (app_meta.get("providers") or [])
    if not user.get("id") or not is_google:
        log_auth_event(user.get("email", ""), "로그인", "실패", user.get("id"))
        flash("구글 계정 확인에 실패했습니다. 다시 로그인해 주세요.", "error")
        return redirect(url_for("login"))
    meta = user.get("user_metadata") or {}
    return finish_login(user["id"], user.get("email", ""), meta.get("full_name") or meta.get("name") or "")

@app.route("/login/dev", methods=["POST"])
def login_dev():
    """로컬 개발 전용 임시 로그인. DEV_LOGIN=1 이고 Supabase 설정이 없을 때만 동작한다."""
    if not DEV_LOGIN_ENABLED:
        return redirect(url_for("login"))
    name = re.sub(r"[^A-Za-z0-9_]", "", request.form.get("name", "dev"))[:20] or "dev"
    return finish_login(f"dev-{name}", f"{name}@local.dev", name)

@app.route("/account/login-history")
def login_history_page():
    return render_template("login_history.html", logs=store.auth_logs(session.get("user_id"), 100))

@app.route("/logout", methods=["POST"])
def logout():
    if session.get("user_id"):
        log_auth_event(session.get("email", ""), "로그아웃", "성공", session.get("user_id"))
    session.clear()
    flash("로그아웃했습니다.", "info")
    return redirect(url_for("index"))

@app.route("/start", methods=["GET", "POST"])
def start_game():
    teams = list(TEAM_INFO.keys())
    existing_game = get_game()
    if request.method == "POST":
        team = request.form.get("team")
        if team not in teams:
            flash("구단을 선택해 주세요.", "error")
            return render_template("team_select.html", teams=teams, existing_game=existing_game)
        # 계정당 세이브는 1개. create_game()이 저장하면서 이 계정의 기존 세이브를 덮어쓴다.
        game = create_game(team)
        session["team"] = team
        session["game_id"] = game["game_id"]
        flash(f"{team} 단장으로 2027시즌을 시작합니다. 기존 계정 세이브는 새 게임으로 교체되었습니다.", "success")
        return redirect(url_for("office"))
    return render_template("team_select.html", teams=teams, existing_game=existing_game)

@app.route("/office")
def office():
    game=get_game()
    if not game:
        state=load_state()
        current_event=next((e for e in reversed(state["event_history"]) if e["status"]=="심의 중"),None)
        return render_template("index.html",state=state,rules=RULES,current_event=current_event,selected_team=session.get("team","구단 미선택"))
    team=game["team"]
    standing=league_ranking(game)
    rank=standing.index(team)+1
    st=game["standings"][team]
    recent=[g for g in game["game_log"] if team in (g["home"],g["away"])][-5:][::-1]
    target=int(rule_data(game["season"],"regular_games"))
    return render_template("office_game.html",game=game,team=team,info=TEAM_INFO[team],standing=st,rank=rank,roster=active_roster(game,team),recent=recent,played_days=game["day_index"],played_games=team_games_played(game,team),target_games=target,roster_cap=roster_limit(game),goal=club_goal(game),team_strength_now=round(club_strength_now(game,team),1),standings_order=standing)

@app.route("/modules/<slug>")
def module_page(slug):
    destinations={"roster":"roster_page","schedule":"schedule_page","contracts":"contracts_page","finance":"finance_page","staff":"staff_page","history":"history_page","settings":"settings_page"}
    if slug in destinations:
        return redirect(url_for(destinations[slug]))
    flash("해당 메뉴를 찾을 수 없습니다.", "error")
    return redirect(url_for("office"))

@app.route("/roster")
def roster_page():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    team=game["team"]
    roster=game["rosters"][team]
    position_counts=[]
    for pos in ("SP","RP","CP","C","1B","2B","3B","SS","LF","CF","RF","DH"):
        active=[p for p in roster if p.get("position")==pos and p.get("status")=="1군"]
        farm=[p for p in roster if p.get("position")==pos and p.get("status")=="퓨처스"]
        position_counts.append({"pos":pos,"active":len(active),"farm":len(farm),"total":len(active)+len(farm),"best":max([p["ovr"] for p in active+farm],default=0)})
    groups={"투수":("SP","RP","CP"),"포수":("C",),"내야":("1B","2B","3B","SS"),"외야·DH":("LF","CF","RF","DH")}
    group_counts=[{"name":g,"active":sum(1 for p in roster if p.get("position") in ps and p.get("status")=="1군"),"total":sum(1 for p in roster if p.get("position") in ps)} for g,ps in groups.items()]
    return render_template("roster_game.html",game=game,team=team,roster=roster,position_counts=position_counts,group_counts=group_counts,active_count=len(active_roster(game,team)),active_for_limit=active_count_for_limit(game,team),roster_cap=roster_limit(game),roster_total=roster_total_limit(game),payroll=game["finances"][team]["payroll"],cap=salary_cap(game,team),cap_now=cap_payroll(game,team))

@app.route("/roster/<player_id>/move",methods=["POST"])
def move_player(player_id):
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    team=game["team"]; player=next((p for p in game["rosters"][team] if p["id"]==player_id),None)
    if not player: flash("선수를 찾을 수 없습니다.","error")
    else:
        target=request.form.get("status")
        active=active_roster(game,team)
        if target=="1군" and player["status"]!="1군" and active_count_for_limit(game,team)>=roster_limit(game): flash(f"현재 1군 등록 한도({roster_limit(game)}명)에 도달했습니다. 적용 규정: {game['season']}시즌 KBO 1군 등록 {rule_data(game['season'],'active_register')}명" + (" + 확대 엔트리" if roster_limit(game) > rule_data(game['season'],'active_register') + (2 if rule_is_active(game,'R-06') else 0) else "") + (" + R-06" if rule_is_active(game,'R-06') else ""),"error")
        elif target not in ("1군","퓨처스"): flash("올바르지 않은 이동입니다.","error")
        elif player.get("injury") and target=="1군": flash("부상 회복 중인 선수는 1군으로 등록할 수 없습니다.","error")
        else:
            player["status"]=target; game["reports"].insert(0,f"선수단 이동: {player['name']} → {target}"); save_game(game); flash(f"{player['name']} 선수를 {target}로 이동했습니다.","success")
    return redirect(url_for("roster_page"))

@app.route("/roster/<player_id>/release", methods=["POST"])
def release_player(player_id):
    game = require_game()
    if not game: return redirect(url_for("start_game"))
    team = game["team"]
    roster = game["rosters"].get(team, [])
    player = next((p for p in roster if p.get("id") == player_id), None)
    if not player:
        flash("방출할 선수를 찾을 수 없습니다.", "error")
    else:
        # Release is an explicit permanent transaction. Preserve the player in the FA pool.
        if player.get("status") == "1군" and len(active_roster(game, team)) <= 1:
            flash("최소 1명의 1군 선수를 남겨야 합니다.", "error")
            return redirect(url_for("roster_page"))
        compensation = release_compensation(game, player)
        if game["finances"][team].get("cash", 0) < compensation:
            flash(f"방출 시 잔여 계약 보상금 {compensation:,}만원을 지급할 현금이 부족합니다.", "error")
            return redirect(url_for("roster_page"))
        release_to_market(game, team, player, "단장 방출")
        save_game(game)
        flash(f"{player['name']} 선수를 방출했습니다. 잔여 계약 보상 {compensation:,}만원을 지급했고 자유계약 선수 명단으로 이동했습니다.", "success")
    return redirect(url_for("roster_page"))

def release_compensation(game, player):
    """규칙서 8.3: 계약 기간 중 방출 시 보장 연봉 보상. 잔여 연도 연봉의 50%를 일시 지급한다 (게임 기본안)."""
    years=max(0, player_contract_years(player)-1)
    guaranteed=int(player.get("salary",0))*years
    in_season=int(player.get("salary",0))//2 if game.get("phase")=="정규시즌" else 0
    return int(guaranteed*0.5)+in_season

def waiver_pool(game):
    """자유계약 선수 명단. 방출된 선수는 FA 시장(free_agents)이 아니라 이 명단으로 간다."""
    return game.setdefault("waiver_pool", [])

def send_to_waiver_pool(game, player, club, reason):
    player.update({"status":"자유계약","former_team":club,"previous_team":club,"team":None,"released_season":game.get("season",2027),"released_week":game.get("week",0),"release_reason":reason})
    # 자유계약 선수의 요구 연봉: 방출 직전 연봉의 70% (최저 연봉 이상). 게임 기본안.
    player["waiver_ask"]=max(min_salary(game), int(int(player.get("salary",3000))*0.7)//100*100)
    for key in ("fa_preferences","negotiations","fa_grade","fa_ask_initial","pre_fa_salary","fa_days_no_offer"):
        player.pop(key, None)
    waiver_pool(game).append(player)

def sign_waiver_player(game, player, club, salary, years):
    """자유계약 선수 영입: 계약금·보상 없음. 연봉만 지급한다."""
    waiver_pool(game).remove(player)
    player.update({"team":club,"status":"퓨처스" if int(player.get("ovr",50))<62 else "1군","salary":int(salary),"contract_years":int(years)})
    player["contract"]={"years":int(years),"salary_by_year":[int(salary)]*int(years),"guaranteed":True,"bonuses":[],"team_option":False,"player_option":False}
    player.pop("waiver_ask", None); player.pop("release_reason", None)
    game["rosters"][club].append(player)
    recalc_payroll(game, club)
    record_transaction(game, club, "자유계약 영입", 0, f"{player['name']} · {years}년 · 연봉 {int(salary):,}만원 (계약금·보상 없음)", None, "자유계약")
    enforce_active_limit(game, club, announce=(club == game.get("team")))

def ai_sign_waiver_players(game):
    """AI 구단의 자유계약 선수 영입(매주). 정원에 자리가 있고, 그 선수가 구단 선수단의 중간 OVR 이상일 때만 영입한다."""
    limit = roster_total_limit(game)
    for p in sorted(waiver_pool(game), key=lambda x: int(x.get("ovr",0)), reverse=True)[:8]:
        if random.random() > 0.12:
            continue
        candidates = []
        for club in game["teams"]:
            roster = game["rosters"][club]
            if club == game.get("team") or len(roster) >= limit or int(game["finances"][club].get("cash",0)) < 0:
                continue
            if club == p.get("former_team") and int(p.get("released_season",0)) == int(game.get("season",0)):
                continue
            ovrs = sorted(int(x.get("ovr",0)) for x in roster)
            if ovrs and int(p.get("ovr",0)) >= ovrs[len(ovrs)//2]:
                candidates.append(club)
        if candidates:
            club = random.choice(candidates)
            sign_waiver_player(game, p, club, int(p.get("waiver_ask", min_salary(game))), 1)
            game.setdefault("reports",[]).insert(0, f"자유계약 영입: {club}가 {p['name']} 선수와 1년 계약했습니다.")

WAIVER_POOL_MAX = 60

def leave_waiver_pool(game, p, season):
    """자유계약 명단에서 빠지는 선수: 33세 이상은 은퇴, 그보다 젊으면 '미계약으로 리그를 떠남'으로 기록한다."""
    club = p.get("former_team")
    if int(p.get("age", 25)) >= 33:
        retire_player(game, p, club or "무소속", "자유계약 미계약 은퇴")
    else:
        accumulate_career_record(game, p, club)
        game.setdefault("released_players", []).append({"id": p["id"], "name": p["name"], "team": club, "age": int(p.get("age", 25)), "season": season, "reason": "자유계약 미계약으로 리그를 떠남"})

def roll_waiver_pool_season(game, old_season):
    """시즌이 바뀔 때 자유계약 명단 정리: 36세 이상, OVR 45 미만, 방출 후 한 시즌을 통째로 미계약으로 보낸 선수는 은퇴 처리."""
    keep = []
    for p in list(waiver_pool(game)):
        p["age"] = int(p.get("age",25)) + 1
        waited = int(old_season) - int(p.get("released_season", old_season))
        if p["age"] >= 36 or waited >= 1 or int(p.get("ovr",50)) < 45:
            leave_waiver_pool(game, p, old_season)
        else:
            accumulate_career_record(game, p, p.get("former_team"))
            p["stats"] = new_stats()
            p["injury"] = None; p["injury_days"] = 0; p["rehab_score"] = 0
            p["waiver_ask"] = max(min_salary(game), int(int(p.get("waiver_ask",3000))*0.9)//100*100)
            keep.append(p)
    keep.sort(key=lambda x: int(x.get("ovr",0)), reverse=True)
    for p in keep[WAIVER_POOL_MAX:]:
        leave_waiver_pool(game, p, old_season)       # 명단 상한을 넘는 하위 선수도 기록을 남기고 정리한다
    game["waiver_pool"] = keep[:WAIVER_POOL_MAX]

def migrate_v034(game):
    """v0.34: 예전 세이브에서 FA 명단에 섞여 있던 방출 선수를 자유계약 명단으로 옮긴다."""
    pool = waiver_pool(game)
    moved = [p for p in game.get("free_agents", []) if p.get("release_reason") and (game.get("phase") != "FA 시장" or not p.get("fa_grade"))]
    for p in moved:
        game["free_agents"].remove(p)
        p["status"] = "자유계약"
        p.setdefault("released_season", game.get("season", 2027))
        p["waiver_ask"] = max(3000, int(int(p.get("salary",3000))*0.7)//100*100)
        pool.append(p)
    game["migrated_v034"] = True

def release_to_market(game, team, player, reason):
    roster=game["rosters"][team]
    compensation=release_compensation(game, player)
    roster.remove(player)
    remaining_years=max(0,player_contract_years(player)-1)
    send_to_waiver_pool(game, player, team, reason)
    recalc_payroll(game, team)
    record_transaction(game, team, "선수 방출 보상", -compensation, f"{player['name']} 방출 · 잔여 계약 {remaining_years}년 보상", None, "계약 보상")
    game.setdefault("reports",[]).insert(0,f"선수단 조치: {player['name']} 선수를 방출했습니다({reason}). 자유계약 선수 명단으로 이동합니다.")

@app.route("/contracts/sign-released/<player_id>", methods=["POST"])
def sign_released_player(player_id):
    """자유계약 선수 영입. FA 시장과 별개이며 시즌 중에도 가능하다."""
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    team=game["team"]; fin=game["finances"][team]
    p=next((x for x in waiver_pool(game) if x.get("id")==player_id), None)
    try:
        salary=int(request.form.get("salary",0)); years=max(1,min(2,int(request.form.get("years",1))))
    except (ValueError,TypeError):
        flash("연봉과 계약 기간을 숫자로 입력해 주세요.","error"); return redirect(url_for("contracts_page"))
    if not p:
        flash("해당 선수는 자유계약 명단에 없습니다.","error")
    elif p.get("former_team")==team and int(p.get("released_season",0))==int(game["season"]):
        flash("같은 시즌에 우리 구단이 방출한 선수는 그 시즌에 다시 영입할 수 없습니다.","error")
    elif len(game["rosters"][team]) >= roster_total_limit(game):
        flash(f"소속선수 {roster_total_limit(game)}명 정원이 가득 찼습니다.","error")
    elif salary < int(p.get("waiver_ask", min_salary(game))):
        flash(f"{p['name']} 선수가 거절했습니다. 요구 연봉은 {int(p.get('waiver_ask', min_salary(game))):,}만원입니다.","error")
    elif salary > int(fin.get("cash",0)):
        flash("제시 연봉이 현재 구단 현금 보유액을 초과합니다.","error")
    else:
        sign_waiver_player(game, p, team, salary, years)
        game.setdefault("reports",[]).insert(0,f"자유계약 영입: {p['name']} · {years}년 · 연봉 {salary:,}만원 (계약금·보상 없음)")
        save_game(game); flash(f"{p['name']} 선수와 {years}년 · 연봉 {salary:,}만원에 계약했습니다." + cap_warning_text(game, team),"success")
    return redirect(url_for("contracts_page"))

@app.route("/roster/release-selected", methods=["POST"])
def release_selected_players():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    team=game["team"]
    ids=set(request.form.getlist("player_ids"))
    roster=game["rosters"].get(team, [])
    selected=[p for p in roster if str(p.get("id")) in ids]
    if not selected:
        flash("방출할 선수를 먼저 선택하세요.", "error")
        return redirect(url_for("roster_page"))
    active=[p for p in roster if p.get("status")=="1군"]
    active_selected=sum(1 for p in selected if p.get("status")=="1군")
    if len(active)-active_selected < 1:
        flash("최소 1명의 1군 선수를 남겨야 합니다. 선택을 줄여 주세요.", "error")
        return redirect(url_for("roster_page"))
    total_comp=sum(release_compensation(game,p) for p in selected)
    if game["finances"][team].get("cash",0) < total_comp:
        flash(f"선택 선수의 잔여 계약 보상금 합계 {total_comp:,}만원을 지급할 현금이 부족합니다.", "error")
        return redirect(url_for("roster_page"))
    for player in selected:
        release_to_market(game, team, player, "일괄 방출")
    game.setdefault("reports",[]).insert(0,f"선수단 정리: {len(selected)}명을 일괄 방출했습니다. 보상 합계 {total_comp:,}만원.")
    save_game(game); flash(f"선수 {len(selected)}명을 일괄 방출했습니다. 잔여 계약 보상 {total_comp:,}만원.","success")
    return redirect(url_for("roster_page"))

# ==============================
# 시즌 후 진행 (v0.43): 정해진 순서대로 한 단계씩 진행한다.
#   포스트시즌 → 시상식 → 구단주 평가 → 선수단 정리 → 신인 드래프트 → FA 시장 → 규정 심의 → 다음 시즌 준비
# 각 단계의 기능(경로)은 자기 차례에만 동작하고, 할 일을 마치면 자동으로 다음 단계로 넘어간다.
# ==============================
OFFSEASON_STEPS = [
    ("postseason", "포스트시즌", "postseason_page", "와일드카드부터 한국시리즈까지 진행합니다."),
    ("awards", "시상식", "awards_page", "MVP·신인상·부문별 타이틀·골든글러브를 선정합니다."),
    ("owner", "구단주 평가", "owner_review", "구단주가 시즌 성과를 평가합니다. 2회 연속 기준 미달이면 해임됩니다."),
    ("release", "선수단 정리", "release_review_page", "코칭스태프가 정한 방출 명단을 확인하고 확정합니다."),
    ("draft", "신인 드래프트", "draft_page", "직전 시즌 순위 역순으로 신인을 지명합니다."),
    ("fa", "FA 시장", "contracts_page", "FA 자격 선수와 계약합니다."),
    ("rules", "규정 심의", "rules_page", "리그 규정 개정안에 찬반 의견을 냅니다. 안건이 없으면 넘어갑니다."),
    ("next", "다음 시즌 준비", "offseason_hub", "통산 기록 정리, 은퇴, 연봉 지급, 새 일정 편성 후 다음 시즌을 시작합니다."),
]
OFFSEASON_KEYS = [s[0] for s in OFFSEASON_STEPS]
RELEASE_REVIEW_PHASES = ("시즌 종료", "포스트시즌 종료", "FA 시장", "스토브리그 종료")
RELEASE_REVIEW_MAX = 15

def infer_offseason_step(game):
    """예전 세이브(시즌 후 진행 기록이 없는 경우): 지금까지 한 일을 보고 현재 단계를 추정한다."""
    season = game["season"]
    if game.get("phase") == "시즌 종료" or (game.get("postseason") or {}).get("season") != season:
        return 0
    if not any(a.get("season") == season for a in game.get("awards_history", [])): return 1
    if not any(r.get("season") == season for r in game.get("owner_reviews", [])): return 2
    if not (game.get("release_review") or {}).get("closed") or (game.get("release_review") or {}).get("season") != season: return 3
    ds = game.get("draft_state") or {}
    if ds.get("season") != season or not ds.get("complete"): return 4
    if game.get("phase") in ("포스트시즌 종료", "FA 시장"): return 5
    rs = game.get("rule_state") or {}
    if any(e.get("season") == season and e.get("status") == "심의 중" for e in rs.get("event_history", [])): return 6
    return 7

def offseason_state(game):
    """현재 시즌의 시즌 후 진행 상태. 정규시즌 중이면 None."""
    if game.get("phase", "정규시즌") == "정규시즌":
        return None
    st = game.get("offseason")
    if not st or st.get("season") != game["season"]:
        st = {"season": game["season"], "step": infer_offseason_step(game), "done": {}}
        game["offseason"] = st
    return st

def offseason_step_key(game):
    st = offseason_state(game)
    return OFFSEASON_KEYS[min(st["step"], len(OFFSEASON_KEYS) - 1)] if st else None

def offseason_complete(game, key, summary=""):
    """key 단계를 끝내고 다음 단계로 넘어간다. 이미 지난 단계면 아무것도 하지 않는다."""
    st = offseason_state(game)
    if not st: return
    idx = OFFSEASON_KEYS.index(key)
    if st["step"] != idx: return
    st["done"][key] = summary or "완료"
    st["step"] = idx + 1
    if st["step"] < len(OFFSEASON_STEPS):
        nxt = OFFSEASON_STEPS[st["step"]]
        game.setdefault("reports", []).insert(0, f"시즌 후 진행: '{OFFSEASON_STEPS[idx][1]}' 완료 → 다음 단계 '{nxt[1]}'")

def offseason_guard(game, key):
    """key 단계가 아닐 때 기능 경로를 막는다. 막을 때는 이동할 redirect를 돌려준다."""
    cur = offseason_step_key(game)
    if cur == key:
        return None
    if cur is None:
        flash("이 기능은 정규시즌이 끝난 뒤 '시즌 후 진행' 순서에 따라 열립니다.", "error")
    else:
        label = dict((k, l) for k, l, _, _ in OFFSEASON_STEPS)
        flash(f"지금은 시즌 후 진행의 '{label[cur]}' 단계입니다. '{label[key]}'은(는) 순서가 되면 진행할 수 있습니다.", "error")
    return redirect(url_for("offseason_hub"))

app.jinja_env.globals.update(OFFSEASON_STEPS=OFFSEASON_STEPS)

@app.route("/offseason")
def offseason_hub():
    game = require_game()
    if not game: return redirect(url_for("start_game"))
    st = offseason_state(game)
    if st: save_game(game)
    return render_template("offseason.html", game=game, team=game["team"], st=st, steps=OFFSEASON_STEPS,
                           cur=(OFFSEASON_KEYS[st["step"]] if st and st["step"] < len(OFFSEASON_KEYS) else None))

@app.route("/offseason/skip-rules", methods=["POST"])
def offseason_skip_rules():
    """규정 심의 단계에서 심의할 안건이 없거나, 발의하지 않고 넘어갈 때."""
    game = require_game()
    if not game: return redirect(url_for("start_game"))
    blocked = offseason_guard(game, "rules")
    if blocked: return blocked
    state = game.setdefault("rule_state", STATE_DEFAULT.copy())
    if any(e.get("status") == "심의 중" for e in state.get("event_history", [])):
        flash("심의 중인 안건이 있습니다. 찬반 의견을 먼저 제출하세요.", "error")
        return redirect(url_for("rules_page"))
    offseason_complete(game, "rules", "심의 안건 없음")
    save_game(game)
    return redirect(url_for("offseason_hub"))

def staff_name(game, role):
    person = game.get("staff", {}).get(role) or {}
    return f"{role} {person['name']}" if person.get("name") else role

def player_season_line(p):
    st = p.get("stats", {})
    if p.get("position") in ("SP", "RP", "CP"):
        pr = pitching_rates(st)
        return f"{st.get('G',0)}경기 {st.get('W',0)}승 {st.get('L',0)}패 {pr['IP_TEXT']}이닝, 평균자책점 {pr['ERA']:.2f}" if pr["ERA"] is not None else "1군 등판 없음"
    br = batting_rates(st)
    return f"{st.get('G',0)}경기, 타율 {fmt_rate(br['AVG'])}, {st.get('HR',0)}홈런 {st.get('RBI',0)}타점" if st.get("AB") else "1군 타석 없음"

def build_release_proposals(game):
    """사용자 구단의 방출 제안 목록. 외국인과 올해 지명한 신인은 대상이 아니다. 기준에 하나라도 해당하면 제안한다."""
    team = game["team"]; roster = game["rosters"][team]; season = game["season"]
    pit_coach = staff_name(game, "투수 코치"); hit_coach = staff_name(game, "타격 코치")
    manager = staff_name(game, "감독"); farm = staff_name(game, "육성 총괄")
    proposals = []
    for p in roster:
        if p.get("is_foreign") or p.get("draft_season") == season: continue
        ovr = int(p.get("ovr", 50)); age = int(p.get("age", 25)); pot = int(p.get("potential", ovr)); salary = int(p.get("salary", 0))
        pitcher = p.get("position") in ("SP", "RP", "CP")
        same = sorted((int(x["ovr"]) for x in roster if x.get("position") == p.get("position")), reverse=True)
        depth = f"우리 구단 {p['position']} {len(same)}명 중 OVR {same.index(ovr)+1}번째"
        reasons = []
        if age >= 34 and ovr < 62:
            reasons.append((manager, f"{age}세이고 OVR은 {ovr}입니다. 1군 등록 기준(62)에 못 미칩니다. 31세부터는 매주 능력 하락 판정을 받기 때문에 내년에는 더 낮아질 가능성이 큽니다."))
        if age >= 27 and ovr < 50:
            reasons.append((pit_coach if pitcher else hit_coach, f"{age}세이고 OVR은 {ovr}입니다. 29세부터는 성장 판정이 없어 1군 등록 기준(62)에 도달하기 어렵습니다."))
        if 23 <= age < 27 and pot < 58 and ovr < 52:
            reasons.append((farm, f"잠재력은 {pot}입니다. 끝까지 성장해도 1군 등록 기준(62)에 못 미칩니다. 현재 OVR은 {ovr}입니다."))
        fair = realistic_salary(ovr, age)
        if salary >= fair * 1.8 and salary >= 8000 and ovr < 66:
            reasons.append((manager, f"연봉 {salary:,}만원이 같은 OVR·나이 선수의 기준 연봉 {fair:,}만원의 {salary*100//max(1,fair)}%입니다. 현재 OVR은 {ovr}입니다."))
        if not reasons: continue
        years_left = max(0, player_contract_years(p) - 1)
        proposals.append({"id": p["id"], "name": p["name"], "position": p["position"], "age": age, "ovr": ovr, "potential": pot, "status": p.get("status"),
                          "salary": salary, "years_left": years_left, "compensation": release_compensation(game, p), "record": player_season_line(p), "depth": depth,
                          "reasons": [{"by": by, "text": text} for by, text in reasons], "decision": None})
    proposals.sort(key=lambda x: (-len(x["reasons"]), x["ovr"], -x["age"]))
    return proposals[:RELEASE_REVIEW_MAX]

def ensure_release_review(game):
    """선수단 정리 단계에 들어오면 코칭스태프 방출 명단을 한 번 만든다. 명단의 선수는 기본으로 '방출'에 체크돼 있다."""
    review = game.get("release_review")
    if not review or review.get("season") != game["season"]:
        review = {"season": game["season"], "proposals": build_release_proposals(game), "closed": False}
        game["release_review"] = review
    ids = {p["id"] for p in game["rosters"][game["team"]]}
    review["proposals"] = [x for x in review["proposals"] if x["id"] in ids or x.get("decision")]
    return review

@app.route("/offseason/release-review")
def release_review_page():
    game = require_game()
    if not game: return redirect(url_for("start_game"))
    team = game["team"]
    open_now = offseason_step_key(game) == "release"
    review = ensure_release_review(game) if open_now else (game.get("release_review") if (game.get("release_review") or {}).get("season") == game["season"] else None)
    if open_now: save_game(game)
    roster = game["rosters"][team]; limit = roster_total_limit(game)
    rounds = draft_round_count(game)
    return render_template("release_review.html", game=game, team=team, review=review, open_now=open_now, roster_count=len(roster), roster_limit=limit,
                           rounds=rounds, need=max(0, len(roster) + rounds - limit), cash=int(game["finances"][team].get("cash", 0)))

@app.route("/offseason/release-review/decide", methods=["POST"])
def release_review_decide():
    """방출 명단 확정: 체크된 선수는 방출, 체크를 푼 선수는 팀에 남긴다. 확정하면 신인 드래프트 단계로 넘어간다."""
    game = require_game()
    if not game: return redirect(url_for("start_game"))
    blocked = offseason_guard(game, "release")
    if blocked: return blocked
    team = game["team"]
    review = ensure_release_review(game)
    roster = game["rosters"][team]
    pending = {x["id"]: x for x in review["proposals"] if not x.get("decision")}
    release_ids = set(request.form.getlist("release_ids")) & set(pending)
    targets = [p for p in roster if p["id"] in release_ids]
    total = sum(release_compensation(game, p) for p in targets)
    if total > int(game["finances"][team].get("cash", 0)):
        flash(f"방출 선수의 잔여 계약 보상금 합계 {total:,}만원을 지급할 현금이 부족합니다. 남길 선수의 체크를 풀어 주세요.", "error")
        return redirect(url_for("release_review_page"))
    for p in targets:
        release_to_market(game, team, p, "시즌 후 선수단 정리")
        pending[p["id"]]["decision"] = "방출"
    kept = [x for x in pending.values() if not x.get("decision")]
    for x in kept: x["decision"] = "잔류"
    review["closed"] = True
    summary = f"방출 {len(targets)}명 · 잔류 {len(kept)}명 · 보상금 {total:,}만원"
    game.setdefault("reports", []).insert(0, f"시즌 후 선수단 정리 확정: {summary}")
    offseason_complete(game, "release", summary)
    save_game(game)
    flash(f"선수단 정리를 확정했습니다. {summary}. 다음은 신인 드래프트입니다.", "success")
    return redirect(url_for("offseason_hub"))

@app.route("/schedule")
def schedule_page():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    team=game["team"]
    upcoming=[]
    for day in game["schedule"][game["day_index"]:game["day_index"]+12]:
        for fixture in day["games"]:
            if team in (fixture["home"],fixture["away"]):
                upcoming.append({**fixture,"date":day["date"],"series_no":day.get("series_no"),"game_no":day.get("game_no")})
    calendar_days=[]
    scheduled_by_date={day.get("date"): (idx, day) for idx, day in enumerate(game["schedule"])}
    if game.get("schedule"):
        from datetime import date as _date, timedelta as _td
        first=_date.fromisoformat(game["schedule"][0]["date"]); last=_date.fromisoformat(game["schedule"][-1]["date"])
        cursor=first
        # 달력 머리글은 월~일 순서다. 첫 경기일이 월요일이 아니면 그 앞을 빈칸으로 채워 요일 열을 맞춘다.
        for _ in range(first.weekday()):
            calendar_days.append({"blank":True,"date":"","day_index":None,"fixture":None,"record":None,"current":False,"rest":False,"result_class":"blank"})
        while cursor<=last:
            date_key=cursor.isoformat()
            if cursor.weekday()==0 and date_key not in scheduled_by_date:
                calendar_days.append({"date":date_key,"day_index":None,"fixture":None,"record":None,"current":False,"rest":True,"rest_label":"월요일 휴식","result_class":"rest"})
            elif date_key in scheduled_by_date and scheduled_by_date[date_key][1].get("allstar"):
                calendar_days.append({"date":date_key,"day_index":None,"fixture":None,"record":None,"current":False,"rest":True,"rest_label":"⭐ 올스타전","result_class":"rest allstar"})
            elif any(d.get("allstar") and d["break_from"] <= date_key <= d["break_to"] for d in game["schedule"]):
                calendar_days.append({"date":date_key,"day_index":None,"fixture":None,"record":None,"current":False,"rest":True,"rest_label":"올스타 휴식기","result_class":"rest"})
            elif date_key in scheduled_by_date:
                idx, day=scheduled_by_date[date_key]
                fixture=next((f for f in day.get("games",[]) if team in (f.get("home"),f.get("away"))),None)
                record=next((g for g in game.get("game_log",[]) if g.get("date")==date_key and fixture and {g.get("home"),g.get("away")}=={fixture.get("home"),fixture.get("away")}),None)
                result_class="upcoming"
                if record:
                    if record.get("home_score")==record.get("away_score"):
                        result_class="draw"
                    else:
                        won=(record.get("home")==team and record.get("home_score",0)>record.get("away_score",0)) or (record.get("away")==team and record.get("away_score",0)>record.get("home_score",0))
                        result_class="win" if won else "loss"
                calendar_days.append({"date":date_key,"day_index":idx,"fixture":fixture,"record":record,"current":idx==game.get("day_index",0),"rest":False,"result_class":result_class})
            else:
                # 경기가 없는 날(2연전 뒤 이동일 등)도 칸을 만들어야 그 뒤 날짜가 한 칸씩 밀리지 않는다.
                calendar_days.append({"date":date_key,"day_index":None,"fixture":None,"record":None,"current":False,"rest":True,"rest_label":"이동·휴식일","result_class":"rest"})
            cursor += _td(days=1)
    target=int(rule_data(game["season"],"regular_games"))
    return render_template("schedule_game.html",game=game,team=team,upcoming=upcoming,calendar_days=calendar_days,played_games=team_games_played(game,team),target_games=target,season_over=regular_season_complete(game),postponed=[p for p in game.get("postponed_games",[]) if team in (p.get("home"),p.get("away"))],standings=league_ranking(game))

@app.route("/season/advance-week",methods=["POST"])
def advance_week():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    if game["day_index"]>=len(game["schedule"]):
        flash("정규시즌 경기를 모두 진행했습니다. 포스트시즌 메뉴로 이동하세요.","info")
        return redirect(url_for("schedule_page"))
    old=len(game["game_log"]); played=advance_week_game(game); save_game(game)
    flash(f"{game['season']}시즌 {game['week']}주차 진행 완료: 리그 {len(played)}경기 처리.","success")
    return redirect(url_for("schedule_page"))

@app.route("/finance")
def finance_page():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    team=game["team"]; fin=game["finances"][team]
    ledger=fin.get("ledger",{}).get(str(game["season"]),{})
    income={k:v for k,v in ledger.items() if v>0}; expense={k:-v for k,v in ledger.items() if v<0}
    future=[]
    for y in range(1,5):
        future.append({"season":game["season"]+y,"amount":sum(int(p.get("salary",0)) for p in game["rosters"][team] if player_contract_years(p)>y)})
    return render_template("finance_game.html",game=game,team=team,fin=fin,income=income,expense=expense,net=sum(ledger.values()),future=future,cap=salary_cap(game,team),cap_now=cap_payroll(game,team),ledger_by_season={k:sum(v.values()) for k,v in fin.get("ledger",{}).items()},staff_cost=sum(int(x.get("salary",0)) for x in game.get("staff",{}).values()))

# ==============================
# FA 시장 (v0.34)
#  - 우선 협상: 시장 개막 후 FA_EXCLUSIVE_DAYS일 동안은 원소속 구단만 협상할 수 있다.
#  - 보상: 타 구단 FA를 영입하면 등급에 따라 원소속 구단에 보상금과 보상 선수를 내준다.
#  - 요구액 변동: 경쟁 제안이 몰리면 희망 연봉이 오르고, 제안이 없으면 내려간다.
#  - AI 구단은 포지션 필요도·순위(전략)·보상 부담을 따져 제안한다.
#  수치는 게임 기본안이며 KBO 공식 FA 보상 규정과의 대조가 필요하다.
# ==============================
FA_EXCLUSIVE_DAYS = 3
FA_COMPENSATION = {
    "A": {"cash_rate": 2.0, "protected": 20, "cash_only_rate": 3.0},
    "B": {"cash_rate": 1.0, "protected": 25, "cash_only_rate": 2.0},
    "C": {"cash_rate": 1.5, "protected": None, "cash_only_rate": 1.5},
}

def fa_comp_rule(game, grade):
    """등급별 보상 규정(R-15·R-23 반영). 보상이 없으면 None."""
    if grade not in FA_COMPENSATION: return None
    if grade == "C" and rule_is_active(game, "R-23"): return None          # R-23: C등급 보상 폐지
    rule = dict(FA_COMPENSATION[grade])
    if rule_is_active(game, "R-15"):                                         # R-15: 보호 선수 +5, 보상금 비율 하향
        if rule.get("protected"): rule["protected"] += 5
        rule["cash_rate"] *= 0.75; rule["cash_only_rate"] *= 0.75
    return rule

def fa_comp_eligible(game, club, fa_id=None):
    """보상 선수로 지명될 수 있는 선수: 외국인, 이번 시장에서 영입한 FA, 올해 지명 신인, 해당 FA 본인은 자동 제외(KBO 보호 명단 자동 제외 규정 근사)."""
    return [p for p in game["rosters"].get(club, []) if not p.get("is_foreign") and p.get("id") != fa_id
            and p.get("draft_season") != game.get("season") and p.get("fa_signed_season") != game.get("season")]

def fa_compensation_preview(game, player, club, exclude_ids=()):
    """club이 이 FA를 영입할 때의 보상 '조건'만 계산한다. 어떤 선수가 보상 선수가 될지는 계약 확정 뒤 보호 명단을 보고 정한다.
    cash는 지급 능력 확인용으로 더 큰 쪽(보상금만 줄 때 금액)을 쓴다."""
    grade = player.get("fa_grade"); orig = player.get("previous_team")
    if not orig or orig == club or orig not in game.get("rosters", {}):
        return None
    rule = fa_comp_rule(game, grade)
    if not rule: return None
    base = int(player.get("pre_fa_salary", player.get("salary", 0)))
    with_player = int(base * rule["cash_rate"]) if rule.get("protected") else None
    cash_only = int(base * rule["cash_only_rate"])
    return {"grade": grade, "to": orig, "protected": rule.get("protected"), "cash": cash_only, "cash_with_player": with_player, "cash_only": cash_only, "player": None, "base": base}

def fa_ai_protect(game, club, n, fa_id=None):
    """AI 구단의 보호 명단: 자기 구단 기준 거래 가치 상위 n명."""
    ranked = sorted(fa_comp_eligible(game, club, fa_id), key=lambda p: trade_value(game, p, club), reverse=True)
    return [p["id"] for p in ranked[:n]]

def fa_comp_settle(game, entry, pick=None):
    """보상 확정: 보상 선수(있으면 연봉의 cash_rate) 또는 보상금만(cash_only_rate) 지급."""
    club, orig = entry["club"], entry["to"]
    cash = entry["cash_with_player"] if pick else entry["cash_only"]
    record_transaction(game, club, "FA 보상금", -cash, f"{entry['fa_name']} ({entry['grade']}등급) 영입 보상 → {orig}", None, "계약 보상")
    record_transaction(game, orig, "FA 보상금 수령", cash, f"{entry['fa_name']} 이적 보상 ← {club}", None, "FA 보상")
    text = f"FA 보상 확정: {club} → {orig} · {entry['fa_name']}({entry['grade']}등급) · 보상금 {cash:,}만원"
    if pick:
        if orig != game.get("team") and len(game["rosters"][orig]) >= roster_total_limit(game):
            spare = ai_trade_spares(game, orig)[0]          # AI 원소속 구단: 정원이 차 있으면 퓨처스 1명을 방출해 자리를 만든다
            game["rosters"][orig].remove(spare); send_to_waiver_pool(game, spare, orig, "FA 보상 선수 영입을 위한 정리")
            text += f" ({orig}는 자리를 만들려고 {spare['name']} 선수를 방출)"
        game["rosters"][club].remove(pick); game["rosters"][orig].append(pick); pick["team"] = orig
        pick["status"] = "퓨처스" if int(pick.get("ovr", 50)) < 62 else pick.get("status", "퓨처스")
        recalc_payroll(game, club); recalc_payroll(game, orig)
        enforce_active_limit(game, orig, announce=(orig == game.get("team")))
        game.setdefault("transfer_log", []).append({"season": game["season"], "week": game.get("week", 0), "from": club, "to": orig, "out": [pick["id"]], "in": [], "kind": "FA 보상 선수"})
        text += f" + 보상 선수 {pick['name']}({pick['position']}, {pick.get('age')}세, OVR {pick['ovr']})"
    else:
        text += " (보상 선수 없이 보상금만)"
    entry["result"] = text
    game.setdefault("reports", []).insert(0, text)
    game.setdefault("fa_comp_history", []).insert(0, {"season": game["season"], **{k: entry[k] for k in ("fa_name", "grade", "club", "to")}, "result": text})
    return text

def fa_ai_pick(game, orig, club, candidates):
    """AI 원소속 구단의 선택: 쓸 만한 선수(거래 가치 52 이상)가 있으면 그 선수, 없으면 보상금만."""
    if not candidates: return None
    best = max(candidates, key=lambda p: trade_value(game, p, orig))
    if trade_value(game, best, orig) < 52: return None
    if len(game["rosters"][orig]) >= roster_total_limit(game) and not ai_trade_spares(game, orig):
        return None          # 정원이 차 있고 방출할 퓨처스 선수도 없으면 보상금만
    return best

def apply_fa_compensation(game, player, club):
    """FA 계약 확정 시 호출. 보상 선수가 걸린 A·B등급에서 사용자 구단이 끼면 보호 명단/지명 절차를 남겨 두고,
    AI 구단끼리는 바로 처리한다. C등급(보상금만)은 바로 처리한다."""
    comp = fa_compensation_preview(game, player, club)
    if not comp: return None
    user = game.get("team"); orig = comp["to"]
    entry = {"id": uuid.uuid4().hex[:10], "fa_id": player["id"], "fa_name": player["name"], "grade": comp["grade"], "club": club, "to": orig,
             "protected_n": comp["protected"], "cash_with_player": comp["cash_with_player"], "cash_only": comp["cash_only"], "season": game["season"]}
    if not comp["protected"]:
        fa_comp_settle(game, entry, None); return comp
    if club == user:
        entry["type"] = "protect"            # 우리가 영입: 보호 명단 제출 → 원소속 AI 구단이 지명
        game.setdefault("fa_comp_pending", []).append(entry)
        game.setdefault("reports", []).insert(0, f"FA 보상 절차: {player['name']}({comp['grade']}등급) 영입에 따라 보호 선수 {comp['protected']}명 명단을 제출하세요. {orig}가 명단 밖에서 1명을 지명하거나 보상금만 받습니다.")
        return comp
    protected = fa_ai_protect(game, club, comp["protected"], player["id"])
    if orig == user:
        entry["type"] = "choose"             # 우리 FA를 AI가 영입: AI 보호 명단 → 우리가 1명 지명 또는 보상금만
        entry["ai_protected"] = protected
        game.setdefault("fa_comp_pending", []).append(entry)
        game.setdefault("reports", []).insert(0, f"FA 보상 절차: {club}가 {player['name']}을(를) 영입했습니다. {club}의 보호 선수 {comp['protected']}명 명단이 나왔습니다. 보상 선수 1명을 지명하거나 보상금만 받으세요.")
        return comp
    candidates = [p for p in fa_comp_eligible(game, club, player["id"]) if p["id"] not in protected]
    fa_comp_settle(game, entry, fa_ai_pick(game, orig, club, candidates))
    return comp

def fa_comp_pending(game):
    return [e for e in game.get("fa_comp_pending", []) if not e.get("result")]

def fa_comp_finish_check(game):
    """FA 시장이 끝났고 보상 절차도 모두 끝났으면 시즌 후 진행의 FA 단계를 마친다."""
    if game.get("phase") == "스토브리그 종료" and not fa_comp_pending(game) and offseason_step_key(game) == "fa":
        signed = sum(1 for o in game.get("fa_offers", []) if o.get("result") in ("수락", "선수 수락") and o.get("season") == game["season"])
        offseason_complete(game, "fa", f"FA 계약 {signed}건 · 미계약 {len(game.get('free_agents', []))}명")

@app.route("/contracts/fa-comp/<entry_id>/protect", methods=["POST"])
def fa_comp_protect(entry_id):
    """우리 구단이 다른 구단 FA를 영입: 보호 명단 제출 → 원소속 구단이 명단 밖 1명 지명(또는 보상금만)."""
    game = require_game()
    if not game: return redirect(url_for("start_game"))
    entry = next((e for e in fa_comp_pending(game) if e["id"] == entry_id and e["type"] == "protect"), None)
    if not entry:
        flash("처리할 보상 절차가 없습니다.", "error"); return redirect(url_for("contracts_page"))
    eligible = fa_comp_eligible(game, entry["club"], entry["fa_id"])
    ids = {p["id"] for p in eligible}
    chosen = [x for x in dict.fromkeys(request.form.getlist("protect_ids")) if x in ids]
    if len(chosen) > entry["protected_n"]:
        flash(f"보호 선수는 최대 {entry['protected_n']}명까지 지정할 수 있습니다. 지금 {len(chosen)}명을 골랐습니다.", "error"); return redirect(url_for("contracts_page"))
    cash = entry["cash_only"]
    if int(game["finances"][entry["club"]].get("cash", 0)) < cash:
        flash(f"보상금 최대 {cash:,}만원을 지급할 현금이 부족합니다.", "error"); return redirect(url_for("contracts_page"))
    candidates = [p for p in eligible if p["id"] not in set(chosen)]
    text = fa_comp_settle(game, entry, fa_ai_pick(game, entry["to"], entry["club"], candidates))
    fa_comp_finish_check(game)
    save_game(game); flash(text, "success")
    return redirect(url_for("contracts_page"))

@app.route("/contracts/fa-comp/<entry_id>/choose", methods=["POST"])
def fa_comp_choose(entry_id):
    """우리 FA를 다른 구단이 영입: 그 구단 보호 명단 밖에서 1명 지명하거나 보상금만 받는다."""
    game = require_game()
    if not game: return redirect(url_for("start_game"))
    entry = next((e for e in fa_comp_pending(game) if e["id"] == entry_id and e["type"] == "choose"), None)
    if not entry:
        flash("처리할 보상 절차가 없습니다.", "error"); return redirect(url_for("contracts_page"))
    pick = None
    if request.form.get("cash_only") != "1":
        pid = request.form.get("pick_id", "")
        pool = [p for p in fa_comp_eligible(game, entry["club"], entry["fa_id"]) if p["id"] not in set(entry.get("ai_protected", []))]
        pick = next((p for p in pool if p["id"] == pid), None)
        if not pick:
            flash("보호 명단 밖의 선수를 선택하거나 '보상금만 받기'를 고르세요.", "error"); return redirect(url_for("contracts_page"))
        if len(game["rosters"][game["team"]]) >= roster_total_limit(game):
            flash(f"우리 소속선수 정원({roster_total_limit(game)}명)이 차 있어 보상 선수를 받을 수 없습니다. 선수를 정리하거나 보상금만 받으세요.", "error"); return redirect(url_for("contracts_page"))
    text = fa_comp_settle(game, entry, pick)
    fa_comp_finish_check(game)
    save_game(game); flash(text, "success")
    return redirect(url_for("contracts_page"))

def fa_comp_view(game):
    """화면용 보상 절차 목록."""
    out = []
    for e in fa_comp_pending(game):
        if e["type"] == "protect":
            eligible = sorted(fa_comp_eligible(game, e["club"], e["fa_id"]), key=lambda p: trade_value(game, p, e["club"]), reverse=True)
            default = {p["id"] for p in eligible[:e["protected_n"]]}
            out.append({"e": e, "players": [{"p": p, "checked": p["id"] in default, "value": trade_value(game, p, e["club"])} for p in eligible]})
        else:
            prot = set(e.get("ai_protected", []))
            pool = sorted([p for p in fa_comp_eligible(game, e["club"], e["fa_id"]) if p["id"] not in prot], key=lambda p: -int(p.get("ovr", 0)))
            out.append({"e": e, "players": [{"p": p, "value": trade_value(game, p, game["team"])} for p in pool]})
    return out

def fa_player_preference(player):
    """FA 선수 성향(돈·우승·역할·충성)은 시장 진입 시 한 번만 생성한다. 협상 횟수 제한도 함께 둔다."""
    if "fa_preferences" not in player:
        player["fa_preferences"] = {
            "money": random.randint(35, 75), "winning": random.randint(5, 25),
            "role": random.randint(5, 25), "loyalty": random.randint(0, 20),
            "patience": random.randint(2, 4),   # 구단별 협상 가능 횟수
            "preferred_team": player.get("previous_team") if random.random() < 0.28 else random.choice(list(TEAM_INFO)),
        }
    return player["fa_preferences"]

def club_strength_now(game, team):
    active = active_roster(game, team)
    if not active:
        return TEAM_INFO[team]["strength"]
    return sum(int(p.get("ovr", 50)) for p in active) / len(active)

def sign_player_to_club(game, player, club, salary, years, source_note, status=None, bonus=None, option=0):
    """FA 계약 공통 처리: 선수단 이동, 계약 구조, 계약금, 등급별 보상, 연봉 총액·거래 내역, 1군 한도."""
    bonus = int(salary) // 2 if bonus is None else max(0, int(bonus))
    player["team"] = club
    player["status"] = status or ("퓨처스" if int(player.get("ovr", 50)) < 62 else "1군")
    player["salary"] = int(salary); player["contract_years"] = int(years)
    player["contract"] = {"years": int(years), "salary_by_year": [int(salary)] * int(years), "guaranteed": True, "signing_bonus": bonus, "bonuses": [], "team_option": False, "player_option": False,
                          "option_total": int(option), "option_per_year": int(option) // max(1, int(years)), "fa_season": game["season"]}
    player["fa_reset_registered"] = int(player.get("seasons_registered", 0))   # FA 재자격: 이 시점부터 4시즌 등록
    player["fa_signed_season"] = game["season"]   # 이번 시장에서 영입한 FA는 다른 FA의 보상 선수 대상에서 빠진다
    game["rosters"][club].append(player)
    if player in game.get("free_agents", []):
        game["free_agents"].remove(player)
    recalc_payroll(game, club)
    record_transaction(game, club, "FA 계약금", -bonus, f"{player['name']} · {years}년 · 연봉 {int(salary):,}만원 ({source_note})", f"{game['season']}-11-{random.randint(10,28):02d}", "계약금")
    comp = apply_fa_compensation(game, player, club)
    for key in ("fa_preferences", "negotiations", "pre_fa_salary", "fa_ask_initial", "fa_days_no_offer", "fa_demand", "fa_decision_elapsed", "fa_postponed"):
        player.pop(key, None)
    enforce_active_limit(game, club, announce=(club == game.get("team")))
    return comp

def fa_club_need(game, club, player, rank):
    """AI 구단이 이 FA를 얼마나 필요로 하는지. 양수면 현재 주전보다 나은 선수다."""
    active = active_roster(game, club)
    pos = player.get("position"); ovr = int(player.get("ovr", 50)); age = int(player.get("age", 28))
    if pos == "SP":
        ref = sorted((int(a["ovr"]) for a in active if a["position"] == "SP"), reverse=True)
        base = ref[4] if len(ref) >= 5 else 50           # 5선발 자리와 비교
    elif pos in ("RP", "CP"):
        ref = sorted((int(a["ovr"]) for a in active if a["position"] in ("RP", "CP")), reverse=True)
        base = ref[4] if len(ref) >= 5 else 50           # 필승조 5번째 자리와 비교
    else:
        ref = [int(a["ovr"]) for a in active if a["position"] == pos]
        base = max(ref) if ref else 50                   # 같은 포지션 주전과 비교
    need = max(-10, min(10, ovr - base)) * 0.8
    if rank <= 3 and ovr >= 70: need += 3                # 우승 도전 구단은 즉시 전력에 적극적
    if rank >= 8: need += 2 if age <= 28 else (-4 if age >= 32 else 0)   # 리빌딩 구단은 젊은 선수 선호, 베테랑 기피
    return need

def generate_ai_fa_offers(game):
    """AI 구단의 FA 제안. 우선 협상 기간에는 원소속 구단만, 그 뒤에는 필요도가 높은 구단 2곳까지 제안한다."""
    total_limit = roster_total_limit(game)
    ranking = league_ranking(game)
    exclusive = fa_exclusive_period(game)
    for player in game.get("free_agents", []):
        all_ai = [o for o in game.get("fa_offers", []) if o.get("player_id") == player["id"] and o.get("source") == "AI"]
        pending = [o for o in all_ai if o.get("result") == "검토 중"]
        if len(pending) >= 3 or len(all_ai) >= 8:
            continue
        ask = int(player.get("salary", 5000)); age = int(player.get("age", 28)); ovr = int(player.get("ovr", 50))
        prev = player.get("previous_team")
        cap = fa_salary_cap(game)
        def make_offer(club, mult, years, role, need=0):
            fin_ = game["finances"].get(club, {})
            rich = max(0.9, min(1.15, int(fin_.get("cash", 0)) / max(1, int(fin_.get("budget", 400000))) + 0.5))   # 현금이 많은 구단일수록 공격적
            mult = mult * rich
            salary = int(ask * mult) // 100 * 100
            if cap: salary = min(salary, cap)
            # 지급 한도: 이 구단이 경쟁이 붙었을 때 올릴 수 있는 최대 연봉. 필요도가 높을수록 높다(희망 연봉의 100~150%).
            limit = int(ask * max(mult, min(1.5, 1.05 + max(0, need) * 0.035 + random.uniform(0, 0.08)))) // 100 * 100
            if cap: limit = min(limit, cap)
            offer = {"id": uuid.uuid4().hex[:10], "player_id": player["id"], "player_name": player["name"], "team": club,
                     "salary": salary, "bonus": int(salary * years * 0.35) // 100 * 100, "option": int(salary * years * 0.08) // 100 * 100,
                     "years": years, "role": role, "source": "AI", "max_salary": limit, "raises": 0,
                     "round": fa_round(game), "result": "검토 중", "season": game["season"]}
            offer["player_score"] = fa_offer_score(player, offer, game)
            game.setdefault("fa_offers", []).append(offer)
        if exclusive:
            # 원소속 구단(AI)의 잔류 제안
            if prev and prev != game.get("team") and prev in game["rosters"] and not any(o.get("team") == prev for o in all_ai):
                rank = ranking.index(prev) + 1
                fin = game["finances"].get(prev, {})
                if len(game["rosters"][prev]) < total_limit and int(fin.get("cash", 0)) >= ask and not (rank >= 8 and age >= 33 and random.random() < 0.7) and (ovr >= 60 or age <= 30) and random.random() < (0.75 if fa_club_need(game, prev, player, rank) >= -2 else 0.30):
                    make_offer(prev, random.uniform(0.80, 0.98), 2 if age < 29 else (3 if age < 33 else 1), "핵심 주전" if ovr >= 72 else "주전 경쟁", fa_club_need(game, prev, player, rank))
            continue
        scored = []
        for club in game["teams"]:
            # 이미 제안했던 구단은 다시 제안하지 않는다. 단, 우선 협상 기간에 거절당한 원소속 구단은 시장에서 한 번 더 제안할 수 있다.
            if club == game.get("team") or any(o.get("team") == club and not str(o.get("result", "")).startswith("선수 거절 (다른 구단") for o in all_ai) or sum(1 for o in all_ai if o.get("team") == club) >= 2:
                continue
            fin = game["finances"].get(club, {})
            if len(game["rosters"].get(club, [])) >= total_limit:
                continue
            rank = ranking.index(club) + 1
            comp = fa_compensation_preview(game, player, club)
            comp_cash = comp["cash"] if comp else 0
            if int(fin.get("cash", 0)) < ask * 2 + comp_cash:
                continue
            if cap_payroll(game, club, ask) > salary_cap(game, club) and random.random() < 0.85:
                continue   # 경쟁균형세 상한을 넘게 되는 영입은 대부분 포기한다
            need = fa_club_need(game, club, player, rank)
            if comp: need -= {"A": 3, "B": 1}.get(comp["grade"], 0)    # 보상 부담이 클수록 소극적
            if need < -2:
                continue
            scored.append((need + random.uniform(-2, 2), club, need, rank))
        scored.sort(key=lambda x: x[0], reverse=True)
        bidders = 3 if ovr >= 75 else 2 if ovr >= 66 else 1          # 대형 FA일수록 경쟁 구단이 많다
        for _, club, need, rank in scored[:max(0, bidders - len(pending))]:
            mult = max(0.85, min(1.35, 0.92 + need * 0.025 + random.uniform(0, 0.08)))
            years = random.randint(1, 2) if rank >= 8 or age >= 33 else random.randint(2, 4)
            role = "핵심 주전" if need >= 4 else ("주전 경쟁" if need >= 0 else "백업")
            make_offer(club, mult, years, role, need)

# ---- FA 시장 (v0.43): KBO 등급·총액 계약·라운드 진행 ----
# 1라운드 우선 협상(원소속 구단만) → 2라운드 1차 시장(전 구단 경쟁) → 3라운드 2차 시장(남은 선수 요구액 15% 인하).
# 단장이 '라운드 마감'을 누르면 다른 구단의 입찰·인상과 선수의 결정이 한꺼번에 처리된다(날짜를 하루씩 넘기지 않는다).
FA_ROUNDS = {1: "우선 협상", 2: "1차 시장", 3: "2차 시장"}
FA_ACCEPT_SCORE = 50          # 1차 시장 수락 기준
FA_ACCEPT_SCORE_LAST = 42     # 2차 시장(마지막) 수락 기준
FA_EXCLUSIVE_ACCEPT = {"A": 80, "B": 75, "C": 69}   # 우선 협상에서 원소속 구단 제안을 받아들이는 기준
FA_REACQUIRE_SEASONS = 4      # FA 재자격: FA 계약 후 4시즌 등록
FA_OFFER_ROLES = ("핵심 주전", "마무리/선발 핵심", "주전 경쟁", "백업")

def fa_round(game):
    return int(game.get("fa_round", 1)) if game.get("phase") == "FA 시장" else 0

def fa_exclusive_period(game):
    return fa_round(game) == 1

def fa_days_elapsed(game):
    """구버전 호환: 라운드 진행을 날짜처럼 쓰는 곳을 위해 남겨 둔다."""
    return {0: 0, 1: 0, 2: FA_EXCLUSIVE_DAYS + 1, 3: FA_EXCLUSIVE_DAYS + 8}.get(fa_round(game), 0)

def fa_salary_cap(game):
    """R-27: FA 계약 연평균 연봉 상한(경쟁균형세 상한의 8%). 규정이 없으면 None."""
    return int(salary_cap(game) * 0.08) if rule_is_active(game, "R-27") else None

def fa_grade_ranks(game):
    """KBO FA 등급용 연봉 순위: 국내 선수만, 구단 내 순위와 리그 전체 순위."""
    domestic = [(club, p) for club, roster in game["rosters"].items() for p in roster if not p.get("is_foreign")]
    league = sorted(domestic, key=lambda cp: -int(cp[1].get("salary", 0)))
    league_rank = {p["id"]: i + 1 for i, (_, p) in enumerate(league)}
    team_rank = {}
    for club in game["rosters"]:
        ordered = sorted([p for c, p in domestic if c == club], key=lambda p: -int(p.get("salary", 0)))
        for i, p in enumerate(ordered): team_rank[p["id"]] = i + 1
    return team_rank, league_rank

def fa_grade_for(p, ranks=None):
    """KBO FA 등급: A = 구단 연봉 3위 이내 + 리그 30위 이내, B = 구단 10위 이내 + 리그 60위 이내, 나머지 C.
    35세 이상은 C (KBO는 35세 이상 신규 FA를 C등급으로 분류)."""
    if int(p.get("age", 28)) >= 35: return "C"
    if not ranks:
        ovr = int(p.get("ovr", 0)); return "A" if ovr >= 75 else "B" if ovr >= 65 else "C"
    team_rank, league_rank = ranks
    tr, lr = team_rank.get(p["id"], 99), league_rank.get(p["id"], 999)
    if tr <= 3 and lr <= 30: return "A"
    if tr <= 10 and lr <= 60: return "B"
    return "C"

def fa_eligible(game, p):
    """FA 자격: 누적 등록 시즌 기준 충족 + FA 계약 이력이 있으면 그 뒤 4시즌 등록(재자격)."""
    if int(p.get("seasons_registered", 0)) < fa_service_requirement(game): return False
    reset = p.get("fa_reset_registered")
    return reset is None or int(p.get("seasons_registered", 0)) - int(reset) >= FA_REACQUIRE_SEASONS

def fa_ideal_years(p):
    age = int(p.get("age", 28))
    return 4 if age <= 29 else 3 if age <= 32 else 2 if age <= 34 else 1

def fa_make_demand(game, p):
    """선수의 요구안(KBO식 총액): 계약 기간, 연봉, 계약금(총 연봉의 약 35%), 옵션(총 연봉의 약 10%)."""
    years = fa_ideal_years(p)
    salary = int(p.get("salary", 5000)) // 100 * 100
    cap = fa_salary_cap(game)
    if cap: salary = min(salary, cap)
    bonus = int(salary * years * 0.35) // 100 * 100
    option = int(salary * years * 0.10) // 100 * 100
    p["fa_demand"] = {"years": years, "salary": salary, "bonus": bonus, "option": option, "total": bonus + salary * years + option}
    return p["fa_demand"]

def fa_effective_annual(offer):
    """연평균 가치: 연봉 + 계약금/기간 + 옵션의 40%/기간 (옵션은 달성해야 받으므로 일부만 인정)."""
    years = max(1, int(offer.get("years", 1)))
    return int(offer.get("salary", 0)) + int(offer.get("bonus", 0)) / years + 0.4 * int(offer.get("option", 0)) / years

def fa_offer_total(offer):
    return int(offer.get("bonus", 0)) + int(offer.get("salary", 0)) * max(1, int(offer.get("years", 1))) + int(offer.get("option", 0))

def fa_offer_score(player, offer, game):
    """선수 평가 점수(0~100): 금액(요구안 대비) · 우승 가능성 · 역할 · 원소속/선호 구단 · 계약 기간을 선수 성향 비중으로 합친다.
    요구안을 그대로 맞추면 금액 점수는 70점."""
    pref = fa_player_preference(player)
    demand = player.get("fa_demand") or fa_make_demand(game, player)
    money_score = max(0, min(100, int(fa_effective_annual(offer) / max(1, fa_effective_annual(demand)) * 70)))
    team = offer.get("team")
    winning_score = max(0, min(100, int(club_strength_now(game, team) + 10)))
    role = offer.get("role", "주전 경쟁")
    if role in ("핵심 주전", "마무리/선발 핵심") and team in game.get("rosters", {}):
        base, _ = position_baseline(game, team, player.get("position"))
        if base is not None and int(player.get("ovr", 50)) < base - 2:
            role = "주전 경쟁"     # 그 구단 1군에 확실히 나은 선수가 있으면 약속을 믿지 않는다
    role_score = {"핵심 주전": 95, "마무리/선발 핵심": 90, "주전 경쟁": 70, "백업": 35}.get(role, 60)
    loyalty_score = 100 if team == player.get("previous_team") else (100 if team == pref.get("preferred_team") else 25)
    years = max(1, int(offer.get("years", 1)))
    term_score = max(20, 100 - abs(years - int(demand.get("years", 2))) * 20)
    denom = max(1, pref["money"] + pref["winning"] + pref["role"] + pref["loyalty"] + 10)
    return int((money_score * pref["money"] + winning_score * pref["winning"] + role_score * pref["role"] + loyalty_score * pref["loyalty"] + term_score * 10) / denom)

def fa_reaction(score, need):
    """정확한 점수 대신 보여 주는 선수 반응."""
    if score >= need + 6: return ("positive", "긍정적 · 이 조건이면 계약할 가능성이 높습니다")
    if score >= need: return ("maybe", "고민 중 · 다른 구단 제안에 따라 달라질 수 있습니다")
    return ("negative", "부족 · 지금 조건으로는 계약하지 않을 것 같습니다")

def fa_round_need(game):
    r = fa_round(game)
    return None if r == 1 else (FA_ACCEPT_SCORE if r == 2 else FA_ACCEPT_SCORE_LAST)

def fa_pending_offers(game, player):
    offers = [o for o in game.get("fa_offers", []) if o.get("player_id") == player["id"] and o.get("result") == "검토 중"]
    for o in offers: o["player_score"] = fa_offer_score(player, o, game)
    return sorted(offers, key=lambda o: (o["player_score"], fa_offer_total(o)), reverse=True)

def fa_ai_raise_offers(game, player):
    """경쟁에서 밀린 다른 구단이 연봉을 4~10% 올린다. 구단마다 최대 2회, 지급 한도까지만."""
    offers = fa_pending_offers(game, player)
    if len(offers) < 2: return
    cap = fa_salary_cap(game)
    for o in offers[1:]:
        if o.get("source") != "AI" or int(o.get("raises", 0)) >= 2 or int(o["salary"]) >= int(o.get("max_salary", o["salary"])) or random.random() > 0.75:
            continue
        new_salary = min(int(o["max_salary"]), int(int(o["salary"]) * random.uniform(1.04, 1.10)) // 100 * 100)
        if cap: new_salary = min(new_salary, cap)
        if new_salary <= int(o["salary"]): continue
        o["salary"] = new_salary; o["bonus"] = int(new_salary * int(o["years"]) * 0.35) // 100 * 100; o["raises"] = int(o.get("raises", 0)) + 1
        o["player_score"] = fa_offer_score(player, o, game)

def fa_try_sign(game, player, offer):
    """선수가 고른 제안의 구단이 정원·현금 조건을 채우면 계약한다. 못 채우면 그 제안은 무효가 된다."""
    club = offer["team"]; fin = game["finances"].get(club, {})
    comp = fa_compensation_preview(game, player, club)
    bonus = int(offer.get("bonus", 0))
    if len(game["rosters"].get(club, [])) >= roster_total_limit(game) or int(fin.get("cash", 0)) < bonus + (comp["cash"] if comp else 0):
        offer["result"] = "구단 정원/재정 부족"
        return False
    offer["result"] = "수락" if offer.get("source") == "GM" else "선수 수락"
    for other in game.get("fa_offers", []):
        if other.get("player_id") == player["id"] and other is not offer and other.get("result") == "검토 중":
            other["result"] = f"{club}와 계약해 종료"
    stay = club == player.get("previous_team")
    sign_player_to_club(game, player, club, offer["salary"], offer["years"], ("원소속 재계약" if stay else "단장 FA 영입") if offer.get("source") == "GM" else ("원소속 잔류" if stay else "타 구단 FA 영입"),
                        bonus=bonus, option=int(offer.get("option", 0)))
    total = fa_offer_total(offer)
    game.setdefault("reports", []).insert(0, f"FA 계약: {player['name']} ({player.get('fa_grade','-')}등급) → {club} · {offer['years']}년 총액 {total:,}만원 (계약금 {bonus:,} · 연봉 {int(offer['salary']):,} · 옵션 {int(offer.get('option',0)):,})" + (" · 원소속 잔류" if stay else ""))
    return True

def fa_resolve_round(game):
    """라운드 마감 처리. 사용자에게 알려 줄 (분류, 문장) 목록을 돌려준다."""
    team = game.get("team"); r = fa_round(game); notes = []
    for player in list(game.get("free_agents", [])):
        if r >= 2:
            for _ in range(2): fa_ai_raise_offers(game, player)     # 마감 직전 입찰 경쟁
        offers = fa_pending_offers(game, player)
        mine = next((o for o in offers if o.get("team") == team), None)
        if not offers: continue
        if r == 1:
            need = FA_EXCLUSIVE_ACCEPT.get(player.get("fa_grade"), 64)
            if offers[0]["player_score"] >= need and fa_try_sign(game, player, offers[0]):
                if mine and offers[0] is mine: notes.append(("success", f"{player['name']} 선수가 우선 협상에서 잔류 제안을 받아들였습니다."))
            else:
                for o in offers:
                    if o.get("result") == "검토 중": o["result"] = "선수 거절 (시장에 나감)"
                if mine: notes.append(("error", f"{player['name']} 선수가 우선 협상 제안을 거절하고 시장에 나갔습니다. 1차 시장에서 다시 제안할 수 있습니다."))
            continue
        need = FA_ACCEPT_SCORE if r == 2 else FA_ACCEPT_SCORE_LAST
        winner = None
        for o in offers:
            if o["player_score"] < need: break
            if fa_try_sign(game, player, o): winner = o; break
            if o is mine: notes.append(("error", f"{player['name']} 선수가 우리 제안을 골랐지만 정원 또는 현금(계약금+보상금)이 부족해 무효가 됐습니다."))
        if winner and mine:
            if winner is mine: notes.append(("success", f"{player['name']} 선수가 우리 제안을 선택했습니다. {winner['years']}년 총액 {fa_offer_total(winner):,}만원." + cap_warning_text(game, team)))
            else: notes.append(("error", f"{player['name']} 선수가 {winner['team']}를 선택했습니다 ({winner['years']}년 총액 {fa_offer_total(winner):,}만원)."))
        elif mine and not winner:
            notes.append(("info", f"{player['name']} 선수가 아직 결정하지 않았습니다. 받은 제안이 기대에 못 미칩니다."))
    return notes

def fa_start_round(game, r):
    """새 라운드 시작: 3라운드는 남은 선수 요구액 15% 인하. 다른 구단이 새로 입찰한다."""
    game["fa_round"] = r
    if r == 3:
        for p in game.get("free_agents", []):
            d = p.get("fa_demand") or fa_make_demand(game, p)
            for k in ("salary", "bonus", "option"): d[k] = int(int(d[k]) * 0.85) // 100 * 100
            d["total"] = d["bonus"] + d["salary"] * d["years"] + d["option"]
            p["salary"] = d["salary"]
    generate_ai_fa_offers(game)

SKILL_WORDS = {"구위": "공의 힘", "제구": "제구", "구종": "변화구 구사", "체력": "이닝 소화 체력", "위기관리": "위기 관리",
               "컨택": "맞히는 능력", "장타": "장타력", "선구": "선구안", "주루": "주루", "수비": "수비", "송구": "송구"}

def grade_word(v):
    return "리그 최상급" if v >= 80 else "1군 주전 이상" if v >= 70 else "1군 평균" if v >= 60 else "1군 평균 이하" if v >= 50 else "퓨처스 수준"

def skill_summary(skills, top=2):
    """세부 능력치에서 강점(높은 순)과 약점(가장 낮은 것)을 문장으로 만든다."""
    items = sorted(((k, int(v)) for k, v in (skills or {}).items()), key=lambda x: x[1], reverse=True)
    if not items:
        return "세부 능력 자료 없음", "세부 능력 자료 없음"
    strong = ", ".join(f"{SKILL_WORDS.get(k, k)} {v}({grade_word(v)})" for k, v in items[:top])
    k, v = items[-1]
    return strong, f"{SKILL_WORDS.get(k, k)} {v}({grade_word(v)})"

def position_baseline(game, team, pos):
    """우리 1군에서 이 선수가 차지할 자리의 현재 OVR: 선발은 5선발, 불펜은 5번째 불펜, 야수는 같은 포지션 주전."""
    active = active_roster(game, team)
    if pos == "SP":
        ref = sorted((int(a["ovr"]) for a in active if a["position"] == "SP"), reverse=True); return (ref[4] if len(ref) >= 5 else None), "5선발"
    if pos in ("RP", "CP"):
        ref = sorted((int(a["ovr"]) for a in active if a["position"] in ("RP", "CP")), reverse=True); return (ref[4] if len(ref) >= 5 else None), "5번째 불펜"
    ref = [int(a["ovr"]) for a in active if a["position"] == pos]
    return (max(ref) if ref else None), f"{pos} 주전"

def compare_line(game, team, pos, ovr):
    base, label = position_baseline(game, team, pos)
    if base is None:
        return f"우리 1군에 {label} 자리가 비어 있어 바로 그 자리를 맡을 수 있습니다."
    diff = int(ovr) - base
    if diff > 0: return f"우리 {label}(OVR {base})보다 {diff} 높습니다. 영입하면 그 자리가 강해집니다."
    if diff == 0: return f"우리 {label}(OVR {base})와 같은 수준입니다. 전력 상승은 없고 선수층만 두꺼워집니다."
    return f"우리 {label}(OVR {base})보다 {-diff} 낮습니다. 주전이 아니라 백업 역할입니다."

def fa_scout_report(game, p, team, comp=None):
    """FA 선수 평가서. FA는 1군에서 뛴 선수라 능력치 오차 없이, 계약 판단에 필요한 사실을 항목별로 적는다."""
    ovr = int(p.get("ovr", 50)); age = int(p.get("age", 28)); ask = int(p.get("salary", 0)); st = p.get("stats", {})
    pitcher = p.get("position") in ("SP", "RP", "CP")
    if pitcher:
        record = (f"{st.get('G',0)}경기 {st.get('W',0)}승, {stat_ip_text(st.get('OUTS') or round(float(st.get('IP',0))*3))}이닝, 평균자책점 {st.get('ER',0)*9/st['IP']:.2f}, 탈삼진 {st.get('SO',0)}개" if st.get("IP") else "이번 시즌 1군 등판 기록 없음")
    else:
        record = (f"{st.get('G',0)}경기, 타율 {st.get('H',0)/st['AB']:.3f}, 홈런 {st.get('HR',0)}개, 타점 {st.get('RBI',0)}개" if st.get("AB") else "이번 시즌 1군 타석 기록 없음")
    strong, weak = skill_summary(p.get("skills"))
    # 나이에 따른 전망: 게임의 노화 규칙(31세부터 매주 하락 판정)을 그대로 계산한다
    def weekly_drop(a): return min(0.25, 0.03 + (a - 31) * 0.02) if a >= 31 else 0.0
    proj = []; cur = float(ovr)
    for y in range(1, 5):
        cur -= weekly_drop(age + y) * 28
        proj.append(int(round(cur)))
    if age + 1 < 29: outlook = f"{age + 1}세 시즌을 맞습니다. 28세까지는 성장 판정 대상이라 능력이 유지되거나 오를 수 있습니다."
    elif age + 4 < 31: outlook = "계약 기간 대부분이 29~30세 구간이라 능력이 그대로 유지될 가능성이 높습니다."
    else: outlook = f"현재 {age}세입니다. 31세가 되는 시즌부터 매주 능력 하락 판정을 받고, 나이가 많을수록 하락 확률이 커집니다. 한 시즌을 28주로 계산한 예상 OVR은 계약 1년 차 {proj[0]}, 2년 차 {proj[1]}, 3년 차 {proj[2]}, 4년 차 {proj[3]}입니다."
    fair = realistic_salary(ovr, age)
    ratio = ask / fair if fair else 1.0
    price = f"희망 연봉 {ask:,}만원은 같은 OVR·나이 선수의 기준 연봉 {fair:,}만원의 {int(ratio*100)}%입니다. " + ("기준보다 많이 비쌉니다." if ratio >= 1.3 else "기준보다 다소 비쌉니다." if ratio >= 1.1 else "기준과 비슷합니다." if ratio >= 0.9 else "기준보다 쌉니다.")
    years = "3~4년" if age < 29 else "2~3년" if age <= 31 else "1~2년" if age <= 34 else "1년"
    pref = p.get("fa_preferences") or {}
    labels = {"money": "금액", "winning": "우승 가능성이 높은 구단", "role": "주전 보장", "loyalty": "원소속 구단과 선호 구단"}
    main = max(labels, key=lambda k: pref.get(k, 0)) if pref else None
    if main:
        denom = max(1, sum(int(pref.get(k, 0)) for k in labels) + 10)
        share = lambda k: round(int(pref.get(k, 0)) * 100 / denom)
        lean = (f"제안을 평가할 때의 비중은 금액 {share('money')}%, 우승 가능성 {share('winning')}%, 역할 {share('role')}%, 원소속·선호 구단 {share('loyalty')}%, 계약 기간 {round(1000 / denom)}%입니다. "
                f"선호 구단은 {pref.get('preferred_team') or '없음'}이고, 선호하는 계약 기간은 {2 if age < 29 else 3}년입니다.")
    else:
        lean = "성향 정보 없음"
    injuries = len(p.get("injury_history", []))
    cost = "원소속 재계약이라 보상이 없습니다." if p.get("previous_team") == team else ((f"{comp['grade']}등급 보상: 계약 확정 뒤 보호 선수 {comp['protected']}명 명단을 내고, 원소속 구단이 명단 밖 1명 + 보상금 {comp['cash_with_player']:,}만원 또는 보상금만 {comp['cash_only']:,}만원을 받습니다." if comp.get("protected") else f"{comp['grade']}등급 보상: 보상금 {comp['cash_only']:,}만원") if comp else "보상이 없습니다.")
    base, _ = position_baseline(game, team, p.get("position"))
    gain = (ovr - base) if base is not None else 8
    score = gain * 2 - max(0, ratio - 1.0) * 20 - max(0, age - 31) * 2 - injuries - (5 if comp and comp.get("protected") else 0)
    verdict = "영입 추천" if score >= 8 else "조건이 맞으면 영입" if score >= 0 else "영입 비추천"
    reason = []
    if gain > 0: reason.append(f"해당 자리 전력이 {gain} 오름")
    else: reason.append("주전 자리 전력 상승 없음")
    if ratio >= 1.1: reason.append("몸값이 기준보다 높음")
    if age >= 32: reason.append("계약 기간 중 능력 하락 예상")
    if comp and comp.get("protected"): reason.append("보상 선수 유출 가능")
    return {"verdict": verdict, "reason": ", ".join(reason), "lines": [
        ("올해 기록", record), ("강점", strong), ("약점", weak), ("나이와 전망", outlook), ("몸값", price),
        ("권장 계약 기간", years), ("우리 팀과 비교", compare_line(game, team, p.get("position"), ovr)),
        ("영입 비용", cost), ("부상 이력", f"{injuries}회" if injuries else "기록된 부상 없음"), ("선수 성향", lean)]}

@app.route("/contracts")
def contracts_page():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    team=game["team"]; game.setdefault("free_agents", []); game.setdefault("fa_offers", [])
    offers=[o for o in game["fa_offers"] if o.get("team")==team]
    cap=salary_cap(game, team); cap_now=cap_payroll(game, team)
    future_burden=sum(int(p.get("salary",0))*max(0,player_contract_years(p)-1) for p in game["rosters"][team])
    comp_preview={}
    for p in game["free_agents"]:
        comp=fa_compensation_preview(game, p, team)
        if comp:
            comp_preview[p["id"]]={"grade":comp["grade"],"to":comp["to"],"cash":comp["cash"],"protected":comp["protected"],
                                   "cash_with_player":comp["cash_with_player"],"cash_only":comp["cash_only"]}
    released=sorted(waiver_pool(game), key=lambda p:int(p.get("ovr",0)), reverse=True)
    fa_reports={p["id"]: fa_scout_report(game, p, team, comp_preview.get(p["id"])) for p in game["free_agents"]}
    fa_board={}
    r = fa_round(game)
    if r:
        for p in game["free_agents"]:
            pend = fa_pending_offers(game, p)
            mine = next((o for o in pend if o.get("team") == team), None)
            need = FA_EXCLUSIVE_ACCEPT.get(p.get("fa_grade"), 64) if r == 1 else fa_round_need(game)
            fa_board[p["id"]] = {"mine": mine, "rivals": sum(1 for o in pend if o.get("team") != team),
                                 "reaction": fa_reaction(mine["player_score"], need) if mine else None,
                                 "demand": p.get("fa_demand") or fa_make_demand(game, p),
                                 "can_offer": (r != 1 or p.get("previous_team") == team),
                                 "tries_left": fa_negotiation_limit(p) - fa_negotiations_used(p, team)}
    extensions = extension_candidates(game) if extension_window_open(game) else []
    outlook=cap_outlook(game, team)
    return render_template("contracts_game.html",game=game,team=team,free_agents=game["free_agents"],fin=game["finances"][team],offers=offers,
        season_over=regular_season_complete(game),cap=cap,cap_now=cap_now,future_burden=future_burden,roster_total=roster_total_limit(game),fa_requirement=fa_service_requirement(game),
        comp_preview=comp_preview,released=released,exclusive=fa_exclusive_period(game),fa_round=r,fa_rounds=FA_ROUNDS,min_salary_now=min_salary(game),fa_rules=FA_COMPENSATION,
        fa_reports=fa_reports,outlook=outlook,fa_board=fa_board,accept_score=FA_ACCEPT_SCORE,accept_last=FA_ACCEPT_SCORE_LAST,exclusive_accept=FA_EXCLUSIVE_ACCEPT,
        fa_cap=fa_salary_cap(game), extensions=extensions, comp_items=fa_comp_view(game), comp_history=[h for h in game.get("fa_comp_history", []) if h.get("season") == game["season"]], step=offseason_step_key(game), roles=FA_OFFER_ROLES, reacquire=FA_REACQUIRE_SEASONS)

def fa_negotiation_limit(player):
    """우리 구단이 한 FA에게 보낼 수 있는 제안 수. 첫 제안 1회 + 선수 인내심(2~4)만큼 수정."""
    return 1 + int(fa_player_preference(player).get("patience", 2))

def fa_negotiations_used(player, team):
    return int((player.get("negotiations") or {}).get(team, 0))

@app.route("/contracts/negotiate/<player_id>", methods=["POST"])
def negotiate_free_agent(player_id):
    """FA 제안. mode=demand 이면 선수 요구안 그대로, 아니면 입력한 조건으로 제안한다. 조건은 올리는 것만 가능."""
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    team=game["team"]; fin=game["finances"][team]
    player=next((p for p in game.get("free_agents",[]) if p["id"]==player_id),None)
    if game.get("phase")!="FA 시장" or not player:
        flash("FA 협상은 FA 시장 기간에, 시장에 남아 있는 선수에게만 할 수 있습니다.","error"); return redirect(url_for("contracts_page"))
    demand = player.get("fa_demand") or fa_make_demand(game, player)
    try:
        if request.form.get("mode") == "demand":
            years, salary, bonus, option = demand["years"], demand["salary"], demand["bonus"], demand["option"]
        else:
            years=max(1,min(6,int(request.form.get("years",demand["years"]))))
            salary=max(min_salary(game),int(request.form.get("salary",demand["salary"])))
            bonus=max(0,int(request.form.get("bonus",demand["bonus"]) or 0)); option=max(0,int(request.form.get("option",demand["option"]) or 0))
    except (ValueError,TypeError):
        flash("연봉·계약금·옵션·계약 기간을 숫자로 입력해 주세요.","error"); return redirect(url_for("contracts_page"))
    role=request.form.get("role","주전 경쟁")
    if role not in FA_OFFER_ROLES: role="주전 경쟁"
    comp=fa_compensation_preview(game, player, team); comp_cash=comp["cash"] if comp else 0
    previous=next((o for o in game.get("fa_offers",[]) if o.get("player_id")==player["id"] and o.get("team")==team and o.get("result")=="검토 중"),None)
    cap = fa_salary_cap(game)
    if fa_exclusive_period(game) and player.get("previous_team")!=team:
        flash(f"우선 협상 라운드입니다. 원소속 구단({player.get('previous_team')})만 협상할 수 있습니다.","error")
    elif cap and salary > cap:
        flash(f"R-27 FA 연봉 상한 {cap:,}만원을 넘을 수 없습니다.","error")
    elif len(game["rosters"].get(team, [])) >= roster_total_limit(game):
        flash(f"구단 소속선수 {roster_total_limit(game)}명 정원이 가득 찼습니다. 먼저 선수를 정리하세요.","error")
    elif bonus + comp_cash > fin["cash"]:
        flash(f"계약금 {bonus:,}만원" + (f"과 보상금 {comp_cash:,}만원" if comp_cash else "") + "을 지급할 현금이 부족합니다.","error")
    elif fa_negotiations_used(player, team) >= fa_negotiation_limit(player):
        flash(f"{player['name']} 선수와의 협상 가능 횟수({fa_negotiation_limit(player)}회)를 모두 썼습니다. 지금 제안으로 결정을 기다리세요.","error")
    elif previous and fa_effective_annual({"years":years,"salary":salary,"bonus":bonus,"option":option}) < fa_effective_annual(previous):
        flash("이미 전달한 제안보다 조건(연평균 가치)을 낮출 수 없습니다. 조건을 낮추려면 제안을 철회하세요.","error")
    else:
        player.setdefault("negotiations", {})[team] = fa_negotiations_used(player, team) + 1
        if previous: previous["result"]="새 제안으로 교체"
        offer={"id":uuid.uuid4().hex[:10],"player_id":player["id"],"player_name":player["name"],"team":team,"salary":salary,"bonus":bonus,"option":option,"years":years,"role":role,
               "source":"GM","season":game["season"],"result":"검토 중","round":fa_round(game)}
        offer["future_burden"]=fa_offer_total(offer)
        game.setdefault("fa_offers",[]).insert(0,offer)
        offer["player_score"]=fa_offer_score(player, offer, game)
        need = FA_EXCLUSIVE_ACCEPT.get(player.get("fa_grade"), 64) if fa_round(game) == 1 else fa_round_need(game)
        cls, text = fa_reaction(offer["player_score"], need)
        flash(f"{player['name']} 선수에게 {years}년 총액 {fa_offer_total(offer):,}만원을 제안했습니다. 선수 반응: {text}. 결과는 이번 라운드를 마감할 때 나옵니다.", "success" if cls == "positive" else "info")
        save_game(game)
    return redirect(url_for("contracts_page"))

@app.route("/offseason/open-fa", methods=["POST"])
def open_fa_window():
    game = require_game()
    if not game: return redirect(url_for("start_game"))
    blocked = offseason_guard(game, "fa") if game.get("phase") != "FA 시장" else None
    if blocked: return blocked
    if game.get("phase") != "포스트시즌 종료":
        flash("FA 시장은 포스트시즌 종료 뒤 한 번만 열 수 있습니다.", "error")
        return redirect(url_for("contracts_page"))
    game["phase"] = "FA 시장"; game["fa_days_left"] = 0
    game.setdefault("free_agents", []); game.setdefault("fa_offers", [])
    if not game.get("fa_market_generated"):
        ranks = fa_grade_ranks(game)
        renewals=0; eligible=[]
        for club, roster in game["rosters"].items():
            keep=[]
            for p in roster:
                if p.get("is_foreign"):
                    keep.append(p); continue  # 외국인 선수는 시즌이 바뀔 때 1년 단위 재계약 (외국인 메뉴)
                if player_contract_years(p) <= 1:
                    if fa_eligible(game, p):
                        p["fa_grade"]=fa_grade_for(p, ranks)
                        p["status"]="FA"; p["previous_team"]=club; p["team"]=None
                        p["pre_fa_salary"]=int(p.get("salary",5000))     # 보상금 산정 기준(직전 연봉)
                        market = realistic_salary(int(p.get("ovr", 50)), int(p.get("age", 28)))
                        p["salary"]=max(min_salary(game), int(max(p["pre_fa_salary"] * random.uniform(1.05, 1.3), market * random.uniform(1.0, 1.25))) // 100 * 100)
                        eligible.append(p)
                    else:
                        renew_expiring_player(game, club, p); renewals+=1; keep.append(p)
                elif p.get("draft_season") == game["season"]:
                    keep.append(p)   # 이번 드래프트 신인: 계약은 다음 시즌부터 시작하므로 기간을 줄이지 않는다
                else:
                    p["contract_years"]=player_contract_years(p)-1; keep.append(p)
            game["rosters"][club]=keep
        for club in game["teams"]:
            if club == game["team"] or int(game["finances"][club].get("cash",0)) >= 0:
                continue
            veterans=sorted([p for p in game["rosters"][club] if not p.get("is_foreign") and int(p.get("age",28))>=31],key=lambda p:int(p.get("salary",0)),reverse=True)[:3]
            for p in veterans:
                game["rosters"][club].remove(p); send_to_waiver_pool(game, p, club, "재정 정리 방출")
            if veterans:
                game.setdefault("reports",[]).insert(0,f"{club} 재정 정리: 고연봉 베테랑 {len(veterans)}명을 방출했습니다.")
        all_fa = list({p["id"]: p for p in game["free_agents"] + eligible}.values())
        ranked = sorted(all_fa, key=lambda p: (int(p.get("ovr", 0)) * 2 - max(0, int(p.get("age", 28))-30) * 2 + int(p.get("potential", 0)) * 0.25), reverse=True)
        game["free_agents"] = ranked[:30]
        selected_ids = {p["id"] for p in game["free_agents"]}
        for p in all_fa:
            if p["id"] not in selected_ids:
                club = p.get("previous_team") or p.get("former_team")
                if club in game["rosters"] and len(game["rosters"][club]) < roster_total_limit(game):
                    p["team"] = club; p["status"] = "퓨처스" if int(p.get("ovr", 50)) < 62 else "1군"
                    p["salary"] = int(p.pop("pre_fa_salary", p.get("salary", 3000))); p.pop("fa_grade", None)
                    renew_expiring_player(game, club, p); game["rosters"][club].append(p)
                else:
                    retire_player(game, p, club or "무소속", "미계약 은퇴")
        for club in game["teams"]:
            recalc_payroll(game, club); enforce_active_limit(game, club, announce=(club==game["team"]))
        game["fa_market_generated"]=True
        for p in game["free_agents"]:
            fa_player_preference(p); fa_make_demand(game, p)
        game["reports"].insert(0, f"계약 만료 처리: FA 자격 미달 선수 {renewals}명은 연봉 조정 후 재계약했습니다.")
    fa_start_round(game, 1)
    game["reports"].insert(0, f"FA 시장 개막: {len(game['free_agents'])}명 공시. 1라운드는 원소속 구단 우선 협상입니다.")
    save_game(game)
    flash("FA 시장이 열렸습니다. 1라운드(우선 협상)에서는 우리 구단 출신 FA와만 협상할 수 있습니다. 제안을 마치면 '라운드 마감'을 누르세요.", "success")
    return redirect(url_for("contracts_page"))

@app.route("/offseason/advance-fa-day", methods=["POST"], endpoint="advance_fa_day")
@app.route("/offseason/fa-close-round", methods=["POST"])
def close_fa_round():
    """라운드 마감: 다른 구단 입찰 경쟁 → 선수 결정 → 다음 라운드 시작(3라운드 뒤 시장 종료)."""
    game = require_game()
    if not game: return redirect(url_for("start_game"))
    if game.get("phase") != "FA 시장":
        flash("현재 FA 시장이 열려 있지 않습니다.", "error"); return redirect(url_for("contracts_page"))
    r = fa_round(game)
    notes = fa_resolve_round(game)
    for category, text in notes[:12]: flash(text, category)
    if r < 3:
        fa_start_round(game, r + 1)
        game["reports"].insert(0, f"FA {FA_ROUNDS[r]} 마감 → {FA_ROUNDS[r + 1]} 시작 (남은 FA {len(game['free_agents'])}명)")
        flash(f"{FA_ROUNDS[r]} 라운드를 마감했습니다. 이제 {FA_ROUNDS[r + 1]}입니다." + (" 남은 선수의 요구액이 15% 내려갔습니다." if r + 1 == 3 else ""), "success")
    else:
        game["phase"] = "스토브리그 종료"
        signed = sum(1 for o in game.get("fa_offers", []) if o.get("result") in ("수락", "선수 수락") and o.get("season") == game["season"])
        for o in game.get("fa_offers", []):
            if o.get("result") == "검토 중": o["result"] = "마감 종료"
        fa_comp_finish_check(game)
        game["reports"].insert(0, "FA 시장 종료: 미계약 선수는 다음 시즌 개막 전에 원소속 복귀 또는 은퇴 처리됩니다.")
        save_game(game)
        if fa_comp_pending(game):
            flash("FA 시장을 마쳤습니다. 남은 FA 보상 절차(보호 명단 제출·보상 선수 지명)를 마치면 규정 심의로 넘어갑니다.", "info")
            return redirect(url_for("contracts_page"))
        flash("FA 시장을 마쳤습니다. 다음은 규정 심의입니다.", "success")
        return redirect(url_for("offseason_hub"))
    save_game(game)
    return redirect(url_for("contracts_page"))

# ---- 비FA 다년 계약(연장 계약) ----
def extension_window_open(game):
    """연장 계약: 정규시즌 중, 그리고 시즌 후 진행에서 FA 시장이 열리기 전까지."""
    if game.get("phase") == "정규시즌": return True
    return offseason_step_key(game) in ("postseason", "awards", "owner", "release", "draft")

def extension_ask(game, p, years):
    """연장 계약 요구 연봉: 시장 가치(능력·나이)와 현재 연봉 중 큰 쪽 기준. 길게 묶을수록 젊은 선수는 연봉을 더, 30대는 덜 요구한다."""
    market = realistic_salary(int(p.get("ovr", 50)), int(p.get("age", 28)))
    base = max(int(p.get("salary", 3000)) * 1.08, market * 1.12)
    age = int(p.get("age", 28))
    term = 1 + (years - 2) * (0.03 if age <= 29 else -0.03)
    loyalty = 1 - min(0.08, int(p.get("morale", 65)) / 1000)          # 사기가 높으면 소폭 할인
    salary = int(base * term * loyalty) // 100 * 100
    cap = fa_salary_cap(game)
    if cap: salary = min(salary, cap)
    return {"years": years, "salary": salary, "bonus": int(salary * years * 0.3) // 100 * 100}

def extension_candidates(game):
    team = game["team"]; season = game["season"]
    out = []
    for p in game["rosters"][team]:
        if p.get("is_foreign") or player_contract_years(p) > 1 or p.get("extension_season") == season: continue
        if not fa_eligible(game, p): continue      # 이번 오프시즌 FA 시장에 나갈 선수만 (등록 시즌은 FA 시장 뒤에 늘어난다)
        out.append({"p": p, "asks": [extension_ask(game, p, y) for y in (2, 3, 4)]})
    return sorted(out, key=lambda x: -int(x["p"].get("ovr", 0)))

@app.route("/contracts/extend/<player_id>", methods=["POST"])
def extend_contract(player_id):
    game = require_game()
    if not game: return redirect(url_for("start_game"))
    team = game["team"]; fin = game["finances"][team]
    cand = next((x for x in (extension_candidates(game) if extension_window_open(game) else []) if x["p"]["id"] == player_id), None)
    try: years = int(request.form.get("years", 3))
    except ValueError: years = 3
    if not cand or years not in (2, 3, 4):
        flash("연장 계약을 제안할 수 없는 선수이거나 기간입니다. 연장 계약은 FA 시장이 열리기 전까지, 다음 FA 대상 선수와만 할 수 있습니다.", "error")
        return redirect(url_for("contracts_page"))
    ask = extension_ask(game, cand["p"], years); p = cand["p"]
    if ask["bonus"] > int(fin.get("cash", 0)):
        flash(f"연장 계약금 {ask['bonus']:,}만원을 지급할 현금이 부족합니다.", "error"); return redirect(url_for("contracts_page"))
    next_season = game["season"] + 1
    p["contract_years"] = 1 + years     # 올해 계약 1년 + 연장 기간 (FA 시장 개막 때 1년이 줄어든다)
    p["extension"] = {"salary": ask["salary"], "from_season": next_season, "years": years}
    p["extension_season"] = game["season"]
    p["fa_reset_registered"] = int(p.get("seasons_registered", 0)) + 1    # 다년 계약 뒤 FA 재자격까지 다시 4시즌
    p["contract"] = {"years": years, "salary_by_year": [ask["salary"]] * years, "guaranteed": True, "signing_bonus": ask["bonus"], "bonuses": [], "team_option": False, "player_option": False, "extension": True}
    record_transaction(game, team, "연장 계약금", -ask["bonus"], f"{p['name']} 비FA 다년 계약 {years}년 · {next_season}시즌부터 연봉 {ask['salary']:,}만원", None, "계약금")
    p["morale"] = min(95, int(p.get("morale", 65)) + 4)
    game.setdefault("reports", []).insert(0, f"연장 계약: {p['name']} {years}년 · 연봉 {ask['salary']:,}만원(다음 시즌부터) · 계약금 {ask['bonus']:,}만원. FA 시장에 나가지 않습니다.")
    save_game(game)
    flash(f"{p['name']} 선수와 {years}년 연장 계약을 맺었습니다. 연봉 {ask['salary']:,}만원은 {next_season}시즌부터 적용됩니다.", "success")
    return redirect(url_for("contracts_page"))

def ai_midseason_extensions(game):
    """올스타 휴식기: 다른 구단이 다음 FA 대상인 핵심 선수(OVR 72 이상)와 일부 연장 계약을 맺는다."""
    for club in game["teams"]:
        if club == game["team"]: continue
        cands = [p for p in game["rosters"][club] if not p.get("is_foreign") and player_contract_years(p) <= 1 and int(p.get("ovr", 0)) >= 72
                 and fa_eligible(game, p) and p.get("extension_season") != game["season"]]
        for p in cands:
            if random.random() < 0.35 and int(game["finances"][club].get("cash", 0)) > 20000:
                years = random.choice([2, 3, 4]); ask = extension_ask(game, p, years)
                p["contract_years"] = 1 + years; p["extension"] = {"salary": ask["salary"], "from_season": game["season"] + 1, "years": years}
                p["extension_season"] = game["season"]; p["fa_reset_registered"] = int(p.get("seasons_registered", 0)) + 1
                record_transaction(game, club, "연장 계약금", -ask["bonus"], f"{p['name']} 비FA 다년 계약 {years}년", None, "계약금")
                game.setdefault("foreign_news", [])
                game.setdefault("reports", []).insert(0, f"리그 소식: {club}가 {p['name']}와 {years}년 연장 계약 (FA 시장에 나오지 않음)")


@app.route("/contracts/withdraw/<offer_id>", methods=["POST"])
def withdraw_fa_offer(offer_id):
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    offer=next((o for o in game.get("fa_offers",[]) if o.get("id")==offer_id and o.get("team")==game["team"] and o.get("result")=="검토 중"),None)
    if offer:
        offer["result"]="제안 철회"; save_game(game); flash(f"{offer['player_name']} 선수에 대한 제안을 철회했습니다.","info")
    return redirect(url_for("contracts_page"))

def renew_expiring_player(game, club, p):
    """FA 자격 미달 선수의 계약 만료 → 연봉 조정 재계약 (성적·OVR·나이 반영, 규칙서 8.1)."""
    stats=p.get("stats",{})
    performance=0
    if p["position"] in ("SP","RP","CP"):
        performance=(stats.get("W",0)*2 + stats.get("SO",0)*0.05) - (stats.get("ER",0)*0.2)
    else:
        performance=(stats.get("H",0)*0.25 + stats.get("HR",0)*1.5 + stats.get("RBI",0)*0.3)
    factor=1.0 + max(-0.30, min(0.35, (int(p.get("ovr",50))-60)*0.01 + performance*0.004 - max(0,int(p.get("age",28))-32)*0.04))
    if int(game["finances"].get(club,{}).get("cash",0)) < 0 and club != game.get("team"):
        factor=min(factor, 0.97)   # 재정 위기 구단은 연봉 동결·삭감 기조 (규칙서 10.3·15.1)
    new_salary=max(min_salary(game), int(int(p.get("salary",3000))*factor)//100*100)
    p["salary"]=new_salary; p["contract_years"]=1 if int(p.get("age",28))>=33 else random.randint(1,2)
    p["contract"]={"years":p["contract_years"],"salary_by_year":[new_salary]*p["contract_years"],"guaranteed":True,"bonuses":[],"team_option":False,"player_option":False}
    return new_salary

def retire_player(game, p, club, reason):
    """규칙서 14: 은퇴 기록과 통산 기록 보존, 명예의 전당 후보 판정."""
    accumulate_career_record(game, p, club)
    rec=game.get("career_records",{}).get(p["id"],{})
    entry={"id":p["id"],"name":p["name"],"team":club,"age":int(p.get("age",30)),"season":game["season"],"reason":reason,"position":p.get("position"),
           "career":{k:rec.get(k,0) for k in ("seasons","H","HR","RBI","W","SO")}}
    game.setdefault("retired_players",[]).append(entry)
    # 명예의 전당 후보: 통산 성적 기준 (게임 기본안)
    if rec.get("H",0)>=1500 or rec.get("HR",0)>=250 or rec.get("W",0)>=120 or rec.get("SO",0)>=1500:
        game.setdefault("hall_of_fame",[]).append({"name":p["name"],"team":club,"inducted_season":game["season"]+1,"basis":"통산 기록 기준 충족"})
    if p in game.get("free_agents",[]): game["free_agents"].remove(p)

def accumulate_career_record(game, p, club):
    """시즌 기록을 통산 기록에 누적한다 (규칙서 14)."""
    rec=game.setdefault("career_records",{}).setdefault(p["id"],{"id":p["id"],"name":p["name"],"position":p.get("position"),"seasons":0,"G":0,"AB":0,"H":0,"HR":0,"RBI":0,"W":0,"IP":0.0,"ER":0,"SO":0,"teams":[]})
    st=p.get("stats",{})
    # 같은 시즌을 두 번 더하지 않는다. 시즌 결산(선수단 순회) 뒤에 은퇴 처리(retire_player)가 다시 부르는 경우가 있다.
    counted=rec.setdefault("counted_seasons",[])
    already=game["season"] in counted
    if not already and (st.get("G",0)>0 or st.get("IP",0)>0):
        counted.append(game["season"])
        rec["seasons"]+=1
        for k in ("G",)+BAT_KEYS+PIT_KEYS: rec[k]=rec.get(k,0)+int(st.get(k,0) or 0)
        if not st.get("OUTS") and st.get("IP"): rec["OUTS"]=rec.get("OUTS",0)+int(round(float(st["IP"])*3))   # 구버전 기록
        rec["IP"]=round(rec.get("OUTS",0)/3,1)
    rec["name"]=p["name"]; rec["position"]=p.get("position")
    if club and club not in rec["teams"]: rec["teams"].append(club)
    rec["last_season"]=game["season"]
    return rec

def parent_company_support(game, team, rank, ps_result, history_entry):
    """규칙서 10.2: 기본 지원 + 성적 보너스 + 흥행 보너스 - 재정 페널티, 상·하한과 최소 보장."""
    info=TEAM_INFO[team]; fin=game["finances"][team]
    base=int(info["budget"]*0.45)
    rank_bonus=int(info["budget"]*max(0,(6-rank))*0.02)
    ps_bonus=int(info["budget"]*({"우승":0.10,"한국시리즈":0.06,"플레이오프":0.04,"준플레이오프":0.02,"와일드카드":0.01}.get(ps_result,0)))
    fans=game.get("fan_interest_by_team",{}).get(team,info["fans"])
    fan_bonus=int(info["budget"]*max(0,fans-60)*0.002)
    season_ledger=fin.get("ledger",{}).get(str(game["season"]),{})
    net=sum(season_ledger.values()) if season_ledger else 0
    penalty=int(min(info["budget"]*0.10, abs(net)*0.15)) if net<0 and fin.get("cash",0)<0 else 0
    total=base+rank_bonus+ps_bonus+fan_bonus-penalty
    floor=int(info["budget"]*0.35); ceiling=int(info["budget"]*0.80)
    total=max(floor,min(ceiling,total))
    note=f"기본 {base:,} + 성적 {rank_bonus:,} + 포스트시즌 {ps_bonus:,} + 흥행 {fan_bonus:,} - 페널티 {penalty:,} (하한 {floor:,}/상한 {ceiling:,})"
    return total, note

def apply_salary_cap_check(game, team):
    """경쟁균형세 정산(매 시즌 시작 시 1회): 상한 초과와 하한 미달을 각각 따지고, 연속 횟수에 따라 제재 비율이 올라간다."""
    o = cap_outlook(game, team)
    over_v = game.setdefault("cap_violations", {}); under_v = game.setdefault("floor_violations", {})
    fine = 0
    if o["over"]:
        streak = int(over_v.get(team, 0)) + 1
        fine = o["over_fine"]
        record_transaction(game, team, "경쟁균형세 상한 초과 제재", -fine, f"상한 {o['cap']:,}만원 대비 {o['over']:,}만원 초과 · {streak}회 연속 · 초과분의 {o['over_rate']}% (야구발전기금)", f"{game['season']}-01-05", "제재")
        over_v[team] = streak
        text = f"경쟁균형세 상한 초과({team}): 산정 금액 {o['now']:,}만원, 제재금 {fine:,}만원"
        if streak >= 3:
            game.setdefault("draft_penalties", {})[team] = game["season"]
            text += " · 3회 연속 초과로 다음 드래프트 1라운드 지명 순서가 맨 뒤로 밀립니다"
        game.setdefault("reports", []).insert(0, text)
    else:
        over_v[team] = 0
    if o["under"]:
        streak = int(under_v.get(team, 0)) + 1
        ufine = o["under_fine"]
        record_transaction(game, team, "경쟁균형세 하한 미달 제재", -ufine, f"하한 {o['floor']:,}만원 대비 {o['under']:,}만원 미달 · {streak}회 연속 · 미달분의 {o['under_rate']}% (유소년 발전기금)", f"{game['season']}-01-05", "제재")
        under_v[team] = streak
        game.setdefault("reports", []).insert(0, f"경쟁균형세 하한 미달({team}): 산정 금액 {o['now']:,}만원, 납부금 {ufine:,}만원")
        fine += ufine
    else:
        under_v[team] = 0
    return fine

@app.route("/offseason/start-next-season", methods=["POST"])
def start_next_season():
    game = require_game()
    if not game: return redirect(url_for("start_game"))
    blocked = offseason_guard(game, "next")
    if blocked: return blocked
    if not regular_season_complete(game) or game.get("phase") != "스토브리그 종료":
        flash("정규시즌 종료 후 FA 시장 기간을 마쳐야 새 시즌을 시작할 수 있습니다.", "error")
        return redirect(url_for("offseason_hub"))
    draft_state = game.get("draft_state", {})
    if draft_state.get("season") != int(game.get("season", 2027)) or not draft_state.get("complete"):
        flash(f"새 시즌 시작 전에 신인 드래프트 {draft_round_count(game)}라운드를 완료해야 합니다.", "error")
        return redirect(url_for("draft_page"))
    old_season = game["season"]
    # 시즌 결산 1: 구단주 평가가 기록되지 않았다면 자동 기록 (규칙서 16)
    if not any(r.get("season") == old_season for r in game.get("owner_reviews", [])):
        apply_owner_review(game, compute_owner_review(game))
        if game.get("manager_fired"):
            save_game(game)
            flash("구단주 평가 결과 해임되었습니다. 최종 점수를 확인하세요.", "error")
            return redirect(url_for("owner_review"))
    standings_snapshot = json.loads(json.dumps(game["standings"], ensure_ascii=False))
    ranked = league_ranking(game, standings_snapshot)
    ps = game.get("postseason") or {}
    user_ps = ps.get("results", {}).get(game["team"], "미진출") if ps.get("season") == old_season else "미진출"
    history_entry = {
        "season": old_season, "standings": standings_snapshot,
        "game_log": [r for r in game["game_log"] if game["team"] in (r.get("home"), r.get("away"))],
        "user_team_finish": ranked.index(game["team"])+1 if game["team"] in ranked else 10,
        "user_team_record": {k: standings_snapshot[game["team"]].get(k, 0) for k in ("W", "L", "D")},
        "champion": ps.get("champion"), "user_postseason": user_ps,
        "team": game["team"], "goal": club_goal(game),
        "league_avg_active_ovr": round(sum(p["ovr"] for t in game["teams"] for p in game["rosters"][t] if p["status"] == "1군") / max(1, sum(1 for t in game["teams"] for p in game["rosters"][t] if p["status"] == "1군")), 1)
    }
    game.setdefault("season_history", []).append(history_entry)
    # 시즌 결산 2: 통산 기록 누적, 은퇴 판정 (규칙서 14)
    retired_names = []
    for club in game["teams"]:
        keep = []
        for p in game["rosters"][club]:
            accumulate_career_record(game, p, club)
            age = int(p.get("age", 25)); ovr = int(p.get("ovr", 50))
            played = int(p.get("stats", {}).get("G", 0))
            retire = (age >= 40) or (age >= 36 and ovr < 55) or (age >= 34 and ovr < 48 and played < 20) or (age >= 38 and random.random() < 0.35)
            if p.get("extension") and age < 41:
                retire = False      # 다년 계약을 막 맺은 선수는 계약을 앞두고 은퇴하지 않는다
            if retire and not p.get("is_foreign"):
                retire_player(game, p, club, "기량 하락·연령에 따른 은퇴")
                if club == game["team"]: retired_names.append(p["name"])
            else:
                keep.append(p)
        game["rosters"][club] = keep
    # 시즌 결산 3: 미계약 FA 처리 (원소속 복귀 또는 은퇴)
    for p in list(game.get("free_agents", [])):
        club = p.get("previous_team") or p.get("former_team")
        if int(p.get("age", 30)) >= 36 or (int(p.get("age", 30)) >= 33 and int(p.get("ovr", 50)) < 58):
            retire_player(game, p, club or "무소속", "미계약 은퇴")
        elif not club or club not in game["rosters"] or len(game["rosters"][club]) >= roster_total_limit(game):
            accumulate_career_record(game, p, club)
            game.setdefault("released_players", []).append({"id": p["id"], "name": p["name"], "team": club, "age": int(p.get("age", 25)), "season": old_season, "reason": p.get("release_reason") or "미계약 방출"})
            game["free_agents"].remove(p)
        else:
            # FA 시장 개막 때 선수단에서 빠져 위의 시즌 결산 순회에 들어가지 않았으므로 여기서 통산 기록을 누적한다.
            accumulate_career_record(game, p, club)
            p["team"] = club; p["status"] = "퓨처스"; p["salary"] = max(min_salary(game), int(p.get("salary", 3000) * 0.8)); p["contract_years"] = 1
            p.pop("fa_preferences", None); p.pop("negotiations", None)
            game["rosters"][club].append(p); game["free_agents"].remove(p)
    game["free_agents"] = []
    roll_waiver_pool_season(game, old_season)
    game["released_players"] = game.get("released_players", [])[-400:]
    # 시즌 결산 4: 모기업 지원금 (규칙서 10.2) — 다음 시즌 지원은 직전 시즌 평가로 결정
    for club in game["teams"]:
        rank = ranked.index(club) + 1
        ps_result = ps.get("results", {}).get(club, "미진출") if ps.get("season") == old_season else "미진출"
        amount, note = parent_company_support(game, club, rank, ps_result, history_entry)
        record_transaction(game, club, "모기업 지원금", amount, note, f"{old_season+1}-01-02", "모기업 지원")
        if game["finances"][club]["cash"] < 0:
            # 최소 운영 보장: 적자의 절반을 특별 목적 투자로 메우되 상한을 둔다. 재정 평판은 구단주 평가에서 감점된다.
            rescue = int(min(TEAM_INFO[club]["budget"] * 0.4, -game["finances"][club]["cash"] * 0.7))
            record_transaction(game, club, "모기업 특별 지원", rescue, "재정 위기 최소 운영 보장 (적자 70% 보전, 상한 예산 40%)", f"{old_season+1}-01-02", "모기업 지원")
            game.setdefault("finance_reputation", {})[club] = int(game.get("finance_reputation", {}).get(club, 0)) + 1
        game["finances"][club]["budget"] = int(TEAM_INFO[club]["budget"])
    own_support = next((t for t in reversed(game["finances"][game["team"]]["transactions"]) if t["type"] == "모기업 지원금"), None)
    game["season"] = old_season + 1
    game["fa_market_generated"] = False; game["fa_offers"] = []
    rule_state = game.setdefault("rule_state", STATE_DEFAULT.copy())
    rule_state["season"] = game["season"]
    for active_rule in rule_state.get("active_rules", []):
        if active_rule.get("status") == "시행 예정" and active_rule.get("effective_season", 9999) <= game["season"]:
            active_rule["status"] = "시행 중"
    game["week"] = 0
    game["day_index"] = 0
    game["processed_week_ids"] = []
    game["schedule"] = build_schedule(game["teams"], game["season"], long_break=rule_is_active(game, "R-28"))
    game["standings"] = {t:{"W":0,"L":0,"D":0,"RS":0,"RA":0,"streak":"-"} for t in game["teams"]}
    game["game_log"] = []
    game["postponed_games"] = []
    game["phase"] = "정규시즌"
    game["fa_days_left"] = 0
    # 응답하지 않은 제안과 상대 구단의 역제안은 시즌이 바뀌면 만료한다(지난 시즌 가치로 수락하는 것을 막는다).
    game["trade_offers"] = [o for o in game.get("trade_offers", []) if o.get("status") not in ("pending", "counter")]
    # 심의가 끝나지 않은 규정 안건은 기한 만료로 닫는다. 열린 채로 두면 다음 오프시즌 발의가 막히고,
    # 새 시즌에 투표하면 시행 시즌이 1년 밀린다.
    for event in rule_state.get("event_history", []):
        if event.get("status") == "심의 중":
            event["status"] = "기한 만료"
            event["resolved_at"] = datetime.now().strftime("%Y-%m-%d %H:%M")
            for proposal in event.get("proposals", []):
                if proposal.get("result") is None: proposal["result"] = "미심의"
    compact_old_transactions(game, keep_from_season=old_season)
    # 시즌 개막 준비: 규정 효과 적용, 연봉·정원 점검, 나이·등록 시즌 갱신
    active_ids = active_rule_ids(game)
    floor_salary = min_salary(game)
    for team in game["teams"]:
        for p in game["rosters"][team]:
            ext = p.get("extension")
            if ext and int(ext.get("from_season", 0)) == game["season"]:
                p["salary"] = int(ext["salary"]); p.pop("extension", None)      # 비FA 다년 계약 연봉 적용
            per = int((p.get("contract") or {}).get("option_per_year", 0) or 0)
            if per and int((p.get("contract") or {}).get("fa_season", 0)) < game["season"]:
                st = p.get("stats") or {}
                hit = int(st.get("PA", 0)) >= 400 or int(st.get("OUTS", 0)) >= 300 or int(st.get("SV", 0)) + int(st.get("HLD", 0)) >= 20
                if hit:
                    record_transaction(game, team, "FA 옵션 지급", -per, f"{p['name']} 계약 옵션 달성 (400타석·100이닝·20세이브+홀드 중 하나)", f"{game['season']}-01-04", "선수 연봉")
    for team in game["teams"]:
        fin = game["finances"][team]
        for p in game["rosters"][team]:
            p["team"] = team
            old_salary = int(p.get("salary", 0))
            if old_salary < floor_salary:
                p["salary"] = floor_salary
                record_transaction(game, team, "최저연봉 보정", 0, f"{p['name']} 최저연봉 {floor_salary:,}만원 적용" + (" (R-17)" if "R-17" in active_ids else ""), f"{game['season']}-01-03", "보정")
            p["stats"] = new_stats()
            p["fatigue"] = max(0, p.get("fatigue", 0) - 15)
            p["age"] = p.get("age", 25) + 1
            p["seasons_registered"] = p.get("seasons_registered", 0) + (1 if p.get("status") == "1군" else 0)
            p["injury"] = None; p["injury_days"] = 0; p["rehab_score"] = 0
        recalc_payroll(game, team)
        ai_manage_roster(game, team, fill_only=True)   # 스프링캠프: 감독·코치가 개막 엔트리 구성 (규칙서 3)
        enforce_active_limit(game, team, announce=(team == game["team"]))
        apply_salary_cap_check(game, team)
        if rule_is_active(game, "R-05") and cap_payroll(game, team) < salary_cap(game) * 0.8:
            game.setdefault("rule_compliance", []).append({"season":game["season"],"team":team,"rule_id":"R-05","status":"개선 계획 필요","payroll":cap_payroll(game, team),"threshold":int(salary_cap(game)*0.8)})
    # 스태프 계약·노화 (규칙서 11.4·11.5)
    advance_staff_season(game)
    game["injury_list"] = []
    game["weekly_reports"] = []
    game["foreign_market_generated"] = False
    club_goal(game)
    active_names = [r.get("name", r.get("rule_id")) for r in rule_state.get("active_rules", []) if r.get("status") == "시행 중"]
    if active_names:
        game["reports"].insert(0, "시행 중 규정: " + ", ".join(active_names))
    if retired_names:
        game["reports"].insert(0, f"은퇴: {', '.join(retired_names[:6])}" + (f" 외 {len(retired_names)-6}명" if len(retired_names) > 6 else ""))
    if own_support:
        game["reports"].insert(0, f"모기업 지원금 {own_support['amount']:,}만원 입금 · {own_support['note']}")
    game["reports"].insert(0, f"{game['season']}시즌 개막 준비 완료. 구단 목표: {club_goal(game)}. 정규시즌 일정이 새로 편성되었습니다.")
    save_game(game)
    flash(f"{game['season']}시즌을 시작했습니다. 구단 목표는 '{club_goal(game)}'입니다.", "success")
    return redirect(url_for("office"))

def trade_value(game, player, for_team=None):
    """규칙서 9.2: 능력·나이·잠재력·포지션 수요·연봉/계약·부상 위험·구단 전략을 종합한 거래 가치."""
    ovr=int(player.get("ovr",50)); age=int(player.get("age",28)); pot=int(player.get("potential",ovr))
    value=ovr*1.0 + max(0,pot-ovr)*0.35
    value += (6 if age<=25 else 3 if age<=28 else 0 if age<=31 else -4 if age<=34 else -8)
    salary=int(player.get("salary",3000)); years=player_contract_years(player)
    value -= max(0, salary-15000)/6000            # 고액 연봉 부담
    value -= 2 if years>=4 and age>=31 else 0     # 장기 계약 베테랑 위험
    value -= 3 if player.get("injury") else 0
    value -= min(4, len(player.get("injury_history",[]))*1.2)
    if for_team:
        active=active_roster(game, for_team)
        same=[p for p in active if p["position"]==player["position"]]
        if not same: value += 4                   # 희소 포지션
        elif ovr > max(p["ovr"] for p in same): value += 2
        rank=league_ranking(game).index(for_team)+1
        if rank>=8 and age<=26: value += 3        # 리빌딩 구단은 젊은 선수 선호
        if rank<=3 and ovr>=70: value += 3        # 우승 도전 구단은 즉시 전력 선호
    return round(value,1)

TRADE_MAX_PER_SIDE = 4
# 다:다 트레이드에서 받는 선수의 가치 반영 비율(가치 높은 순). 1군 자리는 한정돼 있어서
# 평범한 선수 여럿을 묶어도 스타 1명의 가치가 되지 않는다. 내주는 선수는 전부 손실로 본다.
TRADE_DEPTH_WEIGHTS = (1.0, 0.6, 0.4, 0.25)
# 대체 선수 수준의 거래 가치. 선수의 가치는 이 수준을 넘는 만큼만 센다(퓨처스에서 바로 올릴 수 있는 선수는 거의 가치가 없다).
# 1:1에서는 양쪽에서 같이 빠지므로 판정이 이전과 같다.
TRADE_REPLACEMENT_VALUE = 45

def trade_package_value(game, players, club, depth_discount):
    values = sorted((max(0.0, trade_value(game, p, club) - TRADE_REPLACEMENT_VALUE) for p in players), reverse=True)
    if not depth_discount:
        return sum(values)
    return sum(v * TRADE_DEPTH_WEIGHTS[min(i, len(TRADE_DEPTH_WEIGHTS) - 1)] for i, v in enumerate(values))

def ai_trade_spares(game, club, exclude_ids=()):
    """AI 구단이 자리를 비우려고 방출할 수 있는 선수: 퓨처스, 국내, 올해 지명 신인 제외, 거래 가치 낮은 순."""
    return sorted([p for p in game["rosters"].get(club, []) if p.get("status") == "퓨처스" and not p.get("is_foreign")
                   and p.get("draft_season") != game.get("season") and p.get("id") not in exclude_ids],
                  key=lambda p: trade_value(game, p, club))

def trade_with_ai_room(game, offer, club):
    """트레이드를 실행하되, 상대 AI 구단(club)의 정원이 모자라면 퓨처스 선수를 방출해 자리를 만든다.
    방출 후보를 먼저 선수단에서 빼 두고 거래가 성사될 때만 방출을 확정한다. 실패하면 그대로 되돌린다."""
    giving_to_club = offer["give_player_ids"] if offer["to_team"] == club else offer["want_player_ids"]
    taking_from_club = offer["want_player_ids"] if offer["to_team"] == club else offer["give_player_ids"]
    needed = len(game["rosters"].get(club, [])) + len(giving_to_club) - len(taking_from_club) - roster_total_limit(game)
    spares = ai_trade_spares(game, club, taking_from_club)[:max(0, needed)]
    if needed > 0 and len(spares) < needed:
        return False, f"{club} 소속선수 정원({roster_total_limit(game)}명)을 넘어 거래를 취소했습니다."
    for p in spares:
        game["rosters"][club].remove(p)
    ok, message = trade_players(game, offer)
    if not ok:
        game["rosters"][club].extend(spares)
        return ok, message
    for p in spares:
        send_to_waiver_pool(game, p, club, "트레이드 인원 정리 방출")
    if spares:
        recalc_payroll(game, club)
        names = ", ".join(p["name"] for p in spares)
        game.setdefault("reports", []).insert(0, f"{club} 선수단 정리: 트레이드로 받을 자리를 만들려고 {names} 선수를 방출했습니다.")
        message += f" ({club}는 자리를 만들려고 {names} 선수를 방출했습니다.)"
    return ok, message

def ai_trade_response(game, rival, give_ours, get_theirs):
    """상대 AI 구단의 판정: 받는 가치 vs 주는 가치 + 전략·리스크. 수락 / 역제안 / 거절.
    1:1이면 이전과 같다. 여러 명을 받을 때는 2번째 선수부터 가치를 할인한다(TRADE_DEPTH_WEIGHTS)."""
    incoming=trade_package_value(game, give_ours, rival, depth_discount=True)
    outgoing=trade_package_value(game, get_theirs, rival, depth_discount=False)
    diff=incoming-outgoing
    if diff >= -2:
        return "accept", diff
    if diff >= -9 and random.random() < 0.6:
        return "counter", diff
    return "reject", diff

# 트레이드 가능 단계. '시즌 종료'는 정규시즌이 끝나고 포스트시즌이 진행되는 기간이라 막는다
# (포스트시즌 도중 탈락 팀 선수를 데려와 바로 출전시키는 것을 방지).
TRADE_PHASES = ("정규시즌", "포스트시즌 종료", "FA 시장", "스토브리그 종료")

def trade_window_open(game):
    if game.get("phase", "정규시즌") not in TRADE_PHASES or game.get("game_status") == "종료":
        return False
    if game.get("phase", "정규시즌") == "정규시즌" and rule_is_active(game, "R-19"):
        d = current_game_date(game)
        return (d.month, d.day) <= (7, 31)     # R-19: 정규시즌 트레이드는 7월 31일까지
    return True

def trade_closed_redirect():
    flash("현재 단계에서는 트레이드를 할 수 없습니다. 포스트시즌이 끝난 뒤 다시 시도하세요.", "error")
    return redirect(url_for("trade_room"))

@app.route("/trade-room/activity", methods=["POST"])
def trade_room_activity():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    if not trade_window_open(game): return trade_closed_redirect()
    team=game["team"]
    rivals=[t for t in game["teams"] if t != team]
    random.shuffle(rivals)
    created=0
    for rival in rivals:
        if created>=2: break
        theirs=[p for p in game["rosters"][rival] if p.get("status")=="1군" and not p.get("injury")]
        ours=[p for p in game["rosters"][team] if p.get("status")=="1군" and not p.get("injury")]
        if not theirs or not ours: continue
        their_player=random.choice(theirs)
        tv=trade_value(game, their_player, team)
        candidates=sorted(ours,key=lambda p:abs(trade_value(game,p,rival)-tv))[:min(6,len(ours))]
        our_player=random.choice(candidates)
        offer={"id":game.get("next_trade_id",1),"from_team":rival,"to_team":team,"give_player_ids":[their_player["id"]],"want_player_ids":[our_player["id"]],"give_player_names":[their_player["name"]],"want_player_names":[our_player["name"]],"status":"pending","kind":"incoming","created_week":game.get("week",0),"season":game["season"],"thread":[]}
        game["next_trade_id"]=offer["id"]+1
        rank=league_ranking(game).index(rival)+1
        strategy="리빌딩 중이라 젊은 자원을 찾고 있습니다." if rank>=8 else "우승 도전을 위해 즉시 전력이 필요합니다." if rank<=3 else "포지션 뎁스 보강이 목적입니다."
        add_trade_message(offer,rival+" 단장",random.choice([f"{their_player['name']} 선수와 {our_player['name']} 선수의 맞트레이드를 검토해 주십시오. {strategy}",f"팀 내 포지션 보강을 위해 {our_player['name']} 선수에 관심이 있습니다. {their_player['name']} 선수를 제안합니다. {strategy}",f"최근 전력 구성을 검토했습니다. {their_player['name']} 선수와 {our_player['name']} 선수의 교환은 어떻습니까? {strategy}"]))
        game.setdefault("trade_offers",[]).append(offer); created+=1
    headlines=[f"{rival} 단장: 트레이드 시장에서 전력 보강 검토 중" for rival in random.sample(rivals,min(3,len(rivals)))]
    game.setdefault("league_chat",[]).extend([{"speaker":"리그 단톡 알림","message":h,"time":datetime.now().strftime("%m-%d %H:%M")} for h in headlines])
    game["league_chat"]=game["league_chat"][-40:]
    game["trade_offers"]=game["trade_offers"][-60:]
    game.setdefault("reports",[]).insert(0,f"단장 단톡 업데이트: 신규 트레이드 제안 {created}건, 리그 소식 {len(headlines)}건")
    save_game(game)
    flash(f"단장 단톡이 업데이트됐습니다. 신규 제안 {created}건과 리그 소식 {len(headlines)}건.","success")
    return redirect(url_for("trade_room"))

@app.route("/trade-room")
def trade_room():
    game = require_game()
    if not game: return redirect(url_for("start_game"))
    team = game["team"]
    rivals = [t for t in game["teams"] if t != team]
    eligible_ours = [p for p in game["rosters"][team] if p["status"] == "1군" and not p.get("injury")]
    for p in eligible_ours: p["trade_value"] = trade_value(game, p)
    return render_template("trade_room.html", game=game, team=team, rivals=rivals,
        eligible_ours=eligible_ours, roster_lookup={t:game["rosters"][t] for t in rivals},
        rival_info=trade_scouting(game, team, rivals), player_brief=trade_player_briefs(game))

def trade_rival_strategy(rank):
    """trade_room_activity의 AI 단장 메시지와 같은 기준."""
    return "리빌딩 · 젊은 선수 선호" if rank >= 8 else "우승 도전 · 즉시 전력 선호" if rank <= 3 else "중위권 · 포지션 보강"

def trade_scouting(game, team, rivals):
    """트레이드 화면용 상대 구단 정보: 순위·전적·전략과, 트레이드할 수 있는 1군 선수(부상 제외)의 공개 정보.
    잠재력과 거래 가치(상대 AI가 판단에 쓰는 값)는 숨긴다. 우리 팀 같은 자리 주전과의 OVR 차이를 함께 보여 준다."""
    ranking = league_ranking(game)
    baselines = {}
    info = {}
    for rival in rivals:
        rank = ranking.index(rival) + 1
        st = game["standings"].get(rival, {})
        rows = []
        for p in game["rosters"][rival]:
            if p.get("status") != "1군" or p.get("injury"):
                continue
            pos = p.get("position")
            if pos not in baselines:
                baselines[pos] = position_baseline(game, team, pos)
            base, label = baselines[pos]
            stt = p.get("stats", {})
            ip = float(stt.get("IP", 0) or 0); ab = int(stt.get("AB", 0) or 0)
            rows.append({"id": p["id"], "name": p["name"], "position": pos, "age": p.get("age"), "ovr": int(p.get("ovr", 0)),
                         "skills": p.get("skills", {}), "salary": int(p.get("salary", 0)), "years": player_contract_years(p),
                         "foreign": p.get("foreign_type") if p.get("is_foreign") else None,
                         "injuries": len(p.get("injury_history", [])), "pitcher": pos in ("SP", "RP", "CP"),
                         "G": stt.get("G", 0), "W": stt.get("W", 0), "IP": ip, "SO": stt.get("SO", 0),
                         "ERA": round(stt.get("ER", 0) * 9 / ip, 2) if ip else None,
                         "AVG": round(stt.get("H", 0) / ab, 3) if ab else None, "HR": stt.get("HR", 0), "RBI": stt.get("RBI", 0),
                         "vs_ours": (int(p.get("ovr", 0)) - base) if base is not None else None, "vs_label": label})
        rows.sort(key=lambda r: r["ovr"], reverse=True)
        info[rival] = {"rank": rank, "W": st.get("W", 0), "L": st.get("L", 0), "D": st.get("D", 0),
                       "strength": round(club_strength_now(game, rival), 1), "strategy": trade_rival_strategy(rank),
                       "foreign": foreign_slot_counts(game, rival), "pitchers": [r for r in rows if r["pitcher"]],
                       "hitters": [r for r in rows if not r["pitcher"]]}
    return info

def trade_player_briefs(game):
    """단톡 대화에 나오는 선수 이름 옆에 붙일 한 줄 정보 (현재 소속 기준)."""
    return {p["id"]: f"{p.get('position')} · {p.get('age')}세 · OVR {p.get('ovr')}" + (" · 부상" if p.get("injury") else "")
            for roster in game["rosters"].values() for p in roster}

@app.route("/trade/propose", methods=["POST"])
def propose_trade():
    game = require_game()
    if not game: return redirect(url_for("start_game"))
    team = game["team"]
    rival = request.form.get("rival")
    our_ids = list(dict.fromkeys(x for x in request.form.getlist("our_player") if x))
    their_ids = list(dict.fromkeys(x for x in request.form.getlist("their_player") if x))
    valid_rival = rival in game["teams"] and rival != team
    ours_list = [find_player(game, team, pid) for pid in our_ids]
    theirs_list = [find_player(game, rival, pid) for pid in their_ids] if valid_rival else []
    if not valid_rival or not ours_list or not theirs_list or any(p is None or p.get("status") != "1군" or p.get("injury") for p in ours_list + theirs_list):
        flash("상대 구단과, 양쪽에서 부상이 없는 1군 선수를 1명 이상 선택해 주세요.", "error")
        return redirect(url_for("trade_room"))
    if len(ours_list) > TRADE_MAX_PER_SIDE or len(theirs_list) > TRADE_MAX_PER_SIDE:
        flash(f"한 번의 트레이드에서 한쪽은 최대 {TRADE_MAX_PER_SIDE}명까지 주고받을 수 있습니다.", "error")
        return redirect(url_for("trade_room"))
    if not trade_window_open(game):
        return trade_closed_redirect()
    limit = roster_total_limit(game)
    if len(game["rosters"][team]) - len(ours_list) + len(theirs_list) > limit:
        flash(f"트레이드 후 우리 소속선수가 정원 {limit}명을 넘습니다. 받는 선수를 줄이거나 먼저 선수단을 정리하세요.", "error")
        return redirect(url_for("trade_room"))
    rival_room = limit - (len(game["rosters"][rival]) + len(ours_list) - len(theirs_list))   # 거래 후 상대 구단의 남는 정원
    rival_spares = len(ai_trade_spares(game, rival, their_ids))   # 정원이 모자라면 상대 구단이 방출해 비울 수 있는 인원
    our_names = ", ".join(p["name"] for p in ours_list); their_names = ", ".join(p["name"] for p in theirs_list)
    offer = {"id":game["next_trade_id"], "from_team":team, "to_team":rival,
        "give_player_ids":[p["id"] for p in ours_list], "want_player_ids":[p["id"] for p in theirs_list],
        "give_player_names":[p["name"] for p in ours_list], "want_player_names":[p["name"] for p in theirs_list], "status":"pending",
        "kind":"outgoing", "created_week":game.get("week",0), "season":game["season"], "thread":[]}
    game["next_trade_id"] += 1
    add_trade_message(offer, team + " 단장", f"{our_names} 선수와 {their_names} 선수의 {len(ours_list)}:{len(theirs_list)} 트레이드를 제안합니다.")
    decision, diff = ai_trade_response(game, rival, ours_list, theirs_list) if rival_room + rival_spares >= 0 else ("full", 0)
    if decision == "full":
        offer["status"] = "rejected"
        add_trade_message(offer, rival + " 단장", f"저희 소속선수 정원({limit}명)이 차 있어서 받는 선수가 더 많은 거래는 할 수 없습니다. 인원을 맞춰 다시 제안해 주세요.")
    elif decision == "accept":
        success, message = trade_with_ai_room(game, offer, rival)
        if success:
            offer["status"] = "accepted"
            add_trade_message(offer, rival + " 단장", f"제안을 수락합니다. {message}")
        else:
            offer["status"] = "rejected"
            add_trade_message(offer, rival + " 단장", message)
    elif decision == "counter":
        # 역제안: 가치 격차를 메울 우리 쪽 추가 선수(퓨처스 유망주)를 요구한다 (규칙서 9.2 복잡한 거래는 역제안 허용)
        need = abs(diff)
        weight = TRADE_DEPTH_WEIGHTS[min(len(ours_list), len(TRADE_DEPTH_WEIGHTS) - 1)]
        extras = sorted([p for p in game["rosters"][team] if p["status"]=="퓨처스" and not p.get("injury") and p["id"] not in our_ids], key=lambda p: abs(max(0.0, trade_value(game,p,rival)-TRADE_REPLACEMENT_VALUE)*weight-need))
        if extras and rival_room + rival_spares >= 1:   # 추가 선수를 받을 정원(방출로 비울 수 있는 자리 포함)이 있을 때만 역제안한다
            extra = extras[0]
            offer["status"] = "counter"
            offer["counter_want_ids"] = [p["id"] for p in ours_list] + [extra["id"]]
            offer["counter_want_names"] = [p["name"] for p in ours_list] + [extra["name"]]
            add_trade_message(offer, rival + " 단장", f"가치 차이가 있습니다. {our_names} 선수에 더해 퓨처스 {extra['name']} 선수를 포함해 주시면 {their_names} 선수를 보내겠습니다.")
        else:
            offer["status"] = "rejected"
            add_trade_message(offer, rival + " 단장", "선수 가치 차이가 있어 이번 제안은 받기 어렵겠습니다. 다른 조건을 검토해 주세요.")
    else:
        offer["status"] = "rejected"
        add_trade_message(offer, rival + " 단장", f"현재 팀 전력상 이 제안은 수용하기 어렵습니다. (가치 평가 차이 {abs(diff):.0f})")
    game["trade_offers"].append(offer)
    save_game(game)
    flash("단장 단톡방에 상대 구단의 답변이 도착했습니다.", "success")
    return redirect(url_for("trade_room"))

@app.route("/trade/<int:trade_id>/respond", methods=["POST"])
def respond_trade(trade_id):
    game = require_game()
    if not game: return redirect(url_for("start_game"))
    if not trade_window_open(game): return trade_closed_redirect()
    offer = next((o for o in game.get("trade_offers", []) if o["id"] == trade_id), None)
    decision = request.form.get("decision")
    if not offer or offer["status"] not in ("pending", "counter"):
        flash("응답할 수 있는 트레이드 제안이 아닙니다.", "error")
        return redirect(url_for("trade_room"))
    if offer["status"] == "counter" and offer.get("from_team") == game["team"]:
        # 우리가 보낸 제안에 대한 상대 역제안 수락/거절
        if decision == "accept":
            # 역제안 구조: 우리(from_team)가 counter_want 선수들을 주고 원래 요청한 상대 선수를 받는다.
            offer["give_player_ids"] = list(offer.get("counter_want_ids", offer["give_player_ids"]))
            offer["give_player_names"] = list(offer.get("counter_want_names", offer["give_player_names"]))
            ok, message = trade_with_ai_room(game, offer, offer["to_team"])
            offer["status"] = "accepted" if ok else "rejected"
            add_trade_message(offer, game["team"] + " 단장", "역제안을 수락합니다." if ok else message)
            flash(message, "success" if ok else "error")
        else:
            offer["status"] = "rejected"
            add_trade_message(offer, game["team"] + " 단장", "역제안은 받아들이기 어렵습니다.")
            flash("역제안을 거절했습니다.", "info")
        save_game(game)
        return redirect(url_for("trade_room"))
    if offer["to_team"] != game["team"]:
        flash("응답할 수 있는 트레이드 제안이 아닙니다.", "error")
        return redirect(url_for("trade_room"))
    if decision == "accept":
        ok, message = trade_players(game, offer)
        offer["status"] = "accepted" if ok else "rejected"
        add_trade_message(offer, game["team"] + " 단장", "제안을 수락합니다." if ok else message)
        flash(message, "success" if ok else "error")
    else:
        offer["status"] = "rejected"
        add_trade_message(offer, game["team"] + " 단장", "이번 제안은 거절하겠습니다.")
        flash("트레이드 제안을 거절했습니다.", "info")
    save_game(game)
    return redirect(url_for("trade_room"))

# 실제 한국 프로야구에서 활동한 감독·코치·프런트 인물 이름을 후보 데이터로 사용합니다.
# ---- 코칭스태프 인물·시너지 (v0.43) — 인물 데이터는 staff_data.py (게임용, 검증 필요) ----
from staff_data import STAFF_PEOPLE, STAFF_PEOPLE_BY_NAME, SYNERGY_HOMETOWN, SYNERGY_MANAGER_LINK, SYNERGY_GROUP_MIN

def used_staff_names(game):
    return {s.get("name") for s in game.get("staff", {}).values()} | {s.get("name") for s in game.get("staff_pool", [])}

def pick_staff_person(game, role, extra_used=()):
    """보직 적성이 맞고 아직 쓰이지 않은 인물을 고른다. 같은 사람이 우리 구단 스태프와 영입 후보에 동시에 나오지 않는다."""
    used = used_staff_names(game) | set(extra_used)
    fits = [p for p in STAFF_PEOPLE if role in p["roles"] and p["name"] not in used]
    if not fits:
        fits = [p for p in STAFF_PEOPLE if p["name"] not in used]
    if fits:
        return random.choice(fits)["name"]
    return make_fictional_name("staff", random.randint(1000, 9999), len(used))

def staff_clubs(person):
    return list((STAFF_PEOPLE_BY_NAME.get(person.get("name")) or {}).get("clubs", []))

def staff_synergy(game, team=None):
    """사용자 구단 스태프 시너지.
    - 친정: 스태프의 인연 구단이 우리 구단이면 그 사람의 전문성 +3
    - 감독과의 인연: 감독과 같은 인연 구단이 있는 스태프 +2
    - 사단: 같은 구단 인연 스태프가 3명 이상이면 팀 사기·선수 성장에 작은 보너스
    반환: {"bonus": {보직: 점수}, "badges": {보직: [설명]}, "groups": [(구단, [이름])], "hometown": [이름], "morale": 정수, "growth": 실수}"""
    team = team or game.get("team")
    staff = game.get("staff", {})
    bonus, badges = {}, {}
    manager = staff.get("감독")
    mgr_clubs = set(staff_clubs(manager)) if manager else set()
    by_club = {}
    hometown = []
    for role, s in staff.items():
        clubs = staff_clubs(s)
        b = 0; tags = []
        if team in clubs:
            b += SYNERGY_HOMETOWN; tags.append(f"친정({team.split(' ')[0]}) +{SYNERGY_HOMETOWN}"); hometown.append(s["name"])
        if role != "감독" and mgr_clubs and mgr_clubs & set(clubs):
            shared = sorted(mgr_clubs & set(clubs))[0]
            b += SYNERGY_MANAGER_LINK; tags.append(f"감독과 {shared.split(' ')[0]} 인연 +{SYNERGY_MANAGER_LINK}")
        for c in clubs: by_club.setdefault(c, []).append(s["name"])
        bonus[role] = b; badges[role] = tags
    groups = sorted([(c, names) for c, names in by_club.items() if len(names) >= SYNERGY_GROUP_MIN], key=lambda x: -len(x[1]))
    morale = sum(1 + (len(n) - SYNERGY_GROUP_MIN) for _, n in groups)
    growth = min(0.06, 0.02 * len(groups) + (0.01 if len(hometown) >= 2 else 0))
    return {"bonus": bonus, "badges": badges, "groups": groups, "hometown": hometown, "morale": morale, "growth": growth}


# 현 소속 및 직책을 보증하는 공식 실시간 인명부가 아니라, 게임 내 실명 후보 풀입니다.
REAL_STAFF_BY_ROLE = {
 "감독": ["염경엽","김경문","이범호","이강철","박진만","김태형","이숭용","이승엽","강인권","홍원기","류지현","김원형"],
 "수석 코치": ["정경배","김한수","양상문","이종범","조인성","장원진","김민호","이종운"],
 "투수 코치": ["정민태","조웅천","최일언","김상엽","박정진","정재훈","배영수","권명철","강상수"],
 "타격 코치": ["박용택","김종국","이진영","김재현","이숭용","김한수","장종훈","최경철"],
 "수비·주루 코치": ["김민재","김민호","김광림","정수성","이종욱","박재상","김동수"],
 "불펜 코치": ["가득염","조웅천","최일언","강상수","정재훈","배영수"],
 "배터리 코치": ["진갑용","조인성","김동수","강인권","최경철","박경완"],
 "육성 총괄": ["김태룡","차명석","손혁","이종열","박종훈","김용희"],
 "고교 스카우트 팀장": ["윤석환","김용희","김진섭","이종열","김태룡"],
 "외국인 스카우트 팀장": ["민훈기","이종열","손혁","차명석","김용희"],
 "홍보팀 팀장": ["김태룡","차명석","손혁","이종열"],
 "단장 보좌": ["김태룡","차명석","손혁","이종열","박종훈"],
 "전력분석 팀장": ["이종열","김용희","김진섭","윤석환"],
 "데이터 분석관": ["민훈기","윤석환","김진섭","이종열"]
}

# 규칙서 11.1 주요 보직. (보직, 기본 전문성, 기본 연봉(만원))
STAFF_ROLE_BASELINE = [("감독",78,10000),("투수 코치",74,5200),("타격 코치",73,4800),("수비·주루 코치",70,4400),("육성 총괄",76,4200),("고교 스카우트 팀장",72,3600),("외국인 스카우트 팀장",72,3800),("홍보팀 팀장",68,3400),("단장 보좌",70,4000)]
STAFF_ROLES = [r for r, _, _ in STAFF_ROLE_BASELINE]

def staff_grade(skill):
    """규칙서 11.2: D·C·B·A·S 5단계."""
    return "S" if skill>=85 else "A" if skill>=75 else "B" if skill>=62 else "C" if skill>=50 else "D"

def staff_market_salary(skill, role, game=None):
    base = next((s for r, _, s in STAFF_ROLE_BASELINE if r == role), 4000)
    salary = int(base * (0.5 + skill / 100))
    if game:
        fin = game["finances"][game["team"]]
        # 구단 재정 상황 반영: 현금이 적으면 협상 여지, 많으면 요구액 상승 (규칙서 11.4)
        salary = int(salary * (1.08 if fin.get("cash", 0) > TEAM_INFO[game["team"]]["budget"] * 0.6 else 0.95 if fin.get("cash", 0) < 0 else 1.0))
    return max(2000, salary // 100 * 100)

def make_staff_candidate(game, role=None):
    role = role or random.choice(STAFF_ROLES)
    skill = random.randint(48, 90)
    true_skills = {"전문성":skill,"리더십":random.randint(40,90),"협업":random.randint(40,90)}
    # 기본 평가(무료)는 오차가 크고, 정밀 평가 후 오차가 줄어든다 (규칙서 11.3).
    est = {k: max(20, min(99, v + random.randint(-12, 12))) for k, v in true_skills.items()}
    return {"id":uuid.uuid4().hex[:12], "role":role, "name":pick_staff_person(game, role) if game else pick_staff_person({}, role),
            "grade":staff_grade(est["전문성"]), "skills":true_skills, "estimated":est, "evaluated":False,
            "salary":staff_market_salary(skill, role), "contract_years":random.randint(1,3), "age":random.randint(32,62), "health":random.randint(70,100), "career_seasons":random.randint(1,25), "status":"영입 후보"}

def ensure_staff_pool(game):
    pool = game.setdefault("staff_pool", [])
    for item in pool:
        if item.get("role") not in STAFF_ROLES:
            # 구버전 후보 보직명을 규칙서 보직으로 맞춘다.
            mapping = {"수석 스카우트":"고교 스카우트 팀장","외국인 스카우트":"외국인 스카우트 팀장","수석 코치":"수비·주루 코치","불펜 코치":"투수 코치","배터리 코치":"수비·주루 코치","데이터 분석관":"단장 보좌","전력분석 팀장":"단장 보좌"}
            item["role"] = mapping.get(item.get("role"), random.choice(STAFF_ROLES))
        item.setdefault("estimated", {k: v for k, v in item.get("skills", {}).items()})
        item.setdefault("evaluated", False)
    while len(pool) < 36:
        pool.append(make_staff_candidate(game))
    return pool

def advance_staff_season(game):
    """규칙서 11.4·11.5: 계약 기간 차감·재계약 협상, 경험 성장, 나이·건강에 따른 하락."""
    staff = game.setdefault("staff", {})
    for role, s in list(staff.items()):
        s["age"] = int(s.get("age", 45)) + 1
        s["career_seasons"] = int(s.get("career_seasons", 5)) + 1
        skills = s.setdefault("skills", {"전문성":60,"리더십":60,"협업":60})
        # 성장: 경력 초반·젊을수록, 하락: 나이·건강
        if s["age"] < 50 and random.random() < 0.45:
            skills["전문성"] = min(99, skills["전문성"] + 1)
        elif s["age"] >= 58 and random.random() < 0.5:
            skills["전문성"] = max(30, skills["전문성"] - 1)
        if int(s.get("health", 90)) < 70 and random.random() < 0.5:
            skills["전문성"] = max(30, skills["전문성"] - 1)
        s["health"] = max(40, min(100, int(s.get("health", 90)) + random.randint(-6, 3)))
        s["grade"] = staff_grade(skills["전문성"])
        s["contract_years"] = int(s.get("contract_years", 1)) - 1
        if s["contract_years"] <= 0:
            # 재계약 협상: 시장 가치로 조건 갱신 (자동 재계약, 단장은 이후 방출 가능)
            new_salary = staff_market_salary(skills["전문성"], role, game)
            s["salary"] = new_salary; s["contract_years"] = random.randint(1, 3)
            game.setdefault("reports", []).insert(0, f"스태프 재계약: {s['name']} ({role}) · 연봉 {new_salary:,}만원 · {s['contract_years']}년")
    for role, base_skill, salary in STAFF_ROLE_BASELINE:
        if role not in staff:
            game.setdefault("reports", []).insert(0, f"프런트 공석: {role} 자리가 비어 있습니다. 감독·프런트 메뉴에서 영입하세요.")

@app.route("/staff")
def staff_page():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    staff=list(game.get("staff", {}).values())
    pool=ensure_staff_pool(game)
    # 구버전 세이브: 같은 이름이 여러 보직·후보에 겹쳐 있으면 인물 데이터에서 다른 사람으로 바꾼다
    seen=set()
    for item in staff + pool:
        if item.get("name") in seen or item.get("name") not in STAFF_PEOPLE_BY_NAME:
            item["name"] = pick_staff_person(game, item.get("role"), extra_used=seen)
        seen.add(item["name"])
    for item in staff:
        item["skill"] = item.get("skills", {}).get("전문성", 50)
        item["grade"] = staff_grade(item["skill"])
    syn = staff_synergy(game)
    clubs = {s["name"]: [c.split(" ")[0] for c in staff_clubs(s)] for s in staff + pool}     # 화면 표시용 짧은 구단명
    mgr_clubs = set(staff_clubs(game.get("staff", {}).get("감독") or {}))
    hints = {}
    for c in pool:
        h = []
        if game["team"] in staff_clubs(c): h.append("친정 인연")
        if c.get("role") != "감독" and mgr_clubs & set(staff_clubs(c)): h.append("감독과 인연")
        hints[c["id"]] = h
    vacancies=[r for r in STAFF_ROLES if r not in game.get("staff", {})]
    save_game(game)
    return render_template("staff_game.html",game=game,team=game["team"],staff=staff,staff_pool=pool,vacancies=vacancies,eval_cost=STAFF_EVAL_COST,roles=STAFF_ROLES,
                           syn=syn, clubs=clubs, hints=hints)

STAFF_EVAL_COST = 500  # 정밀 평가 비용(만원), 게임 기본안

@app.route("/staff/evaluate/<staff_id>", methods=["POST"])
def evaluate_staff(staff_id):
    """규칙서 11.3: 기본 평가는 무료, 정밀 평가는 비용이 들고 정확도가 올라가되 오차는 남는다."""
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    pool=ensure_staff_pool(game)
    candidate=next((x for x in pool if x["id"]==staff_id),None)
    fin=game["finances"][game["team"]]
    if not candidate: flash("해당 후보가 없습니다.","error")
    elif candidate.get("evaluated"): flash("이미 정밀 평가를 마친 후보입니다.","info")
    elif fin.get("cash",0) < STAFF_EVAL_COST: flash("정밀 평가 비용을 지불할 현금이 부족합니다.","error")
    else:
        evaluator=game.get("staff",{}).get("단장 보좌",{})
        accuracy=max(2, 6 - int(evaluator.get("skills",{}).get("전문성",60))//25)
        candidate["estimated"]={k: max(20,min(99,v+random.randint(-accuracy,accuracy))) for k,v in candidate["skills"].items()}
        candidate["evaluated"]=True; candidate["grade"]=staff_grade(candidate["estimated"]["전문성"])
        record_transaction(game, game["team"], "스태프 정밀 평가", -STAFF_EVAL_COST, f"{candidate['name']} ({candidate['role']}) 정밀 평가", None, "스카우팅")
        save_game(game); flash(f"{candidate['name']} 후보 정밀 평가 완료 (오차 ±{accuracy}).","success")
    return redirect(url_for("staff_page"))

@app.route("/staff/hire/<staff_id>", methods=["POST"])
def hire_staff(staff_id):
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    pool=ensure_staff_pool(game)
    candidate=next((x for x in pool if x["id"]==staff_id),None)
    if not candidate:
        flash("해당 직원은 영입 풀에 없습니다.","error")
    else:
        role=candidate["role"]
        fin=game["finances"][game["team"]]
        try:
            years=max(1,min(4,int(request.form.get("years",candidate.get("contract_years",2)))))
            offered=int(request.form.get("salary",candidate["salary"]))
        except (ValueError,TypeError):
            years=candidate.get("contract_years",2); offered=candidate["salary"]
        ask=staff_market_salary(candidate["skills"]["전문성"], role, game)
        if offered < int(ask*0.9):
            flash(f"{candidate['name']} 후보가 제시 연봉을 거절했습니다. 시장 가치 약 {ask:,}만원 수준을 요구합니다.","error")
            return redirect(url_for("staff_page"))
        old=game.setdefault("staff",{}).get(role)
        compensation=0
        if old:
            compensation=int(int(old.get("salary",0))*max(0,int(old.get("contract_years",0)))*0.5)
            if fin.get("cash",0) < compensation:
                flash(f"기존 {role} 중도 해임 보상금 {compensation:,}만원을 지급할 현금이 부족합니다.","error")
                return redirect(url_for("staff_page"))
            old["release_reason"]="교체"; old["status"]="영입 후보"; old["estimated"]=dict(old.get("skills",{})); old["evaluated"]=True
            pool.append(old)
            if compensation: record_transaction(game, game["team"], "스태프 해임 보상", -compensation, f"{old['name']} ({role}) 잔여 계약 보상", None, "스태프 보상")
        candidate["salary"]=offered; candidate["contract_years"]=years; candidate["status"]="재직"
        game["staff"][role]=candidate
        pool.remove(candidate)
        game.setdefault("reports",[]).insert(0,f"프런트 영입: {candidate['name']} ({role}, 연봉 {offered:,}만원 · {years}년)" + (f" · 전임자 보상 {compensation:,}만원" if compensation else ""))
        flash(f"{candidate['name']} 직원을 {role}로 영입했습니다.","success")
        save_game(game)
    return redirect(url_for("staff_page"))

@app.route("/staff/release/<staff_id>", methods=["POST"])
def release_staff(staff_id):
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    staff=game.setdefault("staff",{})
    role=next((r for r,x in staff.items() if x.get("id")==staff_id),None)
    if not role:
        flash("방출할 직원을 찾을 수 없습니다.","error")
    else:
        person=staff[role]
        compensation=int(int(person.get("salary",0))*max(0,int(person.get("contract_years",0)))*0.5)
        fin=game["finances"][game["team"]]
        if fin.get("cash",0) < compensation:
            flash(f"중도 해임 보상금 {compensation:,}만원을 지급할 현금이 부족합니다.","error")
            return redirect(url_for("staff_page"))
        staff.pop(role)
        person["release_reason"]="단장 방출"; person["status"]="영입 후보"; person["estimated"]=dict(person.get("skills",{})); person["evaluated"]=True
        game.setdefault("staff_pool",[]).append(person)
        if compensation: record_transaction(game, game["team"], "스태프 해임 보상", -compensation, f"{person['name']} ({role}) 잔여 계약 {person.get('contract_years',0)}년 보상", None, "스태프 보상")
        game.setdefault("reports",[]).insert(0,f"프런트 인사: {person['name']} ({role}) 직원을 방출했습니다." + (f" 계약 보상 {compensation:,}만원." if compensation else ""))
        save_game(game); flash(f"{person['name']} 직원을 방출했습니다." + (f" 보상금 {compensation:,}만원을 지급했습니다." if compensation else ""),"success")
    return redirect(url_for("staff_page"))

@app.route("/weekly-report")
def weekly_report_page():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    reports=[r for r in game.get("weekly_reports",[]) if r.get("team")==game["team"]]
    return render_template("weekly_report.html",game=game,team=game["team"],reports=reports[::-1][:20])

@app.route("/history")
def history_page():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    team=game["team"]; st=game["standings"][team]
    roster=active_roster(game,team)
    batters=sorted([p for p in roster if p["position"] not in ("SP","RP","CP")],key=lambda p:(p["stats"]["H"],p["stats"]["HR"]),reverse=True)
    pitchers=sorted([p for p in roster if p["position"] in ("SP","RP","CP")],key=lambda p:p["stats"]["IP"],reverse=True)
    return render_template("history_game.html",game=game,team=team,standing=st,logs=game["game_log"][-30:][::-1],batters=batters,pitchers=pitchers)


# ==============================
# 신인 드래프트 (v0.34)
#  - 후보 구성: 포지션 비율(투수 약 48%)과 출신(고졸·대졸·독립/해외)을 정해 생성한다.
#    고졸은 현재 능력이 낮고 잠재력 여유가 크며, 대졸은 현재 능력이 높고 여유가 작다.
#  - AI 구단은 구단마다 다른 자체 평가(오차 포함)로 지명하고, 포지션 필요도와 구단 전략을 반영한다.
#  - 로터리픽(R-02)과 총연봉 한도 제재에 따른 순서 변경은 1라운드에만 적용한다.
# ==============================
DRAFT_POSITION_WEIGHTS = [("SP",30),("RP",16),("CP",2),("C",9),("1B",4),("2B",6),("3B",6),("SS",9),("LF",5),("CF",8),("RF",5)]
DRAFT_ORIGIN_WEIGHTS = [("고졸",65),("대졸",25),("독립·해외",10)]
DRAFT_GROUP_TARGET = {"선발":6,"불펜":5,"포수":3,"내야":7,"외야":5}   # 구단이 25세 이하로 확보하려는 포지션군별 인원
DRAFT_SIGNING_BONUS = {2:15000,3:9000,4:6000,5:4000}

def position_group(pos):
    if pos == "SP": return "선발"
    if pos in ("RP","CP"): return "불펜"
    if pos == "C": return "포수"
    return "내야" if pos in ("1B","2B","3B","SS") else "외야"

def _weighted_choice(pairs):
    return random.choices([k for k, _ in pairs], weights=[w for _, w in pairs])[0]

def make_draft_prospect(game, i):
    pos = _weighted_choice(DRAFT_POSITION_WEIGHTS); origin = _weighted_choice(DRAFT_ORIGIN_WEIGHTS)
    roll = random.random()
    # 현재 능력은 선수단 데이터의 척도에 맞춘다: 실제 신인(rosters_2026.py의 R 표시)이 OVR 46~50, 퓨처스가 42~57, 1군 백업이 58~67이다.
    # 그래서 고졸은 대부분 40~50, 대졸은 45~55이고, 최상위 후보만 1군 백업 수준(최대 62)에 닿는다.
    tier, shift = ("최상위", 7) if roll < 0.06 else ("상위", 3) if roll < 0.30 else ("중위", 0) if roll < 0.75 else ("하위", -3)
    if origin == "고졸": age, base, gap_mean = 18, random.randint(41, 48), 18.0
    elif origin == "대졸": age, base, gap_mean = 22, random.randint(46, 53), 11.0
    else: age, base, gap_mean = random.randint(20, 24), random.randint(46, 54), 8.0
    ovr = max(38, min(62, base + shift + random.randint(-2, 2)))
    gap = min(32, 3 + int(random.expovariate(1 / gap_mean))) + (4 if tier == "최상위" else 0)
    potential = min(96, ovr + gap)
    hidden_gem = random.random() < 0.08
    if hidden_gem: potential = min(98, potential + random.randint(4, 10))
    pitcher = pos in ("SP","RP","CP")
    skill_names = (["구위","제구","구종","체력","위기관리"] if pitcher else ["컨택","장타","선구","주루","수비","송구"])
    seed = random.randint(1000, 9999)
    return {"id": f"P{seed}{i}{random.randint(10,99)}", "name": make_fictional_name("신인 드래프트", seed, i), "team": "신인 드래프트",
            "nationality": "대한민국", "is_foreign": False, "foreign_type": None, "position": pos, "age": age, "ovr": ovr,
            "skills": {k: max(0, min(100, ovr + random.randint(-12, 12))) for k in skill_names},
            "potential": potential, "origin": origin, "hidden_gem": hidden_gem, "development_report": "스카우트 평가 필요", "seasons_registered": 0,
            "salary": min_salary(game), "status": "신인 드래프트", "condition": random.randint(70, 100), "fatigue": 0,
            "injury": None, "injury_days": 0, "rehab_score": 0, "morale": random.randint(55, 85), "contract_years": 3,
            "contract": {"years": None, "salary_by_year": [], "guaranteed": True, "bonuses": [], "team_option": False, "player_option": False},
            "stats": new_stats()}

def draft_scout_detail(p, estimate, pot_estimate, error):
    """신인 후보 평가서. 모든 수치는 우리 스카우트의 추정치(오차 포함)이고 실제 값이 아니다."""
    noisy = {k: max(20, min(90, int(v) + random.randint(-max(2, error), max(2, error)))) for k, v in p.get("skills", {}).items()}
    strong, weak = skill_summary(noisy)
    pitcher = p["position"] in ("SP", "RP", "CP")
    now = ("지금 1군 백업으로 쓸 수 있는 수준" if estimate >= 58 else "퓨처스 상위 수준" if estimate >= 52 else "퓨처스 중간 수준" if estimate >= 46 else "퓨처스 하위 수준이며 육성 기간이 필요한 단계")
    ceiling = ("리그 정상급 주전" if pot_estimate >= 80 else "1군 주전" if pot_estimate >= 72 else "1군 백업·플래툰" if pot_estimate >= 65 else "퓨처스 주전 수준에 머물 가능성이 큰 선수")
    if pot_estimate < 62: eta = "1군 진입 가능성이 낮습니다."
    elif estimate >= 62: eta = "입단 첫해부터 1군 등록이 가능합니다."
    else:
        years = -(-(62 - estimate) // 5)     # 퓨처스에서 한 시즌에 약 5씩 성장한다고 보고 올림 계산
        eta = f"퓨처스에서 약 {years}시즌 뒤 1군 등록 수준(OVR 62)에 도달할 것으로 봅니다."
    risks = []
    if p.get("origin") == "고졸" and estimate < 46: risks.append("완성도가 낮아 성장이 멈출 위험")
    if p.get("origin") != "고졸" and int(p.get("age", 20)) >= 22: risks.append("나이가 있어 성장 여지가 작음")
    if pitcher and noisy.get("제구", 60) <= estimate - 5: risks.append("제구 불안")
    if p["position"] == "SP" and noisy.get("체력", 60) <= estimate - 5: risks.append("선발로 버틸 체력이 부족해 불펜 전환 가능성")
    if not pitcher and noisy.get("컨택", 60) <= estimate - 5: risks.append("맞히는 능력이 떨어져 삼진이 많을 유형")
    if not pitcher and noisy.get("수비", 60) <= estimate - 5: risks.append("수비 포지션 정착이 과제")
    blend = estimate * 0.6 + pot_estimate * 0.4
    rnd = ("1라운드" if blend >= 62 else "2~3라운드" if blend >= 58 else "4~6라운드" if blend >= 54 else "7~9라운드" if blend >= 50 else "10라운드 이후 또는 지명 보류")
    return [("현재 수준", f"예상 OVR {max(35, estimate-4)}~{min(85, estimate+4)}. {now}입니다."),
            ("강점", strong), ("약점", weak),
            ("성장 한계", f"잠재력 추정 {max(estimate, pot_estimate-6)}~{min(99, pot_estimate+6)}. 성장을 마쳤을 때 예상 모습은 {ceiling}입니다."),
            ("1군 도달 시기", eta),
            ("위험 요소", ", ".join(risks) if risks else "뚜렷한 위험 요소는 보이지 않습니다."),
            ("지명 권장", rnd),
            ("평가 신뢰도", f"{p.get('scout_confidence', 50)}% (능력치 추정 오차 ±{max(2, error)})")]

def draft_standings_order(game):
    """(기본 순서, 1라운드 순서, 로터리 결과). 기본 순서는 직전 시즌 하위 팀부터이고 동률이면 득실차가 낮은 팀이 먼저다.
    R-02(로터리픽) 시행 시 하위 3개 구단의 1라운드 순서를 추첨하고, 총연봉 한도 2회 연속 초과 구단은 1라운드 순서가 맨 뒤로 밀린다."""
    base = sorted(game.get("teams", []), key=lambda t: (
        game.get("standings", {}).get(t, {}).get("W", 0) / max(1, sum(game.get("standings", {}).get(t, {}).get(k, 0) for k in ("W", "L", "D"))),
        game.get("standings", {}).get(t, {}).get("RS", 0) - game.get("standings", {}).get(t, {}).get("RA", 0)
    ))
    first = list(base)
    lottery = None
    if rule_is_active(game, "R-02"):
        bottom = first[:3]; random.shuffle(bottom); first = bottom + first[3:]
        lottery = {"candidates": base[:3], "result": bottom}
    penalized = [t for t, season in game.get("draft_penalties", {}).items() if season == game.get("season")]
    for t in penalized:
        if t in first:
            first.remove(t); first.append(t)
    return base, first, lottery

def draft_club_at(draft, idx):
    order = draft.get("order") or []
    if not order: return None
    round_no = idx // len(order) + 1; pos = idx % len(order)
    return (draft.get("order_r1") or order)[pos] if round_no == 1 else order[pos]

def draft_current_team(draft):
    order = draft.get("order") or []; rounds = int(draft.get("rounds", 11)); idx = int(draft.get("pick_index", 0))
    return draft_club_at(draft, idx) if order and not draft.get("complete") and idx < len(order) * rounds else None

def ensure_draft(game):
    draft = game.setdefault("draft_state", {})
    if draft.get("season") != int(game.get("season", 2027)):
        pool=[]
        pool_size=int(rule_data(game["season"], "draft_pool_size"))
        scout = game.get("staff", {}).get("고교 스카우트 팀장", {})
        skill = int(scout.get("skills", {}).get("전문성", 55))
        leadership = int(scout.get("skills", {}).get("리더십", 55))
        accuracy = max(0.25, min(0.9, (skill * 0.65 + leadership * 0.35) / 100))
        for i in range(pool_size):
            p=make_draft_prospect(game, i)
            # 우리 구단 스카우트의 평가: 잠재력을 바꾸지 않고 정보 정확도와 숨은 유망주 발견 가능성만 달라진다 (규칙서 9.3)
            error = int(round((1.0 - accuracy) * 18))
            estimate = max(35, min(70, int(p["ovr"]) + random.randint(-max(2,error), max(2,error))))
            pot_estimate = max(estimate, min(98, int(p["potential"]) + random.randint(-max(3,error+2), max(3,error+2))))
            if p["hidden_gem"] and random.random() > accuracy:
                pot_estimate = max(estimate, pot_estimate - random.randint(8, 14))  # 역량이 낮은 스카우트는 숨은 유망주를 놓친다
            p["scout_estimate"] = estimate
            p["scout_potential_estimate"] = pot_estimate
            p["scout_confidence"] = int(round(accuracy * 100))
            delta = estimate - int(p["ovr"])
            if delta >= 7: verdict = "팀장 평가가 후한 편입니다. 즉시 전력감으로 보고 있습니다."
            elif delta <= -7: verdict = "팀장 평가가 박한 편입니다. 원석의 가치를 낮게 볼 수 있습니다."
            elif estimate >= 56: verdict = "기본기가 탄탄하다는 평가입니다. 성장 속도는 지켜볼 필요가 있습니다."
            elif pot_estimate - estimate >= 15: verdict = "잠재력은 높게 보지만 현재 완성도는 낮다는 평가입니다."
            else: verdict = "무난한 후보라는 평가입니다. 포지션 적합성과 성장 환경이 중요합니다."
            p["development_report"] = f"{verdict} 예상 OVR {max(35,estimate-4)}~{min(85,estimate+4)} · 잠재력 추정 {max(estimate,pot_estimate-6)}~{min(99,pot_estimate+6)} · 평가 신뢰도 {p['scout_confidence']}%"
            p["scout_detail"] = draft_scout_detail(p, estimate, pot_estimate, error)
            p["true_ovr_hidden"] = True
            pool.append(p)
        order, order_r1, lottery = draft_standings_order(game)
        draft.update({"season":int(game.get("season",2027)),"round":1,"pick_index":0,"order":order,"order_r1":order_r1,"rounds":draft_round_count(game),"lottery":lottery,"picks":[],"complete":False})
        game["draft_pool"]=pool
        if lottery:
            game.setdefault("reports",[]).insert(0,f"로터리픽(R-02) 추첨 결과: 1라운드 1~3순위 {', '.join(lottery['result'])}")
    draft.setdefault("rounds", draft_round_count(game))
    game.setdefault("draft_pool", [])
    return draft

def draft_assign(game, draft, p, club, round_no, idx):
    """지명 확정: 신인 계약(계약금은 라운드·순번별), 정원 초과 시 퓨처스 최저 OVR 선수를 자유계약 명단으로 보낸다."""
    pool=game["draft_pool"]
    years=int(rule_data(game["season"], "rookie_contract_years"))
    roster=game["rosters"].setdefault(club,[])
    total_limit=roster_total_limit(game)
    if len(roster)>=total_limit:
        if club == game.get("team"):
            return False    # 사용자 구단의 방출은 단장이 직접 결정한다 (시즌 후 선수단 정리 화면)
        replaceable=sorted([x for x in roster if x.get("status")=="퓨처스" and not x.get("is_foreign") and x.get("draft_season")!=game["season"]],key=lambda x:int(x.get("ovr",0)))
        if not replaceable:
            return False
        cut=replaceable[0]; roster.remove(cut)
        send_to_waiver_pool(game, cut, club, "신인 드래프트 선수단 정리")
    pool.remove(p)
    p["team"]=club; p["status"]="퓨처스"; p["contract_years"]=years; p["draft_round"]=round_no; p["draft_season"]=game["season"]
    p["salary"]=min_salary(game)
    p["contract"]={"years":years,"salary_by_year":[p["salary"]]*years,"guaranteed":True,"bonuses":[],"team_option":False,"player_option":False}
    pick_in_round=idx%max(1,len(draft.get("order") or [1]))+1
    # 계약금(만원): 1라운드는 전체 1순위 30,000에서 순번마다 1,000씩 감소, 2~5라운드는 표, 6라운드 이후 2,500
    signing_bonus=max(20000,30000-(pick_in_round-1)*1000) if round_no==1 else DRAFT_SIGNING_BONUS.get(round_no,2500)
    if rule_is_active(game, "R-22"):
        signing_bonus = min(20000, int(signing_bonus * 0.8))
    p["signing_bonus"]=signing_bonus
    roster.append(p)
    recalc_payroll(game, club)
    record_transaction(game, club, "신인 계약금", -signing_bonus, f"{p['name']} {round_no}라운드 지명 계약금", f"{game['season']}-09-{min(28,10+round_no):02d}", "계약금")
    draft["picks"].append({"round":round_no,"pick":idx+1,"team":club,"player":p["name"],"ovr":p["ovr"] if club==game.get("team") else p.get("scout_estimate",p["ovr"]),"position":p.get("position"),"origin":p.get("origin","")})
    return True

def ai_draft_pick(game, club, round_no):
    """AI 구단의 지명 선택. 구단별 자체 평가(실제 능력 + 구단마다 다른 오차)에 포지션 필요도와 전략을 더해 가장 점수가 높은 후보를 고른다."""
    pool=game.get("draft_pool",[])
    rank=league_ranking(game).index(club)+1
    w_pot=0.55 if rank>=8 else 0.40 if rank>=4 else 0.30          # 하위권일수록 잠재력, 상위권일수록 현재 능력
    young={}
    for x in game["rosters"].get(club,[]):
        if int(x.get("age",30))<=25:
            grp=position_group(x.get("position")); young[grp]=young.get(grp,0)+1
    def score(p):
        rng=random.Random(f"{game['season']}-{club}-{p['id']}")
        est=int(p["ovr"])+rng.gauss(0,3.5); pot=int(p["potential"])+rng.gauss(0,6.0)
        grp=position_group(p["position"])
        s=est*(1-w_pot)+pot*w_pot
        s+=max(0,DRAFT_GROUP_TARGET[grp]-young.get(grp,0))*(0.4 if round_no<=3 else 1.2)   # 젊은 선수가 부족한 포지션군 가산. 1~3라운드는 기량 우선이라 가산이 작다
        if round_no<=3 and grp=="선발": s+=1.5                        # 상위 라운드는 선발 투수 선호
        if round_no<=3 and grp=="불펜": s-=2.5                        # 상위 라운드에서 불펜 전문 투수는 후순위
        if rank<=3 and p.get("origin")!="고졸": s+=1.5                # 우승 도전 구단은 즉시 전력(대졸 등) 선호
        if p["position"]=="CP": s-=2.0                                # 마무리 전문 신인은 후순위
        return s
    return max(pool,key=score) if pool else None

def auto_draft_until_user(game):
    draft=ensure_draft(game); order=draft.get("order") or []
    rounds=int(draft.get("rounds", draft_round_count(game)))
    while order and not draft.get("complete") and draft.get("pick_index",0) < len(order)*rounds:
        idx=draft["pick_index"]; round_no=idx//len(order)+1
        club=draft_club_at(draft, idx)
        if club == game.get("team"):
            break
        p=ai_draft_pick(game, club, round_no)
        if not p:
            draft["complete"]=True; break
        if not draft_assign(game, draft, p, club, round_no, idx):
            draft["picks"].append({"round":round_no,"pick":idx+1,"team":club,"player":"지명권 패스(선수단 정원)","ovr":"-"})
        draft["pick_index"]+=1
    if not order or draft.get("pick_index",0)>=len(order)*rounds or not game.get("draft_pool"):
        draft["complete"]=True
    return draft

DRAFT_PHASES = ("시즌 종료", "포스트시즌 종료", "FA 시장", "스토브리그 종료")

def draft_window_open(game):
    """드래프트 화면과 지명·포기·후보 제외 POST가 같은 기준을 쓴다: 시즌 후 진행의 '신인 드래프트' 단계에서만.
    (시즌 중에 POST가 들어오면 ensure_draft()가 시즌 도중 순위로 드래프트를 만들고 AI 구단이 바로 지명해 버린다.)"""
    return offseason_step_key(game) == "draft"

def draft_finish_check(game, draft):
    if draft.get("complete"):
        mine = sum(1 for x in draft.get("picks", []) if x.get("team") == game["team"] and x.get("player") != "지명권 포기")
        offseason_complete(game, "draft", f"우리 구단 {mine}명 지명")

def draft_closed_redirect():
    flash("신인 드래프트는 시즌 후 진행의 '신인 드래프트' 단계에서 진행합니다.", "error")
    return redirect(url_for("offseason_hub"))

@app.route("/draft")
def draft_page():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    if not draft_window_open(game) and offseason_step_key(game) is None:
        flash("신인 드래프트는 정규시즌이 끝난 뒤 시즌 후 진행 순서에 따라 열립니다.","error")
        return redirect(url_for("schedule_page"))
    if draft_window_open(game):
        draft=ensure_draft(game); draft=auto_draft_until_user(game); draft_finish_check(game, draft); save_game(game)
    else:
        draft=game.get("draft_state")
        if not draft or draft.get("season") != game["season"] or not draft.get("order"):
            flash("신인 드래프트는 시즌 후 진행의 '신인 드래프트' 단계에서 열립니다.","info")
            return redirect(url_for("offseason_hub"))
    rounds=int(draft.get("rounds",11))
    young={}
    for x in game["rosters"][game["team"]]:
        if int(x.get("age",30))<=25:
            grp=position_group(x.get("position")); young[grp]=young.get(grp,0)+1
    needs=[{"group":grp,"have":young.get(grp,0),"target":target} for grp,target in DRAFT_GROUP_TARGET.items()]
    return render_template("draft_game.html",game=game,pool=sorted(game.get("draft_pool",[]),key=lambda x:(int(x.get("scout_estimate",x.get("ovr",0)))*0.65+int(x.get("scout_potential_estimate",x.get("potential",0)))*0.35),reverse=True),team=game["team"],draft=draft,current_team=draft_current_team(draft),rounds=rounds,pool_size=int(rule_data(game["season"],"draft_pool_size")),needs=needs,first_round=draft.get("order_r1") or draft.get("order") or [])

@app.route("/draft/pick/<player_id>",methods=["POST"])
def draft_pick(player_id):
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    if not draft_window_open(game): return draft_closed_redirect()
    draft=ensure_draft(game); draft=auto_draft_until_user(game)
    order=draft.get("order") or []; rounds=int(draft.get("rounds",11))
    idx=int(draft.get("pick_index",0))
    pool=game.setdefault("draft_pool",[]); p=next((x for x in pool if x.get("id")==player_id),None)
    if draft_current_team(draft) != game.get("team"):
        flash("현재는 우리 구단의 지명 차례가 아닙니다.","error")
    elif not p:
        flash("해당 선수는 이미 지명됐습니다.","error")
    else:
        round_no=idx//len(order)+1
        if not draft_assign(game, draft, p, game["team"], round_no, idx):
            flash(f"소속선수 {roster_total_limit(game)}명 정원이 가득 차서 지명할 수 없습니다. 신인을 지명하려면 '시즌 후 선수단 정리' 화면에서 방출할 선수를 먼저 결정하세요. 자동으로 방출되는 선수는 없습니다.","error")
            return redirect(url_for("roster_page"))
        draft["pick_index"]+=1
        if draft["pick_index"]>=len(order)*rounds or not pool: draft["complete"]=True
        game.setdefault("reports",[]).insert(0,f"신인 드래프트 {round_no}라운드 지명: {p['name']} ({p.get('origin','')}, {p['position']}) · 스카우트 예상 OVR {p.get('scout_estimate',p['ovr'])} · 계약금 {p.get('signing_bonus',0):,}만원 · {rule_data(game['season'],'rookie_contract_years')}년 신인 계약")
        auto_draft_until_user(game); draft_finish_check(game, draft)
        save_game(game); flash(f"{p['name']} 선수를 지명했습니다.","success")
    return redirect(url_for("draft_page"))

@app.route("/draft/pass", methods=["POST"])
def draft_pass():
    """지명권 포기 (하위 라운드에서 선수단 정원을 아끼기 위해)."""
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    if not draft_window_open(game): return draft_closed_redirect()
    draft=ensure_draft(game); draft=auto_draft_until_user(game)
    order=draft.get("order") or []; rounds=int(draft.get("rounds",11)); idx=int(draft.get("pick_index",0))
    if draft_current_team(draft) != game.get("team"):
        flash("현재는 우리 구단의 지명 차례가 아닙니다.","error")
    else:
        round_no=idx//len(order)+1
        draft["picks"].append({"round":round_no,"pick":idx+1,"team":game["team"],"player":"지명권 포기","ovr":"-"})
        draft["pick_index"]+=1
        if draft["pick_index"]>=len(order)*rounds: draft["complete"]=True
        auto_draft_until_user(game); draft_finish_check(game, draft); save_game(game); flash(f"{round_no}라운드 지명권을 포기했습니다.","info")
    return redirect(url_for("draft_page"))

@app.route("/draft/remove/<player_id>", methods=["POST"])
def draft_remove_candidate(player_id):
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    if not draft_window_open(game): return draft_closed_redirect()
    draft=ensure_draft(game)
    pool=game.setdefault("draft_pool",[])
    candidate=next((p for p in pool if p.get("id")==player_id),None)
    if candidate:
        pool.remove(candidate)
        game.setdefault("draft_removed",[]).append({"name":candidate.get("name"),"position":candidate.get("position"),"season":game.get("season")})
        save_game(game); flash(f"{candidate.get('name')} 선수를 후보 목록에서 제외했습니다.","success")
    else: flash("후보 목록에서 선수를 찾을 수 없습니다.","error")
    return redirect(url_for("draft_page"))

FOREIGN_NAME_POOL = {
    "미국": ["해리슨", "콜먼", "브래넌", "휘태커", "매든", "프레스턴", "홀러웨이", "카버", "엘리스", "댈턴", "웨스트브룩", "메이필드", "스털링", "배럿", "길모어", "핀리", "로슨", "채프먼", "웨버", "데이븐포트", "킨케이드", "브룩스", "태너", "맥브라이드", "셸턴", "오스본"],
    "도미니카공화국": ["발데스", "메히아", "페냐", "로사리오", "타바레스", "에스피날", "누녜스", "구즈만", "알몬테", "폴랑코"],
    "쿠바": ["몬테로", "올리바", "이글레시아스", "에체바리아", "카스티요", "파드론"],
    "베네수엘라": ["바르가스", "소토마요르", "카브레라", "아쿠냐", "마르케스", "파라", "곤살레스"],
    "멕시코": ["에스코바르", "살라사르", "우리아스", "오수나", "가야르도", "빌라누에바"],
    "푸에르토리코": ["리베라", "코레아", "바에스", "몰리나", "벨트란", "산티아고"],
    "일본": ["나카무라", "후지모토", "이시카와", "모리타", "오가와", "하세가와", "마쓰이", "구로다", "니시무라", "아라이", "사카모토", "우에하라", "다나베", "미야자키", "오쿠무라", "가네코"],
    "대만": ["린위첸", "천즈하오", "장궈웨이", "황젠밍", "궈타이위안", "왕보룽", "쉬뤄시", "차이원청", "류즈룽", "정카이원"],
    "호주": ["매켄지", "휘틀리", "캠벨", "오설리번", "해밀턴", "브로디", "래드클리프", "켄달", "웨더럴", "맥과이어"],
}

def make_foreign_name(nation, used):
    """국적에 맞는 외국인 이름(한글 표기 성). 이미 쓴 이름은 피한다. 실제 선수와 무관한 가상 이름이다."""
    pool = [n for n in FOREIGN_NAME_POOL.get(nation, FOREIGN_NAME_POOL["미국"]) if n not in used]
    if pool:
        name = random.choice(pool)
    else:   # 성이 모두 쓰였으면 이름을 붙여 구분한다 (예: 제이크 해리슨)
        firsts = {"일본": ["겐타", "유키", "다이치", "쇼타", "료"], "대만": ["아런", "샤오", "밍"], "호주": ["잭", "리엄", "올리버", "미치"]}.get(nation, ["제이크", "라이언", "카를로스", "루이스", "미겔", "타일러", "오스틴", "호세", "브랜든", "에릭"])
        for _ in range(50):
            name = random.choice(firsts) + " " + random.choice(FOREIGN_NAME_POOL.get(nation, FOREIGN_NAME_POOL["미국"]))
            if name not in used: break
    used.add(name)
    return name

def is_korean_style_name(name):
    return bool(name) and len(name) <= 4 and name[0] in KOREAN_FAMILY_NAMES and not any(name in pool for pool in FOREIGN_NAME_POOL.values())

def rename_generated_foreigners(game):
    """예전 버전에서 한국식 가상 이름으로 만들어진 외국인(영입 후보와 이미 영입한 선수)의 이름을 국적에 맞게 바꾼다."""
    used = {p.get("name") for r in game.get("rosters", {}).values() for p in r}
    targets = list(game.get("foreign_pool", [])) + [p for r in game.get("rosters", {}).values() for p in r if p.get("is_foreign") and str(p.get("id", "")).startswith("F")]
    for p in targets:
        if is_korean_style_name(p.get("name")):
            p["name"] = make_foreign_name(p.get("nationality"), used)

def foreign_usd(p):
    return int(p.get("salary_usd") or round(int(p.get("salary", 0)) / USD_10K_TO_GAME))

def foreign_cap_status(game, club):
    """구단 일반 외국인 합계 금액(만 달러)과 상한."""
    season = game.get("season", 2027)
    total = sum(foreign_usd(x) for x in game["rosters"].get(club, []) if x.get("is_foreign") and x.get("foreign_type") != "아시아")
    return {"total": total, "cap": int(rule_data(season, "foreign_total_cap_usd")), "new_cap": int(rule_data(season, "foreign_new_cap_usd")), "asia_cap": int(rule_data(season, "asia_new_cap_usd"))}

def foreign_scout_detail(game, p, expertise, leadership, estimate):
    """외국인 후보 평가서. 추정치는 외국인 스카우트 팀장 역량에 따라 오차가 있다."""
    err = max(2, 12 - int(expertise * 0.1))
    noisy = {k: max(20, min(95, int(v) + random.randint(-err, err))) for k, v in p.get("skills", {}).items()}
    strong, weak = skill_summary(noisy)
    pos = p["position"]; team = game["team"]
    if pos == "SP": role = "1~2선발" if estimate >= 76 else "3~4선발" if estimate >= 68 else "5선발 또는 롱릴리프"
    elif pos in ("RP", "CP"): role = "마무리·필승조" if estimate >= 72 else "추격조"
    else: role = "중심 타선(3~5번)" if estimate >= 76 else "하위 타선 주전" if estimate >= 68 else "백업"
    usd = foreign_usd(p); kind = p.get("foreign_type")
    typical = max(20, min(100, (estimate - 58) * 4)) if kind != "아시아" else max(8, min(20, (estimate - 55)))
    price = f"요구액 {usd}만 달러(게임 금액 {int(p['salary']):,}만원). 추정 능력 기준 적정 수준은 약 {typical}만 달러입니다. " + ("비쌉니다." if usd > typical * 1.2 else "적정합니다." if usd >= typical * 0.8 else "쌉니다.")
    risk = p.get("adaptation_risk", "보통")
    adapt = {"낮음": "리그 적응 위험이 낮습니다. 영입 후 능력이 평가와 거의 같게 나올 것으로 봅니다(실제 변동 0 ~ +1).",
             "보통": "리그 적응 위험은 보통입니다. 영입 후 능력이 평가보다 최대 2 낮게 나올 수 있습니다(실제 변동 -2 ~ +1).",
             "높음": "리그 적응 위험이 높습니다. 영입 후 능력이 평가보다 최대 6 낮게 나올 수 있습니다(실제 변동 -6 ~ +1)."}[risk]
    age = int(p.get("age", 28))
    aging = "31세 이상이라 시즌 중 능력 하락 판정을 받습니다." if age >= 31 else "29~30세로 능력 유지 구간입니다." if age >= 29 else "28세 이하라 시즌 중 성장할 수 있습니다."
    lines = [("현재 수준", f"예상 OVR {max(40, estimate-5)}~{min(95, estimate+5)}. {grade_word(estimate)}입니다."),
             ("강점", strong), ("약점", weak), ("맡길 역할", role),
             ("우리 팀과 비교", compare_line(game, team, pos, estimate)),
             ("몸값", price), ("적응", adapt), ("나이", f"{age}세. {aging}"),
             ("평가 신뢰도", f"{p.get('scout_confidence', 60)}% (세부 능력 추정 오차 ±{err})")]
    if leadership < 50:
        lines.append(("참고", "스카우트팀 내부 평가가 엇갈렸습니다. 영상과 메디컬을 다시 확인할 것을 권합니다."))
    return lines

def ensure_foreign_market(game):
    """시즌마다 외국인 영입 후보 12명(일반 8, 아시아쿼터 4)을 새로 만든다. 품질은 외국인 스카우트 팀장 역량을 따른다."""
    pool = game.setdefault("foreign_pool", [])
    season = int(game.get("season", 2027))
    if not game.get("foreign_names_v2"):
        rename_generated_foreigners(game); game["foreign_names_v2"] = True
    if game.get("foreign_market_season") != season or any("salary_usd" not in x for x in pool) or not game.get("foreign_ai_v41"):
        scout = game.get("staff", {}).get("외국인 스카우트 팀장", {})
        skills = scout.get("skills", {})
        expertise = int(skills.get("전문성", 60)); leadership = int(skills.get("리더십", 60)); collaboration = int(skills.get("협업", 60))
        quality = max(0, min(20, round((expertise + leadership + collaboration) / 15) - 12))
        new_cap = int(rule_data(season, "foreign_new_cap_usd")); asia_cap = int(rule_data(season, "asia_new_cap_usd"))
        # 후보 52명: 일반 38명(10개 구단 30자리보다 8명 많음. 선발 22명, 불펜 2명, 타자 14명), 아시아쿼터 14명(10자리보다 4명 많음)
        general_pos = ["SP"] * 22 + ["RP"] * 2 + ["1B", "1B", "LF", "LF", "RF", "RF", "CF", "CF", "3B", "3B", "SS", "2B", "C", "1B"]
        general_nat = ["미국"] * 16 + ["도미니카공화국"] * 8 + ["베네수엘라"] * 6 + ["쿠바"] * 3 + ["멕시코"] * 3 + ["푸에르토리코"] * 2
        asia_pos = ["SP"] * 5 + ["RP"] * 4 + ["2B", "SS", "CF", "C", "3B"]
        asia_nat = ["일본"] * 7 + ["호주"] * 4 + ["대만"] * 3
        random.shuffle(general_nat); random.shuffle(asia_nat)
        candidates = [(n, "일반", p) for n, p in zip(general_nat, general_pos)] + [(n, "아시아", p) for n, p in zip(asia_nat, asia_pos)]
        if season > START_SEASON or game.get("foreign_ai_v41"):
            ai_retain_foreigners(game)      # 다른 구단: 기존 외국인 재계약 또는 계약 종료
        used = {p.get("name") for r in game.get("rosters", {}).values() for p in r}
        new_pool = []
        for i, (nation, kind, pos) in enumerate(candidates):
            base = random.randint(63, 80) if kind == "일반" else random.randint(57, 72)
            ovr = max(45, min(90, base + random.randint(-3, quality // 2)))
            pitcher = pos in ("SP", "RP", "CP")
            skill_names = (["구위", "제구", "구종", "체력", "위기관리"] if pitcher else ["컨택", "장타", "선구", "주루", "수비", "송구"])
            # 요구액(만 달러): 능력이 높을수록 비싸고, 신규 계약 상한(일반 100만 달러, 아시아쿼터 20만 달러)을 넘지 못한다
            if kind == "일반": usd = max(25, min(new_cap, (ovr - 58) * 4 + random.randint(-10, 15)))
            else: usd = max(8, min(asia_cap, (ovr - 55) + random.randint(-3, 4)))
            noise = random.randint(-max(2, 22 - int(expertise * 0.2)), max(2, 22 - int(expertise * 0.2)))
            estimate = max(40, min(90, ovr + noise))
            player = {"id":"F"+uuid.uuid4().hex[:12], "name":make_foreign_name(nation, used), "team":None, "position":pos,
                "age":random.randint(24, 34), "ovr":ovr, "potential":min(94, ovr+random.randint(0, 8)),
                "nationality":nation, "is_foreign":True, "foreign_type":kind, "status":"외국인 영입 후보",
                "salary_usd":usd, "salary":usd * USD_10K_TO_GAME, "adaptation_risk":random.choice(["낮음","보통","보통","높음"]),
                "contract_years":1, "scout_estimate":estimate,
                "scout_confidence":max(35, min(95, round((expertise*0.6 + leadership*0.2 + collaboration*0.2)))),
                "skills":{k: max(20, min(99, ovr + random.randint(-8, 8))) for k in skill_names},
                "seasons_registered":0, "injury":None, "injury_days":0, "rehab_score":0, "fatigue":random.randint(0,15), "condition":random.randint(70,100), "morale":70,
                "stats":new_stats()}
            player["scout_report"] = f"스카우트 예상 OVR {max(40, estimate-5)}~{min(95, estimate+5)}"
            player["scout_detail"] = foreign_scout_detail(game, player, expertise, leadership, estimate)
            new_pool.append(player)
        game["foreign_pool"] = new_pool
        game["foreign_market_season"] = season
        game["foreign_market_generated"] = True
        game["foreign_replacements_used"] = {}
        game["asia_replacements_used"] = {}
        game["foreign_ai_v41"] = True
        game["foreign_market_resolved"] = None
        generate_ai_foreign_offers(game)
        if game.get("phase") != "정규시즌" or int(game.get("day_index", 0)) > 0:
            resolve_ai_foreign_market(game)   # 시즌이 이미 진행 중인 예전 세이브: 다른 구단이 바로 계약한다
        game.setdefault("reports", []).insert(0, f"{season}시즌 외국인 스카우팅 보고서 도착: 외국인 스카우트 팀장이 신규 후보 {len(new_pool)}명의 평가서를 올렸습니다.")
    return game["foreign_pool"]

def foreign_open_targets(game, club):
    """구단이 채워야 할 외국인 자리. 일반 3자리는 선발 2명 + 타자 1명을 기본으로 한다."""
    roster = game["rosters"].get(club, [])
    general_limit, asia_limit = foreign_limits(game)
    gen = [x for x in roster if x.get("is_foreign") and x.get("foreign_type") != "아시아"]
    asia = [x for x in roster if x.get("is_foreign") and x.get("foreign_type") == "아시아"]
    targets = []
    pitchers = sum(1 for x in gen if x["position"] in ("SP", "RP", "CP")); hitters = len(gen) - pitchers
    for _ in range(max(0, general_limit - len(gen))):
        if pitchers < 2: targets.append(("일반", "투수")); pitchers += 1
        elif hitters < 1: targets.append(("일반", "타자")); hitters += 1
        else: targets.append(("일반", "투수")); pitchers += 1
    targets += [("아시아", "모두")] * max(0, asia_limit - len(asia))
    return targets

def foreign_fits(p, kind, group):
    if p.get("foreign_type") != kind: return False
    pitcher = p["position"] in ("SP", "RP", "CP")
    return group == "모두" or (group == "투수" and p["position"] == "SP") or (group == "타자" and not pitcher)

def club_foreign_estimate(p):
    """다른 구단 스카우트의 추정 OVR: 실제 값에 ±4 오차."""
    return int(p["ovr"]) + random.randint(-4, 4)

def generate_ai_foreign_offers(game):
    """다른 9개 구단이 빈 외국인 자리마다 후보 1명에게 제안한다. 여러 구단이 같은 선수에게 제안하면 경쟁이 된다."""
    pool = game.get("foreign_pool", []); season = game.get("season", 2027)
    new_cap = int(rule_data(season, "foreign_new_cap_usd")); asia_cap = int(rule_data(season, "asia_new_cap_usd"))
    for p in pool: p["offers"] = []
    for club in game["teams"]:
        if club == game["team"]: continue
        budget = foreign_cap_status(game, club); spent = budget["total"]; chosen = set()
        for kind, group in foreign_open_targets(game, club):
            ranked = sorted([p for p in pool if foreign_fits(p, kind, group) and p["id"] not in chosen], key=club_foreign_estimate, reverse=True)[:7]
            if not ranked: continue
            p = random.choice(ranked[:4]) if random.random() < 0.7 else random.choice(ranked)
            usd = min(asia_cap if kind == "아시아" else new_cap, int(round(foreign_usd(p) * random.uniform(1.0, 1.2))))
            if kind != "아시아" and spent + usd > budget["cap"]: continue
            if kind != "아시아": spent += usd
            chosen.add(p["id"]); p["offers"].append({"team": club, "usd": usd})
    for p in pool: p["offers"].sort(key=lambda o: o["usd"], reverse=True)

def foreign_offer_score(game, club, usd):
    """선수가 제안을 고르는 점수: 금액(만 달러) + 구단 순위 점수(1위 +7.2 ~ 10위 0) + 무작위 ±3.
    순위는 이번 시즌 경기가 있으면 현재 순위, 개막 전이면 지난 시즌 최종 순위, 첫 시즌 개막 전이면 모든 구단 같은 점수(3.6)."""
    return usd + foreign_rank_bonus(game, club) + random.uniform(-3, 3)

def foreign_rank_bonus(game, club):
    played = sum(st.get("W", 0) + st.get("L", 0) + st.get("D", 0) for st in game["standings"].values())
    if played:
        rank = league_ranking(game).index(club) + 1
    elif game.get("season_history"):
        rank = league_ranking(game, game["season_history"][-1]["standings"]).index(club) + 1
    else:
        return 3.6
    return (10 - rank) * 0.8

def ai_sign_foreign(game, club, p, usd, note="외국인 선수 영입"):
    """다른 구단의 외국인 계약 처리. 정원이 가득 차 있으면 퓨처스에서 OVR이 가장 낮은 국내 선수를 방출한다."""
    roster = game["rosters"][club]; pool = game.get("foreign_pool", [])
    if len(roster) >= roster_total_limit(game):
        spare = sorted([x for x in roster if x.get("status") == "퓨처스" and not x.get("is_foreign") and x.get("draft_season") != game.get("season")], key=lambda x: int(x.get("ovr", 0)))
        if not spare: return False
        roster.remove(spare[0]); send_to_waiver_pool(game, spare[0], club, "외국인 선수 등록을 위한 방출")
    low = {"낮음": 0, "보통": -2, "높음": -6}.get(p.get("adaptation_risk", "보통"), -2); shift = random.randint(low, 1)
    p["ovr"] = max(40, min(95, int(p["ovr"]) + shift)); p["skills"] = {k: max(20, min(99, int(v) + shift)) for k, v in p.get("skills", {}).items()}
    p["salary_usd"] = usd; p["salary"] = usd * USD_10K_TO_GAME
    p["team"] = club; p["status"] = "1군"; p["contract_years"] = 1; p.pop("offers", None)
    p["foreign_contract_season"] = int(game.get("season", 2027))
    p["contract"] = {"years": 1, "salary_by_year": [p["salary"]], "guaranteed": True, "bonuses": [], "team_option": False, "player_option": False}
    roster.append(p)
    if p in pool: pool.remove(p)
    recalc_payroll(game, club)
    record_transaction(game, club, "외국인 계약금", -int(p["salary"]) // 2, f"{p['name']} ({p['nationality']}, {p['foreign_type']}) 1년 계약 · {usd}만 달러", None, "계약금")
    game.setdefault("foreign_signings", []).append({"season": game["season"], "team": club, "player": p["name"], "nationality": p["nationality"], "type": p["foreign_type"], "usd": usd})
    game.setdefault("foreign_news", []).insert(0, {"season": game["season"], "team": club, "player": p["name"], "position": p["position"], "type": p["foreign_type"], "usd": usd, "note": note})
    del game["foreign_news"][60:]
    return True

def resolve_ai_foreign_market(game):
    """개막 첫 주를 진행할 때 한 번 실행한다. 제안을 받은 선수는 점수가 가장 높은 구단과 계약하고,
    그래도 자리가 빈 구단은 남은 후보 중 자체 평가가 가장 높은 선수와 요구액으로 계약한다."""
    season = game.get("season", 2027)
    if game.get("foreign_market_resolved") == season: return
    game["foreign_market_resolved"] = season      # 아래 ensure 호출이 다시 이 함수로 들어오지 않게 먼저 표시한다
    pool = ensure_foreign_market(game)
    for p in sorted(list(pool), key=lambda x: -max([o["usd"] for o in x.get("offers", [])] or [0])):
        valid = []
        for o in p.get("offers", []):
            targets = foreign_open_targets(game, o["team"])
            if any(foreign_fits(p, k, g) or (k == p.get("foreign_type") == "일반") for k, g in targets):
                if p.get("foreign_type") == "아시아" or foreign_cap_status(game, o["team"])["total"] + o["usd"] <= foreign_cap_status(game, o["team"])["cap"]:
                    valid.append(o)
        if valid:
            best = max(valid, key=lambda o: foreign_offer_score(game, o["team"], o["usd"]))
            ai_sign_foreign(game, best["team"], p, best["usd"], "경쟁 제안 끝에 계약" if len(valid) > 1 else "단독 제안으로 계약")
    for club in game["teams"]:
        if club == game["team"]: continue
        for kind, group in foreign_open_targets(game, club):
            status = foreign_cap_status(game, club)
            rest = [p for p in game["foreign_pool"] if foreign_fits(p, kind, group) and (kind == "아시아" or status["total"] + foreign_usd(p) <= status["cap"])]
            if not rest:   # 원하는 유형(선발·타자)이 남지 않았으면 같은 쿼터의 다른 포지션 후보로 채운다
                rest = [p for p in game["foreign_pool"] if p.get("foreign_type") == kind and (kind == "아시아" or status["total"] + foreign_usd(p) <= status["cap"])]
            if rest:
                pick = max(rest, key=club_foreign_estimate)
                ai_sign_foreign(game, club, pick, foreign_usd(pick), "1순위 후보를 놓친 뒤 남은 후보와 계약")
        enforce_active_limit(game, club, announce=False)   # 외국인을 1군에 올린 만큼 OVR이 낮은 선수가 퓨처스로 내려간다
    for p in game["foreign_pool"]: p["offers"] = []
    game.setdefault("reports", []).insert(0, f"{season}시즌 외국인 선수 시장: 다른 9개 구단이 외국인 선수 계약을 마쳤습니다. 외국인 화면의 '다른 구단 계약 현황'에서 확인할 수 있습니다.")

FOREIGN_MAX_RENEW_AGE = 36

def ai_retain_foreigners(game):
    """새 시즌: 외국인 선수의 1년 계약이 끝난다.
    다른 구단: 성적 기준을 넘으면 재계약(금액 10% 인상), 아니면 떠난다.
    우리 구단: 36세 이하는 같은 조건(10% 인상)으로 자동 재계약하고, 그보다 많으면 계약이 끝난다.
               재계약을 원하지 않으면 선수단 화면에서 방출하거나 외국인 화면에서 교체한다.
    이번 시즌용으로 이미 계약한 선수(지난 오프시즌 영입)는 건너뛴다."""
    season = int(game["season"])
    renewed, left = [], []
    for club in game["teams"]:
        user = club == game["team"]
        roster = game["rosters"][club]
        for p in [x for x in roster if x.get("is_foreign")]:
            if int(p.get("foreign_contract_season") or season - 1) >= season:
                continue
            keep_line = 62 if p.get("foreign_type") == "아시아" else 70
            if user:
                keep = int(p.get("age", 30)) <= FOREIGN_MAX_RENEW_AGE
            else:
                keep = int(p.get("ovr", 0)) >= keep_line and int(p.get("age", 30)) <= FOREIGN_MAX_RENEW_AGE and random.random() < 0.85
            if keep:
                p["salary_usd"] = int(round(foreign_usd(p) * 1.1)); p["salary"] = p["salary_usd"] * USD_10K_TO_GAME
                p["contract_years"] = 1; p["foreign_contract_season"] = season
                p["foreign_seasons"] = int(p.get("foreign_seasons", 1)) + 1
                p["contract"] = {"years": 1, "salary_by_year": [p["salary"]], "guaranteed": True, "bonuses": [], "team_option": False, "player_option": False}
                game.setdefault("foreign_news", []).insert(0, {"season": season, "team": club, "player": p["name"], "position": p["position"], "type": p.get("foreign_type"), "usd": p["salary_usd"], "note": "재계약"})
                if user: renewed.append(f"{p['name']}({p['salary_usd']}만 달러)")
            else:
                roster.remove(p); p["team"] = None; p["status"] = "외국인 계약 종료"
                game.setdefault("foreign_releases", []).append({"season": season, "team": club, "player": p["name"], "replaced_by": None})
                if user: left.append(p["name"])
        recalc_payroll(game, club)
    if renewed:
        game.setdefault("reports", []).insert(0, f"외국인 선수 재계약(연봉 10% 인상): {', '.join(renewed)}. 일반 외국인 합계 상한을 외국인 화면에서 확인하세요.")
    if left:
        game.setdefault("reports", []).insert(0, f"외국인 선수 계약 종료({FOREIGN_MAX_RENEW_AGE}세 초과): {', '.join(left)}")

def foreign_slot_counts(game, club):
    roster=game.get("rosters",{}).get(club,[])
    general = sum(1 for x in roster if x.get("is_foreign") and x.get("foreign_type") != "아시아")
    asia = sum(1 for x in roster if x.get("is_foreign") and x.get("foreign_type") == "아시아")
    # R-01: 같은 구단에서 5시즌 이상 뛴 외국인 1명은 보유 한도 계산에서 뺀다
    if rule_is_active(game, "R-01") and any(x.get("is_foreign") and int(x.get("foreign_seasons", 0)) >= 5 for x in roster):
        if general and any(x.get("is_foreign") and x.get("foreign_type") != "아시아" and int(x.get("foreign_seasons", 0)) >= 5 for x in roster): general -= 1
        elif asia: asia -= 1
    return general, asia

FOREIGN_REPLACEMENTS_PER_SEASON = 2  # 시즌 중 일반 외국인 교체 허용 횟수 (게임 기본안, 검증 필요)

def foreign_replacements_max(game):
    return FOREIGN_REPLACEMENTS_PER_SEASON + (1 if rule_is_active(game, "R-24") else 0)

@app.route("/foreign")
def foreign_page():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    pool=ensure_foreign_market(game)
    general,asian=foreign_slot_counts(game,game["team"])
    general_limit, asia_limit = foreign_limits(game)
    roster=[x for x in game.get("rosters",{}).get(game["team"],[]) if x.get("is_foreign")]
    used=int(game.get("foreign_replacements_used",{}).get(game["team"],0))
    save_game(game)
    return render_template("foreign_game.html",game=game,team=game["team"],pool=pool,general_count=general,asian_count=asian,general_limit=general_limit,asia_limit=asia_limit,foreign_roster=roster,scout=game.get("staff",{}).get("외국인 스카우트 팀장",{}),roster_total=roster_total_limit(game),replacements_used=used,replacements_max=foreign_replacements_max(game),
        fcap=foreign_cap_status(game, game["team"]),usd_rate=USD_10K_TO_GAME,market_open=(game.get("foreign_market_resolved")!=game["season"]),
        news=[n for n in game.get("foreign_news",[]) if n.get("season")==game["season"]],league_foreign={c:[x for x in game["rosters"][c] if x.get("is_foreign")] for c in game["teams"] if c!=game["team"]},asia_used=int(game.get("asia_replacements_used",{}).get(game["team"],0)),asia_max=int(rule_data(game["season"],"asia_replacements")))

@app.route("/foreign/sign/<player_id>",methods=["POST"])
def foreign_sign(player_id):
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    pool=ensure_foreign_market(game); p=next((x for x in pool if x.get("id")==player_id),None); club=game["team"]
    replace_id=request.form.get("replace_id", "").strip()
    general_limit, asia_limit = foreign_limits(game)
    if not p:
        flash("해당 외국인 선수는 이번 시즌 제안 풀에 없습니다.","error")
    else:
        roster=game.get("rosters",{}).get(club,[])
        general,asian=foreign_slot_counts(game,club); kind=p.get("foreign_type","일반")
        old=next((x for x in roster if x.get("id")==replace_id and x.get("is_foreign")),None) if replace_id else None
        in_season = game.get("phase") == "정규시즌" and game.get("day_index",0) > 0
        used=int(game.get("foreign_replacements_used",{}).get(club,0)); asia_used=int(game.get("asia_replacements_used",{}).get(club,0))
        fcap=foreign_cap_status(game, club); ask=foreign_usd(p)
        try: usd=int(request.form.get("usd") or ask)
        except ValueError: usd=ask
        rivals=[o for o in p.get("offers",[])] if game.get("foreign_market_resolved")!=game["season"] else []
        scored=sorted(((foreign_offer_score(game,o["team"],o["usd"]),o) for o in rivals),key=lambda t:t[0],reverse=True)
        # 경쟁 구단 중 일반 외국인 합계 상한 안에서 계약할 수 있는 구단만 실제 경쟁자로 본다.
        able=[(s,o) for s,o in scored if kind=="아시아" or foreign_cap_status(game,o["team"])["total"]+o["usd"]<=foreign_cap_status(game,o["team"])["cap"]]
        lost=bool(able) and able[0][0] > foreign_offer_score(game,club,usd)
        total_after=fcap["total"] - (foreign_usd(old) if old and old.get("foreign_type")!="아시아" else 0) + (usd if kind!="아시아" else 0)
        if game.get("phase")=="시즌 종료":
            flash("포스트시즌 기간에는 외국인 선수를 영입하거나 교체할 수 없습니다. 포스트시즌이 끝난 뒤 다음 시즌 선수로 계약하세요.","error")
        elif len(roster)>=roster_total_limit(game) and not old:
            flash(f"소속선수 {roster_total_limit(game)}명 정원이 가득 찼습니다. 먼저 선수단을 정리하세요.","error")
        elif kind=="아시아" and asian>=asia_limit and not (old and old.get("foreign_type")=="아시아"):
            flash(f"아시아 쿼터({asia_limit}명)가 이미 차 있습니다. 기존 아시아 쿼터 선수를 교체 대상으로 선택하세요.","error")
        elif kind!="아시아" and general>=general_limit and not (old and old.get("foreign_type")!="아시아"):
            flash(f"일반 외국인 한도({general_limit}명)가 가득 찼습니다. 기존 일반 외국인 선수를 교체 대상으로 선택하세요.","error")
        elif old and old.get("foreign_type") != kind:
            flash("같은 유형의 외국인 슬롯끼리만 교체할 수 있습니다.","error")
        elif kind!="아시아" and usd > fcap["new_cap"]:
            flash(f"신규 외국인 선수 계약 상한 {fcap['new_cap']}만 달러를 넘습니다.","error")
        elif kind=="아시아" and usd > fcap["asia_cap"]:
            flash(f"아시아쿼터 신규 계약 상한 {fcap['asia_cap']}만 달러를 넘습니다.","error")
        elif kind!="아시아" and total_after > fcap["cap"]:
            flash(f"일반 외국인 3명 합계 상한 {fcap['cap']}만 달러를 넘습니다. 영입 후 합계가 {total_after}만 달러가 됩니다.","error")
        elif usd < ask:
            flash(f"{p['name']} 선수가 거절했습니다. 요구액 {ask}만 달러보다 낮은 제안입니다. 선수는 시장에 그대로 남아 있습니다.","error")
        elif int(game.get("finances",{}).get(club,{}).get("cash",0)) < usd*USD_10K_TO_GAME:
            flash("계약금을 감당할 현금이 부족합니다.","error")
        elif lost:
            winner=able[0][1]
            ai_sign_foreign(game, winner["team"], p, winner["usd"], f"{club}와 경쟁해 계약")
            save_game(game)
            flash(f"{p['name']} 선수가 우리 제안 {usd}만 달러를 거절하고 {winner['team']}의 {winner['usd']}만 달러 제안을 선택했습니다. 선수는 금액, 구단 순위, 약간의 운을 합쳐 구단을 고릅니다.","error")
        elif old and in_season and kind!="아시아" and used >= foreign_replacements_max(game):
            flash(f"이번 시즌 일반 외국인 교체 허용 횟수({foreign_replacements_max(game)}회)를 모두 사용했습니다.","error")
        elif old and in_season and kind=="아시아" and asia_used >= int(rule_data(game["season"],"asia_replacements")):
            flash(f"아시아쿼터 선수 교체는 시즌 중 {rule_data(game['season'],'asia_replacements')}회만 가능합니다.","error")
        else:
            if old:
                roster.remove(old)
                old["team"]=None; old["status"]="외국인 교체 방출"
                remaining=int(int(old.get("salary",0))*0.5)
                record_transaction(game, club, "외국인 교체 보상", -remaining, f"{old['name']} 잔여 계약 보상", None, "계약 보상")
                game.setdefault("foreign_releases",[]).append({"season":game["season"],"team":club,"player":old["name"],"replaced_by":p["name"]})
                game.setdefault("reports",[]).insert(0,f"외국인 선수 교체: {old['name']} → {p['name']}")
                if in_season:
                    if kind=="아시아": game.setdefault("asia_replacements_used",{})[club]=asia_used+1
                    else: game.setdefault("foreign_replacements_used",{})[club]=used+1
            # 리그 적응: 적응 위험 등급에 따라 실제 능력이 평가보다 낮게 나올 수 있다
            low={"낮음":0,"보통":-2,"높음":-6}.get(p.get("adaptation_risk","보통"),-2)
            shift=random.randint(low,1)
            before=int(p["ovr"]); p["ovr"]=max(40,min(95,before+shift))
            p["skills"]={k:max(20,min(99,int(v)+shift)) for k,v in p.get("skills",{}).items()}
            p["salary_usd"]=usd; p["salary"]=usd*USD_10K_TO_GAME; p.pop("offers",None)
            p["team"]=club; p["status"]="퓨처스"; p["contract_years"]=1
            # 정규시즌 중 계약은 이번 시즌용, 시즌이 끝난 뒤(오프시즌) 계약은 다음 시즌용 1년 계약이다.
            p["foreign_contract_season"]=int(game["season"]) + (0 if game.get("phase")=="정규시즌" else 1)
            p["contract"]={"years":1,"salary_by_year":[p["salary"]],"guaranteed":True,"bonuses":[],"team_option":False,"player_option":False}
            roster.append(p); pool.remove(p)
            recalc_payroll(game, club)
            record_transaction(game, club, "외국인 계약금", -int(p.get("salary",0))//2, f"{p['name']} ({p['nationality']}, {kind}) 1년 계약 · {usd}만 달러", None, "계약금")
            game.setdefault("foreign_signings",[]).append({"season":game["season"],"team":club,"player":p["name"],"nationality":p["nationality"],"type":kind,"scout_confidence":p.get("scout_confidence")})
            adapt_text="적응이 순조로워 능력이 평가대로 나왔습니다" if shift>=0 else f"리그 적응에 어려움을 겪어 능력이 {-shift} 낮게 나왔습니다"
            game.setdefault("reports",[]).insert(0,f"외국인 선수 영입: {p['name']} ({p['nationality']}, {kind}) · {usd}만 달러 · 실제 OVR {p['ovr']} · {adapt_text}")
            save_game(game); flash((f"{len(rivals)}개 구단과의 경쟁에서 이겼습니다. " if rivals else "")+f"{p['name']} 선수와 1년 {usd}만 달러에 계약했습니다. 입단 후 확인된 실제 OVR은 {p['ovr']}입니다({adapt_text}). 선수단 메뉴에서 1군에 등록하세요.","success")
    return redirect(url_for("foreign_page"))

# ==============================
# 포스트시즌 (v0.34): 한 경기씩 진행하는 별도 경기 모델
#  정규시즌은 1군 평균 전력으로 계산하지만, 포스트시즌은 그날 실제로 나서는 선수로 계산한다.
#   1) 선발 로테이션과 휴식일: 구단의 선발 상위 4명 중 감독이 그날 가장 나은 투수를 고른다.
#      직전 등판 후 4일을 쉬지 못한 투수는 부족한 하루마다 능력이 8씩 깎인다.
#      아래 단계부터 올라온 팀은 에이스를 이미 써서 다음 시리즈 1차전에 못 내는 일이 생긴다.
#   2) 불펜 소모: 경기를 치를 때마다 불펜 부담이 쌓이고, 이동일·시리즈 사이 휴식일에 회복된다.
#   3) 홈 어드밴티지: 홈팀 기대 득점 +0.25. 5전제는 상위 팀 홈 2-원정 2-홈 1, 7전제는 홈 2-원정 3-홈 2.
#   4) 포스트시즌 경험: 포스트시즌 통산 8경기 이상 뛴 선수가 라인업·선발에 많을수록 소폭 가산.
#  한국시리즈가 끝나면 시리즈 MVP를 뽑고, 홈 경기마다 입장 수입이 들어온다.
# ==============================
PS_ROUND_SHARE = {"우승":60000,"한국시리즈":35000,"플레이오프":20000,"준플레이오프":12000,"와일드카드":6000}
PS_HOME_PATTERN = {3: ["a","a","b","b","a"], 4: ["a","a","b","b","b","a","a"]}
PS_OFF_DAY_AFTER = {3: (2, 4), 4: (2, 5)}      # 이 경기 수를 치른 뒤 이동일 하루

def ps_new_series(round_name, a, b, need, advantage_a=0, single_home=False):
    fmt = {1: "단판", 2: "최대 2경기 · 상위 팀 1승 어드밴티지", 3: "5전 3선승", 4: "7전 4선승"}[need]
    return {"round": round_name, "a": a, "b": b, "need": need, "wins_a": advantage_a, "wins_b": 0, "games": [], "format": fmt,
            "all_home_a": single_home or need <= 2, "winner": None}

def ps_start(game):
    order = league_ranking(game)
    n = postseason_team_count(game)
    q = order[:n]
    results = {t: "미진출" for t in game["teams"]}
    for i, t in enumerate(q):
        results[t] = ["한국시리즈", "플레이오프", "준플레이오프"][i] if i < 3 else "와일드카드"
    stages = (["와일드카드 1차(R-09)"] if n >= 6 else []) + ["와일드카드", "준플레이오프", "플레이오프", "한국시리즈"]
    live = {"season": game["season"], "qualifiers": q, "stages": stages, "stage": 0, "day": 1, "results": results,
            "rounds": [], "pitch_log": {}, "bullpen": {t: 0 for t in q}, "advancer": None, "series": None}
    for t in q:
        for p in game["rosters"][t]:
            p["ps_stats"] = {"G":0,"AB":0,"H":0,"HR":0,"RBI":0,"W":0,"IP":0.0,"ER":0,"SO":0}
    live["series"] = ps_build_series(game, live)
    game["postseason_live"] = live
    return live

def ps_build_series(game, live):
    q = live["qualifiers"]; name = live["stages"][live["stage"]]
    if name.startswith("와일드카드 1차"):
        return ps_new_series(name, q[4], q[5], 1, single_home=True)
    if name == "와일드카드":
        return ps_new_series(name, q[3], live["advancer"] or q[4], 2, advantage_a=1, single_home=True)
    if name == "준플레이오프":
        return ps_new_series(name, q[2], live["advancer"], 3)
    if name == "플레이오프":
        return ps_new_series(name, q[1], live["advancer"], 3)
    return ps_new_series(name, q[0], live["advancer"], 4)

def ps_team_sheet(game, live, team):
    """그날 경기에 나서는 선수: 타자 상위 9명, 선발 1명(휴식일 반영), 불펜 상위 5명."""
    healthy = [p for p in active_roster(game, team) if not p.get("injury")]
    if len(healthy) < 12:
        healthy = [p for p in game["rosters"][team] if not p.get("injury")] or list(game["rosters"][team])
    batters = sorted([p for p in healthy if p["position"] not in ("SP","RP","CP")], key=lambda p: p["ovr"], reverse=True)[:9]
    starters = sorted([p for p in healthy if p["position"] == "SP"], key=lambda p: p["ovr"], reverse=True)[:4]
    relievers = sorted([p for p in healthy if p["position"] in ("RP","CP")], key=lambda p: p["ovr"], reverse=True)[:5]
    if len(starters) < 4:
        # 1군에 선발이 4명 미만이면 감독이 퓨처스의 건강한 선발을 포스트시즌 엔트리에 올린다.
        extra = sorted([p for p in game["rosters"][team] if p["position"] == "SP" and not p.get("injury") and p not in starters], key=lambda p: p["ovr"], reverse=True)
        starters = starters + extra[:4 - len(starters)]
    if not starters: starters = relievers[:1] or batters[:1]
    day = live["day"]
    def effective(sp):
        last = live["pitch_log"].get(sp["id"])
        short = 0 if last is None else max(0, 5 - (day - last))     # 4일 휴식(5일 간격)이 정상
        return int(sp["ovr"]) - 8 * short, short
    sp = max(starters, key=lambda s: effective(s)[0])
    sp_eff, short = effective(sp)
    load = int(live["bullpen"].get(team, 0))
    bp_avg = sum(int(p["ovr"]) for p in relievers) / len(relievers) if relievers else 55.0
    bp_eff = bp_avg - max(0, load - 2) * 1.0
    veterans = sum(1 for p in batters + [sp] if int(p.get("ps_games", 0)) >= 8)
    exp = min(0.6, veterans * 0.1)
    mgr = staff_effect(game, team, "감독") * 1.0
    off = (sum(int(p["ovr"]) for p in batters) / len(batters) if batters else 55.0) + exp + mgr * 0.5
    dfn = sp_eff * 0.6 + bp_eff * 0.4 + exp + mgr * 0.5
    return {"team": team, "batters": batters, "sp": sp, "sp_eff": sp_eff, "short_rest": short, "relievers": relievers,
            "bp_eff": bp_eff, "bp_load": load, "off": off, "def": dfn}

def ps_play_game(game, live):
    s = live["series"]; a, b = s["a"], s["b"]; need = s["need"]
    n = len(s["games"])
    home = a if s["all_home_a"] or PS_HOME_PATTERN[need][n] == "a" else b
    sa, sb = ps_team_sheet(game, live, a), ps_team_sheet(game, live, b)
    ra = max(0, round(random.gauss(4.1 + (sa["off"] - sb["def"]) * 0.10 + (0.25 if home == a else 0), 1.9)))
    rb = max(0, round(random.gauss(4.1 + (sb["off"] - sa["def"]) * 0.10 + (0.25 if home == b else 0), 1.9)))
    extra = False
    if ra == rb:
        # 연장: 무승부 없이 승부를 낸다. 남은 불펜 전력과 홈(말 공격)이 유리하다.
        extra = True
        p_a = max(0.25, min(0.75, 0.5 + (sa["bp_eff"] - sb["bp_eff"]) * 0.012 + (0.04 if home == a else -0.04)))
        if random.random() < p_a: ra += 1
        else: rb += 1
    winner = a if ra > rb else b
    notes = []
    for side, runs_for, runs_against, won in ((sa, ra, rb, winner == a), (sb, rb, ra, winner == b)):
        team = side["team"]; sp = side["sp"]
        if side["short_rest"]: notes.append(f"{team} 선발 {sp['name']} 휴식 {side['short_rest']}일 부족 등판")
        if side["bp_load"] > 2: notes.append(f"{team} 불펜 누적 부담 {side['bp_load']}")
        live["pitch_log"][sp["id"]] = live["day"]
        knocked_out = runs_against >= 6
        live["bullpen"][team] = int(live["bullpen"].get(team, 0)) + 1 + (1 if knocked_out else 0) + (1 if extra else 0)
        st = sp.setdefault("ps_stats", {"G":0,"AB":0,"H":0,"HR":0,"RBI":0,"W":0,"IP":0.0,"ER":0,"SO":0})
        ip = round(random.uniform(2.0, 4.2) if knocked_out else random.uniform(5.0, 7.1), 1)
        st["G"] += 1; st["IP"] = round(st["IP"] + ip, 1); st["ER"] += max(0, min(runs_against, int(runs_against * (0.75 if knocked_out else 0.6) + random.random())))
        st["SO"] += random.randint(2, 9)
        if won and not knocked_out and random.random() < 0.7: st["W"] += 1
        sp["ps_games"] = int(sp.get("ps_games", 0)) + 1
        rbi_left = runs_for
        for p in side["batters"]:
            bs = p.setdefault("ps_stats", {"G":0,"AB":0,"H":0,"HR":0,"RBI":0,"W":0,"IP":0.0,"ER":0,"SO":0})
            ab = random.randint(3, 5); rate = max(0.15, min(0.36, 0.215 + (p["ovr"] - 50) * 0.0016 + (runs_for - 4) * 0.008))
            hits = sum(1 for _ in range(ab) if random.random() < rate)
            bs["G"] += 1; bs["AB"] += ab; bs["H"] += hits
            if hits and random.random() < max(0.02, min(0.22, 0.05 + (p["ovr"] - 50) * 0.003)): bs["HR"] += 1
            p["ps_games"] = int(p.get("ps_games", 0)) + 1
        while rbi_left > 0 and side["batters"]:
            hitter = random.choices(side["batters"], weights=[max(1, p["ovr"] - 40) for p in side["batters"]])[0]
            hitter["ps_stats"]["RBI"] += 1; rbi_left -= 1
        if team == home:
            fans = game.get("fan_interest_by_team", {}).get(team, TEAM_INFO[team]["fans"])
            record_transaction(game, team, "포스트시즌 입장 수입", int(2500 + fans * 45), f"{s['round']} {n+1}차전 홈 경기", f"{game['season']}-10-{min(28, 5 + live['day']):02d}", "입장권")
    if extra: notes.append("연장 승부")
    if winner == a: s["wins_a"] += 1
    else: s["wins_b"] += 1
    s["games"].append({"game": n + 1, "day": live["day"], "home": home, "winner": winner, "score_a": ra, "score_b": rb,
                       "sp_a": sa["sp"]["name"], "sp_b": sb["sp"]["name"], "note": " · ".join(notes)})
    live["day"] += 1
    finished = s["wins_a"] >= need or s["wins_b"] >= need
    if not finished and not s["all_home_a"] and len(s["games"]) in PS_OFF_DAY_AFTER[need]:
        live["day"] += 1                                    # 이동일
        for t in (a, b): live["bullpen"][t] = max(0, int(live["bullpen"].get(t, 0)) - 2)
    if finished:
        ps_finish_series(game, live)
    return s["games"][-1]

def ps_series_mvp(game, s):
    best = None
    for p in game["rosters"][s["winner"]]:
        st = p.get("ps_stats") or {}
        score = (st.get("W", 0) * 6 + st.get("IP", 0) - st.get("ER", 0) * 1.5) if p["position"] in ("SP","RP","CP") else (st.get("H", 0) + st.get("HR", 0) * 3 + st.get("RBI", 0) * 1.5)
        if st.get("G", 0) and (best is None or score > best[0]):
            best = (score, p, st)
    if not best: return None
    _, p, st = best
    line = f"{st.get('W',0)}승 {st.get('IP',0)}이닝 {st.get('ER',0)}자책" if p["position"] in ("SP","RP","CP") else f"{st.get('AB',0)}타수 {st.get('H',0)}안타 {st.get('HR',0)}홈런 {st.get('RBI',0)}타점"
    return {"name": p["name"], "team": s["winner"], "position": p["position"], "line": line + " (포스트시즌 전체 기록)"}

def ps_finish_series(game, live):
    s = live["series"]
    s["winner"] = s["a"] if s["wins_a"] > s["wins_b"] else s["b"]
    loser = s["b"] if s["winner"] == s["a"] else s["a"]
    stage_label = "와일드카드" if s["round"].startswith("와일드카드") else s["round"]
    live["results"][loser] = stage_label
    live["rounds"].append({"round": s["round"], "format": s["format"], "series": [s]})
    live["advancer"] = s["winner"]
    live["stage"] += 1
    if live["stage"] < len(live["stages"]):
        live["day"] += 2                                    # 시리즈 사이 휴식
        for t in live["bullpen"]: live["bullpen"][t] = 0
        live["series"] = ps_build_series(game, live)
        game["reports"].insert(0, f"{game['season']} 포스트시즌 {s['round']} 종료: {s['winner']} 승리 ({s['wins_a']}-{s['wins_b']}). 다음은 {live['series']['round']}: {live['series']['a']} vs {live['series']['b']}")
        return
    champ = s["winner"]; live["results"][champ] = "우승"
    mvp = ps_series_mvp(game, s)
    game["postseason"] = {"season": game["season"], "qualifiers": live["qualifiers"], "rounds": live["rounds"], "champion": champ, "results": live["results"], "ks_mvp": mvp}
    game["postseason_live"] = None
    game["phase"] = "포스트시즌 종료"
    for t, res in live["results"].items():
        if res in PS_ROUND_SHARE:
            record_transaction(game, t, "포스트시즌 배분금", PS_ROUND_SHARE[res], f"{game['season']} 포스트시즌 {res} 배분금", f"{game['season']}-11-05", "중계")
    game.setdefault("club_history", []).append({"season": game["season"], "champion": champ, "qualifiers": live["qualifiers"], "user_result": live["results"].get(game["team"]), "ks_mvp": mvp})
    game["reports"].insert(0, f"{game['season']} 포스트시즌 종료: 한국시리즈 우승 {champ}" + (f" · 한국시리즈 MVP {mvp['name']}" if mvp else "") + f" · 우리 구단 {live['results'].get(game['team'])}")

def ps_live(game):
    live = game.get("postseason_live")
    return live if live and live.get("season") == game.get("season") else None

@app.route("/postseason")
def postseason_page():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    order=league_ranking(game)
    live=ps_live(game)
    preview=None
    if live and live.get("series"):
        s=live["series"]
        sheets=[ps_team_sheet(game, live, s["a"]), ps_team_sheet(game, live, s["b"])]
        preview=[{"team":x["team"],"sp":x["sp"]["name"],"sp_ovr":x["sp"]["ovr"],"sp_eff":x["sp_eff"],"short":x["short_rest"],"bp":round(x["bp_eff"],1),"bp_load":x["bp_load"],"off":round(x["off"],1)} for x in sheets]
    done=(game.get("postseason") or {}).get("season")==game.get("season")
    return render_template("postseason_game.html",game=game,order=order,team=game["team"],ps_teams=postseason_team_count(game),season_over=regular_season_complete(game),live=live,preview=preview,done=done,shares=PS_ROUND_SHARE)

@app.route("/postseason/simulate",methods=["POST"])
def postseason_simulate():
    """mode=game: 한 경기, mode=series: 현재 시리즈 끝까지, mode=all(기본): 한국시리즈 끝까지."""
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    if not regular_season_complete(game):
        flash("정규시즌 경기를 모두 마친 뒤 포스트시즌을 진행할 수 있습니다.","error")
        return redirect(url_for("postseason_page"))
    if (game.get("postseason") or {}).get("season") == game.get("season"):
        flash("이번 시즌 포스트시즌은 이미 완료되었습니다.","info")
        return redirect(url_for("postseason_page"))
    blocked = offseason_guard(game, "postseason")
    if blocked: return blocked
    mode=request.form.get("mode","all")
    live=ps_live(game) or ps_start(game)
    stage=live["stage"]; last=None
    for _ in range(40):
        last=ps_play_game(game, live)
        if not ps_live(game): break
        if mode=="game" or (mode=="series" and live["stage"]!=stage): break
    if not ps_live(game):
        offseason_complete(game, "postseason", f"한국시리즈 우승: {game['postseason']['champion']}")
    save_game(game)
    if not ps_live(game):
        flash(f"포스트시즌 종료! 한국시리즈 우승: {game['postseason']['champion']}. 다음은 시상식입니다.","success")
        return redirect(url_for("offseason_hub"))
    flash(f"{last['game']}차전 결과: {last['winner']} 승리 ({last['score_a']}-{last['score_b']})" if mode=="game" else "시리즈를 끝까지 진행했습니다.","success")
    return redirect(url_for("postseason_page"))

def season_stat_rows(game, include_free_agents=True):
    """기록실·시상식 공통: 선수별 시즌 기록과 비율 기록. FA 시장·자유계약 명단으로 나간 선수도 뛴 구단 소속으로 포함한다."""
    pool = [(club, p) for club, roster in game.get("rosters", {}).items() for p in roster]
    if include_free_agents:
        pool += [(p.get("previous_team") or p.get("former_team") or "무소속", p) for p in game.get("free_agents", []) + waiver_pool(game)]
    rows, seen = [], set()
    for club, p in pool:
        if p["id"] in seen: continue
        seen.add(p["id"])
        st = dict(new_stats()); st.update(p.get("stats") or {})
        pitcher = p.get("position") in PITCHER_POS
        row = {"id": p["id"], "name": p["name"], "team": club, "position": p.get("position"), "age": p.get("age"), "pitcher": pitcher,
               # 신인상 자격(KBO 기준 근사): 입단 5년 이내이고 1군 경력이 거의 없는 선수 → 1군 등록 시즌 1 이하, 25세 이하
               "rookie": int(p.get("seasons_registered", 0)) <= 1 and int(p.get("age", 30)) <= 25 and (bool(p.get("rookie")) or int(p.get("draft_season") or 0) >= game["season"] - 5 or int(p.get("seasons_registered", 0)) == 0),
               "st": st, "bat": batting_rates(st), "pit": pitching_rates(st), "ovr": p.get("ovr")}
        rows.append(row)
    return rows

def qualification(game):
    """KBO 규정타석(팀 경기 수 × 3.1)·규정이닝(팀 경기 수 × 1.0). 팀마다 치른 경기 수가 다르면 가장 많이 치른 팀 기준."""
    games = max([team_games_played(game, t) for t in game.get("teams", [])] or [0])
    return {"games": games, "pa": int(games * 3.1), "outs": games * 3}

def stat_leaders(rows, q, top=5):
    bat = [r for r in rows if not r["pitcher"]]; pit = [r for r in rows if r["pitcher"]]
    qb = [r for r in bat if r["bat"]["PA"] >= q["pa"] and q["pa"] > 0]; qp = [r for r in pit if r["pit"]["OUTS"] >= q["outs"] and q["outs"] > 0]
    def board(title, pool, key, fmt, reverse=True, filt=None):
        cands = [r for r in pool if (filt(r) if filt else True)]
        ranked = sorted(cands, key=key, reverse=reverse)[:top]
        return {"title": title, "rows": [{"name": r["name"], "team": r["team"], "value": fmt(r), "id": r["id"]} for r in ranked]}
    return [
        board("타율", qb, lambda r: r["bat"]["AVG"], lambda r: fmt_rate(r["bat"]["AVG"])),
        board("홈런", bat, lambda r: r["st"]["HR"], lambda r: r["st"]["HR"], filt=lambda r: r["st"]["HR"] > 0),
        board("타점", bat, lambda r: r["st"]["RBI"], lambda r: r["st"]["RBI"], filt=lambda r: r["st"]["RBI"] > 0),
        board("득점", bat, lambda r: r["st"]["R"], lambda r: r["st"]["R"], filt=lambda r: r["st"]["R"] > 0),
        board("안타", bat, lambda r: r["st"]["H"], lambda r: r["st"]["H"], filt=lambda r: r["st"]["H"] > 0),
        board("도루", bat, lambda r: r["st"]["SB"], lambda r: r["st"]["SB"], filt=lambda r: r["st"]["SB"] > 0),
        board("출루율", qb, lambda r: r["bat"]["OBP"], lambda r: fmt_rate(r["bat"]["OBP"])),
        board("장타율", qb, lambda r: r["bat"]["SLG"], lambda r: fmt_rate(r["bat"]["SLG"])),
        board("평균자책점", qp, lambda r: r["pit"]["ERA"], lambda r: f"{r['pit']['ERA']:.2f}", reverse=False),
        board("다승", pit, lambda r: r["st"]["W"], lambda r: r["st"]["W"], filt=lambda r: r["st"]["W"] > 0),
        board("탈삼진", pit, lambda r: r["st"]["SO"], lambda r: r["st"]["SO"], filt=lambda r: r["st"]["SO"] > 0),
        board("세이브", pit, lambda r: r["st"]["SV"], lambda r: r["st"]["SV"], filt=lambda r: r["st"]["SV"] > 0),
        board("홀드", pit, lambda r: r["st"]["HLD"], lambda r: r["st"]["HLD"], filt=lambda r: r["st"]["HLD"] > 0),
        board("승률", pit, lambda r: (r["pit"]["WPCT"] or 0, r["st"]["W"]), lambda r: fmt_rate(r["pit"]["WPCT"]), filt=lambda r: r["st"]["W"] >= 10),
        board("WHIP", qp, lambda r: r["pit"]["WHIP"], lambda r: f"{r['pit']['WHIP']:.2f}", reverse=False),
    ]

@app.route("/records")
def records_page():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    rows = season_stat_rows(game)
    q = qualification(game)
    show_all = request.args.get("all") == "1"
    club = request.args.get("team", "")
    if club and club not in game["teams"]: club = ""
    def keep(r): return (not club or r["team"] == club)
    batters = [r for r in rows if not r["pitcher"] and keep(r) and r["bat"]["PA"] > 0 and (show_all or club or r["bat"]["PA"] >= q["pa"])]
    pitchers = [r for r in rows if r["pitcher"] and keep(r) and r["pit"]["OUTS"] > 0 and (show_all or club or r["pit"]["OUTS"] >= q["outs"])]
    batters.sort(key=lambda r: r["bat"]["AVG"], reverse=True)
    pitchers.sort(key=lambda r: (r["pit"]["ERA"] if r["pit"]["ERA"] is not None else 99))
    return render_template("records_game.html", game=game, team=game["team"], leaders=stat_leaders(rows, q), batters=batters, pitchers=pitchers,
                           q=q, show_all=show_all, club=club, teams=game["teams"])


@app.route("/awards")
def awards_page():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    awards=game.setdefault("awards_history",[])
    return render_template("awards_game.html", game=game, team=game["team"], latest=(awards[-1] if awards else None), awards=awards[::-1], season_over=regular_season_complete(game))

def award_score(r, q):
    """MVP·골든글러브용 시즌 기여 점수 (게임 기본안). 타자는 출루·장타·홈런·도루, 투수는 이닝·자책·승·세이브·홀드·탈삼진."""
    st = r["st"]
    if r["pitcher"]:
        ip = r["pit"]["IP"]
        if not ip: return 0.0
        return (4.6 - (r["pit"]["ERA"] or 9)) * ip / 9 * 1.2 + st["W"] * 0.35 + st["SV"] * 0.25 + st["HLD"] * 0.1 + st["SO"] * 0.015
    pa = r["bat"]["PA"]
    if not pa: return 0.0
    return (r["bat"]["OPS"] - 0.700) * pa * 0.06 + st["HR"] * 0.25 + st["SB"] * 0.08 + st["R"] * 0.03 + st["RBI"] * 0.03

def press_vote(cands, voters=30):
    """기자단 투표: 기록 점수 상위 3명에게 가중 무작위로 표를 나눈다 (규칙서 14)."""
    ranked = cands[:3]
    if not ranked: return None, []
    weights = [0.6, 0.27, 0.13][:len(ranked)]
    tally = {c["id"]: 0 for c in ranked}
    for _ in range(voters):
        tally[random.choices(ranked, weights=weights)[0]["id"]] += 1
    winner = max(ranked, key=lambda c: tally[c["id"]])
    return winner, [{"name": c["name"], "team": c["team"], "votes": tally[c["id"]]} for c in ranked]

def award_line(r):
    st = r["st"]
    if r["pitcher"]:
        era = r["pit"]["ERA"]
        return f"{st['G']}경기 {st['W']}승 {st['L']}패" + (f" {st['SV']}세이브" if st["SV"] else "") + (f" {st['HLD']}홀드" if st["HLD"] else "") + f" · {r['pit']['IP_TEXT']}이닝 · 평균자책점 {era:.2f}" if era is not None else "기록 없음"
    b = r["bat"]
    return f"타율 {fmt_rate(b['AVG'])} · {st['HR']}홈런 {st['RBI']}타점 · OPS {fmt_rate(b['OPS'])}" + (f" · {st['SB']}도루" if st["SB"] >= 10 else "")

GOLDEN_GLOVE_SLOTS = [("투수", ("SP", "RP", "CP"), 1), ("포수", ("C",), 1), ("1루수", ("1B",), 1), ("2루수", ("2B",), 1), ("3루수", ("3B",), 1),
                      ("유격수", ("SS",), 1), ("외야수", ("LF", "CF", "RF"), 3), ("지명타자", ("DH",), 1)]

@app.route("/awards/decide", methods=["POST"])
def decide_awards():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    if not regular_season_complete(game):
        flash("정규시즌 종료 후에 시상식을 진행할 수 있습니다.","error"); return redirect(url_for("awards_page"))
    game.setdefault("awards_history",[])
    if any(a.get("season")==game["season"] for a in game["awards_history"]):
        flash("이번 시즌 시상식은 이미 완료되었습니다.","error"); return redirect(url_for("awards_page"))
    ps=game.get("postseason") or {}
    if ps.get("season")!=game["season"] or not ps.get("champion"):
        flash("시상식은 포스트시즌이 끝나 우승 구단이 정해진 뒤에 진행할 수 있습니다.","error"); return redirect(url_for("awards_page"))
    blocked = offseason_guard(game, "awards")
    if blocked: return blocked
    rows = season_stat_rows(game)   # FA 시장에 나온 선수도 시즌을 뛴 구단 소속으로 포함
    q = qualification(game)
    for r in rows: r["score"] = award_score(r, q)
    regulars = [r for r in rows if (r["pitcher"] and (r["pit"]["OUTS"] >= q["outs"] or r["st"]["SV"] >= 20 or r["st"]["HLD"] >= 20)) or (not r["pitcher"] and r["bat"]["PA"] >= q["pa"])]
    mvp, mvp_votes = press_vote(sorted(regulars or rows, key=lambda r: r["score"], reverse=True))
    rookies = [r for r in rows if r["rookie"] and (r["bat"]["PA"] >= 150 or r["pit"]["OUTS"] >= 90)]
    rookie, rookie_votes = press_vote(sorted(rookies, key=lambda r: r["score"], reverse=True))
    titles = [{"title": b["title"], "name": b["rows"][0]["name"], "team": b["rows"][0]["team"], "value": b["rows"][0]["value"]}
              for b in stat_leaders(rows, q, top=1) if b["rows"] and b["title"] != "WHIP"]
    gg = []
    min_g = max(1, int(q["games"] * 0.5))
    for label, positions, count in GOLDEN_GLOVE_SLOTS:
        if label == "투수":
            pool = [r for r in regulars if r["pitcher"]]
        else:
            pool = [r for r in rows if not r["pitcher"] and r["position"] in positions and r["st"]["G"] >= min_g]
        for r in sorted(pool, key=lambda r: r["score"], reverse=True)[:count]:
            gg.append({"pos": label, "name": r["name"], "team": r["team"], "line": award_line(r), "id": r["id"]})
    pack = lambda r: ({"id": r["id"], "name": r["name"], "team": r["team"], "position": r["position"], "line": award_line(r)} if r else None)
    a = {"season": game["season"], "version": 2, "mvp": pack(mvp), "rookie": pack(rookie), "titles": titles, "golden_glove": gg,
         "champion": ps.get("champion"), "votes": {"mvp": mvp_votes, "rookie": rookie_votes}, "voters": 30}
    game["awards_history"].append(a)
    mine = [x for x in [mvp, rookie] if x and x["team"] == game["team"]] + [x for x in gg if x["team"] == game["team"]]
    if mine:
        boost = {x["id"] for x in mine}
        for p in game["rosters"].get(game["team"], []):
            if p["id"] in boost: p["morale"] = min(95, int(p.get("morale", 65)) + 5)
    game.setdefault("reports",[]).insert(0,f"{game['season']}시즌 시상식: MVP {mvp['name'] if mvp else '-'}, 신인상 {rookie['name'] if rookie else '-'}" + (f" · 우리 구단 골든글러브 {sum(1 for x in gg if x['team']==game['team'])}명" if gg else ""))
    offseason_complete(game, "awards", f"MVP {mvp['name'] if mvp else '-'} · 신인상 {rookie['name'] if rookie else '-'}")
    save_game(game); flash("시즌 시상식을 마쳤습니다. MVP·신인상은 기자단 투표, 부문별 타이틀은 기록 1위, 골든글러브는 포지션별 시즌 기여 점수로 정했습니다.","success")
    return redirect(url_for("awards_page"))

@app.route("/settings")
def settings_page():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    return render_template("settings_game.html",game=game,team=game["team"],settings=game.get("settings",{"auto_roster":True}),played_games=team_games_played(game,game["team"]),target_games=rule_data(game["season"],"regular_games"))

@app.route("/settings/update", methods=["POST"])
def settings_update():
    game=require_game()
    if not game: return redirect(url_for("start_game"))
    settings=game.setdefault("settings",{})
    settings["auto_roster"]=request.form.get("auto_roster")=="1"
    save_game(game); flash("설정을 저장했습니다.","success")
    return redirect(url_for("settings_page"))

@app.route("/game/new",methods=["POST"], endpoint="new_game_route")
@app.route("/game/new-career",methods=["POST"], endpoint="new_game")
def new_game_route():
    # Keep the current save until a replacement team is confirmed on /start.
    return redirect(url_for("start_game"))

@app.route("/rules")
def rules_page():
    game = get_game()
    state = load_state()
    current_event = next((e for e in reversed(state["event_history"]) if e["status"] == "심의 중"), None)
    offseason_phases = {"포스트시즌 종료", "FA 시장", "스토브리그 종료", "시즌 종료"}
    if game and game.get("game_status") != "종료" and offseason_step_key(game) == "rules" and not current_event and state.get("last_event_season") != game.get("season"):
        pool = eligible_rules(state)
        # 규칙서 15.2: 오프시즌 개정안 등장 확률 초기값 30% (게임 밸런스용). 등장하지 않은 시즌도 기록해 중복 판정을 막는다.
        rolled = random.random() < float(rule_data(game.get("season", 2027), "rule_event_probability"))
        if not rolled:
            state["last_event_season"] = int(game.get("season", 2027))
            state.setdefault("no_event_seasons", []).append(int(game.get("season", 2027)))
            save_state(state)
            flash("이번 오프시즌에는 리그 차원의 규정 개정 안건이 발의되지 않았습니다. (등장 확률 30%) 필요하면 아래 '오프시즌 심의 시작'으로 직접 발의할 수 있습니다.", "info")
            pool = []
        if pool:
            count = random.randint(1, min(3, len(pool)))
            event_id = int(state.get("next_event_id", 1))
            proposals = []
            for rule in random.sample(pool, count):
                proposals.append({"rule_id":rule["id"],"name":rule["name"],"category":rule["category"],"change":rule["change"],"trigger":rule["trigger"],"base_probability":rule["prob"],"gm_stance":None,"final_probability":None,"result":None,"effective_season":int(game.get("season",2027))+1})
            state.setdefault("event_history",[]).append({"event_id":event_id,"season":int(game.get("season",2027)),"created_at":datetime.now().strftime("%Y-%m-%d %H:%M"),"status":"심의 중","proposals":proposals})
            state["next_event_id"] = event_id + 1
            state["last_event_season"] = int(game.get("season",2027))
            save_state(state)
            current_event = state["event_history"][-1]
            flash("오프시즌 규정 개정 안건이 자동 발의되었습니다. 찬반 의견을 제출하세요.", "success")
    return render_template("rules.html", rules=RULES, state=state, current_event=current_event, game=game)

@app.route("/rules/<rule_id>")
def rule_detail(rule_id):
    rule = rule_by_id(rule_id)
    if not rule:
        flash("해당 규정을 찾을 수 없습니다.", "error")
        return redirect(url_for("rules_page"))
    return render_template("rule_detail.html", rule=rule)

RULE_VOTE_PHASES = ("시즌 종료", "포스트시즌 종료", "FA 시장", "스토브리그 종료")

@app.route("/event/create", methods=["POST"])
def create_event():
    game = get_game()
    if game:
        if game.get("game_status") == "종료":
            flash("종료된 커리어에서는 규정 심의를 할 수 없습니다.", "error")
            return redirect(url_for("rules_page"))
        if offseason_step_key(game) != "rules":
            flash("규정 개정은 정규시즌이 끝난 오프시즌에만 심의할 수 있습니다.", "error")
            return redirect(url_for("rules_page"))
        game.setdefault("rule_state", STATE_DEFAULT.copy())["season"] = game["season"]
    state = load_state()
    if any(e["status"] == "심의 중" for e in state["event_history"]):
        flash("이미 심의 중인 안건이 있습니다. 먼저 투표를 완료하세요.", "error")
        return redirect(url_for("office"))
    if game and any(e.get("season") == game.get("season") for e in state["event_history"]):
        flash("이번 시즌 규정 심의는 이미 진행했습니다. 규정 개정은 시즌당 1회입니다.", "error")
        return redirect(url_for("rules_page"))
    # In-game offseason proposal is guaranteed once per season; no silent 30% no-event result.
    force = request.form.get("force") == "1"
    pool = eligible_rules(state)
    if not pool:
        flash("현재 발의 가능한 규정이 없습니다. 시행 규정의 폐지·재개정 기능은 다음 버전에서 추가할 수 있습니다.", "info")
        return redirect(url_for("office"))
    count = random.randint(1, min(3, len(pool)))
    selected = random.sample(pool, count)
    event_id = state["next_event_id"]
    state["next_event_id"] += 1
    proposals = []
    for rule in selected:
        proposals.append({
            "rule_id": rule["id"],
            "name": rule["name"],
            "category": rule["category"],
            "change": rule["change"],
            "trigger": rule["trigger"],
            "base_probability": rule["prob"],
            "gm_stance": None,
            "final_probability": None,
            "result": None,
            "effective_season": state["season"] + 1
        })
    state["event_history"].append({
        "event_id": event_id,
        "season": state["season"],
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M"),
        "status": "심의 중",
        "proposals": proposals
    })
    state["last_event_season"] = state["season"]
    save_state(state)
    flash(f"오프시즌 규정 변경 이벤트 #{event_id}이(가) 생성되었습니다.", "success")
    return redirect(url_for("rules_page"))

@app.route("/event/<int:event_id>/vote", methods=["POST"])
def vote_event(event_id):
    game = get_game()
    if game and (game.get("game_status") == "종료" or offseason_step_key(game) != "rules"):
        flash("규정 투표는 시즌 후 진행의 '규정 심의' 단계에서 할 수 있습니다.", "error")
        return redirect(url_for("rules_page"))
    state = load_state()
    event = next((e for e in state["event_history"] if e["event_id"] == event_id), None)
    if not event or event["status"] != "심의 중":
        flash("투표할 수 있는 이벤트가 아닙니다.", "error")
        return redirect(url_for("office"))
    for proposal in event["proposals"]:
        stance = request.form.get(f"stance_{proposal['rule_id']}")
        if stance not in ("찬성", "반대"):
            flash("모든 안건에 찬성 또는 반대 의견을 선택하세요.", "error")
            return redirect(url_for("office"))
        rule = rule_by_id(proposal["rule_id"])
        probability = calc_pass_probability(rule, stance, state)
        proposal["gm_stance"] = stance
        proposal["final_probability"] = probability
        proposal["result"] = "통과" if random.random() < probability / 100 else "부결"
        if proposal["result"] == "통과":
            active = {
                "rule_id": proposal["rule_id"],
                "name": proposal["name"],
                # 시행 시즌은 안건이 발의될 때 정한 값(발의 시즌 + 1)을 따른다. 투표 시점의 시즌으로 다시 계산하지 않는다.
                "effective_season": int(proposal.get("effective_season") or int(event.get("season", state["season"])) + 1),
                "status": "시행 예정",
                "approved_event": event_id,
                "gm_stance": stance
            }
            state["active_rules"].append(active)
    event["status"] = "심의 완료"
    event["resolved_at"] = datetime.now().strftime("%Y-%m-%d %H:%M")
    if game:
        passed = [x["name"] for x in event["proposals"] if x.get("result") == "통과"]
        game["rule_state"] = state
        offseason_complete(game, "rules", ("통과: " + ", ".join(passed)) if passed else "통과 안건 없음")
    save_state(state)
    flash("리그의 규정 심의 결과가 확정되었습니다. 통과 규정은 다음 시즌부터 시행됩니다.", "success")
    return redirect(url_for("rules_page"))


@app.route("/career")
def career_page():
    game = get_game()
    if not game:
        flash("먼저 커리어를 시작하세요.", "error")
        return redirect(url_for("start_game"))
    team = game.get("team")
    history = game.get("season_history", [])
    gm = {
        "seasons_managed": max(1, len(history) + (1 if game.get("game_status") != "종료" else 0)),
        "championships": sum(1 for h in history if h.get("champion") == team),
        "playoff_appearances": sum(1 for h in history if int(h.get("user_team_finish", 10)) <= 5),
        "best_finish": min([int(h.get("user_team_finish",10)) for h in history] or [10])
    }
    records = list(game.get("career_records", {}).values()) if isinstance(game.get("career_records"), dict) else game.get("career_records", [])
    records = sorted(records, key=lambda r: (r.get("H",0)+r.get("HR",0)*3+r.get("W",0)*8+r.get("SO",0)*0.3), reverse=True)
    return render_template("career_game.html", game=game, team=team, gm=gm,
        history=history, records=records[:30], retired=game.get("retired_players", [])[::-1][:40],
        hall=game.get("hall_of_fame", []))


@app.route("/career/new-from-end", methods=["POST"])
def new_career_from_end():
    return redirect(url_for("start_game"))


@app.route("/career/owner-review")
def owner_review():
    game = get_game()
    if not game: return redirect(url_for("start_game"))
    if game.get("game_status") == "종료" and game.get("game_end", {}).get("score"):
        score_data = game["game_end"]["score"]
        return render_template("owner_review.html", game=game, team=game["team"],
            rank=score_data.get("rank",10), score=0, verdict="커리어 종료",
            reasons=[game["game_end"].get("reason","커리어 종료")],
            owner_trust=game.get("owner_trust",0), rating=game.get("manager_rating",0),
            wins=score_data.get("wins",0), losses=score_data.get("losses",0),
            final_score=score_data)
    game = require_game()
    if not game: return redirect(url_for("start_game"))
    review = compute_owner_review(game)
    already = any(r.get("season") == game["season"] for r in game.get("owner_reviews", []))
    return render_template("owner_review.html", game=game, team=game["team"], rank=review["rank"], score=review["score"],
        verdict=("해임 확정" if game.get("manager_fired") else review["verdict"]), reasons=review["reasons"], owner_trust=review["owner_trust"],
        rating=int(game.get("manager_rating", 70)), wins=review["wins"], losses=review["losses"], goal=review["goal"], already=already,
        final_score=game.get("game_end", {}).get("score") if game.get("game_end") else None)

@app.route("/career/owner-review/acknowledge", methods=["POST"])
def acknowledge_owner_review():
    game = require_game()
    if not game: return redirect(url_for("start_game"))
    if game.get("day_index", 0) < len(game.get("schedule", [])):
        flash("구단주 평가는 정규시즌이 끝난 뒤 기록할 수 있습니다.", "error")
        return redirect(url_for("owner_review"))
    blocked = offseason_guard(game, "owner")
    if blocked: return blocked
    review = compute_owner_review(game)   # 점수는 서버에서만 계산한다 (클라이언트 값 무시)
    if not apply_owner_review(game, review):
        flash("이번 시즌 구단주 평가는 이미 기록되었습니다.", "info")
        return redirect(url_for("owner_review"))
    if game.get("manager_fired"):
        flash(f"단장 해임으로 커리어가 종료되었습니다. 최종 점수 {game['game_end']['score']['total_score']}/1000점.", "error")
    else:
        offseason_complete(game, "owner", f"평가 점수 {review['score']}점 · {review['verdict']}")
        flash("구단주 평가 결과를 커리어 기록에 저장했습니다. 다음은 선수단 정리입니다.", "success")
    save_game(game)
    return redirect(url_for("owner_review" if game.get("manager_fired") else "offseason_hub"))

@app.route("/career/new-manager", methods=["POST"])
def appoint_new_manager():
    game = get_game()
    if not game:
        flash("진행 중인 커리어가 없습니다.", "error")
        return redirect(url_for("start_game"))
    if game.get("game_status") == "종료" or game.get("manager_fired"):
        flash("단장 해임은 게임 종료입니다. 후임 단장으로 이어갈 수 없습니다.", "error")
        return redirect(url_for("owner_review"))
    flash("후임 단장 기능은 사용하지 않습니다.", "error")
    return redirect(url_for("office"))


@app.route("/career/end", methods=["POST"])
@app.route("/career/retire", methods=["POST"], endpoint="end_career")
@app.route("/career/retire-gm", methods=["POST"], endpoint="retire_gm")
def end_career():
    game = get_game()
    if not game:
        flash("종료할 커리어가 없습니다.", "error")
        return redirect(url_for("index"))
    if game.get("game_status") == "종료":
        return redirect(url_for("owner_review"))
    reason = request.form.get("reason", "단장 자진 은퇴").strip()[:80] or "단장 자진 은퇴"
    game["game_status"] = "종료"
    game["game_end"] = {"reason": reason, "season": game.get("season", 2027), "ended_at": datetime.now().isoformat(timespec="seconds")}
    game["game_end"]["score"] = calculate_final_career_score(game, reason)
    game.setdefault("reports", []).insert(0, f"커리어 종료: {reason} · 최종 점수 {game['game_end']['score']['total_score']}/1000점")
    save_game(game)
    flash("커리어가 종료되었습니다. 최종 종합 점수를 확인하세요.", "success")
    return redirect(url_for("owner_review"))


@app.route("/season/advance", methods=["POST"])
def advance_season():
    if get_game():
        flash("실제 게임 세이브에서는 시즌 종료·FA 절차를 거쳐 다음 시즌을 시작해야 합니다.", "error")
        return redirect(url_for("schedule_page"))
    state = load_state()
    state["season"] += 1
    for rule in state["active_rules"]:
        if rule["status"] == "시행 예정" and rule["effective_season"] <= state["season"]:
            rule["status"] = "시행 중"
    save_state(state)
    flash(f"{state['season']}시즌으로 진행했습니다. 시행 예정 규정을 적용했습니다.", "success")
    return redirect(url_for("office"))

@app.route("/reset", methods=["POST"])
def reset():
    # 데모 초기화는 세이브가 없을 때(단장실 데모 화면)만 허용한다. 세이브가 있으면 save_state()가
    # 세이브 안의 rule_state를 덮어써서 통과된 규정과 투표 이력이 지워지므로 막는다.
    if get_game():
        flash("진행 중인 게임이 있어 데모 초기화를 할 수 없습니다. 규정 이력은 세이브와 함께 유지됩니다.", "error")
        return redirect(url_for("office"))
    save_state({
        "season": 2027, "event_history": [], "active_rules": [],
        "next_event_id": 1, "last_event_season": None
    })
    flash("데모 데이터가 초기화되었습니다.", "info")
    return redirect(url_for("office"))

if __name__ == "__main__":
    app.run(debug=True)
