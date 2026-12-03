from flask import Flask, render_template, request, jsonify, session, redirect, url_for
import gspread
from oauth2client.service_account import ServiceAccountCredentials
from datetime import datetime, timedelta
from dateutil.relativedelta import relativedelta
import os
import time
import hmac
import hashlib
import base64
import re
import threading
import secrets
from cryptography.fernet import Fernet

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

app = Flask(__name__)

# [보안 조치 3] 플라스크 세션 암호화 키 환경변수 분리
app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev_fallback_change_me_in_env")

# ★ 세션 유휴 유효 시간 설정 (단위: 분)
SESSION_TIMEOUT_MINUTES = 10

# [보안 조치 6] 세션 쿠키 보안 속성 설정
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=(
        os.environ.get("FLASK_DEBUG", "false").lower() != "true"
        and os.environ.get("HTTPS_ENABLED", "false").lower() == "true"
    ),
)

# 허용된 월별 시트 화이트리스트 ('업체' 등 시스템 시트 임의 접근 차단)
VALID_MONTH_SHEETS = {f"{m}월" for m in range(1, 13)}

# [보안 조치 5] 로그인 무차별 대입(Brute-Force) 방어 설정 (5회 실패 시 5분 잠금)
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 300
_login_attempts = {}
_login_lock = threading.Lock()


def _get_client_ip():
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def check_rate_limit(ip):
    now = time.time()
    with _login_lock:
        record = _login_attempts.get(ip)
        if not record:
            return True, 0
        if record["locked_until"] > now:
            return False, int(record["locked_until"] - now) + 1
        if record["locked_until"] != 0 and record["locked_until"] <= now:
            _login_attempts.pop(ip, None)
    return True, 0


def record_login_failure(ip):
    now = time.time()
    with _login_lock:
        record = _login_attempts.get(ip, {"count": 0, "locked_until": 0})
        record["count"] += 1
        if record["count"] >= MAX_LOGIN_ATTEMPTS:
            record["locked_until"] = now + LOCKOUT_SECONDS
        _login_attempts[ip] = record


def clear_login_failures(ip):
    with _login_lock:
        _login_attempts.pop(ip, None)


def safe_error_response(log_context, exc, public_msg="요청 처리 중 서버 오류가 발생했습니다.", status_code=500):
    app.logger.exception(f"[{log_context}] {exc}")
    return jsonify({"status": "error", "message": public_msg}), status_code


def get_csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_hex(32)
        session["csrf_token"] = token
    return token


def generate_csrf_token():
    token = secrets.token_hex(32)
    session["csrf_token"] = token
    return token


@app.context_processor
def inject_csrf_token():
    return {"csrf_token": get_csrf_token()}


@app.before_request
def security_before_request():
    session.permanent = True
    app.permanent_session_lifetime = timedelta(minutes=SESSION_TIMEOUT_MINUTES)
    session.modified = True

    # 상태 변경 요청에 대한 검증 (/logout은 만료된 세션에서도 정상 로그아웃되도록 제외)
    if request.method in ("POST", "PUT", "DELETE", "PATCH") and request.path != "/logout":
        session_token = session.get("csrf_token", "")
        header_token = request.headers.get("X-CSRF-Token", "")
        if not session_token or not hmac.compare_digest(session_token, header_token):
            return jsonify({
                "status": "error",
                "message": "세션이 만료되었습니다. 페이지를 새로고침 후 다시 시도해주세요."
            }), 403

    # 모든 /admin 및 /admin/* 엔드포인트 관리자 세션 일괄 검증
    if request.path.startswith("/admin"):
        if not session.get("admin_logged_in"):
            if request.path == "/admin":
                return redirect(url_for("index"))
            return jsonify({"status": "error", "message": "관리자 권한이 필요합니다."}), 403


@app.after_request
def add_no_cache_headers(response):
    if response.content_type and "text/html" in response.content_type:
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
    return response


# [보안 조치 3] 개인정보 암·복호화 키 환경변수 분리 (운영 중 임의 변경 금지)
ENCRYPTION_SECRET = os.environ.get("ENCRYPTION_SECRET", "appez_pii_secure_key_2026!@#")
_fernet_key = base64.urlsafe_b64encode(hashlib.sha256(ENCRYPTION_SECRET.encode("utf-8")).digest())
cipher_suite = Fernet(_fernet_key)


def encrypt_pii(plain_text):
    if plain_text is None:
        return ""
    text = str(plain_text).strip()
    if not text:
        return ""
    if text.startswith("gAAAAAB"):
        return text
    return cipher_suite.encrypt(text.encode("utf-8")).decode("utf-8")


def decrypt_pii(cipher_text):
    if cipher_text is None:
        return ""
    text = str(cipher_text).strip()
    if not text:
        return ""
    try:
        return cipher_suite.decrypt(text.encode("utf-8")).decode("utf-8")
    except Exception:
        return text


def mask_name(name_str):
    """복호화된 실명을 '홍*동' 형태로 마스킹"""
    s = str(name_str or "").strip()
    if not s or s == "-" or "*" in s:
        return s
    length = len(s)
    if length == 1:
        return "*"
    if length == 2:
        return s[0] + "*"
    return s[0] + ("*" * (length - 2)) + s[-1]


def resolve_updated_name(submitted_name, existing_cipher_name):
    """
    수정 화면에서 '홍*동' 상태 그대로 저장 시 기존 암호화 실명을 보존하고,
    새 이름이 입력된 경우에만 새 이름을 암호화하여 반환
    """
    raw_input = str(submitted_name or "").strip()
    existing_raw = str(existing_cipher_name or "").strip()
    existing_plain = decrypt_pii(existing_raw)

    if not raw_input:
        return existing_raw if existing_raw.startswith("gAAAAAB") else encrypt_pii(existing_plain)

    if "*" in raw_input or (existing_plain and raw_input == mask_name(existing_plain)):
        return existing_raw if existing_raw.startswith("gAAAAAB") else encrypt_pii(existing_plain)

    return encrypt_pii(raw_input)


def get_target_months():
    now = datetime.now()
    curr_m = f"{now.month}월"
    next_m = "1월" if now.month == 12 else f"{now.month + 1}월"
    return curr_m, next_m


def get_spreadsheet_doc():
    scope = [
        "https://spreadsheets.google.com/feeds",
        "https://www.googleapis.com/auth/drive"
    ]
    creds_path = os.environ.get("GOOGLE_CREDENTIALS_PATH", "credentials.json")
    creds = ServiceAccountCredentials.from_json_keyfile_name(creds_path, scope)
    client_gs = gspread.authorize(creds)
    return client_gs.open("automation")


def get_google_sheet(sheet_name, doc=None):
    if doc is None:
        doc = get_spreadsheet_doc()

    try:
        sheet = doc.worksheet(sheet_name)
    except Exception:
        sheet = doc.add_worksheet(title=sheet_name, rows=1000, cols=12)
        sheet.append_row(["업체명", "이름", "성별", "연락처", "생년월일", "이메일", "점검일자", "점검시간", "상태", "비고"])

    return sheet


def _fetch_company_month_schedules(doc, target_month, company_name):
    try:
        sheet = doc.worksheet(target_month)
    except Exception:
        return []

    records = sheet.get_all_records()
    result = []
    for idx, raw_row in enumerate(records, start=2):
        row = {str(k).strip(): v for k, v in raw_row.items()}
        if str(row.get("업체명", "")).strip() == company_name:
            dec_name = decrypt_pii(row.get("이름", ""))
            dec_phone = decrypt_pii(row.get("연락처", ""))
            dec_birth = decrypt_pii(row.get("생년월일", ""))
            dec_email = decrypt_pii(row.get("이메일", ""))

            result.append({
                "row_index": idx,
                "업체명": company_name,
                "이름": mask_name(dec_name),
                "성별": str(row.get("성별", "")).strip(),
                "연락처": mask_phone(dec_phone),
                "raw_phone": dec_phone,
                "생년월일": format_birthdate(dec_birth),
                "raw_birth": dec_birth,
                "이메일": dec_email,
                "raw_email": dec_email,
                "점검일자": str(row.get("점검일자", "")).strip(),
                "점검시간": str(row.get("점검시간", "")).strip(),
                "상태": str(row.get("상태", "")).strip(),
                "비고": str(row.get("비고", "")).strip()
            })
    return result


def _format_admin_schedule_records(records):
    formatted_records = []
    for idx, raw_row in enumerate(records, start=2):
        row = {str(k).strip(): v for k, v in raw_row.items()}
        dec_name = decrypt_pii(row.get("이름", ""))
        masked_name = mask_name(dec_name)
        dec_birth = decrypt_pii(row.get("생년월일", ""))
        dec_phone = decrypt_pii(row.get("연락처", ""))
        dec_email = decrypt_pii(row.get("이메일", ""))
        note_val = str(row.get("비고", "")).strip()

        if "[추가확인필요]" in note_val or ("신규 엔지니어(" in note_val and "[추가확인완료]" not in note_val):
            confirm_type = "add"
        elif "[수정확인필요]" in note_val or ("정보 수정됨" in note_val and "[수정확인완료]" not in note_val):
            confirm_type = "edit"
        else:
            confirm_type = ""

        # 확인완료된 일반 로그의 비고 문자열 내 실명도 함께 마스킹 처리
        display_note = note_val
        if not confirm_type and dec_name and len(dec_name) >= 2 and dec_name in display_note:
            display_note = display_note.replace(dec_name, masked_name)

        item = {
            "row_index": idx,
            "업체명": str(row.get("업체명", "")).strip(),
            "이름": masked_name,
            "성별": str(row.get("성별", "")).strip(),
            "생년월일": format_birthdate(dec_birth),
            "이메일": dec_email,
            "연락처": format_phone(dec_phone),
            "점검일자": str(row.get("점검일자", "")).strip(),
            "점검시간": str(row.get("점검시간", "")).strip(),
            "상태": str(row.get("상태", "")).strip(),
            "비고": display_note,
            "confirm_type": confirm_type
        }
        # 출입 보안 신청 확인이 필요한 신규/수정 건에 한해서만 확인 팝업용 실명 제공
        if confirm_type in ("add", "edit"):
            item["실명"] = dec_name

        formatted_records.append(item)
    return formatted_records


def _fetch_admin_month_schedules(doc, target_month):
    try:
        sheet = doc.worksheet(target_month)
    except Exception:
        return []
    return _format_admin_schedule_records(sheet.get_all_records())


def _fetch_admin_companies(doc):
    company_sheet = get_google_sheet("업체", doc=doc)
    records = company_sheet.get_all_records()
    companies = []
    for idx, raw_row in enumerate(records, start=2):
        row = {str(k).strip(): v for k, v in raw_row.items()}
        raw_pin = str(row.get("PIN", row.get("비밀번호", ""))).strip()
        companies.append({
            "row_index": idx,
            "업체명": str(row.get("업체명", "")).strip(),
            "PIN": decrypt_pii(raw_pin),
            "점검시각": str(row.get("점검시각", "")).strip(),
            "비고": str(row.get("비고", "")).strip()
        })
    return companies


def mask_phone(phone_str):
    phone = str(phone_str).replace("-", "").strip()
    if len(phone) == 10 and phone.startswith("10"):
        phone = "0" + phone
    if len(phone) == 11:
        return f"{phone[:3]}-****-{phone[7:]}"
    elif len(phone) == 10:
        return f"{phone[:3]}-***-{phone[6:]}"
    return phone


def format_phone(phone_str):
    phone = str(phone_str).replace("-", "").strip()
    if len(phone) == 10 and phone.startswith("10"):
        phone = "0" + phone
    if len(phone) == 11:
        return f"{phone[:3]}-{phone[3:7]}-{phone[7:]}"
    elif len(phone) == 10:
        return f"{phone[:3]}-{phone[3:6]}-{phone[6:]}"
    return str(phone_str).strip()


def format_birthdate(birth_str):
    birth = str(birth_str).replace("-", "").strip()
    if len(birth) == 8:
        return f"{birth[:4]}-{birth[4:6]}-{birth[6:]}"
    return birth_str


def normalize_company_name(company_str):
    name = str(company_str or "").strip()
    if not name:
        return ""
    if name in ("펜타링크(주)", "펜타링크"):
        return "펜타린크(주)"
    return name.replace("펜타링크", "펜타린크")


# ==================== [1] 통합 진입점 및 일반 사용자 라우트 ====================

@app.route("/")
def index():
    now = datetime.now()
    current_m = f"{now.month}월"
    next_m = f"{(now + relativedelta(months=1)).month}월"
    return render_template("index.html", current_month=current_m, next_month=next_m)


@app.route("/check-schedule", methods=["POST"])
def check_schedule():
    client_ip = _get_client_ip()
    allowed, wait_sec = check_rate_limit(client_ip)
    if not allowed:
        mins, secs = divmod(wait_sec, 60)
        return jsonify({
            "status": "error",
            "message": f"로그인 시도 횟수를 초과했습니다. {mins}분 {secs}초 후 다시 시도해주세요."
        }), 429

    data = request.get_json(silent=True) or {}
    pin = str(data.get("pin", "")).strip()

    if not pin:
        return jsonify({"status": "error", "message": "PIN 번호를 입력해주세요."})

    try:
        doc = get_spreadsheet_doc()
        company_sheet = get_google_sheet("업체", doc=doc)
        raw_records = company_sheet.get_all_records()

        matched_company = None
        fixed_time = ""
        for raw_row in raw_records:
            row = {str(k).strip(): v for k, v in raw_row.items()}
            raw_sheet_pin = str(row.get("PIN", row.get("비밀번호", ""))).strip()
            sheet_pin = decrypt_pii(raw_sheet_pin).strip()
            sheet_comp = str(row.get("업체명", "")).strip()

            if not sheet_pin:
                continue

            is_exact_match = hmac.compare_digest(sheet_pin.encode("utf-8"), pin.encode("utf-8"))
            is_6digit_match = (
                sheet_pin.isdigit()
                and pin.isdigit()
                and len(pin) == 6
                and hmac.compare_digest(sheet_pin.zfill(6).encode("utf-8"), pin.encode("utf-8"))
            )

            if is_exact_match or is_6digit_match:
                matched_company = sheet_comp
                fixed_time = str(row.get("점검시각", "")).strip()
                break

        if not matched_company:
            record_login_failure(client_ip)
            return jsonify({"status": "error", "message": "일치하는 PIN 번호가 없습니다."})

        clear_login_failures(client_ip)

        if matched_company.lower() in ("관리자", "admin"):
            session["admin_logged_in"] = True
            new_csrf = get_csrf_token()
            session.modified = True
            return jsonify({
                "status": "admin_success",
                "redirect": url_for("admin_page"),
                "csrf_token": new_csrf
            })

        current_month, next_month = get_target_months()
        curr_schedules = _fetch_company_month_schedules(doc, current_month, matched_company)
        next_schedules = _fetch_company_month_schedules(doc, next_month, matched_company)

        if not curr_schedules and not next_schedules:
            return jsonify({"status": "error", "message": "등록된 점검 일정이 없습니다."})

        session["company_name"] = matched_company
        new_csrf = get_csrf_token()
        session.modified = True

        return jsonify({
            "status": "success",
            "company_name": matched_company,
            "fixed_time": fixed_time,
            "current_month": current_month,
            "next_month": next_month,
            "schedules_by_month": {
                current_month: curr_schedules,
                next_month: next_schedules
            },
            "csrf_token": new_csrf
        })

    except Exception as e:
        return safe_error_response("check_schedule", e, "일정 조회 중 서버 오류가 발생했습니다.")


@app.route("/keep-alive", methods=["POST"])
def keep_alive():
    session.modified = True
    return jsonify({"status": "ok"})


@app.route("/logout", methods=["POST"])
def logout():
    data = request.get_json(silent=True) or {}
    role = str(data.get("role", "")).strip()

    if role == "admin":
        session.pop("admin_logged_in", None)
    elif role == "user":
        session.pop("company_name", None)
        session.pop("target_month", None)
    else:
        session.pop("admin_logged_in", None)
        session.pop("company_name", None)
        session.pop("target_month", None)

    new_csrf = get_csrf_token()
    session.modified = True
    return jsonify({"status": "success", "message": "로그아웃되었습니다.", "csrf_token": new_csrf})


@app.route("/confirm-schedule", methods=["POST"])
def confirm_schedule():
    # [보안 조치 2] 클라이언트가 보낸 company_name을 무시하고 서버 세션의 업체명만 신뢰
    company_name = session.get("company_name")
    if not company_name:
        return jsonify({"status": "error", "message": "인증 세션이 만료되었습니다. 다시 로그인해주세요."}), 401

    data = request.get_json(silent=True) or {}
    target_month = str(data.get("target_month", "")).strip()
    change_type = str(data.get("change_type", "")).strip()
    row_index = data.get("row_index")
    person_data = data.get("person_data") or {}
    target_engineer_name = str(data.get("target_engineer_name", "")).strip()
    reschedule_data = data.get("reschedule_data") or {}

    if target_month not in VALID_MONTH_SHEETS:
        return jsonify({"status": "error", "message": "유효하지 않은 월 시트입니다."}), 400

    try:
        sheet = get_google_sheet(target_month)
        records = sheet.get_all_records()
        headers = sheet.row_values(1)
        col_idx_map = {col_name.strip(): i + 1 for i, col_name in enumerate(headers)}

        def find_target_row():
            if row_index is not None:
                try:
                    target_idx = int(row_index)
                except (ValueError, TypeError):
                    return None
                if 2 <= target_idx <= len(records) + 1:
                    row = records[target_idx - 2]
                    if str(row.get("업체명", "")).strip() == company_name:
                        return target_idx
                return None
            for idx, row in enumerate(records, start=2):
                if str(row.get("업체명", "")).strip() == company_name:
                    dec_row_name = decrypt_pii(row.get("이름", ""))
                    if target_engineer_name in (dec_row_name, mask_name(dec_row_name)):
                        return idx
            return None

        def is_finalized(row_num):
            cur_status = str(records[row_num - 2].get("상태", "")).strip()
            return cur_status in ("일정확인완료", "일정변경완료")

        if change_type in ("confirm_engineer", "confirm_all"):
            target_row_num = find_target_row()
            if target_row_num:
                if is_finalized(target_row_num):
                    return jsonify({"status": "error", "message": "이미 확정 처리된 일정입니다."})
                if "상태" in col_idx_map:
                    sheet.update_cell(target_row_num, col_idx_map["상태"], "일정확인완료")
                return jsonify({"status": "success", "message": "해당 엔지니어의 일정이 확인 완료되었습니다."})
            elif change_type == "confirm_all":
                for idx, row in enumerate(records, start=2):
                    if str(row.get("업체명", "")).strip() == company_name and not is_finalized(idx):
                        if "상태" in col_idx_map:
                            sheet.update_cell(idx, col_idx_map["상태"], "일정확인완료")
                return jsonify({"status": "success", "message": "전체 일정이 확인 완료되었습니다."})
            else:
                return jsonify({"status": "error", "message": "대상 엔지니어 일정을 찾지 못했습니다."})

        elif change_type == "add_engineer":
            if not data.get("privacy_agreed"):
                return jsonify({"status": "error", "message": "개인정보 수집·이용 및 대리 입력 사전 동의 확인이 필요합니다."}), 400

            name = str(person_data.get("name", "")).strip()
            gender = str(person_data.get("gender", "")).strip()
            phone_digits = re.sub(r"[^0-9]", "", str(person_data.get("phone", "")))
            birth = str(person_data.get("birth", "")).strip()
            email = str(person_data.get("email", "")).strip()

            if not all([name, birth, email]) or gender not in ("남", "여"):
                return jsonify({"status": "error", "message": "엔지니어 필수 정보를 올바르게 입력해주세요."}), 400
            if not re.fullmatch(r"01[016789]\d{8}", phone_digits):
                return jsonify({"status": "error", "message": "연락처는 010으로 시작하는 숫자 11자리로 입력해주세요."}), 400

            default_date, default_time = "", ""
            existing_statuses = []
            for row in records:
                if str(row.get("업체명", "")).strip() == company_name:
                    if not default_date:
                        default_date = str(row.get("점검일자", "")).strip()
                    if not default_time:
                        default_time = str(row.get("점검시간", "")).strip()
                    existing_statuses.append(str(row.get("상태", "")).strip())

            if "일정변경완료" in existing_statuses:
                new_status = "일정변경완료"
            elif "일정확인완료" in existing_statuses:
                new_status = "일정확인완료"
            else:
                new_status = "확인대기"

            note_prefix = "[추가확인필요] "

            new_row = [""] * len(headers)
            if "업체명" in col_idx_map: new_row[col_idx_map["업체명"] - 1] = company_name
            if "이름" in col_idx_map: new_row[col_idx_map["이름"] - 1] = encrypt_pii(name)
            if "성별" in col_idx_map: new_row[col_idx_map["성별"] - 1] = gender
            if "연락처" in col_idx_map: new_row[col_idx_map["연락처"] - 1] = encrypt_pii(phone_digits)
            if "생년월일" in col_idx_map: new_row[col_idx_map["생년월일"] - 1] = encrypt_pii(birth)
            if "이메일" in col_idx_map: new_row[col_idx_map["이메일"] - 1] = encrypt_pii(email)
            if "점검일자" in col_idx_map: new_row[col_idx_map["점검일자"] - 1] = default_date
            if "점검시간" in col_idx_map: new_row[col_idx_map["점검시간"] - 1] = default_time
            if "상태" in col_idx_map: new_row[col_idx_map["상태"] - 1] = new_status

            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            if "비고" in col_idx_map:
                new_row[col_idx_map["비고"] - 1] = f"{note_prefix}[{now_str}] 신규 엔지니어({mask_name(name)}) 추가됨"

            sheet.append_row(new_row)
            return jsonify({"status": "success", "message": "엔지니어가 추가되었습니다."})

        elif change_type == "edit_engineer":
            if not data.get("privacy_agreed"):
                return jsonify({"status": "error", "message": "개인정보 수집·이용 및 대리 입력 사전 동의 확인이 필요합니다."}), 400

            target_row_num = find_target_row()
            if not target_row_num:
                return jsonify({"status": "error", "message": "수정할 엔지니어를 찾지 못했습니다."})

            name = str(person_data.get("name", "")).strip()
            gender = str(person_data.get("gender", "")).strip()
            phone_digits = re.sub(r"[^0-9]", "", str(person_data.get("phone", "")))
            birth = str(person_data.get("birth", "")).strip()
            email = str(person_data.get("email", "")).strip()

            if not all([name, birth, email]) or gender not in ("남", "여"):
                return jsonify({"status": "error", "message": "수정할 정보를 모두 올바르게 입력해주세요."}), 400
            if not re.fullmatch(r"01[016789]\d{8}", phone_digits):
                return jsonify({"status": "error", "message": "연락처는 010으로 시작하는 숫자 11자리로 입력해주세요."}), 400

            existing_row = records[target_row_num - 2]
            final_enc_name = resolve_updated_name(name, existing_row.get("이름", ""))
            final_masked_name = mask_name(decrypt_pii(final_enc_name))

            if "이름" in col_idx_map: sheet.update_cell(target_row_num, col_idx_map["이름"], final_enc_name)
            if "성별" in col_idx_map: sheet.update_cell(target_row_num, col_idx_map["성별"], gender)
            if "연락처" in col_idx_map: sheet.update_cell(target_row_num, col_idx_map["연락처"], encrypt_pii(phone_digits))
            if "생년월일" in col_idx_map: sheet.update_cell(target_row_num, col_idx_map["생년월일"], encrypt_pii(birth))
            if "이메일" in col_idx_map: sheet.update_cell(target_row_num, col_idx_map["이메일"], encrypt_pii(email))

            if "비고" in col_idx_map:
                orig_note = str(existing_row.get("비고", "")).strip()
                prefix = "[추가확인필요] " if "[추가확인필요]" in orig_note else "[수정확인필요] "
                now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                sheet.update_cell(target_row_num, col_idx_map["비고"], f"{prefix}[{now_str}] 엔지니어({final_masked_name}) 정보 수정됨")
            return jsonify({"status": "success", "message": "엔지니어 정보가 수정되었습니다."})

        elif change_type == "delete_engineer":
            company_rows = [r for r in records if str(r.get("업체명", "")).strip() == company_name]
            if len(company_rows) <= 1:
                return jsonify({"status": "error", "message": "최소 1명의 엔지니어 일정이 유지되어야 하므로 삭제할 수 없습니다."})

            target_row_num = find_target_row()
            if not target_row_num:
                return jsonify({"status": "error", "message": "삭제할 엔지니어를 찾지 못했습니다."})

            sheet.delete_rows(target_row_num)
            return jsonify({"status": "success", "message": "엔지니어가 삭제되었습니다."})

        elif change_type == "add_note":
            note_content = str(data.get("note_content", "")).strip()
            if not note_content:
                return jsonify({"status": "error", "message": "전달 내용을 입력해주세요."}), 400

            for idx, row in enumerate(records, start=2):
                if str(row.get("업체명", "")).strip() == company_name:
                    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    current_note = str(row.get("비고", "")).strip()
                    new_note = f"[{now_str}] {note_content} ({current_note})" if current_note else f"[{now_str}] {note_content}"
                    if "비고" in col_idx_map:
                        sheet.update_cell(idx, col_idx_map["비고"], new_note)
            return jsonify({"status": "success", "message": "비고가 등록되었습니다."})

        elif change_type == "request_reschedule":
            req_date = str(reschedule_data.get("date", "")).strip()
            req_time = str(reschedule_data.get("time", "")).strip()
            req_reason = str(reschedule_data.get("reason", "")).strip()

            if not all([req_date, req_time]):
                return jsonify({"status": "error", "message": "희망 일자와 시간을 모두 입력해주세요."}), 400

            target_row_num = find_target_row()
            if not target_row_num:
                return jsonify({"status": "error", "message": "일정 변경을 요청할 엔지니어를 찾지 못했습니다."})
            if is_finalized(target_row_num):
                return jsonify({"status": "error", "message": "이미 확정된 일정은 변경 요청할 수 없습니다."})

            current_note = str(records[target_row_num - 2].get("비고", "")).strip()
            if "상태" in col_idx_map:
                sheet.update_cell(target_row_num, col_idx_map["상태"], "일정변경요청")
            if "비고" in col_idx_map:
                reason_text = req_reason if req_reason else "사유 미입력"
                new_note = f"[일정변경요청] 희망일시: {req_date} {req_time} / 사유: {reason_text}"
                if current_note:
                    new_note += f" ({current_note})"
                sheet.update_cell(target_row_num, col_idx_map["비고"], new_note)
            return jsonify({"status": "success", "message": "해당 엔지니어의 일정 변경 요청이 접수되었습니다."})

        return jsonify({"status": "error", "message": "지원하지 않는 요청 유형입니다."}), 400

    except Exception as e:
        return safe_error_response("confirm_schedule", e)


# ==================== [2] 관리자용 라우트 (/admin) ====================

@app.route("/admin")
def admin_page():
    if not session.get("admin_logged_in"):
        return redirect(url_for("index"))

    now = datetime.now()
    current_m = f"{now.month}월"
    next_m = f"{(now + relativedelta(months=1)).month}월"
    return render_template("admin.html", current_month=current_m, next_month=next_m)


@app.route("/admin/init-data", methods=["GET"])
def admin_init_data():
    try:
        current_month, next_month = get_target_months()
        doc = get_spreadsheet_doc()
        return jsonify({
            "status": "success",
            "current_month": current_month,
            "next_month": next_month,
            "schedules_by_month": {
                current_month: _fetch_admin_month_schedules(doc, current_month),
                next_month: _fetch_admin_month_schedules(doc, next_month)
            },
            "companies": _fetch_admin_companies(doc)
        })
    except Exception as e:
        return safe_error_response("admin_init_data", e, "초기 데이터를 불러오는 중 오류가 발생했습니다.")


@app.route("/admin/get-schedules", methods=["POST"])
def admin_get_schedules():
    data = request.get_json(silent=True) or {}
    target_month = str(data.get("target_month", "")).strip()
    if target_month not in VALID_MONTH_SHEETS:
        return jsonify({"status": "error", "message": "유효하지 않은 월 시트입니다."}), 400

    try:
        sheet = get_google_sheet(target_month)
        formatted_records = _format_admin_schedule_records(sheet.get_all_records())
        return jsonify({"status": "success", "schedules": formatted_records})
    except Exception as e:
        return safe_error_response("admin_get_schedules", e, "시트 데이터를 불러오는 중 오류가 발생했습니다.")


@app.route("/admin/confirm-added-engineer", methods=["POST"])
def admin_confirm_added_engineer():
    data = request.get_json(silent=True) or {}
    target_month = str(data.get("target_month", "")).strip()
    row_index = data.get("row_index")
    admin_password = str(data.get("admin_password", "")).strip()

    if target_month not in VALID_MONTH_SHEETS:
        return jsonify({"status": "error", "message": "유효하지 않은 월 시트입니다."}), 400

    try:
        row_index = int(row_index)
        if row_index < 2:
            return jsonify({"status": "error", "message": "유효하지 않은 행 번호입니다."}), 400
    except (ValueError, TypeError):
        return jsonify({"status": "error", "message": "유효하지 않은 행 번호입니다."}), 400

    try:
        doc = get_spreadsheet_doc()

        # 관리자 암호 재확인
        if admin_password:
            company_sheet = get_google_sheet("업체", doc=doc)
            for raw_row in company_sheet.get_all_records():
                row = {str(k).strip(): v for k, v in raw_row.items()}
                comp = str(row.get("업체명", "")).strip().lower()
                if comp in ("관리자", "admin"):
                    stored_admin_pin = decrypt_pii(str(row.get("PIN", row.get("비밀번호", ""))).strip())
                    if stored_admin_pin and not hmac.compare_digest(stored_admin_pin.encode("utf-8"), admin_password.encode("utf-8")):
                        return jsonify({"status": "error", "message": "관리자 암호가 일치하지 않습니다."}), 403
                    break

        sheet = get_google_sheet(target_month, doc=doc)
        records = sheet.get_all_records()
        if row_index > len(records) + 1:
            return jsonify({"status": "error", "message": "대상 행을 찾을 수 없습니다."}), 404

        headers = sheet.row_values(1)
        col_idx_map = {col_name.strip(): i + 1 for i, col_name in enumerate(headers)}

        # 확인 완료 시 기재된 개인정보(성별, 생년월일, 이메일, 연락처) 즉시 삭제 (암호화된 이름은 유지)
        for pii_col in ("성별", "생년월일", "이메일", "연락처"):
            if pii_col in col_idx_map:
                sheet.update_cell(row_index, col_idx_map[pii_col], "")

        # 비고 플래그 전환 ([추가확인필요] -> [추가확인완료]) 및 비고 내 실명 마스킹 정리
        if "비고" in col_idx_map:
            target_rec = records[row_index - 2]
            dec_name = decrypt_pii(target_rec.get("이름", ""))
            current_note = str(target_rec.get("비고", "")).strip()
            updated_note = current_note.replace("[추가확인필요]", "[추가확인완료]").replace("[수정확인필요]", "[수정확인완료]")
            if dec_name and len(dec_name) >= 2 and dec_name in updated_note:
                updated_note = updated_note.replace(dec_name, mask_name(dec_name))
            if "[추가확인완료]" not in updated_note and "[수정확인완료]" not in updated_note:
                updated_note = f"[추가확인완료] {updated_note}".strip()
            sheet.update_cell(row_index, col_idx_map["비고"], updated_note)

        return jsonify({
            "status": "success",
            "message": "추가 엔지니어 확인 완료 및 기재된 개인정보가 삭제되었습니다."
        })
    except Exception as e:
        return safe_error_response("admin_confirm_added_engineer", e)


@app.route("/admin/process-reschedule", methods=["POST"])
def admin_process_reschedule():
    data = request.get_json(silent=True) or {}
    target_month = str(data.get("target_month", "")).strip()
    row_index = data.get("row_index")
    company_name = str(data.get("company_name", "")).strip()
    action = str(data.get("action", "")).strip()

    if target_month not in VALID_MONTH_SHEETS or action not in ("approve", "reject"):
        return jsonify({"status": "error", "message": "잘못된 요청 파라미터입니다."}), 400

    try:
        sheet = get_google_sheet(target_month)
        records = sheet.get_all_records()
        headers = sheet.row_values(1)
        col_idx_map = {col_name.strip(): i + 1 for i, col_name in enumerate(headers)}

        for idx, row in enumerate(records, start=2):
            is_target = (row_index and idx == int(row_index)) or (not row_index and str(row.get("업체명", "")).strip() == company_name)
            if is_target:
                if action == "approve":
                    note = str(row.get("비고", ""))
                    if "희망일시:" in note:
                        try:
                            part = note.split("희망일시:")[1].split("/")[0].strip()
                            req_date, req_time = part.split(" ")
                            if "점검일자" in col_idx_map:
                                sheet.update_cell(idx, col_idx_map["점검일자"], req_date)
                            if "점검시간" in col_idx_map:
                                sheet.update_cell(idx, col_idx_map["점검시간"], req_time)
                        except Exception:
                            pass

                    if "상태" in col_idx_map:
                        sheet.update_cell(idx, col_idx_map["상태"], "일정변경완료")
                elif action == "reject":
                    if "상태" in col_idx_map:
                        sheet.update_cell(idx, col_idx_map["상태"], "확인대기")

        return jsonify({"status": "success", "message": "처리가 완료되었습니다."})
    except Exception as e:
        return safe_error_response("admin_process_reschedule", e)


@app.route("/admin/edit-schedule", methods=["POST"])
def admin_edit_schedule():
    data = request.get_json(silent=True) or {}
    target_month = str(data.get("target_month", "")).strip()
    row_index = data.get("row_index")
    updated_data = data.get("updated_data") or {}

    if target_month not in VALID_MONTH_SHEETS:
        return jsonify({"status": "error", "message": "유효하지 않은 월 시트입니다."}), 400

    try:
        row_index = int(row_index)
        if row_index < 2:
            return jsonify({"status": "error", "message": "유효하지 않은 행 번호입니다."}), 400
    except (ValueError, TypeError):
        return jsonify({"status": "error", "message": "유효하지 않은 행 번호입니다."}), 400

    try:
        sheet = get_google_sheet(target_month)
        records = sheet.get_all_records()
        headers = sheet.row_values(1)
        col_idx_map = {col_name.strip(): i + 1 for i, col_name in enumerate(headers)}

        existing_raw_name = ""
        if 2 <= row_index <= len(records) + 1:
            existing_raw_name = records[row_index - 2].get("이름", "")

        if "업체명" in col_idx_map and "업체명" in updated_data:
            sheet.update_cell(row_index, col_idx_map["업체명"], str(updated_data["업체명"]).strip())
        if "이름" in col_idx_map and "이름" in updated_data:
            final_enc_name = resolve_updated_name(updated_data["이름"], existing_raw_name)
            sheet.update_cell(row_index, col_idx_map["이름"], final_enc_name)
        if "이메일" in col_idx_map and "이메일" in updated_data:
            sheet.update_cell(row_index, col_idx_map["이메일"], encrypt_pii(updated_data["이메일"]))
        if "점검일자" in col_idx_map and "점검일자" in updated_data:
            sheet.update_cell(row_index, col_idx_map["점검일자"], str(updated_data["점검일자"]).strip())
        if "점검시간" in col_idx_map and "점검시간" in updated_data:
            sheet.update_cell(row_index, col_idx_map["점검시간"], str(updated_data["점검시간"]).strip())
        if "상태" in col_idx_map and "상태" in updated_data:
            sheet.update_cell(row_index, col_idx_map["상태"], str(updated_data["상태"]).strip())
        if "비고" in col_idx_map and "비고" in updated_data:
            sheet.update_cell(row_index, col_idx_map["비고"], str(updated_data["비고"]).strip())

        return jsonify({"status": "success", "message": "데이터가 성공적으로 수정되었습니다."})
    except Exception as e:
        return safe_error_response("admin_edit_schedule", e)


@app.route("/admin/delete-schedules", methods=["POST"])
def admin_delete_schedules():
    data = request.get_json(silent=True) or {}
    target_month = str(data.get("target_month", "")).strip()
    row_indices = data.get("row_indices", [])

    if target_month not in VALID_MONTH_SHEETS or not row_indices:
        return jsonify({"status": "error", "message": "삭제할 일정을 선택해주세요."}), 400

    try:
        sheet = get_google_sheet(target_month)

        valid_indices = sorted({int(idx) for idx in row_indices if int(idx) >= 2}, reverse=True)
        if not valid_indices:
            return jsonify({"status": "error", "message": "유효한 삭제 대상 행이 없습니다."})

        ranges = []
        end_idx = start_idx = valid_indices[0]
        for idx in valid_indices[1:]:
            if idx == start_idx - 1:
                start_idx = idx
            else:
                ranges.append((start_idx, end_idx))
                end_idx = start_idx = idx
        ranges.append((start_idx, end_idx))

        for s_idx, e_idx in ranges:
            if s_idx == e_idx:
                sheet.delete_rows(s_idx)
            else:
                sheet.delete_rows(s_idx, e_idx)

        return jsonify({
            "status": "success",
            "message": f"선택한 {len(valid_indices)}건의 일정이 삭제되었습니다."
        })
    except Exception as e:
        return safe_error_response("admin_delete_schedules", e)


# ==================== [3] 일정 일괄 등록 라우트 (중복 방지 덮어쓰기 지원) ====================

@app.route("/admin/save-ocr-batch", methods=["POST"])
def admin_save_ocr_batch():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"status": "error", "message": "요청 데이터가 없습니다."}), 400

    default_month = str(data.get("target_month", "")).strip()
    rows = data.get("rows", [])
    overwrite_confirmed = bool(data.get("overwrite_confirmed", False))

    if not rows:
        return jsonify({"status": "error", "message": "저장할 데이터가 없습니다."})

    try:
        grouped_rows = {}
        for item in rows:
            check_date = str(item.get("점검일자", "")).strip()
            m = re.match(r"^\d{4}-(\d{1,2})-\d{1,2}$", check_date)
            actual_month = f"{int(m.group(1))}월" if m else default_month

            if actual_month not in VALID_MONTH_SHEETS:
                continue
            grouped_rows.setdefault(actual_month, []).append(item)

        if not grouped_rows:
            return jsonify({"status": "error", "message": "유효한 대상 월 시트가 없습니다."}), 400

        # 1단계: 대상 월 시트에 기존 데이터가 있는지 사전 확인
        existing_info = {}
        for sheet_month in grouped_rows.keys():
            sheet = get_google_sheet(sheet_month)
            existing_records = sheet.get_all_records()
            if len(existing_records) > 0:
                existing_info[sheet_month] = len(existing_records)

        if existing_info and not overwrite_confirmed:
            detail_str = ", ".join([f"[{m}] {cnt}건" for m, cnt in existing_info.items()])
            return jsonify({
                "status": "confirm_overwrite",
                "message": f"이미 등록된 데이터가 존재합니다 ({detail_str}).\n기존 데이터를 모두 삭제한 뒤 새 일정으로 일괄 등록하시겠습니까?"
            })

        # 2단계: 확인 완료 시 기존 데이터 일괄 삭제 후 신규 데이터 삽입 (이름 암호화 적용)
        saved_summary = []
        default_headers = ["업체명", "이름", "성별", "연락처", "생년월일", "이메일", "점검일자", "점검시간", "상태", "비고"]

        for sheet_month, month_items in grouped_rows.items():
            sheet = get_google_sheet(sheet_month)
            headers = sheet.row_values(1)

            if not headers:
                headers = default_headers
                sheet.append_row(headers)

            total_rows = len(sheet.get_all_values())
            if total_rows >= 2:
                sheet.delete_rows(2, total_rows)

            col_idx_map = {col_name.strip(): i + 1 for i, col_name in enumerate(headers)}
            rows_to_append = []

            for item in month_items:
                new_row = [""] * len(headers)
                if "업체명" in col_idx_map:
                    new_row[col_idx_map["업체명"] - 1] = normalize_company_name(item.get("업체명", ""))
                if "이름" in col_idx_map:
                    new_row[col_idx_map["이름"] - 1] = encrypt_pii(item.get("이름", ""))
                if "점검일자" in col_idx_map:
                    new_row[col_idx_map["점검일자"] - 1] = str(item.get("점검일자", "")).strip()
                if "점검시간" in col_idx_map:
                    new_row[col_idx_map["점검시간"] - 1] = str(item.get("점검시간", "")).strip()
                if "상태" in col_idx_map:
                    new_row[col_idx_map["상태"] - 1] = "확인대기"
                if "비고" in col_idx_map:
                    new_row[col_idx_map["비고"] - 1] = ""

                rows_to_append.append(new_row)

            if rows_to_append:
                sheet.append_rows(rows_to_append, value_input_option="USER_ENTERED")
                saved_summary.append(f"[{sheet_month}] {len(rows_to_append)}건")

        return jsonify({
            "status": "success",
            "message": f"✅ 일괄 등록 완료: {', '.join(saved_summary)}"
        })

    except Exception as e:
        return safe_error_response("admin_save_ocr_batch", e)


# ==================== [4] 업체 관리 라우트 ====================

@app.route("/admin/get-companies", methods=["GET"])
def admin_get_companies():
    try:
        sheet = get_google_sheet("업체")
        records = sheet.get_all_records()
        formatted = []
        for idx, raw_row in enumerate(records, start=2):
            row = {str(k).strip(): v for k, v in raw_row.items()}
            raw_pin = str(row.get("PIN", row.get("비밀번호", ""))).strip()
            formatted.append({
                "row_index": idx,
                "업체명": str(row.get("업체명", "")).strip(),
                "PIN": decrypt_pii(raw_pin),
                "점검시각": str(row.get("점검시각", "")).strip(),
                "비고": str(row.get("비고", "")).strip()
            })
        return jsonify({"status": "success", "companies": formatted})
    except Exception as e:
        return safe_error_response("admin_get_companies", e)


@app.route("/admin/edit-company", methods=["POST"])
def admin_edit_company():
    data = request.get_json(silent=True) or {}
    row_index = data.get("row_index")
    updated_data = data.get("updated_data") or {}
    comp_name = str(updated_data.get("업체명", "")).strip()
    new_pin = str(updated_data.get("PIN", "")).strip()

    try:
        row_index = int(row_index)
        if row_index < 2:
            return jsonify({"status": "error", "message": "유효하지 않은 행 번호입니다."}), 400
    except (ValueError, TypeError):
        return jsonify({"status": "error", "message": "유효하지 않은 행 번호입니다."}), 400

    if comp_name.lower() not in ("관리자", "admin") and not re.fullmatch(r"\d{6}", new_pin):
        return jsonify({"status": "error", "message": "업체 접속 PIN 번호를 확인해주세요."})

    try:
        sheet = get_google_sheet("업체")
        records = sheet.get_all_records()
        headers = sheet.row_values(1)
        col_idx_map = {col_name.strip(): i + 1 for i, col_name in enumerate(headers)}

        for idx, raw_row in enumerate(records, start=2):
            row = {str(k).strip(): v for k, v in raw_row.items()}
            if idx != row_index:
                existing_pin = decrypt_pii(str(row.get("PIN", row.get("비밀번호", ""))).strip())
                if new_pin and existing_pin == new_pin:
                    return jsonify({"status": "error", "message": f"이미 다른 업체에서 사용 중인 PIN 번호('{new_pin}')입니다."})

        if "업체명" in col_idx_map:
            sheet.update_cell(row_index, col_idx_map["업체명"], comp_name)

        enc_pin = encrypt_pii(new_pin)
        if "PIN" in col_idx_map:
            sheet.update_cell(row_index, col_idx_map["PIN"], enc_pin)
        elif "비밀번호" in col_idx_map:
            sheet.update_cell(row_index, col_idx_map["비밀번호"], enc_pin)

        if "점검시각" in col_idx_map:
            sheet.update_cell(row_index, col_idx_map["점검시각"], str(updated_data.get("점검시각", "")).strip())
        if "비고" in col_idx_map:
            sheet.update_cell(row_index, col_idx_map["비고"], str(updated_data.get("비고", "")).strip())

        return jsonify({"status": "success", "message": "업체 정보가 성공적으로 수정되었습니다."})
    except Exception as e:
        return safe_error_response("admin_edit_company", e)


@app.route("/admin/add-company", methods=["POST"])
def admin_add_company():
    data = request.get_json(silent=True) or {}
    company_name = str(data.get("업체명", "")).strip()
    pin = str(data.get("PIN", "")).strip()
    fixed_time = str(data.get("점검시각", "")).strip()
    note = str(data.get("비고", "")).strip()

    if not company_name or not pin:
        return jsonify({"status": "error", "message": "업체명과 PIN 번호는 필수 입력 항목입니다."})

    if company_name.lower() not in ("관리자", "admin") and not re.fullmatch(r"\d{6}", pin):
        return jsonify({"status": "error", "message": "업체 접속 PIN 번호를 확인해주세요"})

    try:
        sheet = get_google_sheet("업체")
        records = sheet.get_all_records()
        headers = sheet.row_values(1)

        if not headers:
            headers = ["업체명", "PIN", "점검시각", "비고"]
            sheet.append_row(headers)

        for raw_row in records:
            row = {str(k).strip(): v for k, v in raw_row.items()}
            existing_comp = str(row.get("업체명", "")).strip()
            existing_pin = decrypt_pii(str(row.get("PIN", row.get("비밀번호", ""))).strip())
            if existing_comp == company_name:
                return jsonify({"status": "error", "message": f"이미 등록된 업체명('{company_name}')입니다."})
            if existing_pin == pin:
                return jsonify({"status": "error", "message": f"이미 다른 업체에서 사용 중인 PIN 번호('{pin}')입니다."})

        col_idx_map = {col_name.strip(): i + 1 for i, col_name in enumerate(headers)}
        new_row = [""] * len(headers)

        enc_pin = encrypt_pii(pin)
        if "업체명" in col_idx_map:
            new_row[col_idx_map["업체명"] - 1] = company_name
        if "PIN" in col_idx_map:
            new_row[col_idx_map["PIN"] - 1] = enc_pin
        elif "비밀번호" in col_idx_map:
            new_row[col_idx_map["비밀번호"] - 1] = enc_pin
        if "점검시각" in col_idx_map:
            new_row[col_idx_map["점검시각"] - 1] = fixed_time
        if "비고" in col_idx_map:
            new_row[col_idx_map["비고"] - 1] = note

        sheet.append_row(new_row)
        return jsonify({"status": "success", "message": f"[{company_name}] 업체가 신규 등록되었습니다."})
    except Exception as e:
        return safe_error_response("admin_add_company", e)


@app.route("/admin/encrypt-existing-pins", methods=["POST"])
def admin_encrypt_existing_pins():
    try:
        sheet = get_google_sheet("업체")
        headers = [h.strip() for h in sheet.row_values(1)]
        records = sheet.get_all_records()

        pin_col_idx = None
        if "PIN" in headers:
            pin_col_idx = headers.index("PIN") + 1
        elif "비밀번호" in headers:
            pin_col_idx = headers.index("비밀번호") + 1

        if not pin_col_idx:
            return jsonify({"status": "error", "message": "시트에서 PIN 컬럼을 찾을 수 없습니다."})

        cells_to_update = []
        for idx, raw_row in enumerate(records, start=2):
            row = {str(k).strip(): v for k, v in raw_row.items()}
            raw_pin = str(row.get("PIN", row.get("비밀번호", ""))).strip()
            if raw_pin and not raw_pin.startswith("gAAAAAB"):
                cells_to_update.append(gspread.Cell(idx, pin_col_idx, encrypt_pii(raw_pin)))

        if cells_to_update:
            sheet.update_cells(cells_to_update)

        return jsonify({
            "status": "success",
            "message": f"기존 평문 PIN {len(cells_to_update)}건 일괄 암호화 완료!"
        })
    except Exception as e:
        return safe_error_response("admin_encrypt_existing_pins", e)


if __name__ == "__main__":
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(debug=debug_mode)