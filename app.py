import eventlet
eventlet.monkey_patch()

import os, re, sys, gc, json, base64, signal, shutil, threading, time, uuid as uuid_lib, traceback
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from collections import defaultdict

import psutil
import jwt, bcrypt, cloudinary, cloudinary.uploader
from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_socketio import SocketIO
from dotenv import load_dotenv
import requests as http_req
import firebase_admin
from firebase_admin import credentials, messaging

load_dotenv()

# ════════════════════════ Config ════════════════════════
JWT_SECRET = os.environ.get('JWT_SECRET', 'change-me')
TG_TOKEN = os.environ.get('TG_TOKEN', '')
TG_ADMIN_ID = os.environ.get('TG_ADMIN_ID', '')
TG_SECRET = os.environ.get('TG_SECRET', 'change-tg')
FIREBASE_CRED_B64 = os.environ.get('FIREBASE_CRED_B64', '')
MAX_FILE_SIZE = 20 * 1024 * 1024
LOCATION_RETENTION_DAYS = int(os.environ.get('LOCATION_RETENTION_DAYS', 365))
CALL_LOG_RETENTION_DAYS = int(os.environ.get('CALL_LOG_RETENTION_DAYS', 30))
BACKUP_INTERVAL = 24 * 60 * 60      # كل 24 ساعة
BACKUP_MAX_SIZE = 45 * 1024 * 1024  # 45MB (تلغرام يسمح بـ50)

MEMORY_WARNING_MB = 300
MEMORY_CRITICAL_MB = 320
MEMORY_CHECK_INTERVAL = 30 * 60

DEFAULT_USERS = [
    ('1001', '963963', 'مستخدم 1'),
    ('2002', '963963', 'مستخدم 2'),
]

START_TIME = time.time()
PROCESS = psutil.Process(os.getpid())

# ════════════════════════ Storage ════════════════════════
DATA_FILE = Path(__file__).parent / 'data.json'
RESTART_LOG_FILE = Path(__file__).parent / 'restart_log.json'
SAFETY_BACKUP_FILE = Path(__file__).parent / 'data.before-import.json'
SAVE_LOCK = threading.Lock()

data = {
    'users': {}, 'permissions': [], 'messages': [],
    'locations': {}, 'call_logs': [],
    '_default_users_created': False,
}
_message_counter = 1
_call_counter = 1
_backup_state = {'last_sent': None, 'last_size_kb': 0, 'last_result': None}

def load_data():
    global data, _message_counter, _call_counter
    if not DATA_FILE.exists():
        print("📂 Fresh start")
        return
    try:
        with open(DATA_FILE, 'r', encoding='utf-8') as f:
            loaded = json.load(f)
        data['users'] = loaded.get('users', {})
        data['permissions'] = loaded.get('permissions', [])
        data['messages'] = loaded.get('messages', [])
        data['locations'] = loaded.get('locations', {})
        data['call_logs'] = loaded.get('call_logs', [])
        data['_default_users_created'] = loaded.get('_default_users_created', False)
        if data['messages']:
            _message_counter = max(m.get('id', 0) for m in data['messages']) + 1
        if data['call_logs']:
            _call_counter = max(c.get('id', 0) for c in data['call_logs']) + 1
        size = DATA_FILE.stat().st_size / (1024*1024)
        print(f"✅ Loaded: {len(data['users'])} users, {len(data['messages'])} msgs, {size:.1f}MB")
    except Exception as e:
        print(f"⚠️ Load: {e}")

def save_data():
    with SAVE_LOCK:
        try:
            tmp = DATA_FILE.with_suffix('.tmp')
            with open(tmp, 'w', encoding='utf-8') as f:
                json.dump(data, f, ensure_ascii=False)
            tmp.replace(DATA_FILE)
        except Exception as e:
            print(f"⚠️ Save: {e}")

def get_user(number): return data['users'].get(str(number))

def get_contacts(number):
    contacts = set()
    for p in data['permissions']:
        if p['a'] == number: contacts.add(p['b'])
        elif p['b'] == number: contacts.add(p['a'])
    return sorted(contacts)

def can_talk(a, b):
    if a == b: return False
    for p in data['permissions']:
        if (p['a'] == a and p['b'] == b) or (p['a'] == b and p['b'] == a):
            return True
    return False

# ════════════════════════ المستخدمون الافتراضيون ════════════════════════
def create_default_users():
    if data.get('_default_users_created'):
        print("ℹ️ Default users already handled")
        return
    created = 0
    for number, password, name in DEFAULT_USERS:
        if get_user(number):
            continue
        data['users'][number] = {
            'id': str(uuid_lib.uuid4()),
            'password_hash': bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode(),
            'name': name, 'is_online': False, 'last_seen': None,
            'fcm_token': None, 'fcm_platform': None,
            'created_at': datetime.now(timezone.utc).isoformat()
        }
        created += 1
    already = any(
        (p['a'] == '1001' and p['b'] == '2002') or
        (p['a'] == '2002' and p['b'] == '1001')
        for p in data['permissions']
    )
    if not already:
        data['permissions'].append({'a': '1001', 'b': '2002'})
    data['_default_users_created'] = True
    save_data()
    print(f"✅ Default users: {created} created | Permission: 1001 ↔ 2002")

# ════════════════════════ Memory & Restart ════════════════════════
def get_memory_mb():
    try:
        return PROCESS.memory_info().rss / (1024 * 1024)
    except Exception:
        return 0.0

def log_restart(reason):
    entry = {
        'time': datetime.now(timezone.utc).isoformat(),
        'reason': reason,
        'memory_mb': round(get_memory_mb(), 1),
        'users': len(data['users']),
        'messages': len(data['messages'])
    }
    try:
        log = []
        if RESTART_LOG_FILE.exists():
            with open(RESTART_LOG_FILE, 'r', encoding='utf-8') as f:
                log = json.load(f)
        log.append(entry)
        log = log[-20:]
        with open(RESTART_LOG_FILE, 'w', encoding='utf-8') as f:
            json.dump(log, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"[restart_log] {e}")

def get_restart_log():
    try:
        if RESTART_LOG_FILE.exists():
            with open(RESTART_LOG_FILE, 'r', encoding='utf-8') as f:
                return json.load(f)
    except Exception:
        pass
    return []

def emergency_restart(reason):
    print(f"🔴 EMERGENCY RESTART: {reason}")
    print(f"   Memory: {get_memory_mb():.1f}MB | Users: {len(data['users'])} | Msgs: {len(data['messages'])}")
    try:
        deep_cleanup()
        save_data()
        log_restart(reason)
    except Exception as e:
        print(f"   ⚠️ {e}")
    print("   ♻️ Exiting process — Render will auto-restart in ~5s")
    os._exit(1)

# ════════════════════════ Firebase ════════════════════════
_firebase_ready = False

def init_firebase():
    global _firebase_ready
    if _firebase_ready or not FIREBASE_CRED_B64: return
    try:
        cred_dict = json.loads(base64.b64decode(FIREBASE_CRED_B64).decode('utf-8'))
        if 'private_key' in cred_dict:
            cred_dict['private_key'] = cred_dict['private_key'].replace('\\n', '\n')
        firebase_admin.initialize_app(credentials.Certificate(cred_dict))
        _firebase_ready = True
        print("✅ Firebase ready")
    except Exception as e:
        print(f"⚠️ Firebase: {e}")

def send_push(token, title, body, extra=None):
    if not _firebase_ready or not token: return False
    try:
        messaging.send(messaging.Message(
            token=token,
            notification=messaging.Notification(title=title, body=body),
            data={k: str(v) for k, v in (extra or {}).items()},
            android=messaging.AndroidConfig(
                priority='high',
                notification=messaging.AndroidNotification(
                    channel_id='messages', sound='default', click_action='OPEN_CHAT'
                )
            )
        ))
        return True
    except messaging.UnregisteredError:
        for u in data['users'].values():
            if u.get('fcm_token') == token:
                u['fcm_token'] = None
                save_data()
                break
        return False
    except Exception as e:
        print(f"[FCM] {e}")
        return False

# ════════════════════════ Rate Limit ════════════════════════
_rate = defaultdict(list)
def rate_ok(key, mx, win):
    now = time.time()
    cutoff = now - win
    _rate[key] = [t for t in _rate[key] if t > cutoff]
    if len(_rate[key]) >= mx: return False
    _rate[key].append(now)
    return True

# ════════════════════════ Flask ════════════════════════
app = Flask(__name__)
CORS(app)
socketio = SocketIO(app, cors_allowed_origins='*', async_mode='eventlet')

online_users = {}
sid_to_number = {}
active_calls = {}

_supervisor_greenlet = [None]
_meta_supervisor_greenlet = [None]

def _gt_alive(gt):
    return gt is not None and not gt.dead

# ════════════════════════ Backup / Restore ════════════════════════
def do_backup_to_telegram(manual=False):
    """يرسل data.json إلى تلغرام. يعيد (success, message)."""
    if not TG_TOKEN or not TG_ADMIN_ID:
        msg = "⚠️ Backup: TG_TOKEN or TG_ADMIN_ID missing"
        print(msg)
        return False, msg
    if not DATA_FILE.exists():
        msg = "⚠️ Backup: no data.json"
        print(msg)
        return False, msg
    if len(data['users']) == 0 and not manual:
        print("[backup] skip — no users")
        return False, "skip"

    size = DATA_FILE.stat().st_size
    if size > BACKUP_MAX_SIZE:
        msg = f"⚠️ النسخة كبيرة جدًا ({size/1024/1024:.1f}MB > 45MB)"
        print(f"[backup] {msg}")
        _backup_state['last_result'] = 'too_large'
        if manual:
            tg_send(TG_ADMIN_ID, msg)
        return False, msg

    try:
        caption = (
            f"📦 *نسخة احتياطية{' (يدوية)' if manual else ' يومية'}*\n\n"
            f"👥 المستخدمون: `{len(data['users'])}`\n"
            f"💬 الرسائل: `{len(data['messages'])}`\n"
            f"🔗 التصاريح: `{len(data['permissions'])}`\n"
            f"📞 المكالمات: `{len(data['call_logs'])}`\n"
            f"📦 الحجم: `{size/1024:.0f}KB`\n"
            f"🕐 {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"
        )
        with open(DATA_FILE, 'rb') as f:
            result = http_req.post(
                f"https://api.telegram.org/bot{TG_TOKEN}/sendDocument",
                data={'chat_id': TG_ADMIN_ID, 'caption': caption, 'parse_mode': 'Markdown'},
                files={'document': ('data.json', f, 'application/json')},
                timeout=120
            )
        rj = result.json()
        if rj.get('ok'):
            _backup_state['last_sent'] = datetime.now(timezone.utc).isoformat()
            _backup_state['last_size_kb'] = round(size/1024, 1)
            _backup_state['last_result'] = 'success'
            print(f"[backup] ✅ sent ({size/1024:.0f}KB)")
            return True, f"✅ تم إرسال النسخة ({size/1024:.0f}KB)"
        else:
            msg = f"⚠️ فشل: {rj.get('description')}"
            _backup_state['last_result'] = f"error: {rj.get('description')}"
            print(f"[backup] {msg}")
            if manual:
                tg_send(TG_ADMIN_ID, msg)
            return False, msg
    except Exception as e:
        msg = f"❌ خطأ: {e}"
        _backup_state['last_result'] = f"exception: {e}"
        print(f"[backup] {msg}")
        if manual:
            tg_send(TG_ADMIN_ID, msg)
        return False, msg

def restore_from_json(new_data):
    """يستورد بيانات من dict. يعيد (success, message)."""
    if not isinstance(new_data, dict):
        return False, "❌ الملف ليس JSON object"
    if 'users' not in new_data:
        return False, "❌ لا يحتوي على users"
    if not isinstance(new_data['users'], dict):
        return False, "❌ users ليس object"

    # نسخة أمان قبل الاستبدال
    try:
        if DATA_FILE.exists():
            shutil.copy2(DATA_FILE, SAFETY_BACKUP_FILE)
            print(f"[restore] safety backup → {SAFETY_BACKUP_FILE}")
    except Exception as e:
        print(f"[restore] safety backup failed: {e}")

    # استورد
    try:
        data['users'] = new_data.get('users', {})
        data['permissions'] = new_data.get('permissions', [])
        data['messages'] = new_data.get('messages', [])
        data['locations'] = new_data.get('locations', {})
        data['call_logs'] = new_data.get('call_logs', [])
        data['_default_users_created'] = new_data.get('_default_users_created', True)
        # إعادة حساب العدادات
        global _message_counter, _call_counter
        _message_counter = (max((m.get('id', 0) for m in data['messages']), default=0)) + 1
        _call_counter = (max((c.get('id', 0) for c in data['call_logs']), default=0)) + 1
        save_data()
        return True, (
            f"✅ *تم الاستيراد بنجاح*\n\n"
            f"👥 المستخدمون: `{len(data['users'])}`\n"
            f"💬 الرسائل: `{len(data['messages'])}`\n"
            f"🔗 التصاريح: `{len(data['permissions'])}`\n"
            f"📞 المكالمات: `{len(data['call_logs'])}`\n\n"
            f"💾 نسخة أمان محفوظة: `data.before-import.json`"
        )
    except Exception as e:
        return False, f"❌ خطأ أثناء الاستيراد: {e}"

# ════════════════════════ Webhook ════════════════════════
def set_telegram_webhook():
    if not TG_TOKEN or not TG_SECRET:
        print("⚠️ Webhook: TG_TOKEN or TG_SECRET missing")
        return False
    public_url = os.environ.get('RENDER_EXTERNAL_URL', '').rstrip('/')
    if not public_url:
        print("⚠️ Webhook: RENDER_EXTERNAL_URL not set")
        return False
    if not public_url.startswith('http'):
        public_url = f"https://{public_url}"
    webhook_url = f"{public_url}/tg/{TG_SECRET}"
    try:
        resp = http_req.post(
            f"https://api.telegram.org/bot{TG_TOKEN}/setWebhook",
            json={'url': webhook_url},
            timeout=15
        )
        result = resp.json()
        if result.get('ok'):
            print(f"✅ Webhook registered: {webhook_url}")
            return True
        else:
            print(f"⚠️ Webhook failed: {result.get('description')}")
            return False
    except Exception as e:
        print(f"⚠️ Webhook error: {e}")
        return False

def send_welcome_message():
    try:
        eventlet.sleep(3)
        msg = (
            f"🎉 *التطبيق يعمل!*\n\n"
            f"👥 المستخدمون: `{len(data['users'])}`\n"
            f"💬 الرسائل: `{len(data['messages'])}`\n"
            f"🔗 التصاريح: `{len(data['permissions'])}`\n"
            f"💾 الذاكرة: `{get_memory_mb():.1f}MB`\n"
            f"🛡️ المشرفون: `Supervisor + Meta`\n"
            f"📦 النسخ الاحتياطي: كل 24 ساعة\n\n"
            f"👤 *المستخدمون الافتراضيون:*\n"
            f"• `1001` / `963963`\n"
            f"• `2002` / `963963`\n\n"
            f"أرسل `مساعدة` لعرض الأوامر"
        )
        http_req.post(
            f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage",
            json={'chat_id': TG_ADMIN_ID, 'text': msg, 'parse_mode': 'Markdown'},
            timeout=10
        )
        print("📬 Welcome message sent to admin")
    except Exception as e:
        print(f"[welcome] {e}")

# ════════════════════════ Auth ════════════════════════
def make_token(number):
    return jwt.encode({'number': str(number), 'exp': datetime.now(timezone.utc) + timedelta(days=30)},
                      JWT_SECRET, algorithm='HS256')

def verify_token(t):
    try: return jwt.decode(t, JWT_SECRET, algorithms=['HS256'])
    except: return None

def require_auth(f):
    @wraps(f)
    def wrapper(*a, **kw):
        auth = request.headers.get('Authorization', '')
        token = auth[7:] if auth.startswith('Bearer ') else None
        if not token: return jsonify({'error': 'توكن مطلوب'}), 401
        u = verify_token(token)
        if not u: return jsonify({'error': 'توكن غير صالح'}), 401
        request.user = u
        return f(*a, **kw)
    return wrapper

# ════════════════════════ Background Health ════════════════════════
def ensure_background_running():
    try:
        if not _gt_alive(_supervisor_greenlet[0]):
            print("[health] 🔄 reviving supervisor")
            _supervisor_greenlet[0] = eventlet.spawn(supervisor_loop)
        if not _gt_alive(_meta_supervisor_greenlet[0]):
            print("[health] 🔄 reviving meta-supervisor")
            _meta_supervisor_greenlet[0] = eventlet.spawn(meta_supervisor_loop)
    except Exception as e:
        print(f"[health] ensure: {e}")

# ════════════════════════ Health & Status ════════════════════════
@app.route('/')
def health():
    ensure_background_running()
    size = DATA_FILE.stat().st_size / (1024*1024) if DATA_FILE.exists() else 0
    undelivered = sum(1 for m in data['messages'] if not m.get('delivered_at'))
    return jsonify({
        'ok': True,
        'users': len(data['users']),
        'permissions': len(data['permissions']),
        'messages': len(data['messages']),
        'undelivered': undelivered,
        'call_logs': len(data['call_logs']),
        'size_mb': round(size, 2),
        'memory_mb': round(get_memory_mb(), 1),
        'uptime_sec': int(time.time() - START_TIME),
        'supervisor_alive': _gt_alive(_supervisor_greenlet[0]),
        'meta_supervisor_alive': _gt_alive(_meta_supervisor_greenlet[0]),
    })

@app.route('/status')
def status():
    ensure_background_running()
    workers_status = {}
    for name, info in _workers.items():
        gt = info.get('greenlet')
        workers_status[name] = {
            'alive': gt is not None and not gt.dead,
            'completed': info.get('completed', False),
            'attempts': info.get('attempts', 0)
        }
    undelivered = sum(1 for m in data['messages'] if not m.get('delivered_at'))
    return jsonify({
        'ok': True,
        'memory_mb': round(get_memory_mb(), 1),
        'memory_limit_mb': 512,
        'memory_warning_mb': MEMORY_WARNING_MB,
        'memory_critical_mb': MEMORY_CRITICAL_MB,
        'memory_percent': round(get_memory_mb() / 512 * 100, 1),
        'memory_check_interval_sec': MEMORY_CHECK_INTERVAL,
        'uptime_sec': int(time.time() - START_TIME),
        'uptime_human': str(timedelta(seconds=int(time.time() - START_TIME))),
        'users': len(data['users']),
        'permissions': len(data['permissions']),
        'messages': len(data['messages']),
        'undelivered': undelivered,
        'call_logs': len(data['call_logs']),
        'locations_count': sum(len(v) for v in data['locations'].values()),
        'online_users': len(online_users),
        'active_calls': len(active_calls) // 2,
        'rate_keys': len(_rate),
        'firebase_ready': _firebase_ready,
        'webhook_registered': bool(TG_TOKEN and TG_SECRET),
        'supervisor_alive': _gt_alive(_supervisor_greenlet[0]),
        'meta_supervisor_alive': _gt_alive(_meta_supervisor_greenlet[0]),
        'backup': {
            'interval_hours': BACKUP_INTERVAL // 3600,
            'last_sent': _backup_state['last_sent'],
            'last_size_kb': _backup_state['last_size_kb'],
            'last_result': _backup_state['last_result'],
        },
        'workers': workers_status,
        'restart_log': get_restart_log()[-5:]
    })

# ════════════════════════ Routes ════════════════════════
@app.route('/auth/login', methods=['POST'])
def login():
    ip = request.remote_addr or 'x'
    if not rate_ok(f'login:{ip}', 10, 60):
        return jsonify({'error': 'محاولات كثيرة'}), 429
    d = request.get_json() or {}
    number = str(d.get('number', '')).strip()
    password = d.get('password', '')
    if not number or not password: return jsonify({'error': 'مطلوب'}), 400
    user = get_user(number)
    if not user: return jsonify({'error': 'رقم غير موجود'}), 401
    try: valid = bcrypt.checkpw(password.encode(), user['password_hash'].encode())
    except: valid = False
    if not valid: return jsonify({'error': 'كلمة سر خاطئة'}), 401
    return jsonify({
        'token': make_token(number),
        'user': {'id': user['id'], 'number': number}
    })

@app.route('/api/me', methods=['GET'])
@require_auth
def get_me():
    u = get_user(request.user['number'])
    if not u: return jsonify({'error': 'غير موجود'}), 404
    return jsonify({'id': u['id'], 'number': request.user['number'],
                    'contacts': get_contacts(request.user['number'])})

@app.route('/api/contacts', methods=['GET'])
@require_auth
def get_contacts_api():
    number = request.user['number']
    contacts = get_contacts(number)
    result = []
    for c in contacts:
        u = get_user(c)
        if u:
            result.append({
                'number': c, 'name': u.get('name') or c,
                'is_online': u.get('is_online', False),
                'last_seen': u.get('last_seen')
            })
    return jsonify({'contacts': result})

@app.route('/api/messages/<contact>', methods=['GET'])
@require_auth
def get_messages_api(contact):
    number = request.user['number']
    if not can_talk(number, contact):
        return jsonify({'error': 'لا يوجد تصريح'}), 403
    msgs = [m for m in data['messages']
            if (m['sender_number'] == number and m['receiver_number'] == contact)
            or (m['sender_number'] == contact and m['receiver_number'] == number)]
    msgs.sort(key=lambda m: m['created_at'])
    return jsonify({
        'messages': [{
            'id': m['id'],
            'sender_id': get_user(m['sender_number'])['id'] if get_user(m['sender_number']) else None,
            'type': m['type'], 'content': m.get('content'),
            'media_url': m.get('media_url'), 'duration_sec': m.get('duration_sec'),
            'delivered_at': m.get('delivered_at'), 'read_at': m.get('read_at'),
            'created_at': m['created_at']
        } for m in msgs[-300:]],
        'contact': contact
    })

@app.route('/api/upload', methods=['POST'])
@require_auth
def upload():
    if not rate_ok(f'upload:{request.user["number"]}', 20, 60):
        return jsonify({'error': 'كثير'}), 429
    current_mem = get_memory_mb()
    if current_mem >= MEMORY_CRITICAL_MB:
        print(f"⚠️ Upload rejected — memory at {current_mem:.0f}MB")
        return jsonify({'error': 'الخادم مشغول، حاول بعد دقيقة'}), 503
    media_type = request.form.get('type')
    if media_type not in ('image', 'audio'): return jsonify({'error': 'نوع'}), 400
    if 'file' not in request.files: return jsonify({'error': 'ملف'}), 400
    f = request.files['file']
    if not f or not f.filename: return jsonify({'error': 'فارغ'}), 400
    mime = (f.mimetype or '').lower()
    if media_type == 'image' and not mime.startswith('image/'): return jsonify({'error': 'ليس صورة'}), 400
    if media_type == 'audio' and not mime.startswith('audio/'): return jsonify({'error': 'ليس صوت'}), 400
    f.seek(0, 2); size = f.tell(); f.seek(0)
    if size > MAX_FILE_SIZE: return jsonify({'error': f'أكبر من {MAX_FILE_SIZE//1024//1024}MB'}), 413
    folder = 'mini/images' if media_type == 'image' else 'mini/audio'
    rt = 'image' if media_type == 'image' else 'video'
    try:
        result = cloudinary.uploader.upload(f.stream, folder=folder, resource_type=rt)
        return jsonify({'success': True, 'url': result['secure_url'], 'publicId': result['public_id']})
    except Exception as e:
        print(f"[upload] {e}")
        return jsonify({'error': 'فشل'}), 500

@app.route('/api/fcm-token', methods=['POST'])
@require_auth
def save_fcm():
    d = request.get_json() or {}
    token = (d.get('token') or '').strip()
    if not token: return jsonify({'error': 'مطلوب'}), 400
    u = get_user(request.user['number'])
    if u:
        u['fcm_token'] = token
        u['fcm_platform'] = d.get('platform', 'android')
        save_data()
    return jsonify({'success': True})

@app.route('/api/locations/batch', methods=['POST'])
@require_auth
def loc_batch():
    if not rate_ok(f'loc:{request.user["number"]}', 30, 60):
        return jsonify({'error': 'كثير'}), 429
    d = request.get_json() or {}
    points = d.get('points', [])
    if not isinstance(points, list) or not points: return jsonify({'error': 'لا نقاط'}), 400
    number = request.user['number']
    if number not in data['locations']: data['locations'][number] = []
    existing = {p['uuid'] for p in data['locations'][number]}
    inserted = 0
    for p in points:
        try:
            lat, lon = p.get('latitude'), p.get('longitude')
            cap, cuid = p.get('capturedAt'), p.get('clientUuid')
            if not isinstance(lat, (int, float)) or not isinstance(lon, (int, float)): continue
            if not cap or not cuid or cuid in existing: continue
            data['locations'][number].append({'lat': lat, 'lon': lon, 'acc': p.get('accuracy'),
                                                'ts': cap, 'uuid': cuid, 'fetched_at': None})
            existing.add(cuid); inserted += 1
        except: pass
    if inserted: save_data()
    return jsonify({'success': True, 'inserted': inserted})

@app.route('/api/locations/<contact>', methods=['GET'])
@require_auth
def loc_with(contact):
    number = request.user['number']
    if not can_talk(number, contact):
        return jsonify({'error': 'لا يوجد تصريح'}), 403
    since = request.args.get('since') or (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    limit = min(int(request.args.get('limit', 1000)), 2000)
    pts = [p for p in data['locations'].get(contact, []) if p['ts'] >= since]
    pts.sort(key=lambda p: p['ts'])
    pts = pts[:limit]
    now = datetime.now(timezone.utc).isoformat()
    changed = False
    for p in pts:
        if not p.get('fetched_at'):
            p['fetched_at'] = now
            changed = True
    if changed: save_data()
    return jsonify({'points': [{
        'id': p['uuid'], 'latitude': p['lat'], 'longitude': p['lon'],
        'accuracy': p.get('acc'), 'captured_at': p['ts']
    } for p in pts]})

@app.route('/api/clear-messages/<contact>', methods=['POST'])
@require_auth
def clear_msgs(contact):
    number = request.user['number']
    if not can_talk(number, contact):
        return jsonify({'error': 'لا يوجد تصريح'}), 403
    new_msgs = []
    for m in data['messages']:
        if (m['sender_number'] == number and m['receiver_number'] == contact) or \
           (m['sender_number'] == contact and m['receiver_number'] == number):
            if m.get('media_public_id'):
                try:
                    cloudinary.uploader.destroy(m['media_public_id'],
                        resource_type='image' if m['type'] == 'image' else 'video', invalidate=True)
                except: pass
            continue
        new_msgs.append(m)
    data['messages'] = new_msgs
    save_data()
    return jsonify({'success': True})

@app.route('/api/clear-call-logs', methods=['POST'])
@require_auth
def clear_calls():
    number = request.user['number']
    data['call_logs'] = [c for c in data['call_logs']
                          if c['caller'] != number and c['receiver'] != number]
    save_data()
    return jsonify({'success': True})

@app.route('/api/clear-locations', methods=['POST'])
@require_auth
def clear_locs():
    data['locations'][request.user['number']] = []
    save_data()
    return jsonify({'success': True})

@app.route('/api/call-logs', methods=['GET'])
@require_auth
def get_calls():
    number = request.user['number']
    logs = [c for c in data['call_logs'] if c['caller'] == number or c['receiver'] == number]
    logs.sort(key=lambda c: c['created_at'], reverse=True)
    return jsonify({'call_logs': logs[:100]})

@app.route('/api/memory-check', methods=['POST'])
@require_auth
def memory_check():
    mem = get_memory_mb()
    if mem >= MEMORY_CRITICAL_MB:
        emergency_restart(f"Manual restart — memory {mem:.0f}MB")
    do_cleanup()
    deep_cleanup()
    save_data()
    return jsonify({
        'memory_mb': round(mem, 1),
        'after_cleanup_mb': round(get_memory_mb(), 1),
        'action': 'cleanup',
        'thresholds': {'warning': MEMORY_WARNING_MB, 'critical': MEMORY_CRITICAL_MB}
    })

# ════════════════════════ Socket.IO ════════════════════════
@socketio.on('connect')
def on_connect(auth):
    ensure_background_running()
    token = (auth or {}).get('token')
    if not token: return False
    ut = verify_token(token)
    if not ut: return False
    number = str(ut['number'])
    if not get_user(number): return False
    online_users[number] = request.sid
    sid_to_number[request.sid] = number
    u = get_user(number); u['is_online'] = True; save_data()
    print(f"🟢 {number} ({len(online_users)})")
    broadcast_presence(number, True)
    pending = [m for m in data['messages']
               if m['receiver_number'] == number and not m.get('delivered_at')]
    pending.sort(key=lambda m: m['created_at'])
    changed = False
    for msg in pending[:100]:
        socketio.emit('new-message', {
            'id': msg['id'], 'from': msg['sender_number'], 'to': msg['receiver_number'],
            'type': msg['type'], 'content': msg.get('content'),
            'mediaUrl': msg.get('media_url'), 'durationSec': msg.get('duration_sec'),
            'createdAt': msg['created_at']
        }, to=request.sid)
        msg['delivered_at'] = datetime.now(timezone.utc).isoformat()
        changed = True
    if changed: save_data()
    return True

@socketio.on('disconnect')
def on_disconnect():
    number = sid_to_number.pop(request.sid, None)
    if not number: return
    online_users.pop(number, None)
    u = get_user(number)
    if u:
        u['is_online'] = False
        u['last_seen'] = datetime.now(timezone.utc).isoformat()
        save_data()
    broadcast_presence(number, False)
    peer = active_calls.pop(number, None)
    if peer:
        active_calls.pop(peer, None)
        if peer in online_users:
            socketio.emit('call-ended', {}, to=online_users[peer])

def broadcast_presence(number, online):
    try:
        for c in get_contacts(number):
            peer_sid = online_users.get(c)
            if peer_sid:
                try:
                    socketio.emit('peer-presence', {
                        'number': number, 'online': online,
                        'lastSeen': None if online else datetime.now(timezone.utc).isoformat()
                    }, to=peer_sid)
                except Exception as e:
                    print(f"[presence] emit: {e}")
    except Exception as e:
        print(f"[presence] outer: {e}")

@socketio.on('send-message')
def on_send_message(d, ack=None):
    try:
        number = sid_to_number.get(request.sid)
        if not number:
            if callable(ack): ack({'error': 'unauth'})
            return
        if not rate_ok(f'msg:{number}', 60, 60):
            if callable(ack): ack({'error': 'كثير'})
            return
        msg_type = d.get('type', 'text')
        content = d.get('content')
        media_url = d.get('mediaUrl')
        media_public_id = d.get('mediaPublicId')
        duration_sec = d.get('durationSec')
        to_number = str(d.get('toNumber', ''))
        client_id = d.get('clientId')
        if not can_talk(number, to_number):
            return ack({'error': 'لا يوجد تصريح'}) if callable(ack) else None
        if msg_type not in ('text', 'image', 'audio'):
            return ack({'error': 'نوع'}) if callable(ack) else None
        if msg_type == 'text' and (not content or len(content.strip()) > 5000):
            return ack({'error': 'نص'}) if callable(ack) else None
        if msg_type in ('image', 'audio') and not media_url:
            return ack({'error': 'رابط'}) if callable(ack) else None
        peer = get_user(to_number)
        if not peer: return ack({'error': 'غير موجود'}) if callable(ack) else None
        global _message_counter
        mid = _message_counter; _message_counter += 1
        now = datetime.now(timezone.utc).isoformat()
        msg = {'id': mid, 'sender_number': number, 'receiver_number': to_number,
               'type': msg_type, 'content': content.strip() if content else None,
               'media_url': media_url, 'media_public_id': media_public_id,
               'duration_sec': duration_sec, 'created_at': now,
               'delivered_at': None, 'read_at': None}
        data['messages'].append(msg)
        save_data()
        if callable(ack): ack({'id': mid, 'createdAt': now})
        peer_sid = online_users.get(to_number)
        if peer_sid:
            socketio.emit('new-message', {
                'id': mid, 'from': number, 'to': to_number, 'type': msg_type,
                'content': content.strip() if content else None,
                'mediaUrl': media_url, 'durationSec': duration_sec, 'createdAt': now
            }, to=peer_sid)
            msg['delivered_at'] = now
            save_data()
            socketio.emit('message-delivered', {'id': mid, 'clientId': client_id}, to=request.sid)
        elif peer.get('fcm_token'):
            body = ('صورة' if msg_type == 'image' else 'صوت' if msg_type == 'audio' else (content or '')[:100])
            send_push(peer['fcm_token'], f"رسالة من {number}", body, {
                'type': 'message', 'messageId': mid, 'fromNumber': number, 'click_action': 'OPEN_CHAT'})
    except Exception as e:
        print(f"[send] {e}")
        if callable(ack): ack({'error': 'خطأ'})

@socketio.on('mark-read')
def on_mark_read(d):
    number = sid_to_number.get(request.sid)
    if not number: return
    ids = set(d.get('ids', []))
    if not ids: return
    now = datetime.now(timezone.utc).isoformat()
    changed = False
    for m in data['messages']:
        if m['id'] in ids and m['receiver_number'] == number and not m.get('read_at'):
            m['read_at'] = now
            changed = True
            sender_sid = online_users.get(m['sender_number'])
            if sender_sid:
                socketio.emit('message-read', {'id': m['id']}, to=sender_sid)
    if changed: save_data()

@socketio.on('call-offer')
def on_offer(d):
    try:
        caller_sid = request.sid
        number = sid_to_number.get(caller_sid)
        if not number: return
        peer_number = str(d.get('toNumber', ''))
        if not can_talk(number, peer_number):
            return socketio.emit('call-rejected', {'reason': 'no-permission'}, to=caller_sid)
        if number in active_calls:
            return socketio.emit('call-rejected', {'reason': 'busy'}, to=caller_sid)
        peer = get_user(peer_number)
        if not peer: return socketio.emit('call-rejected', {'reason': 'not-found'}, to=caller_sid)
        peer_sid = online_users.get(peer_number)
        if not peer_sid:
            if peer.get('fcm_token'):
                send_push(peer['fcm_token'], f"📞 مكالمة من {number}", 'مكالمة واردة', {
                    'type': 'call', 'fromNumber': number, 'fromUid': number, 'click_action': 'OPEN_CALL'})
            global _call_counter
            log = {'id': _call_counter, 'caller': number, 'receiver': peer_number,
                   'duration_sec': 0, 'status': 'missed',
                   'created_at': datetime.now(timezone.utc).isoformat()}
            _call_counter += 1
            data['call_logs'].append(log); save_data()
            return socketio.emit('call-rejected', {'reason': 'peer-offline'}, to=caller_sid)
        if peer_number in active_calls:
            return socketio.emit('call-rejected', {'reason': 'busy'}, to=caller_sid)
        active_calls[number] = peer_number
        active_calls[peer_number] = number
        socketio.emit('incoming-call', {'fromNumber': number, 'fromUid': number, 'sdp': d.get('sdp')}, to=peer_sid)
        def timeout_check():
            eventlet.sleep(45)
            if active_calls.get(number) == peer_number:
                active_calls.pop(number, None); active_calls.pop(peer_number, None)
                socketio.emit('call-timeout', {}, to=caller_sid)
                socketio.emit('call-cancelled', {}, to=peer_sid)
        eventlet.spawn(timeout_check)
    except Exception as e:
        print(f"[offer] {e}")

@socketio.on('call-answer')
def on_answer(d):
    ans = sid_to_number.get(request.sid)
    peer_sid = online_users.get(str(d.get('toUid')))
    if peer_sid:
        socketio.emit('call-answered', {'sdp': d.get('sdp'), 'fromUid': ans}, to=peer_sid)

@socketio.on('call-reject')
def on_reject(d):
    number = sid_to_number.get(request.sid)
    peer = active_calls.get(number) or str(d.get('toUid', ''))
    if number: active_calls.pop(number, None)
    if peer:
        active_calls.pop(peer, None)
        global _call_counter
        log = {'id': _call_counter, 'caller': number or '?', 'receiver': str(peer),
               'duration_sec': 0, 'status': 'rejected',
               'created_at': datetime.now(timezone.utc).isoformat()}
        _call_counter += 1
        data['call_logs'].append(log); save_data()
        peer_sid = online_users.get(str(peer))
        if peer_sid:
            socketio.emit('call-rejected', {'reason': 'declined'}, to=peer_sid)

@socketio.on('call-end')
def on_end(d):
    number = sid_to_number.get(request.sid)
    peer = active_calls.get(number) or str(d.get('toUid', ''))
    if number: active_calls.pop(number, None)
    if peer:
        active_calls.pop(peer, None)
        peer_sid = online_users.get(str(peer))
        if peer_sid:
            socketio.emit('call-ended', {}, to=peer_sid)
        global _call_counter
        log = {'id': _call_counter, 'caller': number or '?', 'receiver': str(peer),
               'duration_sec': int(d.get('durationSec', 0)), 'status': 'completed',
               'created_at': datetime.now(timezone.utc).isoformat()}
        _call_counter += 1
        data['call_logs'].append(log); save_data()

@socketio.on('ice-candidate')
def on_ice(d):
    number = sid_to_number.get(request.sid)
    if not number: return
    peer = active_calls.get(number) or str(d.get('toUid', ''))
    peer_sid = online_users.get(str(peer))
    if peer_sid:
        socketio.emit('ice-candidate', {'candidate': d.get('candidate')}, to=peer_sid)

# ════════════════════════ Telegram ════════════════════════
def tg_send(chat_id, text):
    try:
        http_req.post(f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage",
                      json={'chat_id': chat_id, 'text': text, 'parse_mode': 'Markdown'}, timeout=10)
    except Exception as e:
        print(f"[tg] {e}")

@app.route(f'/tg/{TG_SECRET}', methods=['POST'])
def tg_webhook():
    ensure_background_running()
    update = request.get_json() or {}
    msg = update.get('message')
    if not msg: return jsonify({'ok': True})
    chat_id = str(msg.get('chat', {}).get('id', ''))
    if chat_id != TG_ADMIN_ID: return jsonify({'ok': True})

    # ─── استقبال ملف (نسخة احتياطية للاستعادة) ───
    doc = msg.get('document')
    if doc:
        file_name = (doc.get('file_name') or '').lower()
        # نقبل أي ملف JSON، أو اسمه يحتوي backup
        if file_name.endswith('.json') or 'backup' in file_name or file_name == 'data.json':
            try:
                tg_send(chat_id, "📥 جارٍ استقبال الملف...")
                finfo = http_req.get(
                    f"https://api.telegram.org/bot{TG_TOKEN}/getFile?file_id={doc['file_id']}",
                    timeout=15
                ).json()
                if not finfo.get('ok'):
                    tg_send(chat_id, f"❌ getFile: {finfo.get('description')}")
                    return jsonify({'ok': True})
                content = http_req.get(
                    f"https://api.telegram.org/file/bot{TG_TOKEN}/{finfo['result']['file_path']}",
                    timeout=120
                ).content
                new_data = json.loads(content.decode('utf-8'))
                # هل هو restart_log؟
                if isinstance(new_data, list) and new_data and 'reason' in new_data[0]:
                    with open(RESTART_LOG_FILE, 'w', encoding='utf-8') as f:
                        json.dump(new_data, f, ensure_ascii=False, indent=2)
                    tg_send(chat_id, f"✅ استُورد سجل الإعادات ({len(new_data)} سجل)")
                    return jsonify({'ok': True})
                # خلاف ذلك: data.json
                ok, result_msg = restore_from_json(new_data)
                tg_send(chat_id, result_msg)
            except json.JSONDecodeError as e:
                tg_send(chat_id, f"❌ ملف JSON غير صالح: {e}")
            except Exception as e:
                tg_send(chat_id, f"❌ {e}")
        else:
            tg_send(chat_id, "ℹ️ أرسل ملف .json (data.json) لاستعادته")
        return jsonify({'ok': True})

    text = (msg.get('text') or '').strip()
    if not text: return jsonify({'ok': True})
    try: handle_tg(chat_id, text)
    except Exception as e:
        print(f"[tg] {e}"); tg_send(chat_id, f"❌ {e}")
    return jsonify({'ok': True})

def handle_tg(chat_id, text):
    # ─── نسخة احتياطية يدوية ───
    if text in ('نسخة', '/backup', 'backup'):
        do_backup_to_telegram(manual=True)
        return

    # ─── حالة ───
    if text in ('حالة', '/status', 'status'):
        try:
            mem = get_memory_mb()
            up = str(timedelta(seconds=int(time.time() - START_TIME)))
            restarts = get_restart_log()
            last_restart = restarts[-1] if restarts else None
            undelivered = sum(1 for m in data['messages'] if not m.get('delivered_at'))
            alive_workers = sum(1 for i in _workers.values()
                                 if i.get('greenlet') and not i['greenlet'].dead)
            sup_alive = "✅" if _gt_alive(_supervisor_greenlet[0]) else "❌"
            meta_alive = "✅" if _gt_alive(_meta_supervisor_greenlet[0]) else "❌"
            last_backup = _backup_state.get('last_sent') or 'لم تُرسل بعد'
            if last_backup and last_backup != 'لم تُرسل بعد':
                last_backup = last_backup[:19].replace('T', ' ') + ' UTC'
            msg = f"📊 *حالة الخادم*\n\n"
            msg += f"💾 الذاكرة: `{mem:.1f}MB / 512MB` ({mem/512*100:.0f}%)\n"
            msg += f"⏱️ التشغيل: `{up}`\n"
            msg += f"👥 المستخدمون: `{len(data['users'])}`\n"
            msg += f"🔗 التصاريح: `{len(data['permissions'])}`\n"
            msg += f"💬 الرسائل: `{len(data['messages'])}`\n"
            msg += f"📬 غير مسلّمة: `{undelivered}`\n"
            msg += f"📞 المكالمات: `{len(data['call_logs'])}`\n"
            msg += f"🟢 المتصلون: `{len(online_users)}`\n"
            msg += f"⚙️ الخيوط النشطة: `{alive_workers}/{len(_workers)}`\n"
            msg += f"🛡️ المشرف: {sup_alive} | Meta: {meta_alive}\n"
            msg += f"\n📦 *النسخ الاحتياطي:*\n"
            msg += f"كل `{BACKUP_INTERVAL//3600}` ساعة\n"
            msg += f"آخر نسخة: `{last_backup}`\n"
            if last_restart:
                msg += f"\n🔄 *آخر إعادة تشغيل:*\n`{last_restart['reason']}`\n`{last_restart['time'][:19]}`"
            tg_send(chat_id, msg)
        except Exception as e:
            tg_send(chat_id, f"❌ {e}")
        return

    # ─── تنظيف يدوي ───
    if text in ('تنظيف', '/cleanup'):
        try:
            before = get_memory_mb()
            do_cleanup()
            deep = deep_cleanup()
            save_data()
            after = get_memory_mb()
            re_webhook = set_telegram_webhook()
            ensure_background_running()
            tg_send(chat_id,
                f"🧹 *تنظيف مكتمل*\n\n"
                f"💾 قبل: `{before:.1f}MB`\n"
                f"💾 بعد: `{after:.1f}MB`\n"
                f"🔽 محرر: `{before - after:.1f}MB`\n\n"
                f"🗑️ rate_keys: `{deep.get('rate_keys', 0)}`\n"
                f"👻 ghost_users: `{deep.get('ghost_users', 0)}`\n"
                f"📞 ghost_calls: `{deep.get('ghost_calls', 0)}`\n"
                f"🔗 orphan_sids: `{deep.get('orphan_sids', 0)}`\n"
                f"♻️ gc: `{deep.get('gc_objects', 0)}`\n"
                f"🔔 webhook: `{'✅' if re_webhook else '⚠️'}`\n"
                f"🛡️ المشرفون: `revived`")
        except Exception as e:
            tg_send(chat_id, f"❌ {e}")
        return

    # ─── إضافة رقم ───
    m = re.match(r'^إضافة\s+(\S+)\s+(\S+)(?:\s+(.+))?$', text, re.S)
    if m:
        number, pw, name = m.group(1), m.group(2), (m.group(3) or '').strip()
        if get_user(number): return tg_send(chat_id, f"⚠️ {number} موجود")
        data['users'][number] = {'id': str(uuid_lib.uuid4()),
            'password_hash': bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode(),
            'name': name, 'is_online': False, 'last_seen': None,
            'fcm_token': None, 'fcm_platform': None,
            'created_at': datetime.now(timezone.utc).isoformat()}
        save_data()
        reply = f"✅ *تمت الإضافة*\n🔢 `{number}`\n🔑 `{pw}`"
        if name: reply += f"\n👤 {name}"
        tg_send(chat_id, reply); return

    # ─── حذف رقم ───
    m = re.match(r'^حذف\s+(\S+)$', text)
    if m:
        n = m.group(1)
        if n in data['users']:
            del data['users'][n]
            data['locations'].pop(n, None)
            data['permissions'] = [p for p in data['permissions'] if p['a'] != n and p['b'] != n]
            data['messages'] = [msg for msg in data['messages'] if msg['sender_number'] != n and msg['receiver_number'] != n]
            data['call_logs'] = [c for c in data['call_logs'] if c['caller'] != n and c['receiver'] != n]
            save_data(); tg_send(chat_id, f"🗑️ {n}")
        else: tg_send(chat_id, f"⚠️ {n} غير موجود")
        return

    # ─── تصريح ───
    m = re.match(r'^تصريح\s+(\S+)\s+(\S+)$', text)
    if m:
        a, b = m.group(1), m.group(2)
        if not get_user(a): return tg_send(chat_id, f"⚠️ {a} غير موجود")
        if not get_user(b): return tg_send(chat_id, f"⚠️ {b} غير موجود")
        if a == b: return tg_send(chat_id, "⚠️ لا تصريح لنفس الرقم")
        if can_talk(a, b): return tg_send(chat_id, f"⚠️ التصريح موجود")
        data['permissions'].append({'a': a, 'b': b})
        save_data(); tg_send(chat_id, f"✅ تصريح: `{a}` ↔ `{b}`"); return

    # ─── إلغاء تصريح ───
    m = re.match(r'^إلغاء تصريح\s+(\S+)\s+(\S+)$', text)
    if m:
        a, b = m.group(1), m.group(2)
        before = len(data['permissions'])
        data['permissions'] = [p for p in data['permissions']
                                if not ((p['a']==a and p['b']==b) or (p['a']==b and p['b']==a))]
        if len(data['permissions']) == before:
            return tg_send(chat_id, "⚠️ التصريح غير موجود")
        save_data(); tg_send(chat_id, f"🗑️ إلغاء التصريح"); return

    # ─── تصاريح رقم ───
    m = re.match(r'^تصاريح\s+(\S+)$', text)
    if m:
        a = m.group(1)
        if not get_user(a): return tg_send(chat_id, f"⚠️ {a} غير موجود")
        contacts = get_contacts(a)
        if not contacts: return tg_send(chat_id, f"📭 لا تصاريح لـ `{a}`")
        lines = [f"• `{c}`" for c in contacts]
        tg_send(chat_id, f"📋 تصاريح `{a}`:\n" + "\n".join(lines)); return

    # ─── قائمة ───
    if text == 'قائمة':
        if not data['users']: return tg_send(chat_id, "📭")
        lines = []
        for num, u in sorted(data['users'].items()):
            icon = '🟢' if u.get('is_online') else '⚫'
            contacts = get_contacts(num)
            link = f" → {', '.join(contacts)}" if contacts else ' (بدون تصاريح)'
            lines.append(f"{icon} `{num}`{link}")
        tg_send(chat_id, f"📋 *{len(data['users'])} مستخدم*\n\n" + "\n".join(lines)); return

    # ─── تفاصيل ───
    m = re.match(r'^تفاصيل\s+(\S+)$', text)
    if m:
        u = get_user(m.group(1))
        if not u: return tg_send(chat_id, "⚠️")
        status = '🟢' if u.get('is_online') else '⚫'
        contacts = get_contacts(m.group(1))
        contact_str = ', '.join(contacts) if contacts else '—'
        tg_send(chat_id, f"👤 *{u.get('name') or '—'}*\n🔢 `{m.group(1)}`\n📊 {status}\n🔗 {contact_str}"); return

    # ─── مساعدة ───
    if text in ('مساعدة', '/help', '/start'):
        tg_send(chat_id, "📖 *الأوامر*\n\n"
            "➕ `إضافة رقم كلمةسر [اسم]`\n🗑️ `حذف رقم`\n"
            "🔗 `تصريح رقم1 رقم2`\n🔓 `إلغاء تصريح رقم1 رقم2`\n"
            "📋 `تصاريح رقم`\n📋 `قائمة`\nℹ️ `تفاصيل رقم`\n"
            "📊 `حالة`\n🧹 `تنظيف`\n"
            "📦 `نسخة` — نسخة احتياطية الآن\n"
            "📥 أرسل ملف `data.json` لاستعادته\n\n"
            f"ℹ️ نسخة تلقائية كل `{BACKUP_INTERVAL//3600}` ساعة"); return

    tg_send(chat_id, "❓ `مساعدة`")

# ════════════════════════ Cleanup (البيانات) ════════════════════════
def do_cleanup():
    try:
        now = datetime.now(timezone.utc)
        thirty_days_ago = (now - timedelta(days=30)).isoformat()
        location_max_age = (now - timedelta(days=LOCATION_RETENTION_DAYS)).isoformat()
        call_max_age = (now - timedelta(days=CALL_LOG_RETENTION_DAYS)).isoformat()
        new_msgs = []
        deleted_cloud = 0
        kept_undelivered = 0
        for m in data['messages']:
            if not m.get('delivered_at'):
                new_msgs.append(m); kept_undelivered += 1; continue
            if m.get('read_at'):
                if m.get('media_public_id'):
                    try:
                        cloudinary.uploader.destroy(m['media_public_id'],
                            resource_type='image' if m['type'] == 'image' else 'video', invalidate=True)
                        deleted_cloud += 1
                    except: pass
                continue
            if m['delivered_at'] < thirty_days_ago:
                if m.get('media_public_id'):
                    try:
                        cloudinary.uploader.destroy(m['media_public_id'],
                            resource_type='image' if m['type'] == 'image' else 'video', invalidate=True)
                        deleted_cloud += 1
                    except: pass
                continue
            new_msgs.append(m)
        removed = len(data['messages']) - len(new_msgs)
        data['messages'] = new_msgs
        for num in list(data['locations'].keys()):
            new_locs = []
            for p in data['locations'][num]:
                if p.get('fetched_at'): continue
                if p['ts'] < location_max_age: continue
                new_locs.append(p)
            data['locations'][num] = new_locs
        data['call_logs'] = [c for c in data['call_logs'] if c['created_at'] >= call_max_age]
        save_data()
        if removed or deleted_cloud:
            print(f"[cleanup] removed:{removed} cloud:{deleted_cloud} kept_undelivered:{kept_undelivered}")
    except Exception as e:
        print(f"[cleanup] {e}")

# ════════════════════════ Deep Cleanup ════════════════════════
def deep_cleanup():
    try:
        freed = {'rate_keys': 0, 'ghost_users': 0, 'ghost_calls': 0, 'orphan_sids': 0, 'gc_objects': 0}
        now = time.time()
        keys_to_delete = []
        for key, timestamps in list(_rate.items()):
            _rate[key] = [t for t in timestamps if now - t < 120]
            if not _rate[key]:
                keys_to_delete.append(key)
        for key in keys_to_delete:
            del _rate[key]
        freed['rate_keys'] = len(keys_to_delete)

        ghost_users = []
        for number, sid in list(online_users.items()):
            try:
                if not socketio.server.manager.is_connected(sid, '/'):
                    ghost_users.append(number)
            except Exception as e:
                print(f"[deep_cleanup] is_connected failed for {number}: {e}")
        for number in ghost_users:
            online_users.pop(number, None)
            for sid, num in list(sid_to_number.items()):
                if num == number:
                    del sid_to_number[sid]; freed['orphan_sids'] += 1
        freed['ghost_users'] = len(ghost_users)

        ghost_calls = []
        for caller, receiver in list(active_calls.items()):
            if caller not in online_users or receiver not in online_users:
                ghost_calls.append((caller, receiver))
        for caller, receiver in ghost_calls:
            active_calls.pop(caller, None); active_calls.pop(receiver, None)
        freed['ghost_calls'] = len(ghost_calls)

        for sid, number in list(sid_to_number.items()):
            if number not in online_users:
                del sid_to_number[sid]; freed['orphan_sids'] += 1

        gc_objects = gc.collect()
        freed['gc_objects'] = gc_objects

        if any(freed.values()):
            mem = get_memory_mb()
            print(f"[deep_cleanup] 🧹 rate:{freed['rate_keys']} ghost_users:{freed['ghost_users']} "
                  f"ghost_calls:{freed['ghost_calls']} orphans:{freed['orphan_sids']} "
                  f"gc:{freed['gc_objects']} | mem:{mem:.1f}MB")
        return freed
    except Exception as e:
        print(f"[deep_cleanup] ❌ {e}")
        return {}

# ════════════════════════ Worker Tasks ════════════════════════
_warning_count = 0
_webhook_done = [False]

def webhook_task():
    if _webhook_done[0]:
        return
    if not TG_TOKEN or not TG_SECRET:
        print("⚠️ Webhook: missing TG_TOKEN/TG_SECRET")
        return
    if not os.environ.get('RENDER_EXTERNAL_URL'):
        print("⚠️ Webhook: RENDER_EXTERNAL_URL not set (local?)")
        return
    if set_telegram_webhook():
        _webhook_done[0] = True
        eventlet.sleep(5)
        send_welcome_message()
        print("[webhook] ✅ registered & welcome sent")
    else:
        print("[webhook] ⚠️ failed, will retry in 5 min")

def cleanup_task():
    do_cleanup()
    deep_cleanup()

def memory_task():
    global _warning_count
    mem = get_memory_mb()
    print(f"💾 Memory: {mem:.0f}MB | rate:{len(_rate)} online:{len(online_users)} calls:{len(active_calls)//2}")
    if mem >= MEMORY_CRITICAL_MB:
        emergency_restart(f"Memory critical: {mem:.0f}MB")
        return
    if mem >= MEMORY_WARNING_MB:
        _warning_count += 1
        print(f"⚠️ Warning {mem:.0f}MB ({_warning_count}/3)")
        do_cleanup(); deep_cleanup(); save_data()
        if _warning_count >= 3:
            emergency_restart(f"Memory stuck at {mem:.0f}MB after 3 cleanups")
    else:
        _warning_count = 0

def backup_task():
    """نسخة احتياطية تلقائية كل 24 ساعة."""
    print("[backup] ⏰ daily backup triggered")
    do_backup_to_telegram(manual=False)

# ════════════════════════ Workers Registry ════════════════════════
BACKGROUND_LOOPS = {
    'webhook': {'fn': webhook_task, 'interval': 300, 'initial_delay': 10, 'one_shot': False},
    'cleanup': {'fn': cleanup_task, 'interval': 3600, 'initial_delay': 60, 'one_shot': False},
    'memory':  {'fn': memory_task, 'interval': MEMORY_CHECK_INTERVAL, 'initial_delay': MEMORY_CHECK_INTERVAL, 'one_shot': False},
    'backup':  {'fn': backup_task, 'interval': BACKUP_INTERVAL, 'initial_delay': 3600, 'one_shot': False},
}

_workers = {}

def _safe_worker(name):
    info = _workers.get(name)
    if not info: return
    cfg = info['cfg']

    if cfg.get('initial_delay', 0) > 0:
        try: eventlet.sleep(cfg['initial_delay'])
        except: return

    while True:
        try:
            cfg['fn']()
            info['attempts'] = 0
            if cfg.get('one_shot'):
                info['completed'] = True
                print(f"[worker:{name}] ✅ completed")
                return
        except Exception as e:
            info['attempts'] += 1
            print(f"[worker:{name}] ❌ error #{info['attempts']}: {e}")
            try: traceback.print_exc()
            except: pass
            backoff = min(30 * info['attempts'], 600)
            try: eventlet.sleep(backoff)
            except: return
            continue

        interval = cfg.get('interval')
        if interval is None:
            info['completed'] = True
            return

        try: eventlet.sleep(interval)
        except Exception as e:
            print(f"[worker:{name}] sleep: {e}")
            return

def _start_worker(name):
    cfg = BACKGROUND_LOOPS[name]
    info = _workers.get(name)
    if info is None:
        info = {'greenlet': None, 'completed': False, 'attempts': 0, 'cfg': cfg}
        _workers[name] = info
    if info['completed']: return False
    gt = info.get('greenlet')
    if gt is not None and not gt.dead: return False
    try:
        info['greenlet'] = eventlet.spawn(_safe_worker, name)
        info['attempts'] = 0
        return True
    except Exception as e:
        print(f"[_start_worker] {name}: {e}")
        return False

# ════════════════════════ Supervisors ════════════════════════
def supervisor_loop():
    print("[supervisor] started")
    while True:
        try:
            eventlet.sleep(60)
            for name in list(BACKGROUND_LOOPS.keys()):
                try:
                    if _start_worker(name):
                        print(f"[supervisor] 🔄 revived: {name}")
                except Exception as e:
                    print(f"[supervisor] {name}: {e}")
        except Exception as e:
            print(f"[supervisor] outer: {e}")
            try: eventlet.sleep(60)
            except: pass

def meta_supervisor_loop():
    print("[meta_supervisor] started")
    while True:
        try:
            eventlet.sleep(120)
            if not _gt_alive(_supervisor_greenlet[0]):
                print("[meta_supervisor] 🔄 supervisor died — reviving")
                _supervisor_greenlet[0] = eventlet.spawn(supervisor_loop)
            for name in list(BACKGROUND_LOOPS.keys()):
                try:
                    if _start_worker(name):
                        print(f"[meta_supervisor] 🔄 revived worker: {name}")
                except Exception as e:
                    print(f"[meta_supervisor] {name}: {e}")
        except Exception as e:
            print(f"[meta_supervisor] outer: {e}")
            try: eventlet.sleep(60)
            except: pass

# ════════════════════════ Signal handlers ════════════════════════
def handle_sigterm(signum, frame):
    print("📥 SIGTERM — saving data")
    try: save_data()
    except: pass
    sys.exit(0)

def handle_sigint(signum, frame):
    print("📥 SIGINT — saving data")
    try: save_data()
    except: pass
    sys.exit(0)

signal.signal(signal.SIGTERM, handle_sigterm)
signal.signal(signal.SIGINT, handle_sigint)

# ════════════════════════ Error handlers ════════════════════════
@app.errorhandler(Exception)
def handle_exception(e):
    print(f"❌ Unhandled: {e}")
    return jsonify({'error': 'internal'}), 500

@app.errorhandler(404)
def handle_404(e):
    return jsonify({'error': 'not found'}), 404

# ════════════════════════ Startup ════════════════════════
if __name__ == '__main__':
    print("🚀 Starting...")
    print(f"   Memory: {get_memory_mb():.1f}MB | Warning: {MEMORY_WARNING_MB}MB | Critical: {MEMORY_CRITICAL_MB}MB")
    print(f"   Memory check interval: {MEMORY_CHECK_INTERVAL // 60} minutes")
    print(f"   Backup interval: {BACKUP_INTERVAL // 3600} hours")
    load_data()
    create_default_users()
    init_firebase()

    for name in BACKGROUND_LOOPS.keys():
        _start_worker(name)

    _supervisor_greenlet[0] = eventlet.spawn(supervisor_loop)
    _meta_supervisor_greenlet[0] = eventlet.spawn(meta_supervisor_loop)

    print(f"🛡️  Supervisor + Meta-Supervisor started — monitors {len(BACKGROUND_LOOPS)} workers")

    port = int(os.environ.get('PORT', 3000))
    print(f"🚀 Port {port}")
    socketio.run(app, host='0.0.0.0', port=port, allow_unsafe_werkzeug=True)