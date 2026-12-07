from zoneinfo import ZoneInfo

import json

from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    flash
)

from flask_login import login_required, current_user

from models import db, User, Message

from crypto_utils import (
    super_encrypt,
    super_decrypt,
    db_encrypt,
    db_decrypt
)


messages_bp = Blueprint('messages', __name__)


# =====================================================
# FUNGSI PREVIEW PESAN
# =====================================================


def format_wib(timestamp):
    """Mengubah waktu UTC database menjadi WIB."""

    if timestamp is None:
        return "-"

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(
            tzinfo=ZoneInfo("UTC")
        )

    return timestamp.astimezone(
        ZoneInfo("Asia/Jakarta")
    ).strftime("%Y-%m-%d %H:%M:%S")

def get_message_preview(msg):
    """
    Menampilkan preview pesan.
    Pesan baru membutuhkan kunci Vigenere pribadi.
    Pesan lama tetap mendukung kunci default.
    """

    try:
        encrypted_json = db_decrypt(msg.content_encrypted)

        encrypted_data = json.loads(encrypted_json)

        # Pesan versi baru
        if encrypted_data.get("version") == 2:

            return (
                "Pesan terkunci. Masukkan kunci Vigenere "
                "untuk membuka pesan.",
                True
            )

        # Kompatibilitas pesan versi lama
        plaintext = super_decrypt(encrypted_data)

        return plaintext, False

    except Exception as e:

        return f"[Gagal membaca pesan: {str(e)}]", False


# =====================================================
# MEMUAT DAFTAR PESAN
# =====================================================

def build_messages_context(opened_message=None):

    received = (
        Message.query
        .filter_by(receiver_id=current_user.id)
        .order_by(Message.timestamp.desc())
        .all()
    )

    sent = (
        Message.query
        .filter_by(sender_id=current_user.id)
        .order_by(Message.timestamp.desc())
        .all()
    )

    users = User.query.filter(
        User.id != current_user.id
    ).all()

    decrypted_received = []

    for msg in received:

        content, requires_key = get_message_preview(msg)

        decrypted_received.append({
            'id': msg.id,
            'sender': msg.sender.username,
            'content': content,
            'requires_key': requires_key,
            'encryption_type': msg.encryption_type,
            'timestamp': format_wib(msg.timestamp)
        })

    decrypted_sent = []

    for msg in sent:

        content, requires_key = get_message_preview(msg)

        decrypted_sent.append({
            'id': msg.id,
            'receiver': msg.receiver.username,
            'content': content,
            'requires_key': requires_key,
            'encryption_type': msg.encryption_type,
            'timestamp': format_wib(msg.timestamp)
        })

    return {
        'received': decrypted_received,
        'sent': decrypted_sent,
        'users': users,
        'opened_message': opened_message
    }


# =====================================================
# HALAMAN PESAN
# =====================================================

@messages_bp.route('/messages')
@login_required
def list_messages():

    context = build_messages_context()

    return render_template(
        'messages.html',
        **context
    )


# =====================================================
# KIRIM PESAN DENGAN KUNCI VIGENERE PRIBADI
# =====================================================


@messages_bp.route('/messages/send', methods=['POST'])
@login_required
def send_message():
    """Kirim pesan menggunakan Super Encryption dan kunci pribadi."""

    receiver_id = request.form.get('receiver_id', type=int)
    content = request.form.get('content', '').strip()
    vigenere_key = request.form.get('vigenere_key', '').strip()

    # Validasi input
    if not receiver_id or not content or not vigenere_key:
        flash(
            'Penerima, isi pesan, dan kunci pribadi wajib diisi.',
            'danger'
        )
        return redirect(url_for('messages.list_messages'))

    receiver = User.query.get(receiver_id)

    if not receiver:
        flash('Penerima tidak ditemukan.', 'danger')
        return redirect(url_for('messages.list_messages'))

    if receiver.id == current_user.id:
        flash('Tidak dapat mengirim pesan ke diri sendiri.', 'warning')
        return redirect(url_for('messages.list_messages'))

    try:
        # Super Encryption:
        # Caesar -> Vigenere Pribadi -> AES-256-CBC

        vigenere_key = request.form.get('vigenere_key', '').strip()

        if not vigenere_key:
            flash('Kunci Vigenere pribadi wajib diisi.', 'danger')
            return redirect(url_for('messages.list_messages'))

        vigenere_key = request.form.get('vigenere_key', '').strip()

        if not vigenere_key:
            flash('Kunci Vigenere pribadi wajib diisi.', 'danger')
            return redirect(url_for('messages.list_messages'))

        encrypted_data = super_encrypt(content, vigenere_key)

        # Simpan seluruh data enkripsi,
        # termasuk version dan vigenere_tag.

        encrypted_json = json.dumps(
            encrypted_data,
            ensure_ascii=False
        )

        # Enkripsi penyimpanan database
        db_encrypted = db_encrypt(encrypted_json)

        msg = Message(
            sender_id=current_user.id,
            receiver_id=receiver.id,
            content_encrypted=db_encrypted,
            encryption_type=encrypted_data['method']
        )

        db.session.add(msg)
        db.session.commit()

        flash(
            f'Pesan berhasil dikirim kepada {receiver.username}!',
            'success'
        )

    except Exception as e:
        db.session.rollback()

        flash(
            f'Gagal mengirim pesan: {str(e)}',
            'danger'
        )

    return redirect(url_for('messages.list_messages'))


# =====================================================
# BUKA / DEKRIPSI PESAN
# =====================================================

@messages_bp.route(
    '/messages/<int:msg_id>',
    methods=['GET', 'POST']
)
@login_required
def view_message(msg_id):

    import json

    from crypto_utils import (
        db_decrypt,
        super_decrypt,
        caesar_encrypt,
        vigenere_encrypt,
        normalize_vigenere_key
    )

    msg = Message.query.get_or_404(msg_id)

    # Pemeriksaan hak akses
    if (
        msg.sender_id != current_user.id
        and msg.receiver_id != current_user.id
    ):
        flash('Anda tidak memiliki akses ke pesan ini.', 'danger')
        return redirect(url_for('messages.list_messages'))

    message_info = {
        'id': msg.id,
        'sender': msg.sender.username,
        'receiver': msg.receiver.username,
        'timestamp': format_wib(msg.timestamp),
        'encryption_type': msg.encryption_type
    }

    # GET: tampilkan form kunci
    if request.method == 'GET':
        return render_template(
            'message_detail.html',
            msg=message_info,
            opened_message=None,
            encryption_steps=[],
            error_message=None
        )

    # Ambil kunci pribadi
    vigenere_key = request.form.get(
        'vigenere_key', ''
    ).strip()

    if not vigenere_key:
        return render_template(
            'message_detail.html',
            msg=message_info,
            opened_message=None,
            encryption_steps=[],
            error_message='Kunci Vigenere wajib diisi.'
        )

    try:

        # TAHAP 1: DEKRIPSI FERNET
        encrypted_json = db_decrypt(
            msg.content_encrypted
        )

        if isinstance(encrypted_json, bytes):
            encrypted_json = encrypted_json.decode('utf-8')

        encrypted_data = json.loads(encrypted_json)

        # TAHAP 2: DEKRIPSI PESAN
        plaintext = super_decrypt(
            encrypted_data,
            vigenere_key
        )

        # TAHAP 3: REKONSTRUKSI LANGKAH ENKRIPSI
        normalized_key = normalize_vigenere_key(
            vigenere_key
        )

        caesar_result = caesar_encrypt(
            plaintext,
            shift=7
        )

        vigenere_result = vigenere_encrypt(
            caesar_result,
            normalized_key
        )

        aes_result = encrypted_data['encrypted']
        aes_iv = encrypted_data['iv']

        fernet_token = msg.content_encrypted

        if isinstance(fernet_token, bytes):
            fernet_token = fernet_token.decode('utf-8')

        # TAHAP 4: SUSUN LIMA LANGKAH
        encryption_steps = [
            {
                'number': 1,
                'title': 'Plaintext',
                'algorithm': 'Teks Asli',
                'value': plaintext,
                'description': 'Pesan asli sebelum proses enkripsi.'
            },
            {
                'number': 2,
                'title': 'Caesar Cipher',
                'algorithm': 'Shift 7',
                'value': caesar_result,
                'description': 'Setiap huruf digeser tujuh posisi.'
            },
            {
                'number': 3,
                'title': 'Vigenere Cipher',
                'algorithm': 'Kunci Pribadi',
                'value': vigenere_result,
                'description': 'Enkripsi menggunakan kunci Vigenere pribadi.'
            },
            {
                'number': 4,
                'title': 'AES-256-CBC',
                'algorithm': 'AES 256-bit',
                'value': aes_result,
                'description': 'Ciphertext AES. IV: ' + str(aes_iv)
            },
            {
                'number': 5,
                'title': 'Fernet Database Storage',
                'algorithm': 'Fernet',
                'value': fernet_token,
                'description': 'Token Fernet yang disimpan dalam database.'
            }
        ]

        opened_message = {
            'content': plaintext
        }

        # TAHAP 5: TAMPILKAN HALAMAN DETAIL
        return render_template(
            'message_detail.html',
            msg=message_info,
            opened_message=opened_message,
            encryption_steps=encryption_steps,
            error_message=None
        )

    except Exception as e:

        return render_template(
            'message_detail.html',
            msg=message_info,
            opened_message=None,
            encryption_steps=[],
            error_message=f'Gagal membuka pesan: {str(e)}'
        )


