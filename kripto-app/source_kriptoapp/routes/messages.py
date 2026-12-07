from datetime import datetime
from zoneinfo import ZoneInfo

import json

def format_wib(timestamp):
    """Mengubah timestamp UTC menjadi waktu WIB."""

    if timestamp is None:
        return "-"

    # Database menyimpan waktu tanpa timezone (UTC)
    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(
            tzinfo=ZoneInfo("UTC")
        )

    return timestamp.astimezone(
        ZoneInfo("Asia/Jakarta")
    ).strftime("%Y-%m-%d %H:%M:%S")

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
    db_decrypt,
    caesar_encrypt,
    vigenere_encrypt,
    normalize_vigenere_key
)

messages_bp = Blueprint('messages', __name__)


# =====================================================
# 1. FUNGSI PREVIEW PESAN
# =====================================================

def get_message_preview(msg):
    """
    Menampilkan preview pesan.
    Pesan baru membutuhkan kunci Vigenere pribadi.
    Pesan lama menggunakan kunci default.
    """

    try:
        encrypted_json = db_decrypt(
            msg.content_encrypted
        )

        encrypted_data = json.loads(
            encrypted_json
        )

        if encrypted_data.get("version") == 2:
            return (
                "Pesan terkunci. Masukkan kunci Vigenere "
                "untuk membuka pesan.",
                True
            )

        plaintext = super_decrypt(
            encrypted_data
        )

        return plaintext, False

    except Exception as e:
        return (
            f"[Gagal membaca pesan: {str(e)}]",
            False
        )


# =====================================================
# 2. MEMUAT DAFTAR PESAN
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

        content, requires_key = get_message_preview(
            msg
        )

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

        content, requires_key = get_message_preview(
            msg
        )

        decrypted_sent.append({
            'id': msg.id,
            'receiver': msg.receiver.username,
            'content': content,
            'requires_key': requires_key,
            'encryption_type': msg.encryption_type,
            'timestamp': msg.timestamp
        })

    return {
        'received': decrypted_received,
        'sent': decrypted_sent,
        'users': users,
        'opened_message': opened_message
    }


# =====================================================
# 3. HALAMAN DAFTAR PESAN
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
# BUKA / DEKRIPSI PESAN
# =====================================================

@messages_bp.route(
    '/messages/<int:msg_id>',
    methods=['GET', 'POST']
)
@login_required
def view_message(msg_id):

    msg = Message.query.get_or_404(msg_id)

    # 1. Pemeriksaan hak akses
    if (
        msg.sender_id != current_user.id
        and msg.receiver_id != current_user.id
    ):
        flash(
            'Anda tidak memiliki akses ke pesan ini.',
            'danger'
        )
        return redirect(url_for('messages.list_messages'))

    # 2. Informasi pesan
    message_info = {
        'id': msg.id,
        'sender': msg.sender.username,
        'receiver': msg.receiver.username,
        'timestamp': format_wib(msg.timestamp),
        'encryption_type': msg.encryption_type
    }

    # 3. Tampilkan form jika halaman dibuka melalui GET
    if request.method == 'GET':
        return render_template(
            'message_detail.html',
            msg=message_info,
            opened_message=None,
            encryption_steps=[],
            error_message=None
        )

    # 4. Ambil kunci Vigenere
    vigenere_key = request.form.get(
        'vigenere_key',
        ''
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

        # =========================================
        # TAHAP 1: FERNET DATABASE DECRYPTION
        # =========================================

        encrypted_json = db_decrypt(
            msg.content_encrypted
        )

        encrypted_data = json.loads(encrypted_json)

        # =========================================
        # TAHAP 2: DEKRIPSI PESAN
        # =========================================

        plaintext = super_decrypt(
            encrypted_data,
            vigenere_key
        )

        # =========================================
        # TAHAP 3: REKONSTRUKSI LANGKAH ENKRIPSI
        # =========================================

        normalized_key = normalize_vigenere_key(
            vigenere_key
        )

        # Caesar Cipher
        caesar_result = caesar_encrypt(
            plaintext,
            7
        )

        # Vigenere Cipher
        vigenere_result = vigenere_encrypt(
            caesar_result,
            normalized_key
        )

        # AES-256-CBC
        aes_result = encrypted_data['encrypted']

        # IV AES
        aes_iv = encrypted_data['iv']

        # Fernet token yang tersimpan
        fernet_token = msg.content_encrypted

        if isinstance(fernet_token, bytes):
            fernet_token = fernet_token.decode('utf-8')

        # =========================================
        # TAHAP 4: SUSUN LIMA LANGKAH
        # =========================================

        encryption_steps = [

            {
                'number': 1,
                'title': 'Plaintext',
                'algorithm': 'Teks Asli',
                'value': plaintext,
                'description':
                    'Pesan asli sebelum proses enkripsi.'
            },

            {
                'number': 2,
                'title': 'Caesar Cipher',
                'algorithm': 'Caesar Shift 7',
                'value': caesar_result,
                'description':
                    'Setiap huruf digeser sebanyak tujuh posisi.'
            },

            {
                'number': 3,
                'title': 'Vigenere Cipher',
                'algorithm': 'Kunci Vigenere Pribadi',
                'value': vigenere_result,
                'description':
                    'Hasil Caesar dienkripsi menggunakan kunci Vigenere pribadi.'
            },

            {
                'number': 4,
                'title': 'AES-256-CBC',
                'algorithm': 'AES 256-bit',
                'value': aes_result,
                'description':
                    'Hasil Vigenere dienkripsi menggunakan AES-256-CBC. IV: '
                    + str(aes_iv)
            },

            {
                'number': 5,
                'title': 'Fernet Database Storage',
                'algorithm': 'Fernet',
                'value': fernet_token,
                'description':
                    'Data terenkripsi AES dibungkus menggunakan Fernet '
                    'dan disimpan di database.'
            }

        ]

        # =========================================
        # TAHAP 5: TAMPILKAN HALAMAN DETAIL
        # =========================================

        opened_message = {
            'content': plaintext
        }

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
