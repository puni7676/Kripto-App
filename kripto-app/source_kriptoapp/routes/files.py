import os
import json
import uuid
import base64
import hashlib
import time
import io

from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    send_file,
    current_app
)

from flask_login import login_required, current_user
from werkzeug.utils import secure_filename
from models import db, FileRecord

from crypto_utils import (
    encrypt_file,
    decrypt_file,
    db_encrypt,
    db_decrypt
)


files_bp = Blueprint('files', __name__)


# ==========================================
# VALIDASI EKSTENSI FILE
# ==========================================

def allowed_file(filename):
    allowed = current_app.config.get(
        'ALLOWED_EXTENSIONS', set()
    )

    return (
        '.' in filename
        and filename.rsplit('.', 1)[1].lower() in allowed
    )


# ==========================================
# DAFTAR FILE TERENKRIPSI
# ==========================================

@files_bp.route('/files')
@login_required
def list_files():

    files = FileRecord.query.filter_by(
        user_id=current_user.id
    ).order_by(
        FileRecord.timestamp.desc()
    ).all()

    return render_template(
        'files.html',
        files=files
    )


# ==========================================
# UPLOAD DAN ENKRIPSI FILE
# ==========================================

@files_bp.route('/files/upload', methods=['POST'])
@login_required
def upload_file():

    if 'file' not in request.files:
        flash(
            'Tidak ada file yang dipilih.',
            'danger'
        )
        return redirect(url_for('files.list_files'))

    file = request.files['file']

    if not file.filename:
        flash(
            'Tidak ada file yang dipilih.',
            'danger'
        )
        return redirect(url_for('files.list_files'))

    if not allowed_file(file.filename):
        flash(
            'Tipe file tidak diizinkan.',
            'danger'
        )
        return redirect(url_for('files.list_files'))

    encrypted_path = None

    try:

        # Membaca file asli
        file_data = file.read()

        original_filename = secure_filename(
            file.filename
        )

        if not original_filename:
            flash('Nama file tidak valid.', 'danger')
            return redirect(url_for('files.list_files'))

        file_size = len(file_data)

        # Validasi ukuran file
        max_size = 16 * 1024 * 1024

        if file_size > max_size:
            flash(
                'Ukuran file melebihi batas 16 MB.',
                'danger'
            )
            return redirect(url_for('files.list_files'))

        # SHA-256 file asli
        original_sha256 = hashlib.sha256(
            file_data
        ).hexdigest()

        # Mulai pengukuran waktu
        start_time = time.perf_counter()

        # Enkripsi ChaCha20-Poly1305
        result = encrypt_file(file_data)

        # Hitung durasi enkripsi
        encryption_time = round(
            (time.perf_counter() - start_time) * 1000,
            3
        )

        # Generate nama file unik
        encrypted_filename = f"{uuid.uuid4().hex}.enc"

        encrypted_folder = current_app.config[
            'ENCRYPTED_FOLDER'
        ]

        os.makedirs(
            encrypted_folder,
            exist_ok=True
        )

        encrypted_path = os.path.join(
            encrypted_folder,
            encrypted_filename
        )

        # Simpan ciphertext ke disk
        with open(encrypted_path, 'wb') as f:
            f.write(result['ciphertext'])

        # Metadata enkripsi
        key_data = json.dumps({

            'key': base64.b64encode(
                result['key']
            ).decode('utf-8'),

            'nonce': base64.b64encode(
                result['nonce']
            ).decode('utf-8'),

            'tag': base64.b64encode(
                result['tag']
            ).decode('utf-8'),

            'original_sha256': original_sha256,

            'encryption_time': encryption_time

        })

        # Lindungi metadata menggunakan Fernet
        encrypted_key_data = db_encrypt(key_data)

        # Simpan informasi ke database XAMPP
        record = FileRecord(

            user_id=current_user.id,

            original_filename=original_filename,

            encrypted_filename=encrypted_filename,

            encryption_key_encrypted=encrypted_key_data,

            file_size=file_size

        )

        db.session.add(record)
        db.session.commit()

    except Exception:

        db.session.rollback()

        # Bersihkan file jika penyimpanan gagal
        if encrypted_path and os.path.isfile(encrypted_path):
            try:
                os.remove(encrypted_path)
            except OSError:
                current_app.logger.exception(
                    'Gagal membersihkan ciphertext'
                )

        current_app.logger.exception(
            'Gagal mengenkripsi file'
        )

        flash(
            'Gagal mengenkripsi file.',
            'danger'
        )

        return redirect(url_for('files.list_files'))

    flash(
        f'File "{original_filename}" berhasil dienkripsi '
        f'dengan ChaCha20-Poly1305 dalam '
        f'{encryption_time} ms!',
        'success'
    )

    return redirect(url_for('files.list_files'))


# ==========================================
# MEMBACA CIPHERTEXT DAN METADATA
# ==========================================

def read_encrypted_file(record):

    encrypted_path = os.path.join(
        current_app.config['ENCRYPTED_FOLDER'],
        record.encrypted_filename
    )

    if not os.path.isfile(encrypted_path):
        raise FileNotFoundError(
            'File terenkripsi tidak ditemukan.'
        )

    # Membaca ciphertext
    with open(encrypted_path, 'rb') as f:
        ciphertext = f.read()

    # Dekripsi metadata dari database
    key_json = db_decrypt(
        record.encryption_key_encrypted
    )

    key_data = json.loads(key_json)

    key = base64.b64decode(
        key_data['key']
    )

    nonce = base64.b64decode(
        key_data['nonce']
    )

    tag = base64.b64decode(
        key_data['tag']
    )

    return ciphertext, key_data, key, nonce, tag


# ==========================================
# DETAIL ENKRIPSI FILE
# ==========================================

@files_bp.route('/files/detail/<int:file_id>')
@login_required
def detail_file(file_id):

    record = FileRecord.query.filter_by(
        id=file_id,
        user_id=current_user.id
    ).first_or_404()

    try:

        # Ambil ciphertext dan metadata
        ciphertext, key_data, key, nonce, tag = (
            read_encrypted_file(record)
        )

        # Mulai pengukuran waktu dekripsi
        start_time = time.perf_counter()

        # Dekripsi dan autentikasi Poly1305
        decrypted_data = decrypt_file(
            ciphertext,
            key,
            nonce,
            tag
        )

        # Hitung durasi dekripsi
        decryption_time = round(
            (time.perf_counter() - start_time) * 1000,
            3
        )

        # Hash file asli dari metadata
        original_hash = key_data.get(
            'original_sha256'
        )

        # Hash ciphertext
        ciphertext_hash = hashlib.sha256(
            ciphertext
        ).hexdigest()

        # Hash hasil dekripsi
        decrypted_hash = hashlib.sha256(
            decrypted_data
        ).hexdigest()

        # Bandingkan hash file asli dan hasil dekripsi
        if original_hash is not None:

            hash_match = (
                original_hash == decrypted_hash
            )

        else:

            hash_match = None

        # Data untuk template file_detail.html
        detail = {

            'original_filename':
                record.original_filename,

            'encrypted_filename':
                record.encrypted_filename,

            'algorithm':
                'ChaCha20-Poly1305',

            'original_size':
                record.file_size,

            'encrypted_size':
                len(ciphertext),

            'key_bits':
                len(key) * 8,

            'nonce':
                nonce.hex(),

            'tag':
                tag.hex(),

            'ciphertext_preview':
                ciphertext[:256].hex(' '),

            'original_sha256':
                original_hash,

            'ciphertext_sha256':
                ciphertext_hash,

            'decrypted_sha256':
                decrypted_hash,

            'encryption_time':
                key_data.get('encryption_time'),

            'decryption_time':
                decryption_time,

            'hash_match':
                hash_match,

            'integrity':
                'Terverifikasi (Poly1305)'

        }

        return render_template(

            'file_detail.html',

            record=record,

            detail=detail

        )

    except Exception:

        current_app.logger.exception(
            'Gagal memverifikasi file'
        )

        flash(
            'Verifikasi gagal. File atau metadata '
            'mungkin rusak.',
            'danger'
        )

        return redirect(url_for('files.list_files'))


# ==========================================
# DOWNLOAD FILE TERENKRIPSI (.ENC)
# ==========================================

@files_bp.route('/files/encrypted/<int:file_id>')
@login_required
def download_encrypted(file_id):

    record = FileRecord.query.filter_by(
        id=file_id,
        user_id=current_user.id
    ).first_or_404()

    encrypted_path = os.path.abspath(
        os.path.join(
            current_app.config['ENCRYPTED_FOLDER'],
            record.encrypted_filename
        )
    )

    if not os.path.isfile(encrypted_path):

        flash(
            'File terenkripsi tidak ditemukan.',
            'danger'
        )

        return redirect(url_for('files.list_files'))

    return send_file(

        encrypted_path,

        as_attachment=True,

        download_name=record.original_filename + '.enc',

        mimetype='application/octet-stream',

        max_age=0

    )


# ==========================================
# DEKRIPSI DAN DOWNLOAD FILE ASLI
# ==========================================

@files_bp.route('/files/download/<int:file_id>')
@login_required
def download_file(file_id):

    record = FileRecord.query.filter_by(
        id=file_id,
        user_id=current_user.id
    ).first_or_404()

    try:

        # Membaca ciphertext dan metadata
        ciphertext, key_data, key, nonce, tag = (
            read_encrypted_file(record)
        )

        # Dekripsi dan verifikasi Poly1305
        decrypted_data = decrypt_file(

            ciphertext,

            key,

            nonce,

            tag

        )

        # Verifikasi SHA-256 jika tersedia
        original_hash = key_data.get(
            'original_sha256'
        )

        decrypted_hash = hashlib.sha256(
            decrypted_data
        ).hexdigest()

        if original_hash is not None:

            if original_hash != decrypted_hash:

                flash(
                    'Integritas file gagal diverifikasi. '
                    'Download dibatalkan.',
                    'danger'
                )

                return redirect(
                    url_for('files.list_files')
                )

        # Kirim file langsung dari memori
        response = send_file(

            io.BytesIO(decrypted_data),

            as_attachment=True,

            download_name=record.original_filename,

            mimetype='application/octet-stream',

            max_age=0

        )

        response.headers['Cache-Control'] = 'no-store'

        return response

    except Exception:

        current_app.logger.exception(
            'Gagal mendekripsi file'
        )

        flash(
            'Dekripsi gagal. File, kunci, atau '
            'authentication tag tidak valid.',
            'danger'
        )

        return redirect(url_for('files.list_files'))


# ==========================================
# HAPUS FILE TERENKRIPSI
# ==========================================

@files_bp.route(
    '/files/delete/<int:file_id>',
    methods=['POST']
)
@login_required
def delete_file(file_id):

    record = FileRecord.query.filter_by(
        id=file_id,
        user_id=current_user.id
    ).first_or_404()

    encrypted_path = os.path.join(
        current_app.config['ENCRYPTED_FOLDER'],
        record.encrypted_filename
    )

    try:

        # Hapus record dari database
        db.session.delete(record)
        db.session.commit()

    except Exception:

        db.session.rollback()

        current_app.logger.exception(
            'Gagal menghapus record file'
        )

        flash(
            'Gagal menghapus data file.',
            'danger'
        )

        return redirect(url_for('files.list_files'))

    try:

        # Hapus ciphertext dari disk
        if os.path.isfile(encrypted_path):
            os.remove(encrypted_path)

        flash(
            'File berhasil dihapus.',
            'success'
        )

    except OSError:

        current_app.logger.exception(
            'Gagal menghapus ciphertext dari disk'
        )

        flash(
            'Data file telah dihapus dari database, '
            'tetapi ciphertext gagal dihapus dari disk.',
            'warning'
        )

    return redirect(url_for('files.list_files'))
