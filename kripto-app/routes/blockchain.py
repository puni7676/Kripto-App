
import json
import hashlib

from flask import Blueprint, render_template, request, redirect, url_for, flash
from flask_login import login_required, current_user

from models import db, BlockchainBlock, EncryptedAsset
from crypto_utils import Blockchain, Block, db_encrypt, db_decrypt


blockchain_bp = Blueprint('blockchain', __name__)


# =====================================================
# MEMBACA BLOCKCHAIN DARI DATABASE
# =====================================================

def get_blockchain():

    blockchain = Blockchain()
    blockchain.chain = []

    blocks_db = BlockchainBlock.query.order_by(
        BlockchainBlock.index.asc()
    ).all()

    for row in blocks_db:

        block = Block(
            index=int(row.index),
            data=row.data,
            previous_hash=row.previous_hash,
            timestamp=float(row.timestamp)
        )

        block.nonce = int(row.nonce)
        block.hash = row.hash

        blockchain.chain.append(block)

    return blockchain


# =====================================================
# MENGHITUNG HASH SHA-256
# =====================================================

def calculate_block_hash(block):

    block_data = {
        'index': int(block.index),
        'timestamp': float(block.timestamp),
        'data': block.data,
        'previous_hash': block.previous_hash,
        'nonce': int(block.nonce)
    }

    block_string = json.dumps(
        block_data,
        sort_keys=True
    )

    return hashlib.sha256(
        block_string.encode('utf-8')
    ).hexdigest()


# =====================================================
# VERIFIKASI BLOCKCHAIN
# =====================================================

def verify_blockchain(blockchain):

    chain = blockchain.chain

    if not chain:
        return True, "Blockchain masih kosong."

    difficulty = int(blockchain.difficulty)
    target = "0" * difficulty

    previous_hash = "0"

    for position, block in enumerate(chain):

        # Periksa urutan blok
        if int(block.index) != position:
            return False, f"Index blok {position} tidak berurutan."

        # Periksa hubungan antarblok
        if block.previous_hash != previous_hash:
            return False, (
                f"Previous Hash blok {position} tidak cocok."
            )

        # Periksa hash
        calculated_hash = calculate_block_hash(block)

        if block.hash != calculated_hash:
            return False, (
                f"Hash blok {position} tidak sesuai dengan data."
            )

        # Periksa Proof of Work
        if not block.hash.startswith(target):
            return False, (
                f"Proof of Work blok {position} tidak valid."
            )

        previous_hash = block.hash

    return True, "Seluruh blok berhasil diverifikasi."


# =====================================================
# MENYIMPAN BLOCK KE DATABASE
# =====================================================

def save_block_to_db(block):

    block_db = BlockchainBlock(
        index=block.index,
        timestamp=block.timestamp,
        data=block.data if isinstance(block.data, str)
             else json.dumps(block.data),
        previous_hash=block.previous_hash,
        hash=block.hash,
        nonce=block.nonce
    )

    db.session.add(block_db)

    return block_db


# =====================================================
# HALAMAN BLOCKCHAIN
# =====================================================


@blockchain_bp.route('/blockchain')
@login_required
def view_blockchain():

    blockchain = get_blockchain()

    blocks = []

    for block in blockchain.chain:
        blocks.append({
            'index': block.index,
            'timestamp': block.timestamp,
            'data': block.data,
            'previous_hash': block.previous_hash,
            'hash': block.hash,
            'nonce': block.nonce
        })

    # Verifikasi blockchain
    is_valid, validation_message = verify_blockchain(blockchain)

    # Kirim hasil verifikasi ke HTML
    return render_template(
        'blockchain.html',
        blocks=blocks,
        is_valid=is_valid,
        validation_message=validation_message
    )

# =====================================================
# TAMBAH ASET KE BLOCKCHAIN
# =====================================================

@blockchain_bp.route('/blockchain/add-asset', methods=['POST'])
@login_required
def add_asset():

    asset_name = request.form.get(
        'asset_name', ''
    ).strip()

    asset_data = request.form.get(
        'asset_data', ''
    ).strip()

    if not asset_name or not asset_data:

        flash(
            'Nama aset dan data aset harus diisi.',
            'danger'
        )

        return redirect(
            url_for('blockchain.view_blockchain')
        )

    try:

        blockchain = get_blockchain()

        # Pastikan blockchain lama valid
        if blockchain.chain:

            valid, message = verify_blockchain(blockchain)

            if not valid:

                flash(
                    'Blockchain tidak valid: ' + message,
                    'danger'
                )

                return redirect(
                    url_for('blockchain.view_blockchain')
                )

        # Data transaksi
        block_data = json.dumps({
            'user_id': current_user.id,
            'username': current_user.username,
            'asset_name': asset_name,
            'action': 'CREATE_ASSET'
        })

        initial_length = len(blockchain.chain)

        # Mining block baru
        new_block = blockchain.add_block(block_data)

        # Simpan genesis jika blockchain baru
        if initial_length == 0:

            save_block_to_db(
                blockchain.chain[0]
            )

        # Simpan blok baru
        save_block_to_db(new_block)

        # Enkripsi data aset
        encrypted_data = db_encrypt(asset_data)

        asset = EncryptedAsset(
            user_id=current_user.id,
            asset_name=asset_name,
            asset_data_encrypted=encrypted_data,
            block_index=new_block.index
        )

        db.session.add(asset)

        db.session.commit()

        flash(
            f'Aset {asset_name} berhasil ditambahkan '
            f'pada Block #{new_block.index}.',
            'success'
        )

    except Exception as e:

        db.session.rollback()

        flash(
            f'Gagal menambah aset: {str(e)}',
            'danger'
        )

    return redirect(
        url_for('blockchain.view_blockchain')
    )


# =====================================================
# VERIFIKASI CHAIN
# =====================================================

@blockchain_bp.route('/blockchain/verify')
@login_required
def verify_chain():

    blockchain = get_blockchain()

    is_valid, message = verify_blockchain(blockchain)

    if is_valid:

        flash(
            'BLOCKCHAIN VALID! ' + message,
            'success'
        )

    else:

        flash(
            'BLOCKCHAIN TIDAK VALID! ' + message,
            'danger'
        )

    return redirect(
        url_for('blockchain.view_blockchain')
    )


# =====================================================
# DAFTAR ASET
# =====================================================

@blockchain_bp.route('/blockchain/assets')
@login_required
def list_assets():

    assets = EncryptedAsset.query.filter_by(
        user_id=current_user.id
    ).order_by(
        EncryptedAsset.timestamp.desc()
    ).all()

    decrypted_assets = []

    for asset in assets:

        try:

            decrypted_data = db_decrypt(
                asset.asset_data_encrypted
            )

            decrypted_assets.append({
                'id': asset.id,
                'name': asset.asset_name,
                'data': decrypted_data,
                'block_index': asset.block_index,
                'timestamp': asset.timestamp
            })

        except Exception as e:

            decrypted_assets.append({
                'id': asset.id,
                'name': asset.asset_name,
                'data': f'Gagal dekripsi: {str(e)}',
                'block_index': asset.block_index,
                'timestamp': asset.timestamp
            })

    return render_template(
        'assets.html',
        assets=decrypted_assets
    )
