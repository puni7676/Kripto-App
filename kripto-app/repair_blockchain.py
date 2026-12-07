
import json
import hashlib

from app import create_app
from models import db, BlockchainBlock
from config import Config


def calculate_hash(index, timestamp, data, previous_hash, nonce):

    block_data = {
        "index": index,
        "timestamp": timestamp,
        "data": data,
        "previous_hash": previous_hash,
        "nonce": nonce
    }

    encoded = json.dumps(
        block_data,
        sort_keys=True
    )

    return hashlib.sha256(
        encoded.encode("utf-8")
    ).hexdigest()


def mine_block(row, previous_hash, difficulty):

    nonce = 0
    target = "0" * difficulty

    while True:

        block_hash = calculate_hash(
            row.index,
            row.timestamp,
            row.data,
            previous_hash,
            nonce
        )

        if block_hash.startswith(target):
            return nonce, block_hash

        nonce += 1


app = create_app()

with app.app_context():

    blocks = BlockchainBlock.query.order_by(
        BlockchainBlock.index.asc()
    ).all()

    if not blocks:
        print("Blockchain masih kosong.")
        raise SystemExit

    indexes = [block.index for block in blocks]

    if indexes != list(range(len(blocks))):
        print("ERROR: Index blok tidak berurutan.")
        print("Index ditemukan:", indexes)
        raise SystemExit

    difficulty = Config.BLOCKCHAIN_DIFFICULTY

    print("Memulai pemeriksaan blockchain...")
    print("Jumlah blok:", len(blocks))

    previous_hash = "0"

    for block in blocks:

        print(f"Memproses blok {block.index}...")

        block.previous_hash = previous_hash

        nonce, new_hash = mine_block(
            block,
            previous_hash,
            difficulty
        )

        block.nonce = nonce
        block.hash = new_hash

        previous_hash = new_hash

        print("Nonce:", nonce)
        print("Hash:", new_hash)

    db.session.commit()

    print("\nMemeriksa hasil penyimpanan...")

    db.session.expire_all()

    blocks = BlockchainBlock.query.order_by(
        BlockchainBlock.index.asc()
    ).all()

    previous_hash = "0"
    valid = True

    for block in blocks:

        calculated = calculate_hash(
            block.index,
            block.timestamp,
            block.data,
            block.previous_hash,
            block.nonce
        )

        if block.previous_hash != previous_hash:
            valid = False

        if block.hash != calculated:
            valid = False

        if not block.hash.startswith("0" * difficulty):
            valid = False

        previous_hash = block.hash

    if valid:
        print("\nBLOCKCHAIN VALID!")
        print("Seluruh blok berhasil diverifikasi.")
    else:
        print("\nBLOCKCHAIN MASIH TIDAK VALID!")
