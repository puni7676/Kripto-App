
from app import create_app
from models import db, BlockchainBlock
from crypto_utils import Blockchain, Block
from config import Config
from routes.blockchain import calculate_block_hash, verify_blockchain


app = create_app()

with app.app_context():

    rows = BlockchainBlock.query.order_by(
        BlockchainBlock.index.asc()
    ).all()

    if len(rows) < 2:
        print("Blockchain belum memiliki cukup blok.")
        raise SystemExit

    # Periksa urutan index
    indexes = [int(row.index) for row in rows]

    if indexes != list(range(len(rows))):
        print("ERROR: Index blok tidak berurutan:", indexes)
        raise SystemExit

    # Bangun blockchain dari database
    blockchain = Blockchain()
    blockchain.chain = []

    for row in rows:
        block = Block(
            index=int(row.index),
            data=row.data,
            previous_hash=row.previous_hash,
            timestamp=float(row.timestamp)
        )

        block.nonce = int(row.nonce)
        block.hash = row.hash

        blockchain.chain.append(block)

    # Validasi seluruh blok sebelum blok terakhir
    prefix = Blockchain()
    prefix.difficulty = blockchain.difficulty
    prefix.chain = blockchain.chain[:-1]

    valid, message = verify_blockchain(prefix)

    if not valid:
        print("Blok sebelumnya tidak valid:", message)
        raise SystemExit

    # Ambil blok terakhir dan induknya
    previous_block = blockchain.chain[-2]
    last_block = blockchain.chain[-1]
    last_row = rows[-1]

    print("Blok terakhir:", last_block.index)
    print("Previous Hash lama:", last_block.previous_hash)
    print("Hash blok sebelumnya:", previous_block.hash)

    # Pastikan hash blok terakhir masih sesuai
    # dengan data dan previous_hash yang tersimpan
    original_hash = calculate_block_hash(last_block)

    if last_block.hash != original_hash:
        print("ERROR: Hash blok terakhir tidak sesuai.")
        print("Perbaikan otomatis dibatalkan.")
        raise SystemExit

    # Pastikan Proof of Work lama valid
    difficulty = int(blockchain.difficulty)
    target = "0" * difficulty

    if not last_block.hash.startswith(target):
        print("ERROR: Proof of Work blok terakhir tidak valid.")
        print("Perbaikan otomatis dibatalkan.")
        raise SystemExit

    # Jika relasi hash sudah benar, tidak perlu diperbaiki
    if last_block.previous_hash == previous_block.hash:
        print("Previous Hash sudah benar.")
        raise SystemExit

    # Perbaiki hubungan blok terakhir
    last_block.previous_hash = previous_block.hash

    # Mining ulang hanya blok terakhir
    last_block.nonce = 0

    print("\nMemulai mining ulang blok terakhir...")

    while True:

        new_hash = calculate_block_hash(last_block)

        if new_hash.startswith(target):
            last_block.hash = new_hash
            break

        last_block.nonce += 1

    # Simpan perubahan ke database
    last_row.previous_hash = last_block.previous_hash
    last_row.nonce = last_block.nonce
    last_row.hash = last_block.hash

    try:
        db.session.commit()

        print("\nBlok terakhir berhasil diperbaiki.")
        print("Index:", last_block.index)
        print("Nonce:", last_block.nonce)
        print("Hash baru:", last_block.hash)

    except Exception as error:
        db.session.rollback()
        print("Gagal menyimpan:", error)
        raise SystemExit

    # Verifikasi ulang seluruh blockchain
    db.session.expire_all()

    from routes.blockchain import get_blockchain

    updated_chain = get_blockchain()

    valid, message = verify_blockchain(updated_chain)

    print("\n========== HASIL AKHIR ==========")

    if valid:
        print("BLOCKCHAIN VALID!")
        print(message)
    else:
        print("BLOCKCHAIN MASIH TIDAK VALID!")
        print(message)
