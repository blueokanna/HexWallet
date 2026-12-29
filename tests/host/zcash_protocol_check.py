"""Compare approved transparent transactions with zcash-test-vectors and ethers.

PYTHONPATH points to zcash/zcash-test-vectors at the revision pinned in CI.
NODE_PATH points to tests/host/protocol-oracles/node_modules.
"""

import hashlib
import json
import struct
import subprocess
import sys
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace

from zcash_test_vectors import zip_0243, zip_0244
from zcash_test_vectors.rand import Rand
from zcash_test_vectors.transaction import LegacyTransaction, OutPoint, Script, TransactionV5, TxIn, TxOut


# Keep the oracle independent of the firmware's network table.
ZEC_NU8 = 0x42E13092  # ZIP 280, mainnet height 3,685,000
ZEC_NU7 = 0x77190AD9
ZERO_COSMOS = 0x7361707A
# First English BIP39 vector (trezor/python-mnemonic). The phone fixture uses
# the same mnemonic with an empty passphrase. This one uses "TREZOR".
PASSPHRASE_SEED = ('c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553'
                   '1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04')


@lru_cache(maxsize=32)
def fixture_key(coin, index, digest=None, *, account=0, change=0):
    js = """
        const { HDNodeWallet, Mnemonic } = require('ethers');
        const [coin, account, change, index, digest] = process.argv.slice(1);
        const seed = Mnemonic.fromPhrase('abandon '.repeat(11) + 'about').computeSeed();
        const key = HDNodeWallet.fromSeed(seed).derivePath(`m/44'/${coin}'/${account}'/${change}/${index}`).signingKey;
        console.log(JSON.stringify(digest ? key.sign('0x' + digest).toJSON() : key.compressedPublicKey));
    """
    args = ['node', '-e', js, str(coin), str(account), str(change), str(index)]
    if digest is not None:
        args.append(digest.hex())
    return json.loads(subprocess.check_output(args, text=True))


def hash160(data):
    return hashlib.new('ripemd160', hashlib.sha256(data).digest()).digest()


def transparent_address(version, payload_hash):
    assert len(payload_hash) == 20 and 0x100 <= version <= 0xffff
    data = version.to_bytes(2, 'big') + payload_hash
    checksum = hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
    number = int.from_bytes(data + checksum, 'big')
    alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    text = ''
    while number:
        number, digit = divmod(number, 58)
        text = alphabet[digit] + text
    return text


def push(data):
    assert len(data) <= 75
    return bytes([len(data)]) + data


def der_integer(value):
    raw = bytes.fromhex(value[2:]).lstrip(b'\0')
    return b'\x02' + push((b'\0' if raw[0] & 128 else b'') + raw)


def check_official_receivers(probe):
    # The reference generator derives each P2PKH receiver at account'/0/j.
    # Use just those bytes, never treat the full unified address as supported.
    reference = Path(zip_0244.__file__).resolve().parents[1]
    rows = json.loads((reference / 'test-vectors/json/unified_address.json').read_text(encoding='utf-8'))
    paths = set()
    for receiver, *_, seed, account, index in rows[2:]:
        if receiver is None:
            continue
        assert bytes.fromhex(seed) == bytes(range(32))
        address = transparent_address(0x1cb8, bytes.fromhex(receiver))
        lines = subprocess.check_output([probe, 'zec-receiver', str(account), str(index)], text=True).splitlines()
        assert lines == [f'address={address}', f"path=m/44'/133'/{account}'/0/{index}"], (account, index, lines)
        paths.add((account, index))
    assert len(paths) == 36 and len({account for account, _ in paths}) == 12
    print('zec: 36 transparent P2PKH receivers matched across 12 official test accounts')


def check_receive_paths(probe, network, coin):
    # Compare the trusted-display callback and the complete ADDRESS reply
    # with an independent derivation from the phone harness's public mnemonic.
    last = (1 << 31) - 1
    valid = [(0, 0, i) for i in (0, 1, 3, 4)] + [(0, 1, 0), (1, 1, 7), (last, 1, last)]
    invalid = [(0, 2, 0), (0, 256, 0), (1 << 31, 0, 0), (0, 0, 1 << 31)]
    requests, expected = [], []
    for number, (account, change, index) in enumerate(valid + invalid, 1):
        request_id = struct.pack('<I', number)
        request = b'\x04' + request_id + push(network.encode()) + struct.pack('<III', account, change, index)
        requests.append(request.hex())
        if number <= len(valid):
            pub = bytes.fromhex(fixture_key(coin, index, account=account, change=change)[2:])
            address = transparent_address(0x1cb8, hash160(pub))
            path = f"m/44'/{coin}'/{account}'/{change}/{index}"
            expected.extend([f'address={address}', f'path={path}'])
            reply = request_id + b'\x00' + push(address.encode()) + push(path.encode())
        else:
            # An unsupported path must return an error with no display or address bytes.
            reply = request_id + b'\x03'
        expected.append(f'response={reply.hex()}')
    lines = subprocess.check_output([probe, 'phone-app-pipe'], input='\n'.join(requests) + '\n', text=True).splitlines()
    assert lines == expected, (network, lines, expected)
    print(f'{network}: {len(valid)} receive paths matched the display and phone, {len(invalid)} invalid paths refused')


def check_public_seed(probe):
    # Expected t1 addresses independently derived with ethers and Base58Check.
    for index, address in [(0, 't1eB9Q9aDobjEnazefA9hdGyx3ku7dHshw5'), (1, 't1LHSHqJjDVC3BH9rPHs12C2TteJAWaXioE'),
                           (3, 't1Yt9gFaMCzuJRrd4X6wr3mBr2eArRzoxBS'), (4, 't1LtNS9ttqikntiNF37zGKdMRnEs6USRXzm')]:
        lines = subprocess.check_output([probe, 'zec', PASSPHRASE_SEED, '', str(index)], text=True).splitlines()
        assert lines == [f'address={address}', f"path=m/44'/133'/0'/0/{index}"]
    print('zec: four public BIP39 seed vectors matched')


def require_refusal(probe, network, payload):
    # The harness checks for an explicit error before any approval is offered.
    result = subprocess.check_output([probe, 'phone-review', network, payload.hex(), 'refusal'], text=True)
    assert 'refusal=' in result and 'signed=' not in result


def require_wrong_wallet(probe, network, payload):
    # An identical envelope must parse and hash correctly under the second
    # wallet, then fail ownership checks (ZcashError::WrongWallet = 8).
    result = subprocess.run([probe, network, PASSPHRASE_SEED, payload.hex(), '3'], capture_output=True, text=True)
    lines = result.stdout.splitlines()
    assert result.returncode == 1 and 'error=0' in lines and 'sign_error=8' in lines
    assert f'request_hash={hashlib.sha256(payload).hexdigest()}' in lines
    assert 'size=0' in lines and 'signed=' not in result.stdout


def wallet_prevout(coin, number, amount, index, *, account=0, change=0, p2sh=False):
    pub = bytes.fromhex(fixture_key(coin, index, account=account, change=change)[2:])
    redeem = push(pub) + b'\xac' if p2sh else b''
    digest = hash160(redeem or pub)
    script = b'\xa9\x14' + digest + b'\x87' if p2sh else b'\x76\xa9\x14' + digest + b'\x88\xac'
    # nIn, amount and scriptPubKey are the fields used by zip_0244.
    return SimpleNamespace(nIn=number, amount=amount, scriptPubKey=Script.from_bytes(script),
                           account=account, change=change, index=index, pub=pub, redeem=redeem,
                           address=transparent_address(0x1cbd if p2sh else 0x1cb8, digest))


def zec5_envelope(wire, branch, prevouts):
    header = b'ZEC5' + struct.pack('<II', branch, len(wire)) + wire + bytes([len(prevouts)])
    return header + b''.join(struct.pack('<Q', p.amount) + bytes(p.scriptPubKey) +
                             struct.pack('<IBI', p.account, p.change, p.index) + push(p.redeem) for p in prevouts)


def sign_reference(tx, prevouts, coin, branch):
    assert len(tx.vin) == len(prevouts)
    for i, prev in enumerate(prevouts):
        if isinstance(tx, TransactionV5):
            digest = zip_0244.signature_digest(tx, prevouts, 1, prev)
        else:
            code = Script.from_bytes(prev.redeem) if prev.redeem else prev.scriptPubKey
            digest = zip_0243.signature_hash(code, tx, i, 1, prev.amount, branch)
        sig = fixture_key(coin, prev.index, digest, account=prev.account, change=prev.change)
        der = b'\x30' + push(der_integer(sig['r']) + der_integer(sig['s']))
        tx.vin[i].scriptSig = Script.from_bytes(push(der + b'\x01') + push(prev.redeem or prev.pub))


def check_change_spend(probe, network, coin, branch):
    # Spend the same non-default account and change path checked by ADDRESS.
    # Both envelope layouts must produce exactly the same signed bytes.
    v5 = network == 'zec'
    rand = Rand(lambda size: b'\x03' * size)
    tx = TransactionV5(rand, branch) if v5 else LegacyTransaction(Rand(bytes), 4)
    tx.nLockTime, tx.nExpiryHeight = 0, 4_000_000
    tx.vin = [TxIn.from_components(OutPoint.from_components(bytes(range(32)), 1), Script.from_bytes(b''), 0xffffffff)]
    prev = wallet_prevout(coin, 0, 110_000, 7, account=1, change=1)
    output = TxOut(rand)
    output.nValue, output.scriptPubKey = 100_000, prev.scriptPubKey
    tx.vout = [output]
    unsigned = bytes(tx)
    sign_reference(tx, [prev], coin, branch)

    for magic, redeem in [(b'ZEC4', b''), (b'ZEC5', b'\x00')]:
        head = magic + struct.pack('<II', branch, len(unsigned)) + unsigned + b'\x01'
        head += struct.pack('<Q', prev.amount) + bytes(prev.scriptPubKey)
        payload = head + struct.pack('<IBI', 1, 1, 7) + redeem
        lines = subprocess.check_output([probe, 'phone-review', network, payload.hex(), 'approve'], text=True).splitlines()
        assert f'signed={bytes(tx).hex()}' in lines and prev.address in lines
        for path in [(1, 2, 7), (1 << 31, 0, 7), (1, 1, 1 << 31)]:
            require_refusal(probe, network, head + struct.pack('<IBI', *path) + redeem)
        if v5:
            stale = struct.pack('<I', ZEC_NU7)
            require_refusal(probe, network, magic + stale + payload[8:20] + stale + payload[24:])
    print(f'{network}: account 1 change child 7 signed identically with ZEC4 and ZEC5')


def check_historical_signatures(probe):
    # Public master key and chain code from run_zcash_transaction_self_test at 06597624.
    js = """
        const { HDNodeWallet, encodeBase58, getBytes, sha256 } = require('ethers');
        const key = Buffer.from(Array.from({length: 32}, (_, i) => i + 1));
        const code = Buffer.from(Array.from({length: 32}, (_, i) => 128 + i));
        const payload = Buffer.concat([Buffer.from('0488ade4', 'hex'), Buffer.alloc(9), code, Buffer.alloc(1), key]);
        const sum = getBytes(sha256(sha256(payload))).slice(0, 4);
        const signer = HDNodeWallet.fromExtendedKey(encodeBase58(Buffer.concat([payload, sum])))
          .derivePath("m/44'/133'/0'/0/0").signingKey;
        const digest = process.argv[1];
        console.log(JSON.stringify(digest ? signer.sign('0x' + digest).toJSON() : signer.compressedPublicKey));
    """
    def key(*args):
        return json.loads(subprocess.check_output(['node', '-e', js, *args], text=True))

    outputs = json.loads(Path(__file__).with_name('protocol-oracles').joinpath('zcash-nu62.json').read_text())
    pub = bytes.fromhex(key()[2:])
    payment = b'\x76\xa9\x14' + hash160(pub) + b'\x88\xac'
    redeem = push(pub) + b'\xac'
    for kind, script_code, tail in [('p2pkh', payment, pub), ('p2sh', redeem, redeem)]:
        tx = LegacyTransaction(Rand(bytes), 4)
        tx.nExpiryHeight = 1_000_000
        tx.vin = [TxIn.from_components(OutPoint.from_components(bytes(32), 0), Script.from_bytes(b''), 0xfffffffe)]
        tx.vout = [TxOut(Rand(bytes)), TxOut(Rand(bytes))]
        tx.vout[0].nValue, tx.vout[0].scriptPubKey = 40_000_000, Script.from_bytes(payment)
        tx.vout[1].nValue, tx.vout[1].scriptPubKey = 59_999_000, Script.from_bytes(bytes.fromhex(
            '76a9145453e4698f02a38abdaa521cd1ff2dee6fac187188ac'))
        branch = 0x5437f330
        unsigned = bytes(tx)
        digest = zip_0243.signature_hash(Script.from_bytes(script_code), tx, 0, 1, 100_000_000, branch)
        sig = key(digest.hex())
        der = b'\x30' + push(der_integer(sig['r']) + der_integer(sig['s']))
        tx.vin[0].scriptSig = Script.from_bytes(push(der + b'\x01') + push(tail))
        assert bytes(tx).hex() == outputs[kind]
        script = b'\xa9\x14' + hash160(redeem) + b'\x87' if kind == 'p2sh' else payment
        meta = b'\x01' + struct.pack('<Q', 100_000_000) + push(script) + bytes(9) + push(redeem if kind == 'p2sh' else b'')
        envelope = b'ZEC5' + struct.pack('<II', branch, len(unsigned)) + unsigned + meta
        require_refusal(probe, 'zec', envelope)
        print(f'Archived NU6.2 {kind}: independent signed bytes match ({len(bytes(tx))} bytes), historical request refused')


def check(probe, network, coin, branch):
    v5 = network == 'zec'
    check_receive_paths(probe, network, coin)
    check_change_spend(probe, network, coin, branch)
    # Selection bits 0 and 1 in the reference constructor request only transparent fields.
    rand = Rand(lambda size: b'\x03' * size)
    tx = TransactionV5(rand, branch) if v5 else LegacyTransaction(Rand(bytes), 4)
    tx.nLockTime = 12
    tx.nExpiryHeight = 4_000_000 if v5 else 4_500_000
    tx.vin = []
    prevouts = [wallet_prevout(coin, 0, 100_000, 3), wallet_prevout(coin, 1, 120_000, 4, p2sh=True)]
    for i in range(len(prevouts)):
        tx.vin.append(TxIn.from_components(OutPoint.from_components(bytes(range(i, i + 32)), 2 + i),
                                           Script.from_bytes(b''), 0xfffffffe - i))
    recipient = TxOut(rand)
    recipient.nValue = 200_000
    recipient.scriptPubKey = prevouts[0].scriptPubKey
    tx.vout = [recipient]
    unsigned = bytes(tx)

    def envelope(wire, branch_id=branch):
        return zec5_envelope(wire, branch_id, prevouts)

    payload = envelope(unsigned)
    sign_reference(tx, prevouts, coin, branch)

    args = [probe, 'phone-review', network]
    result = subprocess.check_output(args + [payload.hex(), 'approve'], text=True).splitlines()
    assert f'signed={bytes(tx).hex()}' in result
    require_wrong_wallet(probe, network, payload)
    t1, t3 = (p.address for p in prevouts)
    assert f'address={t1}' in result and f"path=m/44'/{coin}'/0'/0/3" in result
    assert t1 in result and t3 in result
    assert 'P2SH INPUT' in result and f'0.00200000 {network.upper()}' in result
    assert f'0.00120000 {network.upper()}' in result and f'0.00020000 {network.upper()}' in result
    assert ('Zcash (transparent)' if v5 else 'ZERO (transparent)') in result
    for decision in ('reject', 'cancel', 'stale-page', 'expire', 'field-lost', 'low-battery'):
        assert 'signed=' not in subprocess.check_output(args + [payload.hex(), decision], text=True)
    header_size = 20 if v5 else 8
    # Two empty scriptSigs give two 41-byte inputs. Keep the rest of the
    # envelope valid when substituting a duplicate outpoint or a long count.
    inputs = unsigned[header_size + 1:]
    duplicate = unsigned[:header_size + 1 + 41] + inputs[:36] + inputs[41 + 36:]
    invalid = [envelope(bytes(tx)), envelope(unsigned, branch ^ 1), envelope(duplicate),
               envelope(unsigned[:header_size] + b'\xfd\x02\x00' + inputs), payload[:-1], payload + b'\x00']
    if v5:
        txid = zip_0244.txid_digest(tx)[::-1].hex()
        for wire in [unsigned, bytes(tx)]:
            assert subprocess.check_output([probe, 'zec-v5-txid', wire.hex()], text=True).strip() == txid
        # A stale host can send NU7 in either field or in both. Matching each
        # other is insufficient: both must match the pinned mainnet policy.
        for stale in (ZEC_NU7, 0x5437f330, ZERO_COSMOS):
            old_wire = unsigned[:8] + struct.pack('<I', stale) + unsigned[12:]
            invalid += [envelope(old_wire), envelope(old_wire, stale), envelope(unsigned, stale)]
        for counts in (b'\x01\x00\x00', b'\x00\x01\x00', b'\x00\x00\x01'):
            invalid.append(envelope(unsigned[:-3] + counts))
        invalid.append(envelope(unsigned + b'\x00'))
        # A v4 wire transaction stays invalid even with the active envelope branch.
        v4 = bytes.fromhex('0400008085202f89') + unsigned[20:-3] + unsigned[12:20] + bytes(11)
        invalid += [envelope(v4), envelope(v4, 0x5437f330)]
    else:
        invalid.append(envelope(unsigned, ZEC_NU8))
    for data in invalid:
        require_refusal(probe, network, data)
    print(f'{network}: official serialization and both input signatures match ({len(bytes(tx))} bytes)')
    if v5:
        print(f'ZIP-244 txid={txid}')
    check_review_limits(probe, network, coin, branch, prevouts)


def check_review_limits(probe, network, coin, branch, payees):
    # Fill all eight input slots and all sixteen review rows. Each t3 input
    # displaces exactly one output. Keep the extra input/output affordable so
    # refusal cannot be explained by a negative or excessive fee.
    rand = Rand(lambda size: b'\x03' * size)
    for p2sh_count in (0, 1, 8):
        tx = TransactionV5(rand, branch) if network == 'zec' else LegacyTransaction(Rand(bytes), 4)
        tx.nLockTime, tx.nExpiryHeight = 0, 4_000_000
        prevouts = [wallet_prevout(coin, i, 30_000 + i, 3 + i, p2sh=i < p2sh_count) for i in range(9)]
        tx.vin = [TxIn.from_components(OutPoint.from_components(bytes(range(32)), i), Script.from_bytes(b''),
                                       0xffffffff) for i in range(9)]
        tx.vout = []
        rows = []
        for i in range(16 - p2sh_count):
            payee = payees[i % 2]
            payment = TxOut(rand)
            payment.nValue, payment.scriptPubKey = 10_000 + i, payee.scriptPubKey
            tx.vout.append(payment)
            rows.append((payment.nValue, payee.address, 'EXTERNAL'))
        require_refusal(probe, network, zec5_envelope(bytes(tx), branch, prevouts))  # ninth input
        tx.vin.pop()
        prevouts.pop()
        tx.vout.append(tx.vout[0])
        require_refusal(probe, network, zec5_envelope(bytes(tx), branch, prevouts))  # seventeenth row
        tx.vout.pop()
        payload = zec5_envelope(bytes(tx), branch, prevouts)
        lines = subprocess.check_output([probe, 'phone-review', network, payload.hex(), 'approve'], text=True).splitlines()
        rows.extend((prev.amount, prev.address, 'P2SH INPUT') for prev in prevouts if prev.redeem)
        displayed = [(lines[j - 2], lines[j - 1], label) for j, label in enumerate(lines)
                     if label in ('EXTERNAL', 'P2SH INPUT')]
        assert displayed == [(f'0.{value:08d} {network.upper()}', address, label) for value, address, label in rows]
        sign_reference(tx, prevouts, coin, branch)
        assert f'signed={bytes(tx).hex()}' in lines
    print(f'{network}: 8 inputs and 16 review rows verified with 0, 1 and 8 P2SH inputs, excess refused')


def check_confirmed_spends(probe):
    # Offline replay of the two spends actually mined by Zebra. The txid alone
    # would not detect a changed or missing scriptSig under ZIP-244.
    path = Path(__file__).with_name('protocol-oracles') / 'zcash-nu8-regtest.json'
    cases = json.loads(path.read_text(encoding='utf-8'))['transactions']
    assert [case['height'] for case in cases] == [106, 107]
    for case in cases:
        payload = bytes.fromhex(case['payload'])
        branch, size = struct.unpack_from('<II', payload, 4)
        assert branch == ZEC_NU8
        lines = subprocess.check_output([probe, 'phone-review', 'zec', case['payload'], 'approve'], text=True)
        assert f"signed={case['signed']}" in lines.splitlines(), case['height']
        require_wrong_wallet(probe, 'zec', payload)
        for wire in (payload[12:12 + size].hex(), case['signed']):
            assert subprocess.check_output([probe, 'zec-v5-txid', wire], text=True).strip() == case['txid']
    print('zec: both Zebra NU8 payments reproduced byte for byte and refused by the other wallet')


def check_mainnet_transactions(probe):
    # This mined NU7 transaction (height 3,599,999) is outside the active
    # branch accepted by the firmware's policy-bound txid probe.
    # https://api.blockchair.com/zcash/raw/transaction/a9ea32f8c7d3b60b06621133b5af8c9f108e44198035e8e7cdc4017c74cc02f2
    nu7_wire = (
        '050000800a27a726d90a1977000000000000000001002d172b23eac96e3959c2fe'
        'f23ab4deb2da68c0a2bd0484c76df6824e129ec3000000006b483045022100ca8e'
        'f20a20dd4f1bfb54676fd2d4bab5546004c9daeab4289757b3e2ef534de1022054'
        '2818ab1f9e24d630460612ddbf9d26c2b2de320ab8d2482d8e43e65966f8a701'
        '2102ca835793e826901bc82038759608c9de10b0af0b1d7f5b71b9b6a27af833'
        '006bffffffff0240420f000000000017a914341f30aad1726b2837eceb485a217e17'
        '27fb43178734637e03000000001976a9145c2d3b1b77e352045d8e0beee89e37e7'
        'c4e9d31e88ac000000')
    refused = subprocess.run([probe, 'zec-v5-txid', nu7_wire], text=True, capture_output=True)
    assert refused.returncode == 1 and not refused.stdout

    # Mainnet height 3,706,853. lightwalletd GetTransaction takes the txid
    # in internal byte order and returns the following 388 bytes verbatim.
    confirmed_txid = '6042e21e38ab33697492f800805a0ad7fb89fa29f5e6ee3267831521a475e4b7'
    confirmed_wire = (
        '050000800a27a7269230e142d98f38005c90380002cd411a72cb2e28a41b316fc8'
        'd4b2f4efa23daea0c00e8f442afda5f55c48a610010000006a47304402207aa336'
        'c0d01438b37009ca487181b7d0d4e8508683ffcc6ee9746640533bb15202201182'
        '0daba673a9621849a145f41da679856ca7de77be27c5d0da007c6c102dcc012103'
        '706796259a62753fcee3a3ee16258178a56564d8ce00bf011f1f9b5aba094405fe'
        'ffffff9a711a5f66a1bcd12a1587fca7b14da80ecc7f43ab29e5dbada4deed9c18'
        '769b000000006b483045022100c1f5bf1b77c5e9145d1fde70d05d716a47b94a47'
        '71340fe8963f40aacf98800a022043b3e8585a96ce479018204249f298d2e07c6e'
        'e86ba2a7ba5be9416cc533c9e9012103dd8c9b0985dffc2e866acdad935165200d'
        'c3e0c5ce7cdd3d65eed10931dd82b5feffffff0200e1f505000000001976a91490'
        '90d542ab9c9c478431bf48589f26a2f55944af88ac21430f00000000001976a914'
        '65c94d8d665589f2bc2c79322623ce245e141e1788ac000000')
    wire = bytes.fromhex(confirmed_wire)
    assert len(wire) == 388 and struct.unpack_from('<I', wire, 8)[0] == ZEC_NU8
    assert subprocess.check_output([probe, 'zec-v5-txid', confirmed_wire], text=True).strip() == confirmed_txid
    print(f'Zcash NU8 mainnet block 3706853 txid={confirmed_txid}')


if __name__ == '__main__':
    if not __debug__:
        sys.exit('Run this check with Python assertions enabled')
    check_mainnet_transactions(sys.argv[1])
    check_confirmed_spends(sys.argv[1])
    check_official_receivers(sys.argv[1])
    check_public_seed(sys.argv[1])
    check_historical_signatures(sys.argv[1])
    check(sys.argv[1], 'zec', 133, ZEC_NU8)
    check(sys.argv[1], 'zer', 323, ZERO_COSMOS)
