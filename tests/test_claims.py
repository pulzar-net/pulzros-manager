import time

from pulzros_manager import claims


def test_claim_ids():
    assert claims.claim_id(' 7k3m-q9td-2xpv ') == '7K3M-Q9TD-2XPV'
    assert claims.claim_id('7K3M-Q9TD-2XPU') is None  # no U in Crockford base32
    assert claims.claim_id('7K3MQ9TD2XPV') is None
    cid, secret, commitment = claims.new_claim()
    assert claims.CLAIM_ID.match(cid)
    assert claims.commitment(secret) == commitment


def test_proof_is_exact():
    _, secret, stored = claims.new_claim()
    assert claims.prove(secret, stored).ok
    assert claims.prove(' ' + secret + '\n', stored).ok
    assert not claims.prove(secret + 'x', stored).ok
    assert not claims.prove('', stored).ok
    assert not claims.prove(None, stored).ok


def test_a_scan_is_proved_by_its_prefix_and_upgraded():
    _, secret, full = claims.new_claim()
    stored = claims.scan_commitment(full[:24])
    assert claims.from_scan(stored)
    assert not claims.prove(secret, stored).ok  # only a poll may take the prefix
    proof = claims.prove(secret, stored, allow_prefix=True)
    assert proof.ok and proof.upgrade == full
    _, other, _ = claims.new_claim()
    assert not claims.prove(other, stored, allow_prefix=True).ok


def test_collect_window():
    now = time.time()
    assert not claims.collect_expired(None, now)
    assert not claims.collect_expired(now - 599, now)
    assert claims.collect_expired(now - 601, now)


def test_qr_codes_round_trip():
    cid, _, stored = claims.new_claim()
    online = claims.parse_qr(claims.qr('https://manager.example/', cid))
    assert online == claims.Scanned('https://manager.example', cid)
    offline = claims.parse_qr(claims.offline_qr('https://manager.example', cid, '9483c4fffe18a2b0', stored,
                                                'glinet_gl-sft1200'))
    assert offline.offline and offline.eui == '9483c4fffe18a2b0' and offline.prefix == stored[:24]
    assert offline.board == 'glinet_gl-sft1200'
    for bad in ('', 'https://manager.example/adopt', 'ftp://x/adopt#' + cid, 'https://x/other#' + cid,
                'https://x/adopt#o1.' + cid + '.nothex.' + stored[:24] + '.b'):
        assert claims.parse_qr(bad) is None


def test_hellos():
    _, _, stored = claims.new_claim()
    eui, now = '9483c4fffe18a2b0', 1797600000
    nonce = f'{now}.abc'
    sig = claims.sign_hello(stored, eui, nonce)
    assert claims.verify_hello(stored, eui, nonce, '', sig, now) is None
    assert claims.verify_hello(stored, eui, nonce, '', sig, now + 121)[0] == 400
    assert claims.verify_hello(stored, '9483c4fffe18a2b1', nonce, '', sig, now)[0] == 403
    assert claims.verify_hello(claims.scan_commitment(stored[:24]), eui, nonce, '', sig, now)[0] == 409
    assert claims.verify_hello(stored, eui, 'nonce', '', sig, now)[0] == 400
