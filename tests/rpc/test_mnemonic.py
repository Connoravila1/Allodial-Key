from . import *


TEST_MNEMONIC_12 = 'retire verb human ecology best member fiction measure \
demand stereo wedding olive'

TEST_MNEMONIC_PREFIXES = 'fish inne face gin orc perm usef meth fen kidn chuc \
part fav suns draw limb scie cran ova let slot invi sadn bana'

# 'can' and 'net' are ambiguous prefixes, but are an exact match to words in
# the bip39-wordlist, so should be recognised/allowed.
TEST_MNEMONIC_PREFIXES_EXACT_MATCH = 'recy wear club hurr indu floa cust gua \
ae plan scan carr elec reco acco stoc insp net ups can opt brie guid priv'

# One word (met) prefix is not unambiguous: met => metal, method
TEST_MNEMONIC_PREFIXES_AMBIGUOUS = 'fish inne face gin orc perm usef met fen \
kidn chuc part fav suns draw limb scie cran ova let slot invi sadn bana'


def _set_wallet(jade, mnemonic=mnemonics.default, passphrase=None):
    request = jade.build_request('id_mnem', 'debug_set_mnemonic',
                                 {'mnemonic': mnemonic, 'passphrase': passphrase})
    reply = jade.make_rpc_call(request)
    assert reply['id'] == request['id'], f"{reply['id']} != {request['id']}: {reply}"
    assert 'error' not in reply, f'{reply}'
    assert reply['result'] is True, f'{reply}'
    assert jade.make_rpc_call(jade.build_request('id_info', 'get_version_info'))[
        'result']['JADE_STATE'] == 'READY'


@pytest.mark.mnemonic(mnemonics.reset)
def test_12word_mnemonic(jade, mnemonic):
    # Short sanity-test of 12-word mnemonic
    assert jade.set_mnemonic(TEST_MNEMONIC_12) is True
    assert jade.get_version_info()['JADE_STATE'] == 'READY'


@pytest.mark.mnemonic(mnemonics.reset)
def test_mnemonic_import(jade, mnemonic):
    # Check the mnemonic unique prefixes are expanded and accepted
    # as the unambiguous prefixes are expanded to the full words.  orc -> orchard
    _set_wallet(jade.jade, mnemonic=mnemonics.default)
    _set_wallet(jade.jade, mnemonic=TEST_MNEMONIC_PREFIXES)

    # Check that mnemonic-prefixes are accepted even if they are prefixes to multiple
    # words, provided one of them is an exact/full match for the entire word.
    # eg. 'pen' is a prefix to 'pen', 'penalty' and 'pencil' - but is accepted as it
    # is an exact full match for 'pen', so no 'expansion' is carried out.  pen -> pen.
    _set_wallet(jade.jade, mnemonic=TEST_MNEMONIC_PREFIXES_EXACT_MATCH)


@pytest.mark.mnemonic(mnemonics.reset)
def test_mnemonic_import_bad(jade, mnemonic):
    # Check importing invalid mnemonics
    bad_mnemonics = [
        TEST_MNEMONIC_PREFIXES_AMBIGUOUS,        # ambiguous prefixes
        TEST_MNEMONIC_PREFIXES[:-4],             # too few words
        TEST_MNEMONIC_PREFIXES + ' abandon',     # too many words
    ]
    for i, bad_mnemonic in enumerate(bad_mnemonics):
        request = jade.jade.build_request('badmnemonic_' + str(i), 'debug_set_mnemonic',
                                          {'mnemonic': bad_mnemonic})
        reply = jade.jade.make_rpc_call(request)
        assert reply['id'] == request['id']
        assert 'result' not in reply
        assert reply['error']['code'] == JadeError.BAD_PARAMETERS
        message = reply['error']['message']
        expected = ['Failed to expand mnemonic prefixes',
                    'Failed to extract mnemonic prefixes']
        assert any(m in message for m in expected), message


@pytest.mark.mnemonic(mnemonics.reset)
def test_passphrase(jade, mnemonic):
    # Set mnemonic with/without a passphrase
    _set_wallet(jade.jade, passphrase=None)
    _set_wallet(jade.jade, passphrase='Passphrase1')
    _set_wallet(jade.jade, passphrase='Passphrase2')
