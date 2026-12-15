from . import *


NUM_VALUES_VERINFO = 21


def test_ping(jade):
    """Test ping and non-blocking version info"""
    jade_is_busy = jade.jade.make_rpc_call(jade.jade.build_request('pingNOW', 'ping'))['result']
    assert jade_is_busy in [0, 1]

    verinfo = jade.jade.make_rpc_call(jade.jade.build_request('verInfoNOW', 'get_version_info',
                                      {'nonblocking': True}))['result']
    assert len(verinfo) == NUM_VALUES_VERINFO

    wait(1)  # short delay to ensure return to idle status
    jade_is_busy = jade.jade.make_rpc_call(jade.jade.build_request('pingAGAIN', 'ping'))['result']
    assert jade_is_busy == 0  # idle
