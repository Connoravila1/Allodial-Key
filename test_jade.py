import os
import time
import glob
import logging
import argparse
import threading

from jadepy.jade import JadeAPI


# Enable jade logging
jadehandler = logging.StreamHandler()

logger = logging.getLogger('jadepy.jade')
logger.setLevel(logging.DEBUG)
logger.addHandler(jadehandler)

device_logger = logging.getLogger('jadepy.jade-device')
device_logger.setLevel(logging.DEBUG)
device_logger.addHandler(jadehandler)


def wait(seconds, force=False):
    if force or (not args.libjade and not args.spts):
        time.sleep(seconds)


# The default serial read timeout
DEFAULT_SERIAL_TIMEOUT = 240

# The number of values expected back in version info
NUM_VALUES_VERINFO = 21
ESP32S3_CHIP_BOARDS = ['JADE_V2', 'JADE_V2C', 'TTGO_TDISPLAYS3', 'TTGO_TDISPLAYS3PROCAMERA',
                       'M5CORES3']

TEST_MNEMONIC = 'fish inner face ginger orchard permit useful method fence \
kidney chuckle party favorite sunset draw limb science crane oval letter \
slot invite sadness banana'


# The tests
def assert_idle(jade):
    wait(1)  # Short delay to ensure return to idle status
    rslt = jade.ping()
    assert rslt == 0  # idle


# Check/print memory stats
def check_mem_stats(jadeapi, startinfo, endinfo, has_psram, strict, retry_count=0):

    # NOTE: skip the fragmentation check for no-psram (qemu) devices.
    check_frag = has_psram
    is_v2 = startinfo['BOARD_TYPE'] in ['JADE_V2']

    # Memory stats to log/check
    dram_frag_limit = -1
    if check_frag:
        # TODO: Investigate fragmentation in noradio CI runs
        dram_frag_limit = 18500 if is_v2 else 4096
    breaches = []
    for field, limit in [('JADE_FREE_HEAP', 1536),
                         ('JADE_FREE_DRAM', 1536),
                         ('JADE_LARGEST_DRAM', dram_frag_limit),
                         ('JADE_FREE_SPIRAM', 1024),
                         ('JADE_LARGEST_SPIRAM', 0 if check_frag else -1)]:
        initial = int(startinfo[field])
        final = int(endinfo[field])
        diff = initial - final

        if limit >= 0 and diff > limit:
            logger.warning(f'{field} - {initial} to {final} ({diff}) BREACH')
            breaches.append(field)
        else:
            logger.info(f'{field} - {initial} to {final} ({diff})')

    MAX_MEM_STATS_RETRIES = 3

    if not breaches:
        if retry_count:
            logger.info(f'Memory stats recovered on retry {retry_count} '
                        f'of {MAX_MEM_STATS_RETRIES}')
        return

    logger.error(f'Memory limit breaches: {breaches}')
    if not strict:
        return

    if retry_count < MAX_MEM_STATS_RETRIES:
        logger.info(f'Retrying memory stats check in 5s '
                    f'(retry {retry_count + 1} of {MAX_MEM_STATS_RETRIES})')
        time.sleep(5)
        endinfo = jadeapi.get_version_info()
        assert len(endinfo) == NUM_VALUES_VERINFO, \
            f'Unexpected version info values: {len(endinfo)}'
        return check_mem_stats(
            jadeapi, startinfo, endinfo, has_psram, strict,
            retry_count=retry_count + 1)

    assert not breaches, \
        f'Memory limit breaches after {MAX_MEM_STATS_RETRIES} retries: {breaches}'


def run_api_tests(jadeapi, qemu, authuser=False):

    rslt = jadeapi.clean_reset()
    assert rslt is True

    assert_idle(jadeapi)

    # On connection, a companion app should:
    # a) get the version info and check is compatible, needs update, etc.
    # b) if firmware ok, optionally send in some entropy for the rng
    # c) optionally set the epcoh time (required to use TOTP)
    # d) tell the jade to authenticate the user (eg. pin entry)
    #    - here we use 'set_mnemonic' instead to replace hw authentication
    rslt = jadeapi.get_version_info(nonblocking=True)
    assert len(rslt) == NUM_VALUES_VERINFO
    rslt = jadeapi.get_version_info()
    assert len(rslt) == NUM_VALUES_VERINFO

    noise = os.urandom(64)
    rslt = jadeapi.add_entropy(bytes(noise))
    assert rslt is True

    rslt = jadeapi.set_epoch(int(time.time()))
    assert rslt is True

    if authuser:
        # Full user authentication with jade and pinserver (must be running)
        rslt = jadeapi.auth_user('testnet', int(time.time()))
        assert rslt is True

    # Set mnemonic here instead of (or to override the result of) 'auth_user'
    rslt = jadeapi.set_mnemonic(TEST_MNEMONIC)
    assert rslt is True

    # Test logout and log back in before we collect mem stats in case there are
    # 'one off' allocations when we first log in
    assert jadeapi.get_version_info()['JADE_STATE'] == 'READY'
    jadeapi.logout()
    assert jadeapi.get_version_info()['JADE_STATE'] in ['LOCKED', 'UNINIT']
    rslt = jadeapi.set_mnemonic(TEST_MNEMONIC)
    assert jadeapi.get_version_info()['JADE_STATE'] == 'READY'

    assert_idle(jadeapi)

    wait(5)  # Lets idle tasks clean up
    startinfo = jadeapi.get_version_info()
    assert len(startinfo) == NUM_VALUES_VERINFO
    has_psram = startinfo['JADE_FREE_SPIRAM'] > 0

    # restore the mnemonic
    rslt = jadeapi.set_mnemonic(TEST_MNEMONIC)
    assert rslt is True

    wait(5)  # Lets idle tasks clean up
    endinfo = jadeapi.get_version_info()
    strict = endinfo['BOARD_TYPE'] != 'JADE_V2C'  # TODO: enable for v2.0c
    check_mem_stats(jadeapi, startinfo, endinfo, has_psram, strict=strict)

    rslt = jadeapi.clean_reset()
    assert rslt is True


# Run tests using passed interface
def run_interface_tests(jadeapi,
                        qemu,
                        authuser=False,
                        smoke=True,
                        negative=True):
    assert jadeapi is not None

    rslt = jadeapi.clean_reset()
    assert rslt is True

    # Log out and log back in before we collect mem stats in case there are
    # 'one off' allocations when we first log in
    rslt = jadeapi.set_mnemonic(TEST_MNEMONIC)
    assert rslt is True
    rslt = jadeapi.logout()
    assert rslt is True

    wait(5)  # Lets idle tasks clean up
    startinfo = jadeapi.get_version_info()
    assert len(startinfo) == NUM_VALUES_VERINFO
    has_psram = startinfo['JADE_FREE_SPIRAM'] > 0
    is_s3 = startinfo['BOARD_TYPE'] in ESP32S3_CHIP_BOARDS

    rslt = jadeapi.get_version_info(nonblocking=True)
    assert len(rslt) == NUM_VALUES_VERINFO
    assert rslt['EFUSEMAC'] == startinfo['EFUSEMAC']
    assert rslt['JADE_CONFIG'] == startinfo['JADE_CONFIG']
    assert rslt['JADE_VERSION'] == startinfo['JADE_VERSION']
    assert rslt['JADE_STATE'] == startinfo['JADE_STATE']

    assert_idle(jadeapi)
    rslt = jadeapi.set_mnemonic(TEST_MNEMONIC)
    assert rslt is True
    assert_idle(jadeapi)

    # Smoke tests
    if smoke:
        logger.info('Smoke tests')

        # Sanity check selfcheck time on Jade hw (skip for qemu)
        # May need updating if more tests added to selfcheck.c
        time_ms = jadeapi.run_remote_selfcheck()
        logger.info(f'selfcheck time: {time_ms} ms')
        assert qemu or time_ms < (54000 if is_s3 else 134000)

        # Fix after mnemonic tests removal
        rslt = jadeapi.set_mnemonic(TEST_MNEMONIC)
        assert rslt

    rslt = jadeapi.logout()
    assert rslt is True

    wait(5)  # Lets idle tasks clean up
    endinfo = jadeapi.get_version_info()
    strict = endinfo['BOARD_TYPE'] != 'JADE_V2C'  # TODO: enable for v2.0c
    check_mem_stats(jadeapi, startinfo, endinfo, has_psram, strict=strict)

    rslt = jadeapi.clean_reset()
    assert rslt is True


# Run all selected tests over a passed JadeAPI instance.
def run_jade_tests(jadeapi):
    logger.info('Running selected Jade tests over passed connection')

    # Low-level JadeInterface tests
    if not args.skiplow:
        run_interface_tests(jadeapi, args.qemu, authuser=args.authuser)

    # High-level JadeAPI tests
    if not args.skiphigh:
        run_api_tests(jadeapi, args.qemu, authuser=args.authuser)


# Run all selected tests over all selected backends (serial/libjade)
def run_all_jade_tests(info):
    logger.info('Running Jade tests over selected backend interfaces')

    if args.libjade:
        logger.info("Testing libjade")
        with JadeAPI.create_libjade(timeout=0) as jade:
            run_jade_tests(jade)

    # Test over serial connection
    if not args.skipserial:
        logger.info(f'Testing Serial ({args.serialport})')
        with JadeAPI.create_serial(args.serialport,
                                   timeout=args.serialtimeout) as jade:
            run_jade_tests(jade)


# Connect to Jade and get the info block
def get_jade_info():
    if args.libjade:
        logger.info("Getting info via libjade")
        with JadeAPI.create_libjade() as jade:
            return jade.get_version_info()

    if not args.skipserial:
        logger.info(f'Getting info via Serial ({args.serialport})')
        with JadeAPI.create_serial(device=args.serialport,
                                   timeout=args.serialtimeout) as jade:
            return jade.get_version_info()


def check_stuck():
    # NOTE: belt'n'braces - serial reads/writes should timeout before this does
    timeout = 90 if args.qemu else 60  # minutes
    time.sleep(60 * timeout)
    logger.error(f'tests got caught running longer than {timeout} minutes, terminating')
    logger.handlers[0].flush()
    os._exit(1)


if __name__ == '__main__':

    parser = argparse.ArgumentParser()

    sergrp = parser.add_mutually_exclusive_group()
    sergrp.add_argument('--skipserial',
                        action='store_true',
                        dest='skipserial',
                        help='Skip testing over serial connection',
                        default=False)
    sergrp.add_argument('--serialport',
                        action='store',
                        dest='serialport',
                        help='Serial port or device',
                        default=None)

    skpgrp = parser.add_mutually_exclusive_group()
    skpgrp.add_argument('--skiplow',
                        action='store_true',
                        dest='skiplow',
                        help='Skip low-level JadeInterface (negative) tests',
                        default=False)
    skpgrp.add_argument('--skiphigh',
                        action='store_true',
                        dest='skiphigh',
                        help='Skip high-level JadeAPI (happy-path) tests',
                        default=False)

    parser.add_argument('--serialtimeout',
                        action='store',
                        dest='serialtimeout',
                        type=int,
                        help='Serial port timeout',
                        default=DEFAULT_SERIAL_TIMEOUT)
    parser.add_argument("--libjade",
                        action="store_true",
                        dest="libjade",
                        help="Run tests with in-process libjade",
                        default=False)
    parser.add_argument('--authuser',
                        action='store_true',
                        dest='authuser',
                        help='Full user authentication with Jade & pinserver',
                        default=False)
    parser.add_argument('--qemu',
                        action='store_true',
                        dest='qemu',
                        help='Skip tests which appear problematic on qemu hw emulator',
                        default=False)
    parser.add_argument('--log',
                        action='store',
                        dest='loglevel',
                        help='Jade logging level',
                        choices=['DEBUG', 'INFO', 'WARN', 'ERROR', 'CRITICAL'],
                        default='INFO')

    args = parser.parse_args()
    jadehandler.setLevel(getattr(logging, args.loglevel))
    logger.debug(f'args: {args}')

    args.spts = args.serialport and not args.serialport.startswith('/dev/tty/') and not args.qemu

    if args.libjade:
        args.skipserial = True

    # Run the thread that forces exit if we're too long running
    if not args.libjade and not args.spts:
        t = threading.Thread(target=check_stuck, daemon=True)
        t.start()

    # Remove PINs left over from previous test runs
    for f in glob.glob("./*.pin"):
        os.remove(f)
    os.chmod('server_private_key.key', 0o600)

    try:
        info = get_jade_info()
        if info:
            # Tests of low-level interface and negative tests
            run_all_jade_tests(info)
        else:
            assert False, 'Failed to connect to Jade over serial'
    finally:
        for f in glob.glob("./*.pin"):
            os.remove(f)
