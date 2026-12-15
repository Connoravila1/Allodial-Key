from . import *


class JadeConfig:
    """A jade connection and its config."""

    def __init__(self, config):
        """Initialize a Jade connection from pytest config options."""
        def opt(name):
            return config.getoption(name)
        self.device = opt('--device')
        self.timeout = opt('--timeout')

        self.current_mnemonic = None

        self.transport = 'serial'
        if opt('--libjade'):
            self.transport = 'libjade'

        self.jade = self._create_api()
        self.jade.connect()
        self.version_info = self.jade.get_version_info()
        self.has_psram = self.version_info['JADE_FREE_SPIRAM'] > 0
        self.set_mnemonic(mnemonics.default)

    def _create_api(self):
        """Helper to create the jade instance."""
        if self.transport == 'serial':
            return JadeAPI.create_serial(device=self.device, timeout=self.timeout)

        if self.transport == 'libjade':
            return JadeAPI.create_libjade(timeout=self.timeout)

    def set_mnemonic(self, mnemonic):
        """Set the current jade mnemonic (with caching)."""
        do_reset = mnemonic == mnemonics.reset
        if do_reset or mnemonic != self.current_mnemonic:
            # mnemonic differs from the one currently set: change and remember it
            rslt = self.jade.clean_reset()
            assert rslt is True
            if do_reset:
                self.current_mnemonic = None  # invalidate mnemonic
            else:
                rslt = self.jade.set_mnemonic(mnemonic)
                assert rslt is True
                self.current_mnemonic = mnemonic
        time.sleep(1)

    def disconnect(self):
        """Disconnect the jade instance."""
        self.jade.disconnect()
        self.jade = None


#
# PyTest hooks
#
def pytest_addoption(parser):
    # pytest: add test configration options
    parser.addoption(
        '--device',
        default='/dev/ttyACM0',
        help='Serial device for Jade (for example /dev/ttyACM0).',
    )
    parser.addoption(
        '--timeout',
        type=int,
        default=240,
        help='Connection timeout in seconds.',
    )
    parser.addoption(
        '--libjade',
        action='store_true',
        help='Use in-process libjade instead of serial transport.',
    )


def _remove_pin_files():
    """Helper to remove pinserver .pin files from testing"""
    for f in glob.glob("./*.pin"):
        os.remove(f)


def pytest_configure(config):
    # pytest: global test initialization
    config.addinivalue_line('markers',
                            'mnemonic(value): set a custom Jade mnemonic before the test')
    set_jade_config(JadeConfig(config))
    _remove_pin_files()
    os.chmod('server_private_key.key', 0o600)


def pytest_unconfigure(config):
    # pytest: global test teardown
    if get_jade_config():
        get_jade_config().disconnect()
    _remove_pin_files()


def _get_test_mnemonic(item):
    """Helper to fetch the mnemonic used by a test_ function."""
    marker = item.get_closest_marker('mnemonic')
    return marker.args[0] if marker and marker.args else ''


def pytest_collection_modifyitems(session, config, items):
    # pytest: Re-order tests so tests using the same mnemonic run together,
    # which allows us to avoid resetting the mnemonic for every test.
    items.sort(key=_get_test_mnemonic)


#
# Test fixtures
#
@pytest.fixture(scope="session")
def jade(request):
    """Fixture for providing a connected jadepy instance.
       Add 'jade' as an argument to any test function to use it."""
    return get_jade_config().jade


@pytest.fixture(scope="function")
def mnemonic(request):
    """Fixture for testing with a mnemonic other than the default.
       Add 'mnemonic' as an argument to any test function to use it,
       and give the mnemonic to use as a pytest mark, e.g.:
       @pytest.mark.mnemonic(mnemonics.reset)
    """
    m = _get_test_mnemonic(request.node) or mnemonics.default
    get_jade_config().set_mnemonic(m)
