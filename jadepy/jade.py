import cbor2 as cbor
import json
import time
import logging
import collections
import collections.abc
import traceback
import random
import sys

# JadeError
from .jade_error import JadeError

# Low-level comms backends
from .jade_serial import JadeSerialImpl
from .jade_tcp import JadeTCPImpl

# 'jade' logger
logger = logging.getLogger(__name__)
device_logger = logging.getLogger(f'{__name__}-device')

# libjade in-process software emulation is optional.
# It relies on the libjade.so shared library being in LD_LIBRARY_PATH.
try:
    from .jade_sw import JadeSoftwareImpl
except (ImportError, FileNotFoundError) as e:
    logger.debug(e)
    logger.debug('libjade Software Jade emulation will not be available')


# Default serial connection
DEFAULT_BAUD_RATE = 115200
DEFAULT_SERIAL_TIMEOUT = 120

# Default libjade connection
DEFAULT_LIBJADE_TIMEOUT = 5


def _hexlify(data):
    """
    Helper to map bytes-like types into hex-strings
    to make for prettier message-logging.

    Parameters
    ----------
    data : any
        The object to hexlify.
        - bytes or bytearrays have 'hex()' method invoked
        - list and dicts (values) have this function mapped over them
        - Otherwise the input is returned unchanged
    """
    if data is None:
        return None
    elif isinstance(data, bytes) or isinstance(data, bytearray):
        return data.hex()
    elif isinstance(data, list):
        return [_hexlify(item) for item in data]
    elif isinstance(data, dict):
        return {k: _hexlify(v) for k, v in data.items()}
    else:
        return data


try:
    import requests

    def _http_request(params):
        """
        Simple http request function which can be used when a Jade response
        requires an external http call.
        The default implementation used in JadeAPI._jadeRpc() below.
        NOTE: Only available if the 'requests' dependency is available.

        Callers can supply their own implementation of this call where it is required.

        Parameters
        ----------
        data : dict
            A dictionary structure describing the http call to make

        Returns
        -------
        dict
            with single key 'body', whose value is the data returned from the call
            NOTE: if 'accept' is 'json' this will be nested json, otherwise a single
            text/bytes field.
        """
        logger.debug(f'_http_request: {params}')
        use_json = params.get('accept') in ['json', 'application/json']

        # Use the first non-onion url
        url = [url for url in params['urls'] if not url.endswith('.onion')][0]

        if params['method'] == 'GET':
            assert 'data' not in params, 'Cannot pass body to requests.get'
            def http_call_fn(): return requests.get(url)
        elif params['method'] == 'POST':
            data = json.dumps(params['data']) if use_json else params['data']
            def http_call_fn(): return requests.post(url, data)
        else:
            raise JadeError(1, 'Only GET and POST methods supported', params['method'])

        try:
            f = http_call_fn()
            logger.debug(f'http_request received reply length {len(f.content)}'
                         f' and encoding {f.encoding}')

            if f.status_code != 200:
                logger.error(f'http error {f.status_code}')
                raise ValueError(f.status_code)

            f = f.json() if use_json else f.text if f.encoding else f.content
        except Exception as e:
            logging.error(e)
            f = None

        return {'body': f}

except ImportError as e:
    logger.info(e)
    logger.info('Default _http_requests() function will not be available')


class JadeAPI:
    """
    High-Level Jade Client API
    Builds on a JadeInterface to provide a meaningful API

    Either:
    a) use with JadeAPI.create_[serial|libjade]() as jade:
    (recommended)
    or:
    b) use JadeAPI.create_[serial|libjade], then call connect() before
    using, and disconnect() when finished
    (caveat cranium)
    or:
    c) use ctor to wrap existing JadeInterface instance
    (caveat cranium)
    """

    def __init__(self, jade):
        assert jade is not None
        self.jade = jade

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb):
        if (exc_type):
            logger.info('Exception causing JadeAPI context exit.')
            logger.info(exc_type)
            logger.info(exc)
            traceback.print_tb(tb)
        self.disconnect(exc_type is not None)

    @staticmethod
    def create_serial(device=None, baud=None, timeout=None):
        """
        Create a JadeAPI object using the serial interface described.

        Parameters
        ----------
        device : str, optional
            The device identifier for the serial device.
            Underlying implementation will default (to /dev/ttyUSB0)

        baud : int, optional
            The communication baud rate.
            Underlying implementation will default (to 115200)

        timeout : int, optional
            The serial read timeout when awaiting messages.
            Underlying implementation will default (to 120s)

        Returns
        -------
        JadeAPI
            API object configured to use given serial parameters.
            NOTE: the api instance has not yet tried to contact the hw
            - caller must call 'connect()' before trying to use the Jade.
        """
        impl = JadeInterface.create_serial(device, baud, timeout)
        return JadeAPI(impl)

    @staticmethod
    def create_libjade(timeout=None):
        """
        Create a JadeAPI object using libjade (in-process software emulation).
        WARNING: libjade is BETA and should not be used with real funds.
        NOTE: raises JadeError if libjade dependencies not installed.

        Parameters
        ----------
        timeout : int, optional
            The read timeout when awaiting messages (Uses 5s if not given).

        Returns
        -------
        JadeAPI
            API object configured to use libjade.
            NOTE: The caller must call 'connect()' before using the instance.

        Raises
        ------
        JadeError if libjade is not available (libjade.so not installed)
        """
        impl = JadeInterface.create_libjade(timeout)
        return JadeAPI(impl)

    def connect(self):
        """
        Try to connect the underlying transport interface (eg. serial, tcp, etc.)
        Raises an exception on failure.
        """
        self.jade.connect()

    def disconnect(self, drain=False):
        """
        Disconnect the underlying transport (eg. serial, tcp, etc.)

        Parameters
        ----------
        drain : bool, optional
            When true log any/all remaining messages/data, otherwise silently discard.
            NOTE: can prevent disconnection if data is arriving constantly.
            Defaults to False.
        """
        self.jade.disconnect(drain)

    def drain(self):
        """
        Log any/all outstanding messages/data.
        NOTE: can run indefinitely if data is arriving constantly.
        """
        self.jade.drain()

    @staticmethod
    def _get_result_or_raise_error(reply):
        """
        Raise any error message returned from a Jade rpc call as an exception.

        Parameters
        ----------
        reply : dict
            Dictionary representing a reply from a Jade rpc call.

        Returns
        -------
        dict
            Any nested 'result' structure, if the reply is not an error.

        Raises
        ------
        JadeError
            If the reply represented an error, including all details received.
        """
        if 'error' in reply:
            e = reply['error']
            raise JadeError(e.get('code'), e.get('message'), e.get('data'))

        return reply['result']

    def _jadeRpc(self, method, params=None, inputid=None, http_request_fn=None, long_timeout=False):
        """
        Helper to make a request/reply rpc call over the underlying transport interface.
        NOTE: interface must be 'connected'.

        If the call returns an 'http_request' structure, this is handled here and the http
        call is made, and the result is passed into the rpc method given in 'on reply'.
        (This is repeated as many times as necessary, until a result other than an 'http_request'
        is returned.)

        Parameters
        ----------
        method : str
            rpc method to invoke

        params : dict, optional
            any parameters to pass to the rpc method
            Defaults to None.

        inputid : str, optional
            Any specific 'id' to use in the rpc message.
            Defaults to a using a pseudo-random id generated in-situ.

        http_request_fn : function, optional
            A function which accepts a dict (containing a description of the http request), makes
            the described http call, and returns the body data in an element called 'body'.
            Defaults to _http_request() above.

        long_timeout : bool, optional
            Whether the rpc call should use an indefinitely long timeout, rather than that set on
            construction.
            (Useful if the call involves a non-trivial user interaction with the device.)
            Defaults to False.

        Returns
        -------
        dict
            The reply from the rpc call.
            NOTE: will return the last/final reply after a sequence of calls, where 'http_request'
            was returned and remote data was fetched and passed into a subsequent call.
        """
        make_http_request = http_request_fn
        while True:
            newid = inputid if inputid else str(random.randint(100000, 999999))
            request = self.jade.build_request(newid, method, params)
            reply = self.jade.make_rpc_call(request, long_timeout)
            result = self._get_result_or_raise_error(reply)

            # Return most results immediately
            if not isinstance(result, collections.abc.Mapping) or 'http_request' not in result:
                return result

            # The Jade can respond with a request for interaction with a remote
            # http server. This is used for example in the interaction with the pinserver
            # but the code here acts as a dumb proxy and simply makes the http request and
            # forwards the response back to the Jade.
            # Note: the function called to make the http-request can be passed in,
            # or it can default to the simple _http_request() function above, if available.

            # Find default http_request fn if needed
            if not make_http_request:
                this_module = sys.modules[__name__]
                make_http_request = getattr(this_module, '_http_request', None)
                assert make_http_request, 'Default _http_request() function not available'

            # Make the http request
            http_request = result['http_request']
            http_response = make_http_request(http_request['params'])

            # Loop and call Jade with the result
            method = http_request['on-reply']
            # If an error occurs, typically the 'error' key will be populated
            assert 'body' in http_response, http_response
            params = http_response['body']

    def ping(self):
        """
        RPC call to test the connection to Jade and that Jade is powered on and receiving data, and
        return whether the main task is currently handling a message, handling user menu navigation
        or is idle.

        NOTE: unlike all other calls this is not queued and handled in fifo order - this message is
        handled immediately and the response sent as quickly as possible.  This call does not block.
        If this call is made in parallel with Jade processing other messages, the replies may be
        out of order (although the message 'id' should still be correct).  Use with caution.

        Returns
        -------
        0 if the main task is currently idle
        1 if the main task is handling a client message
        2 if the main task is handling user ui menu navigation
        """
        return self._jadeRpc('ping')

    def get_version_info(self, nonblocking=False):
        """
        RPC call to fetch summary details pertaining to the hardware unit and running firmware.

        Parameters
        ----------
        nonblocking : bool
            If True message will be handled immediately (see also ping()) *experimental feature*

        Returns
        -------
        dict
            Contains keys for various info describing the hw and running fw
        """
        params = {'nonblocking': True} if nonblocking else None
        return self._jadeRpc('get_version_info', params)

    def add_entropy(self, entropy):
        """
        RPC call to add client entropy into the unit RNG entropy pool.

        Parameters
        ----------
        entropy : bytes
            Bytes to fold into the hw entropy pool.

        Returns
        -------
        bool
            True on success
        """
        params = {'entropy': entropy}
        return self._jadeRpc('add_entropy', params)

    def set_epoch(self, epoch=None):
        """
        RPC call to set the current time epoch value, required for TOTP use.
        NOTE: The time is lost on each power-down and must be reset on restart/reconnect before
        TOTP can be used.

        Parameters
        ----------
        epoch : int, optional
            Current epoch value, in seconds.  Defaults to int(time.time()) value.

        Returns
        -------
        bool
            True on success
        """
        params = {'epoch': epoch if epoch is not None else int(time.time())}
        return self._jadeRpc('set_epoch', params)

    def logout(self):
        """
        RPC call to logout of any wallet loaded on the Jade unit.
        Any key material is freed and zero'd.
        Call always returns true.

        Returns
        -------
        bool
            True
        """
        return self._jadeRpc('logout')

    def run_remote_selfcheck(self):
        """
        RPC call to run in-built tests.
        NOTE: Only available in a DEBUG build of the firmware.

        Returns
        -------
        int
            Time in ms for the internal tests to run, as measured on the hw.
            ie. excluding any messaging overhead
        """
        return self._jadeRpc('debug_selfcheck', long_timeout=True)

    def run_remote_gcov_dump(self):
        """
        Deprecated, has no effect.

        Returns
        -------
        bool
            Always True.
        """
        return True

    def clean_reset(self):
        """
        RPC call to clean/reset memory and storage, as much as is practical.
        NOTE: Only available in a DEBUG build of the firmware.

        Returns
        -------
        bool
            True on success.
        """
        return self._jadeRpc('debug_clean_reset')

    def set_mnemonic(self, mnemonic, passphrase=None, temporary_wallet=False):
        """
        RPC call to set the wallet mnemonic (in RAM only - flash storage is untouched).
        NOTE: Only available in a DEBUG build of the firmware.

        Parameters
        ----------
        mnemonic : str
            The wallet mnemonic to set.

        passphrase : str, optional
            Any bip39 passphrase to apply.
            Defaults to None.

        temporary_wallet : bool, optional
            Whether to treat this wallet/mnemonic as an 'Emergency Restore' temporary wallet, as
            opposed to one successfully loaded from the flash storage.
            NOTE: in either case the wallet is only set in RAM, and flash storage is not affected.
            Defaults to False.

        Returns
        -------
        bool
            True on success.
        """
        params = {'mnemonic': mnemonic, 'passphrase': passphrase,
                  'temporary_wallet': temporary_wallet}
        return self._jadeRpc('debug_set_mnemonic', params)

    def set_seed(self, seed):
        """
        RPC call to set the wallet seed.
        NOTE: Only available in a DEBUG build of the firmware.
        NOTE: Setting a seed always sets a 'temporary' wallet.

        Parameters
        ----------
        seed : bytes
            The wallet seed to set as a temporary wallet (cannot be persisted in flash).

        Returns
        -------
        bool
            True on success.
        """
        params = {'seed': seed}
        return self._jadeRpc('debug_set_mnemonic', params)

    def set_pinserver(self, urlA=None, urlB=None, pubkey=None, cert=None):
        """
        RPC call to explicitly set (override) the details of the blind pinserver used to
        authenticate the PIN entered on the Jade unit.
        This data is recorded in the hw flash, and returned to the caller when authenticating
        (in auth_user(), below).

        Parameters
        ----------
        urlA : str, optional
            The primary url of the pinserver to use.

        urlB : str, optional
            Any secondary url of the pinserver to use.

        pubkey : bytes, optional
            The public key used to verify pinserver signed payloads.

        cert : bytes, optional
            Any additional certificate required to verify the pinserver identity.

        Returns
        -------
        bool
            True on success.
        """
        params = {}
        if urlA is not None or urlB is not None:
            params['urlA'] = urlA
            params['urlB'] = urlB
        if pubkey is not None:
            params['pubkey'] = pubkey
        if cert is not None:
            params['certificate'] = cert
        return self._jadeRpc('update_pinserver', params)

    def reset_pinserver(self, reset_details, reset_certificate):
        """
        RPC call to reset any formerly overridden pinserver details to their defaults.

        Parameters
        ----------
        reset_details : bool, optional
            If set, any overridden urls and pubkey are reset to their defaults.

        reset_certificate : bool, optional
            If set, any additional certificate is reset (to None).

        Returns
        -------
        bool
            True on success.
        """
        params = {'reset_details': reset_details,
                  'reset_certificate': reset_certificate}
        return self._jadeRpc('update_pinserver', params)

    def auth_user(self, network, http_request_fn=None, epoch=None):
        """
        RPC call to authenticate the user on the hw device, for using with the network provided.

        Parameters
        ----------
        network : str
            The name of the network intended for use - eg. 'mainnet', 'liquid', 'testnet' etc.
            This is verified against the networks allowed on the hardware.

        http_request_fn : function, optional
            Optional http-request function to pass http requests to the Jade pinserver.
            Default behaviour is to use the '_http_request()' function which defers to the
            'requests' module.
            If the 'reqests' module is not available, no default http-request function is created,
            and one must be supplied here.

        epoch : int, optional
            Current epoch value, in seconds.  Defaults to int(time.time()) value.

        Returns
        -------
        bool
            True is returned immediately if the hw is already unlocked for use on the given network.
            True if the PIN is entered and verified with the remote blind pinserver.
            False if the PIN entered was incorrect.
        """
        params = {'network': network, 'epoch': epoch if epoch is not None else int(time.time())}
        return self._jadeRpc('auth_user', params,
                             http_request_fn=http_request_fn,
                             long_timeout=True)


class JadeInterface:
    """
    Mid-level interface to Jade.
    Wraps either a serial or tcp connection, or an in-process libjade instance.
    Calls to send and receive bytes and cbor messages over the interface.

    Either:
     a) use wrapped with JadeAPI
    (recommended)
    or:
     b) use with JadeInterface.create_[serial|libjade]() as jade:
          ...
    or:
     c) use JadeInterface.create_[serial|libjade], then call connect() before
        using, and disconnect() when finished
    (caveat cranium)
    or:
     d) use ctor to wrap existing low-level implementation instance
    (caveat cranium)
    """

    def __init__(self, impl):
        assert impl is not None
        self.impl = impl
        # Support older cbor2 versions that return EOFError
        self.EOFError = getattr(cbor, 'CBORDecodeEOF', EOFError)

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc, tb):
        if (exc_type):
            logger.info('Exception causing JadeInterface context exit.')
            logger.info(exc_type)
            logger.info(exc)
            traceback.print_tb(tb)
        self.disconnect(exc_type is not None)

    @staticmethod
    def create_serial(device=None, baud=None, timeout=None):
        """
        Create a JadeInterface object using the serial interface described.

        Parameters
        ----------
        device : str, optional
            The device identifier for the serial device.
            Underlying implementation will default (to /dev/ttyUSB0)

        baud : int, optional
            The communication baud rate.
            Underlying implementation will default (to 115200)

        timeout : int, optional
            The serial read timeout when awaiting messages.
            Underlying implementation will default (to 120s)

        Returns
        -------
        JadeInterface
            Interface object configured to use given serial parameters.
            NOTE: the instance has not yet tried to contact the hw
            - caller must call 'connect()' before trying to use the Jade.
        """
        if device and JadeTCPImpl.isSupportedDevice(device):
            impl = JadeTCPImpl(device, timeout or DEFAULT_SERIAL_TIMEOUT)
        else:
            impl = JadeSerialImpl(device,
                                  baud or DEFAULT_BAUD_RATE,
                                  timeout or DEFAULT_SERIAL_TIMEOUT)
        return JadeInterface(impl)

    @staticmethod
    def create_libjade(timeout=None):
        """
        Create a JadeInterface object object using libjade (in-process software emulation).
        WARNING: libjade is BETA and should not be used with real funds.
        NOTE: raises JadeError if libjade dependencies not installed.

        Parameters
        ----------
        timeout : int, optional
            The read timeout when awaiting messages (Uses 5s if not given).

        Returns
        -------
        JadeInterface
            Interface object configured to use the libjade.
            NOTE: The caller must call 'connect()' before using the instance.
        """
        this_module = sys.modules[__name__]
        if not hasattr(this_module, "JadeSoftwareImpl"):
            raise JadeError(1, "libjade support not installed", None)

        impl = JadeSoftwareImpl(timeout or DEFAULT_LIBJADE_TIMEOUT)
        return JadeInterface(impl)

    def connect(self):
        """
        Try to connect the underlying transport interface (eg. serial, tcp, etc.)
        Raises an exception on failure.
        """
        self.impl.connect()

    def disconnect(self, drain=False):
        """
        Disconnect the underlying transport (eg. serial, tcp, etc.)

        Parameters
        ----------
        drain : bool, optional
            When true log any/all remaining messages/data, otherwise silently discard.
            NOTE: can prevent disconnection if data is arriving constantly.
            Defaults to False.
        """
        if drain:
            self.drain()

        self.impl.disconnect()

    def drain(self):
        """
        Log any/all outstanding messages/data.
        NOTE: can run indefinitely if data is arriving constantly.
        """
        logger.warning('Draining interface...')
        drained = bytearray()
        finished = False

        while not finished:

            try:
                byte_ = self.read(1)
                drained.extend(byte_)
            except Exception as _:
                byte_ = b''

            finished = byte_ == b''
            if finished or byte_ == b'\n' or len(drained) > 256:
                try:
                    device_logger.warning(drained.decode('utf-8'))
                except Exception as _:
                    # Dump the bytes raw and as hex if decoding as utf-8 failed
                    device_logger.warning('Raw:')
                    device_logger.warning(drained)
                    device_logger.warning('----')
                    device_logger.warning('Hex dump:')
                    device_logger.warning(drained.hex())

                # Clear and loop to continue collecting
                drained.clear()

    @staticmethod
    def build_request(input_id, method, params=None):
        """
        Build a request dict from passed parameters

        Parameters
        ----------
        input_id : str
            The id of the request message to construct

        method : str
            rpc method to invoke

        params : dict, optional
            any parameters to pass to the rpc method
            Defaults to None.

        Returns
        -------
        dict
            The request object as a dict
        """
        request = {'method': method, 'id': input_id}
        if params is not None:
            request['params'] = params
        return request

    @staticmethod
    def serialise_cbor_request(request):
        """
        Method to format a request dict as a cbor message

        Parameters
        ----------
        request : dict
            The request dict

        Returns
        -------
        bytes
            The request formatted as cbor message bytes
        """
        dump = cbor.dumps(request)
        logger.debug(f'Sending {request["method"]} request {request["id"]} length {len(dump)}')
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug(f'Sending: {_hexlify(request)}')
        return dump

    def write(self, bytes_):
        """
        Write bytes over the underlying interface

        Parameters
        ----------
        bytes_ : bytes
            The bytes to write

        Returns
        -------
        int
            The number of bytes written
        """
        # logger.debug(f'Sending: {len(bytes_)} bytes')
        wrote = self.impl.write(bytes_)
        # logger.debug(f'Sent: {len(bytes_)} bytes')
        return wrote

    def write_request(self, request):
        """
        Write a request dict over the underlying interface, formatted as cbor.

        Parameters
        ----------
        request : dict
            The request dict to write
        """
        msg = self.serialise_cbor_request(request)
        written = 0
        while written < len(msg):
            written += self.write(msg[written:])

    def read(self, n):
        """
        Try to read bytes from the underlying interface.

        Returns
        -------
        bytes
            The bytes received
        """
        # logger.debug(f'Reading {n} bytes...')
        bytes_ = self.impl.read(n) if n else bytes()
        # logger.debug(f'Received: {len(bytes_)} bytes')
        return bytes_

    def readable(self):
        return True  # Act like a file-like object

    def writable(self):
        return True  # Act like a file-like object

    def seekable(self):
        return False  # Act like a file-like object

    def read_cbor_message(self):
        """
        Try to read a single cbor response message from the underlying interface.
        If any 'log' messages are received, logs them locally at the nearest corresponding level
        and awaits the next message.  Returns when it receives what appears to be a reply message.
        Raises self.EOFError on end of stream, read timeout expiry, lost-connection etc.

        Returns
        -------
        dict
            The message received, as a dict
        """
        while True:
            # 'self' is sufficiently 'file-like' to act as a load source.
            # Throws self.EOFError on end of stream/timeout/lost-connection etc.
            message = cbor.load(self)

            if isinstance(message, collections.abc.Mapping):
                if 'id' in message:
                    # A message response (to a prior request)
                    if logger.isEnabledFor(logging.DEBUG):
                        logger.debug(f'Received reply {message["id"]}: {_hexlify(message)}')
                    return message

                if 'log' in message:
                    # A log message - log it using the appropriate level
                    response = message['log']
                    log_method = device_logger.error
                    try:
                        response = message['log'].decode('utf-8')
                        log_methods = {
                            'E': device_logger.error,
                            'W': device_logger.warning,
                            'I': device_logger.info,
                            'D': device_logger.debug,
                            'V': device_logger.debug,
                        }
                        if len(response) > 1 and response[1] == ' ':
                            lvl = response[0]
                            log_method = log_methods.get(lvl, device_logger.error)
                    except Exception as e:
                        logger.error(f'Error processing log message: {e}')
                    log_method(f'>> {response}')
                    continue

            # Unknown/unhandled/unexpected message
            logger.error('Unhandled message received')
            device_logger.error(message)

    def read_response(self, long_timeout=False):
        """
        Call read_cbor_message() with optional retry on timeout.

        Parameters
        ----------
        long_timeout : bool
            True to retry waiting if a retryable error occurs.

        Returns
        -------
        dict
            The message received, as a dict
        """
        while True:
            try:
                return self.read_cbor_message()
            except self.EOFError as _:
                impl_eof = getattr(self.impl, 'eof', False)  # Set when EOF is unrecoverable
                if not long_timeout or impl_eof:
                    raise

    @staticmethod
    def validate_reply(request, reply):
        """
        Helper to minimally validate a reply message, in the context of a request.
        Asserts if the reply does contain the expected minimal fields.
        """
        assert isinstance(reply, dict) and 'id' in reply
        assert ('result' in reply) != ('error' in reply)
        assert reply['id'] == request['id'] or \
            reply['id'] == '00' and 'error' in reply

    def make_rpc_call(self, request, long_timeout=False):
        """
        Method to send a request over the underlying interface, and await a response.
        The request is minimally validated before it is sent, and the response is similarly
        validated before being returned.
        Any read-timeout is respected unless 'long_timeout' is passed, in which case the call
        blocks indefinitely awaiting a response.

        Parameters
        ----------
        long_timeout : bool
            Whether to wait indefinitely for the response.

        Returns
        -------
        dict
            The (minimally validated) response message received, as a dict
        """
        # Write outgoing request message
        assert isinstance(request, dict)
        assert 'id' in request and len(request['id']) > 0
        assert 'method' in request and len(request['method']) > 0
        assert len(request['id']) < 16 and len(request['method']) < 32
        self.write_request(request)

        # Read and validate incoming message
        reply = self.read_response(long_timeout)
        self.validate_reply(request, reply)

        return reply
