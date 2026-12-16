.. Jade documentation master file, created by
   sphinx-quickstart on Tue May 12 13:33:32 2020.
   You can adapt this file completely to your liking, but it should at least
   contain the root `toctree` directive.

Welcome to Jade's RPC documentation!
====================================

.. toctree::
   :maxdepth: 2
   :caption: Contents:

* All Jade RPC messages are CBOR, roughly based on the format of json-rpc messges.
* The order of named fields inside the messages is unimportant.  The order of items in array elements usually is important.
* The flow is message-reply-message-reply...
* In some cases there may be a delay between sending a message and a reply being sent, where some physical interaction with the Jade unit is required.
* In general, the types used are string, boolean, uint32/64, and raw byte-strings for binary data.
* Every message contains an `id` field - an arbitrary string up to 16 characters - which is included in the reply.
* The `auth_user` call takes a `network` parameter, which is retained for compatibility only.
* Successful action replies include a `result` structure, specific to each method.
* Failed/errored/declined actions instead include a common `error` structure.

.. _common_error_reply:

common error reply
------------------

.. code-block:: cbor

    {
        "id": "5",
        "error": {
            "code": -32603,
            "message": "There was an error with your request"
            "data": <bytes>
        }
    }

* 'code' values are listed in `main/utils/cbor_rpc.h`.
* 'message' should be a meaningful string describing the error encountered.
* 'data' content is optional, and usually unused/null.

.. _ping_request:

ping request
------------

Used to test the connection to Jade and that Jade is powered on and receiving data, which returns whether the main task is currently handling a client message, handling user ui menu navigation, or is idle.

NOTE: unlike all other calls this is not queued and handled in fifo order - this message is handled immediately and the response sent as quickly as possible.
This call does not block.
If this call is made in parallel with Jade processing other messages, the replies may be out of order (although the message 'id' should still be correct).
Use with caution.

.. code-block:: cbor

    {
        "id": "2712",
        "method": "ping"
    }

.. _ping_reply:

ping reply
----------

.. code-block:: cbor

    {
        "id": "2712",
        "result": 0
    }

* The result is 0 if the main jade task is idle, 1 if handling a client message, or 2 if handling ui menu navigation.
* If used with a short timeout this message is ideal for detecting whether Jade is powered/active.

.. _get_version_info_request:

get_version_info request
------------------------

Used to obtain summary fields describing this Jade hw unit.

.. code-block:: cbor

    {
        "id": "90210",
        "method": "get_version_info"
    }

.. _get_version_info_reply:

get_version_info reply
----------------------

.. code-block:: cbor

    {
        "id": "90210",
        "result": {
            "JADE_VERSION": "0.1.32",
            "JADE_CONFIG": "NORADIO",
            "BOARD_TYPE": "JADE",
            "JADE_FEATURES": "SB",
            "IDF_VERSION": "v4.3.1",
            "CHIP_FEATURES": "32000000",
            "EFUSEMAC": "246F288F6364",
            "BATTERY_STATUS": 5,
            "JADE_STATE": "LOCKED",
            "JADE_INTERFACE": "NONE",
            "JADE_NETWORKS": "MAIN",
            "JADE_HAS_PIN": true
        }
    }

* 'BATTERY_STATUS' : positive integer value up to 5 (fully charged).

* 'JADE_STATE' :

  - 'UNINIT' - no wallet set on the hw, mnemonic not entered, unit uninitialised.
  - 'UNSAVED' - wallet mnemonic has been set on hw, but no PIN has yet been set to persist it.
  - 'LOCKED' - wallet set, but currently locked - requires PIN entry to unlock.
  - 'READY' - wallet set and unlocked for this interface, ready to use.
  - 'TEMP' - hw currently set with a temporary ('Emergency Restore') wallet, ready to use.

* 'JADE_INTERFACE' : the connection interface which currently holds the unlocked wallet, if any.
  While a wallet is held by one interface it cannot be used over another

  - 'NONE' - wallet is not currently held by any connection interface (so can be unlocked)
  - 'SERIAL' - wallet is held by the USB/serial connection

* 'JADE_NETWORKS' :

  - 'MAIN' - wallet is locked to mainnet/production networks and cannot be used on testnet or regtest networks.
  - 'TEST' - wallet is locked to testnet/regtest/localtest networks, and cannot be used on mainnet or liquid production networks.
  - 'ALL' - wallet is not (yet) locked to a specific network type.

.. _set_epoch_request:

set_epoch request
-----------------

Jade has an internal clock/oscillator, but no absolute time is retained over power-cycles.
This call allows setting the current epoch time, to initialise the internal clock.
NOTE: this is required to use the TOTP authentication feature.

.. code-block:: cbor

    {
        "id": "926",
        "method": "set_epoch"
        "params": {
            "epoch": 1654086434
        }
    }

* 'epoch' - unix epoch time, in seconds.

.. _set_epoch_reply:

set_epoch reply
---------------

.. code-block:: cbor

    {
        "id": "926",
        "result": true
    }

.. _add_entropy_request:

add_entropy request
-------------------

Jade has an internal entropy pool generated by sampling several of the environmental sensors,
but this call allows the client to contribute to that entropy pool by passing in additional
entropy bytes.

.. code-block:: cbor

    {
        "id": "925",
        "method": "add_entropy"
        "params": {
            "entropy": <bytes>
        }
    }

* 'entropy' - a byte sequence of any length is accepted, and added into the entropy pool.

.. _add_entropy_reply:

add_entropy reply
-----------------

.. code-block:: cbor

    {
        "id": "925",
        "result": true
    }

.. _logout_request:

logout request
--------------

Logout of any wallet loaded on Jade.  Key material is freed and zero'd.
Jade is returned to a 'locked' state, with no keys/wallet loaded.

.. code-block:: cbor

    {
        "id": "14159",
        "method": "logout"
    }

.. _logout_reply:

logout reply
------------

.. code-block:: cbor

    {
        "id": "14159",
        "result": true
    }

.. _auth_user_request:

auth_user request
-----------------

A call to 'auth_user' is required to unlock a Jade wallet and also to complete wallet initialisation.

.. code-block:: cbor

    {
        "id": "6",
        "method": "auth_user",
        "params": {
            "network": "mainnet"
            "epoch": 1654086434
        }
    }

* If completing initialisation, the call will result in the user setting a PIN (on the device) to persist the wallet. Jade makes a new holder secret and sends it to the client to store (see below), before the PIN is set. The wallet is locked to the type of network passed (ie. locked for use on mainnet and liquid production networks, OR for use on testnet/liquid-testnet/regtest networks).
* If unlocking an initialised unit, the network passed indicates the intended network to use - an error is returned if this is inconsistent with that set when the wallet was initialised/persisted. The user will be asked to enter the PIN on the device, and the secret held by the client is used with the PIN to unlock the wallet.
* 'epoch' is optional, and if passed sets the value of the internal clock - see set_epoch_request_ above.
* Calling 'auth_user' on a wallet that is already unlocked validates the passed network and sets any epoch value, and returns immediately without requiring user interation.

.. _auth_user_reply:

auth_user reply
---------------

.. code-block:: cbor

    {
        "id": "6",
        "result": true
    }

In this case the Jade is already/successfully logged in and the passed network is consistent with the wallet.
Continue ahead with the further messages of the signing module.

Otherwise Jade needs a holder secret from the client, and replies with one of the two messages below. The secret is a 32-byte random value kept by the client (a 'holder'); it is combined with the PIN to unlock the wallet, so nothing is sent to any server. A wallet may have several holders.

.. code-block:: cbor

    {
        "id": "6",
        "result": {
            "holder_store": {
                "id": <16 bytes>,
                "secret": <32 bytes>
            }
        }
    }

* 'holder_store' is sent when a PIN is set. The client must save the secret durably, then confirm with an 'authority_holder' request, see below. Jade does not record the holder until it is confirmed.

.. code-block:: cbor

    {
        "id": "6",
        "result": {
            "holder_get": {
                "ids": [<16 bytes>, ...]
            }
        }
    }

* 'holder_get' is sent when unlocking. 'ids' are the holders that can unlock the wallet; the client replies with the secret of one that it holds. If it holds none it should send a 'cancel' message.

.. _authority_holder_request:

authority_holder request
------------------------

Sent in reply to 'holder_store' or 'holder_get'. After 'holder_store':

.. code-block:: cbor

    {
        "id": "7",
        "method": "authority_holder",
        "params": {
            "id": <16 bytes>,
            "stored": true
        }
    }

After 'holder_get':

.. code-block:: cbor

    {
        "id": "7",
        "method": "authority_holder",
        "params": {
            "id": <16 bytes>,
            "secret": <32 bytes>
        }
    }

* The 'id' must be one Jade sent. Jade checks the secret against the holder's record before any PIN attempt is counted, so a wrong secret cannot use up the user's attempts; it is rejected with an error instead.

.. _authority_holder_reply:

authority_holder reply
----------------------

.. code-block:: cbor

    {
        "id": "7",
        "result": true
    }

* A result of 'true' means the PIN was correct (or, after 'holder_store', the PIN has been set) and the Jade wallet is now unlocked and ready to use.
* A result of 'false' implies the entered PIN was incorrect, authentication failed, and so the wallet is still locked.
* Calls that add a holder (see below) reply to a 'holder_store' in the same way.

.. _authority_add_holder_request:

authority_add_holder request
----------------------------

Add a holder, for example a second computer. Jade must be unlocked. The user confirms on the device and enters the PIN, then Jade replies with 'holder_store' as above and the client confirms with 'authority_holder'.

.. code-block:: cbor

    {
        "id": "8",
        "method": "authority_add_holder"
    }

.. _authority_add_holder_reply:

authority_add_holder reply
--------------------------

.. code-block:: cbor

    {
        "id": "8",
        "result": {
            "holder_store": {
                "id": <16 bytes>,
                "secret": <32 bytes>
            }
        }
    }

* After the client's 'authority_holder' confirmation the final result is 'true' when the holder has been recorded.

.. _authority_remove_holder_request:

authority_remove_holder request
-------------------------------

Remove a holder. The user confirms on the device. The last holder cannot be removed.

.. code-block:: cbor

    {
        "id": "9",
        "method": "authority_remove_holder",
        "params": {
            "id": <16 bytes>
        }
    }

.. _authority_remove_holder_reply:

authority_remove_holder reply
-----------------------------

.. code-block:: cbor

    {
        "id": "9",
        "result": true
    }

.. _authority_list_holders_request:

authority_list_holders request
------------------------------

Get the ids of the holders that can unlock the wallet.

.. code-block:: cbor

    {
        "id": "10",
        "method": "authority_list_holders"
    }

.. _authority_list_holders_reply:

authority_list_holders reply
----------------------------

.. code-block:: cbor

    {
        "id": "10",
        "result": {
            "ids": [<16 bytes>, ...]
        }
    }

* An error is returned if no holder is recorded for the wallet.


Indices and tables
==================

* :ref:`genindex`
* :ref:`modindex`
* :ref:`search`
