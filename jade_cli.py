#!/usr/bin/env python

import click
import functools
import logging
import os
import time

from jadepy.jade import JadeAPI


class JadeClient:
    def __init__(self, device='tcp:localhost:30121'):
        self.device = device

    def __enter__(self):
        if self.device == 'libjade':
            self.jade = JadeAPI.create_libjade()
        else:
            self.jade = JadeAPI.create_serial(device=self.device)
        self.jade.connect()
        self.jade.add_entropy(os.urandom(32))
        return self.jade

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.jade.disconnect()


def with_jade_client(f):
    @click.pass_context
    @functools.wraps(f)
    def new_func(ctx, *args, **kwargs):
        device = ctx.obj['DEVICE']
        auth_network = kwargs.get('network') or ctx.obj.get('NETWORK')
        with JadeClient(device=device) as jade:
            if auth_network:
                jade.auth_user(auth_network, holder_file=ctx.obj.get('HOLDER_FILE'))
            return f(jade, *args, **kwargs)
    return new_func


# bip32 path - "m/1'/2'/3/4" -> [ 2147483649, 2147483650, 3, 4 ]
class Bip32PathParamType(click.ParamType):
    name = "bip32 path"

    HARDENED_BIT = 0x80000000

    @classmethod
    def to_path_element(cls, s):
        if s[-1] in ["'", "h", "H"]:
            return int(s[:-1]) | cls.HARDENED_BIT
        return int(s)

    def convert(self, value, param, ctx):
        try:
            if value[0] not in ["m", "M"] or value[1] != '/':
                raise ValueError('bad prefix')

            return [self.to_path_element(s) for s in value[2:].split('/')]

        except (ValueError, IndexError):
            self.fail(f"{value!r} is not a valid bip32 path", param, ctx)


@click.group()
@click.option('--verbose', '-v', is_flag=True)
@click.option('--device', default='tcp:localhost:30121',
              help='Device address to connect to')
@click.option('--holder-file', default=None,
              help='JSON file of holder secrets, needed to set a PIN or unlock')
@click.pass_context
def cli(ctx, verbose, device, holder_file):
    ctx.ensure_object(dict)
    ctx.obj['DEVICE'] = device
    ctx.obj['HOLDER_FILE'] = holder_file

    if verbose:
        logging.basicConfig(level=logging.INFO)


# DEBUG

@cli.command()
@with_jade_client
def selfcheck(jade):
    response = jade.run_remote_selfcheck()
    click.echo(response)


# INFO

@cli.command()
@with_jade_client
def ping(jade):
    response = jade.ping()
    click.echo(response)


@cli.command()
@with_jade_client
def get_version_info(jade):
    version_info = jade.get_version_info()
    click.echo(version_info)


@cli.command()
@with_jade_client
@click.argument('epoch', type=int, default=int(time.time()))
def set_epoch(jade, epoch):
    response = jade.set_epoch(epoch)
    click.echo(response)


# DEBUG

@cli.command()
@click.argument('mnemonic')
@click.option('--passphrase', default=None)
@click.option('--temporary', type=bool, default=False)
@with_jade_client
def debug_set_mnemonic(jade, mnemonic, passphrase, temporary):
    # NOTE: Requires a DEBUG firmware. Should not be used with a real mnemonic
    # or real funds.
    result = jade.set_mnemonic(mnemonic, passphrase, temporary)
    click.echo(result)


@cli.command()
@with_jade_client
def drain(jade):
    while (True):
        jade.drain()
        time.sleep(1)


if __name__ == "__main__":
    cli()
