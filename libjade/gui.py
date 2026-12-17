import argparse
import builtins
import io
import logging
import os
import re
import sys
import threading
import tkinter as tk
from tkinter import font as tkfont
import types

from jadepy.jade import JadeAPI, JadeError, JadeSoftwareImpl
from jadepy.jade_sw import _LIBJADE_REQUEST_METHOD

from tcp_bridge import TcpBridge

# Enable jade logging
jadehandler = logging.StreamHandler()
logger = logging.getLogger('jadepy.jade')
logger.setLevel(logging.WARNING)
logger.addHandler(jadehandler)

# set global logging level (overridden in __main__ via --log-level)
logging.basicConfig(level=logging.WARNING)

# Set when we connect to the software implementation
_libjade_mutex = threading.Lock()
_last_frame_data = None
_display_width = 0
_display_height = 0


def locked_jadeRpc(self, method, params=None, inputid=None, http_request_fn=None, long_timeout=False):
    # _LIBJADE_REQUEST_METHOD bypasses _libjade_mutex because standard CBOR calls
    # may be waiting on user input
    if method == _LIBJADE_REQUEST_METHOD:
        return self.unlocked_jadeRpc(method, params, inputid, http_request_fn, long_timeout)
    with _libjade_mutex:
        return self.unlocked_jadeRpc(method, params, inputid, http_request_fn, long_timeout)


def rpc_monkey_patch(jade):
    jade.unlocked_jadeRpc = jade._jadeRpc
    jade._jadeRpc = types.MethodType(locked_jadeRpc, jade)


_root = None
_label = None
TEST_MNEMONIC = 'fish inner face ginger orchard permit useful method fence \
kidney chuckle party favorite sunset draw limb science crane oval letter \
slot invite sadness banana'


class ConsoleManager:
    """Manages the interactive Python console: history, execution, and UI widgets."""

    HISTORY_FILE = os.path.expanduser('~/.jade_console_history')
    HISTORY_MAX = 1000

    def __init__(self):
        self._history = self._load_history()
        self._history_idx = len(self._history)
        self.locals = {}    # persistent execution namespace
        self._output = None  # tk.Text widget, set by build_ui
        self._entry = None   # tk.Entry widget, set by build_ui
        self.body = None     # tk.Frame widget, set by build_ui

    #
    # History persistence
    #

    def _load_history(self):
        try:
            with open(self.HISTORY_FILE, encoding='utf-8') as f:
                lines = [line.rstrip('\n') for line in f if line.strip()]
            if len(lines) > self.HISTORY_MAX:
                lines = lines[-self.HISTORY_MAX:]
                with open(self.HISTORY_FILE, 'w', encoding='utf-8') as f:
                    f.write('\n'.join(lines) + '\n')
            return lines
        except FileNotFoundError:
            return []

    def _append_history(self, cmd):
        try:
            with open(self.HISTORY_FILE, 'a', encoding='utf-8') as f:
                f.write(cmd + '\n')
        except OSError as e:
            logger.warning('Could not write console history: %s', e)

    #
    # Thread-safe output
    #

    def write(self, text, tag='output'):
        """Write text to the console output widget (thread-safe)."""
        def _do():
            self._output.config(state=tk.NORMAL)
            self._output.insert(tk.END, text, tag)
            self._output.see(tk.END)
            self._output.config(state=tk.DISABLED)
        if threading.current_thread() is threading.main_thread():
            _do()
        else:
            _root.after(0, _do)

    def set_busy(self, busy):
        """Disable/enable the entry widget while a command is running (thread-safe)."""
        def _do():
            self._entry.config(state=tk.DISABLED if busy else tk.NORMAL)
            if not busy:
                self._entry.focus_set()
        if threading.current_thread() is threading.main_thread():
            _do()
        else:
            _root.after(0, _do)

    #
    # Command execution
    #

    def _run_command(self, cmd):
        stdout_cap, stderr_cap = io.StringIO(), io.StringIO()
        old_stdout, old_stderr = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = stdout_cap, stderr_cap
        try:
            try:
                result = eval(cmd, self.locals)  # noqa: S307
                if result is not None:
                    print(repr(result))
            except SyntaxError:
                exec(cmd, self.locals)  # noqa: S102
        except Exception as e:
            print(f'{type(e).__name__}: {e}', file=sys.stderr)
        finally:
            sys.stdout, sys.stderr = old_stdout, old_stderr
        out = stdout_cap.getvalue()
        err = stderr_cap.getvalue()
        if out:
            self.write(out, 'output')
        if err:
            self.write(err, 'error')
        self.set_busy(False)

    #
    # Key event handlers
    #

    def on_execute(self, event=None):
        """Bound to <Return>: dispatch the typed command to a background thread."""
        if self._entry['state'] == tk.DISABLED:
            return 'break'  # already running
        cmd = self._entry.get().strip()
        self._entry.delete(0, tk.END)
        if not cmd:
            return 'break'
        self._history.append(cmd)
        self._history_idx = len(self._history)
        self._append_history(cmd)
        self.write(f'>>> {cmd}\n', 'input')
        self.set_busy(True)
        threading.Thread(target=self._run_command, args=(cmd,), daemon=True).start()
        return 'break'

    def on_history_prev(self, event):
        """Bound to <Up>: navigate to the previous history entry."""
        if not self._history:
            return 'break'
        self._history_idx = max(0, self._history_idx - 1)
        self._entry.delete(0, tk.END)
        self._entry.insert(0, self._history[self._history_idx])
        return 'break'

    def on_history_next(self, event):
        """Bound to <Down>: navigate to the next history entry."""
        self._history_idx = min(len(self._history), self._history_idx + 1)
        self._entry.delete(0, tk.END)
        if self._history_idx < len(self._history):
            self._entry.insert(0, self._history[self._history_idx])
        return 'break'

    def on_autocomplete(self, event=None):
        """Bound to <Control-space>: complete the token at the cursor.

        - 'obj.prefix'  -> attribute completion via dir(obj)
        - 'prefix'      -> name completion from console locals + builtins
        Single match: complete inline.  Multiple matches: list in output.
        """
        text = self._entry.get()
        cursor = self._entry.index(tk.INSERT)
        before = text[:cursor]
        m = re.search(r'[\w.]+$', before)
        if not m:
            return 'break'
        token = m.group()
        if '.' in token:
            obj_expr, attr_prefix = token.rsplit('.', 1)
            try:
                obj = eval(obj_expr, self.locals)  # noqa: S307
                candidates = sorted(a for a in dir(obj)
                                    if a.startswith(attr_prefix) and not a.startswith('__'))
            except Exception:
                return 'break'
        else:
            attr_prefix = token
            all_names = list(self.locals.keys()) + dir(builtins)
            candidates = sorted(set(n for n in all_names if n.startswith(attr_prefix)))
        if not candidates:
            return 'break'
        if len(candidates) == 1:
            self._entry.insert(cursor, candidates[0][len(attr_prefix):])
        else:
            common = os.path.commonprefix(candidates)
            extra = common[len(attr_prefix):]
            if extra:
                self._entry.insert(cursor, extra)
            self.write('  '.join(candidates) + '\n', 'output')
        return 'break'

    #
    # UI construction
    #

    def build_ui(self, root, font, on_entry_focus=None):
        """Create console widgets as children of *root*. Sets self.body and self._entry."""
        self.body = tk.Frame(root, bg='#1e1e1e')

        scrollbar = tk.Scrollbar(self.body)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        self._output = tk.Text(
            self.body, height=10, bg='#1e1e1e', fg='#d4d4d4',
            font=font, state=tk.DISABLED, wrap=tk.WORD,
            yscrollcommand=scrollbar.set)
        self._output.pack(fill=tk.BOTH, expand=True)
        self._output.tag_config('input', foreground='#569cd6')
        self._output.tag_config('output', foreground='#d4d4d4')
        self._output.tag_config('error', foreground='#f44747')
        scrollbar.config(command=self._output.yview)

        entry_frame = tk.Frame(self.body, bg='#1e1e1e')
        entry_frame.pack(fill=tk.X)
        tk.Label(entry_frame, text='>>>', bg='#1e1e1e', fg='#569cd6', font=font).pack(
            side=tk.LEFT, padx=(4, 0))
        self._entry = tk.Entry(
            entry_frame, bg='#252526', fg='#d4d4d4', insertbackground='white', font=font)
        self._entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(2, 4), pady=2)
        self._entry.bind('<Return>', self.on_execute)
        self._entry.bind('<Control-space>', self.on_autocomplete)
        self._entry.bind('<Up>', self.on_history_prev)
        self._entry.bind('<Down>', self.on_history_next)
        if on_entry_focus:
            self._entry.bind('<FocusIn>', lambda e: on_entry_focus())


_console = ConsoleManager()


def hex_to_bin(hex_str):
    """Convert a hex string (with or without 0x prefix / spaces) to bytes."""
    return bytes.fromhex(hex_str.replace('0x', '').replace(' ', ''))


def bin_to_hex(data):
    """Convert bytes (or any iterable of ints) to a lowercase hex string."""
    return bytes(data).hex()


def _window_close():
    global _root
    if _root:
        _root.destroy()
        _root = None


def _render_display_frame(data, width, height):
    """Convert an RGB565 frame to a tkinter PhotoImage and update the display."""
    header = bytearray(f'P6\n{width} {height}\n255\n'.encode())
    ppm = bytearray(header + bytearray(width * height * 3))
    offset = len(header)
    for i in range(width * height):
        rgb565 = data[i*2] << 8 | data[i*2 + 1]
        ppm[offset] = ((rgb565 >> 11) & 0x1F) << 3
        offset += 1
        ppm[offset] = ((rgb565 >> 5) & 0x3F) << 2
        offset += 1
        ppm[offset] = (rgb565 & 0x1F) << 3
        offset += 1
    img = tk.PhotoImage(data=bytes(ppm))
    _label.config(image=img)
    _label.image = img
    if _root.winfo_width() < width or _root.winfo_height() < height:
        _root.geometry(f'{width}x{height + 28}')  # +28 for console toggle bar
        _label.pack()


def jade_send_input(jade, event):
    """Send a button click event to the connected libjade"""
    if event.keysym in ('Left', 'Up'):
        ev = 'left'
    elif event.keysym in ('Right', 'Down'):
        ev = 'right'
    elif event.keysym in ('Return', 'space'):
        ev = 'click'
    jade._jadeRpc(_LIBJADE_REQUEST_METHOD, {'request': 'send_input', 'event': ev})


def jade_update_display(jade):
    """Fetch the libjade screen contents and display them"""
    global _last_frame_data, _display_width, _display_height
    if not _display_width:
        # First time through: fetch the jade display properties
        display_size = jade._jadeRpc(_LIBJADE_REQUEST_METHOD, {'request': 'get_display_size'})
        _display_width = display_size['width']
        _display_height = display_size['height']
    # Fetch the current display contents
    display_bytes = jade._jadeRpc(_LIBJADE_REQUEST_METHOD, {'request': 'get_display_bytes'})
    if display_bytes != _last_frame_data:
        # Contents have changed: re-render the display
        _last_frame_data = display_bytes
        _render_display_frame(display_bytes, _display_width, _display_height)
    # Queue another update 200ms from now
    _root.after(200, lambda: jade_update_display(jade))


def tk_basic_gui(jade, args):
    """Launch the Tkinter GUI"""
    global _root, _label

    _console.locals.update({'jade': jade, 'JadeAPI': JadeAPI, 'JadeError': JadeError,
                            'hex_to_bin': hex_to_bin, 'bin_to_hex': bin_to_hex,
                            'TEST_MNEMONIC': TEST_MNEMONIC})

    _root = tk.Tk()
    _root.title('libjade GUI')
    _root.resizable(True, True)

    mono = tkfont.Font(family='Monospace', size=9)

    # display area
    display_frame = tk.Frame(_root, bg='black', highlightthickness=2, highlightbackground='#444', highlightcolor='#00aaff')
    display_frame.pack(fill=tk.X)
    _label = tk.Label(display_frame, text='Waiting for framebuffer...', bg='black', fg='white', takefocus=True)
    _label.pack()

    # bind navigation keys to the display label
    for key in ('<Left>', '<Right>', '<Up>', '<Down>', '<Return>', '<space>'):
        _label.bind(key, lambda event: jade_send_input(jade, event))
    _label.bind('<Button-1>', lambda e: _label.focus_set())
    display_frame.bind('<Button-1>', lambda e: _label.focus_set())
    # highlight the display frame border to show which area is active
    _label.bind('<FocusIn>', lambda e: display_frame.config(highlightbackground='#00aaff'))
    _label.bind('<FocusOut>', lambda e: display_frame.config(highlightbackground='#444'))
    _label.focus_set()

    # console toggle bar
    _console_visible = False
    _console_welcomed = False

    toggle_bar = tk.Frame(_root, bg='#252526', cursor='hand2')
    toggle_bar.pack(fill=tk.X)
    toggle_lbl = tk.Label(toggle_bar, text='>>>', bg='#252526', fg='#569cd6',
                           font=mono, cursor='hand2', padx=6, pady=3)
    toggle_lbl.pack(side=tk.LEFT)

    _console.build_ui(_root, mono,
                      on_entry_focus=lambda: display_frame.config(highlightbackground='#444'))

    def _toggle_console():
        nonlocal _console_visible, _console_welcomed
        if not _console_visible:
            # Open: reveal console
            _console.body.pack(fill=tk.BOTH, expand=True)
            if not _console_welcomed:
                _console.write(
                    "Python console - 'jade', 'hex_to_bin()', 'bin_to_hex()', "
                    "'TEST_MNEMONIC' are in scope\n", 'output')
                _console_welcomed = True
            _console._entry.focus_set()
            toggle_lbl.config(text='▼▼▼')
            _console_visible = True
        else:
            # Close: hide console
            _console.body.pack_forget()
            toggle_lbl.config(text='>>>')
            _console_visible = False
            _label.focus_set()
        # let Tkinter shrink/grow the window to exactly fit visible widgets
        _root.update_idletasks()
        _root.geometry('')

    toggle_bar.bind('<Button-1>', lambda e: _toggle_console())
    toggle_lbl.bind('<Button-1>', lambda e: _toggle_console())

    _root.protocol("WM_DELETE_WINDOW", _window_close)
    _root.after(500, lambda: jade_update_display(jade))
    _root.mainloop()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='Allodial Key libjade GUI')
    grp = parser.add_mutually_exclusive_group()
    grp.add_argument('--device', metavar='DEVICE',
                     help='Connect to daemon for CBOR via this device '
                          '(e.g. tcp:/tmp/jade.sock or tcp:localhost:30121). '
                          'Passed directly to JadeAPI.create_serial().')
    parser.add_argument('--bridge-port', metavar='PORT', type=int,
                        help='Also listen on this TCP port, bridging CBOR to the same '
                             'instance so external clients can drive it '
                             '(eg. device "tcp:localhost:PORT").')
    log_levels = JadeSoftwareImpl.ESP_LOG_LEVELS
    log_names = [logging.getLevelName(k) for k in log_levels.keys()]
    parser.add_argument('--log-level', metavar='LEVEL',
                        choices=[n for n in log_names if n != 'NOTSET'],
                        default='CRITICAL',
                        help='Log level [DEBUG|INFO|WARNING|ERROR|CRITICAL] default: CRITICAL')
    parser.add_argument('--nvs-file', metavar='PATH',
                        default='nvs_flash.bin',
                        help='NVS flash storage filename (default: "nvs_flash.bin", use "none" to avoid storing')
    args = parser.parse_args()

    # set python logging level
    py_log_level = logging.getLevelName(args.log_level)
    logging.getLogger().setLevel(py_log_level)
    logger.setLevel(py_log_level)

    if args.device:
        # daemon mode
        jade = JadeAPI.create_serial(args.device, timeout=120)
        jade.connect()
        # log level was set in the daemon when it was started
    else:
        # in-process mode
        jade = JadeAPI.create_libjade(timeout=120)
        jade.connect()
        jade.jade.impl.libjade.libjade_set_log_level(log_levels[py_log_level])

    # Monkey patch our connected libjade to mutex RPC requests:
    # This ensures that RPC calls don't interfere with GUI calls.
    rpc_monkey_patch(jade)
    if args.nvs_file != 'none':
        # Load NVS storage into the libjade instance
        try:
            with open(args.nvs_file, 'rb') as f:
                jade._jadeRpc(_LIBJADE_REQUEST_METHOD, {'request': 'set_nvs', 'bytes': f.read()})
        except FileNotFoundError:
            # Ignore failure to load, so we can initialize a new file
            pass

    # Optionally bridge the instance to a TCP port, so external clients (test
    # suites, tools) can drive the same jade the GUI is displaying. Requests are
    # serialised with the same mutex as the GUI's own calls
    bridge = None
    if args.bridge_port:
        bridge = TcpBridge(jade, args.bridge_port, mutex=_libjade_mutex)
        bridge.start()

    # Start GUI
    tk_basic_gui(jade, args)
    logger.debug('gui closed')

    if bridge:
        bridge.stop()


    if args.nvs_file != 'none':
        # Save NVS storage to the given file
        data = jade._jadeRpc(_LIBJADE_REQUEST_METHOD, {'request': 'get_nvs'})
        with open(args.nvs_file, 'wb') as f:
            f.write(data)

    try:
        jade.disconnect()
    except Exception:
        pass
    logger.debug('jade disconnected')
