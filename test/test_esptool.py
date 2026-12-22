# Unit tests (really integration tests) for esptool using the pytest framework
# Uses a device connected to the serial port.
#
# RUNNING THIS WILL MESS UP THE DEVICE'S SPI FLASH CONTENTS
#
# How to use:
#
# Run with a physical connection to a chip:
#  - `pytest test_esptool.py --chip esp32 --port /dev/ttyUSB0 --baud 115200`
#
# where  - --port       - a serial port for esptool operation
#        - --chip       - ESP chip name
#        - --baud       - baud rate
#        - --with-trace - trace all interactions (True or False)
#
# To run the tests in USB-OTG mode, ground the boot mode straping pin
# and set ESPTOOL_TEST_USB_OTG environment variable to any value.
#
# To run the tests in USB-Serial/JTAG mode, set both --port and --preload-port
# options. The --preload-port needs to be connected to a USB-to-UART bridge,
# while --port needs to be connected to the USB-Serial/JTAG peripheral.

import contextlib
import os
import os.path
import random
import re
import struct
import subprocess
import sys
import tempfile
from io import StringIO
from socket import AF_INET, SOCK_STREAM, socket
from time import monotonic, sleep
from unittest.mock import MagicMock, patch

import pytest

# Link command line options --port, --chip, --baud, --with-trace, and --preload-port
from conftest import (
    IMAGES_FIXTURES_DIR,
    arg_baud,
    arg_chip,
    arg_port,
    arg_preload_port,
    arg_trace,
    need_to_install_package_err,
)

try:
    from esp_pylib.errors import PortVidPidNotFoundError

    import espefuse
    import esptool
    from esptool import FatalError
    from esptool.cmds import (
        attach_flash,
        erase_flash,
        erase_region,
        flash_id,
        image_info,
        merge_bin,
        read_flash,
        read_flash_sfdp,
        read_mac,
        reset_chip,
        verify_flash,
        version,
        write_flash,
    )
    from esptool.loader import TROUBLESHOOTING_GUIDE_URL, ESPLoader
    from esptool.targets.esp32p4 import ESP32P4ROM
except ImportError:
    need_to_install_package_err()

import serial

TEST_DIR = os.path.abspath(os.path.dirname(__file__))

# Test data sizes
TEST_FILE_SIZE_16KB = 16 * 1024  # 4 sectors
TEST_FILE_SIZE_8KB = 8 * 1024  # 2 sectors

print("Running esptool tests...")


class ESPRFC2217Server:
    """Creates a virtual serial port accessible through rfc2217 port."""

    def __init__(self, rfc2217_port=None):
        self.port = rfc2217_port or self.get_free_port()
        self.cmd = [
            sys.executable,
            os.path.join(TEST_DIR, "..", "esp_rfc2217_server"),
            "-p",
            str(self.port),
            arg_port,
        ]
        self.server_output_file = open(f"{TEST_DIR}/{str(arg_chip)}_server.out", "a")
        self.server_output_file.write("************************************")
        self.p = None
        self.wait_for_server_starts(attempts_count=5)

    @staticmethod
    def get_free_port():
        s = socket(AF_INET, SOCK_STREAM)
        s.bind(("", 0))
        port = s.getsockname()[1]
        s.close()
        return port

    def wait_for_server_starts(self, attempts_count):
        # The RFC2217 server listens on IPv4 (AF_INET). Use 127.0.0.1 here, not
        # "localhost", which may resolve to ::1 first on Linux CI and never
        # reach the IPv4 listener.
        connect_deadline_s = 15.0
        poll_interval_s = 0.25
        for attempt in range(attempts_count):
            self.p = None
            try:
                self.p = subprocess.Popen(
                    self.cmd,
                    cwd=TEST_DIR,
                    stdout=self.server_output_file,
                    stderr=subprocess.STDOUT,
                    close_fds=True,
                )
                deadline = monotonic() + connect_deadline_s
                while monotonic() < deadline:
                    if self.p.poll() is not None:
                        self.server_output_file.flush()
                        print(
                            f"RFC2217 server exited early (code {self.p.returncode})."
                        )
                        break
                    probe = socket(AF_INET, SOCK_STREAM)
                    probe.settimeout(0.5)
                    try:
                        if probe.connect_ex(("127.0.0.1", self.port)) == 0:
                            print("Server started successfully.")
                            return
                    finally:
                        probe.close()
                    sleep(poll_interval_s)
            except Exception as e:
                print(e)
            print(
                "Server start failed."
                + (" Retrying . . ." if attempt < attempts_count - 1 else "")
            )
            if self.p is not None:
                self.p.terminate()
                try:
                    self.p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.p.kill()
            self.server_output_file.flush()
        raise Exception("Server not started successfully!")

    def __enter__(self):
        return self

    def __exit__(self, type, value, traceback):
        self.server_output_file.close()
        self.p.terminate()


class EsptoolRunError(subprocess.CalledProcessError):
    # pytest-rerunfailures matches only_rerun against "<type>: <str(exception)>".
    # CalledProcessError's text lacks the esptool error, so carry the tail of
    # the output. The tail holds several lines because some esptool errors span
    # more than one: the port-lock cause is the second line of the "Could not
    # open" FatalError message. Subclassing keeps
    # pytest.raises(CalledProcessError) working.
    def __str__(self):
        out = (self.output or b"").decode(errors="replace").splitlines()
        tail = [ln for ln in out if ln.strip()][-5:]
        return super().__str__() + " | " + " | ".join(tail)


# Rerun serial-link and port faults only. Assertion errors (regressions) and
# connect failures of an unreachable board ("Wrong boot mode", "Failed to
# connect") are left out: an outage lasts hours and rerunning every test would
# multiply the job time. A missing port device is left out for the same reason;
# on the USB-Serial/JTAG jobs (--preload-port) the tests wait briefly for it
# instead (wait_for_port). An assertion is still rerun when its message quotes
# esptool output that matches. For run_esptool_error, this holds only when the
# caller asserts on the returned output and pytest's shortened repr of that
# output still contains the matching text. run_esptool_error accepts exit codes
# 1 and 2, and esptool exits with one of them on every transport error. A
# caller that ignores the output therefore passes on a port lock without
# testing anything.
#
# "Digest mismatch" and "Corrupt data" come only from the stub's read-flash
# checks. A stub bug that sometimes breaks read framing therefore looks the
# same as line noise, and an MR pipeline can pass it on an in-job rerun. The
# stub canary can also pass it on its own rerun (ci/canary_pytest.py).
TRANSPORT_ERRORS = [
    r"Could not exclusively lock port",
    r"Input/output error",
    r"Digest mismatch",
    r"Checksum error",
    r"Serial data stream stopped",
    r"Invalid SLIP escape",
    r"Corrupt data",
    r"No more data to read",
    # pySerial's SerialException when a USB device disconnects during a read
    r"device reports readiness to read but returned no data",
    # Anchored to the start of the error so that the connect-failure form of an
    # outage ("occurred: Failed to connect to X: Invalid head of packet") does
    # not match. "occurred:" is esptool's CLI prefix, "FatalError:" the
    # in-process one, and attach_flash wraps the error as "Unable to verify
    # flash chip connection (<error>)."
    r"(occurred: |FatalError: |flash chip connection \()Invalid head of packet",
    r"(occurred: |FatalError: |flash chip connection \()"
    r"Packet content transfer stopped",
]

# The stub canary compares failed tests against the committed stubs itself
# (ci/canary_pytest.py). When at most 5 tests failed, it reruns them once with
# the fresh stubs. The in-job reruns are turned off there for three reasons. A
# fresh stub that sometimes fails with a transport error is reported when both
# canary attempts fail; with the in-job reruns, all 6 runs would have to fail.
# First-run failures stay in report-first.xml. Rerun time stays out of the
# duration estimate in canary_pytest.py.
RERUN_ENABLED = os.environ.get("STUB_CANARY") != "1"
# pytest-rerunfailures before 16.6.1 did not restore the finalizers it had
# suspended for a rerun when condition was False, so teardown_class ran after
# the first test of the next class. pyproject.toml requires 16.7, but an
# existing environment can still hold an older plugin, so the count is set to
# 0 as well.
RERUNS = 2 if RERUN_ENABLED else 0

# USB-Serial/JTAG ports disappear for a moment while the chip re-enumerates
# after a reset. Kept short because during a board outage every test waits.
PORT_WAIT_S = 3.0


def wait_for_port(port):
    # A USB-to-UART bridge port stays present across a chip reset, so a wait
    # would only add time there and in host tests that pass a nonexistent port.
    # USB-OTG jobs re-enumerate too, but pass no --preload-port. They rely on a
    # fixed sleep after each run_esptool call and on skipping tests that reset
    # the chip. Only device paths can be checked; COM ports and rfc2217:// URLs
    # cannot.
    if not arg_preload_port or not port or not str(port).startswith("/dev/"):
        return
    deadline = monotonic() + PORT_WAIT_S
    while not os.path.exists(port) and monotonic() < deadline:
        sleep(0.1)


# Host test classes that need these helpers derive from this class instead of
# EsptoolTestCase. pytest collects class marks along the MRO with the base
# class first, so a flaky(reruns=0) on a subclass would not override the rerun
# mark.
@pytest.mark.linux_host_test
class EsptoolHelpers:
    def run_espsecure(self, args):
        cmd = [sys.executable, "-m", "espsecure"] + args.split(" ")
        print("\nExecuting {}...".format(" ".join(cmd)))
        try:
            output = subprocess.check_output(
                [str(s) for s in cmd], cwd=TEST_DIR, stderr=subprocess.STDOUT
            )
            output = output.decode("utf-8")
            print(output)  # for more complete stdout logs on failure
            return output
        except subprocess.CalledProcessError as e:
            print(e.output)
            raise e

    def run_esptool(
        self, args, baud=arg_baud, chip=arg_chip, port=arg_port, preload=True
    ):
        """
        Run esptool with the specified arguments. --chip, --port and --baud
        are filled in automatically from the command line.
        (These can be overridden with their respective params.)

        Additional args passed in args parameter as a string.

        Preloads a dummy binary if --preload_port is specified.
        This is needed in USB-JTAG/Serial mode to disable the
        RTC watchdog, which causes the port to periodically disappear.

        Returns output from esptool as a string if there is any.
        Raises an exception if esptool fails.
        """

        def run_esptool_process(cmd):
            print("Executing {}...".format(" ".join(cmd)))
            try:
                output = subprocess.check_output(
                    [str(s) for s in cmd],
                    cwd=TEST_DIR,
                    stderr=subprocess.STDOUT,
                )
                return output.decode("utf-8")
            except subprocess.CalledProcessError as e:
                print(e.output.decode("utf-8", errors="replace"))
                # from None: the chained CalledProcessError would print the
                # same failure twice in the -sv log.
                raise EsptoolRunError(e.returncode, e.cmd, e.output, e.stderr) from None

        try:
            # Used for flasher_stub/run_tests_with_stub.sh
            esptool = [os.environ["ESPTOOL_PY"]]
        except KeyError:
            # Run the installed esptool module
            esptool = ["-m", "esptool"]
        trace_arg = ["--trace"] if arg_trace else []
        base_cmd = [sys.executable] + esptool + trace_arg
        if chip and chip != "auto":
            base_cmd += ["--chip", chip]
        if port:
            base_cmd += ["--port", port]
        if baud:
            base_cmd += ["--baud", str(baud)]
        usb_jtag_serial_reset = ["--before", "usb-reset"] if arg_preload_port else []
        usb_otg_dont_reset = (
            ["--after", "no-reset-stub"] if "ESPTOOL_TEST_USB_OTG" in os.environ else []
        )
        full_cmd = (
            base_cmd + usb_jtag_serial_reset + usb_otg_dont_reset + args.split(" ")
        )

        # Preload a dummy binary to disable the RTC watchdog, needed in USB-JTAG/Serial
        if (
            preload
            and port
            and arg_preload_port
            and arg_chip
            in [
                "esp32c3",
                "esp32s3",
                "esp32c6",
                "esp32h2",
                "esp32h21",
                "esp32p4",
                "esp32c5",
                "esp32c61",
            ]  # With U-JS
        ):
            port_index = base_cmd.index("--port") + 1
            base_cmd[port_index] = arg_preload_port  # Set the port to the preload one
            preload_cmd = base_cmd + [
                "--no-stub",
                "load-ram",
                f"{IMAGES_FIXTURES_DIR}/ram_helloworld/helloworld-{arg_chip}.bin",
            ]
            print("\nPreloading dummy binary to disable RTC watchdog...")
            wait_for_port(arg_preload_port)
            run_esptool_process(preload_cmd)
            print("Dummy binary preloaded successfully.")
            sleep(0.3)  # Wait for the app to run and port to appear

        # Run the command
        print(f'\nRunning the "{args}" command...')
        wait_for_port(port)
        output = run_esptool_process(full_cmd)
        print(output)  # for more complete stdout logs on failure

        if "ESPTOOL_TEST_USB_OTG" in os.environ:
            sleep(0.5)  # Wait for the port to enumerate between tests

        return output

    def connect_esp(self, port=arg_port, **kwargs):
        # esptool.connect_esp opens the port in the pytest process, where
        # run_esptool's wait does not apply.
        wait_for_port(port)
        return esptool.connect_esp(port=port, **kwargs)

    def run_esptool_error(self, args, baud=arg_baud, chip=arg_chip, port=arg_port):
        """
        Run esptool similar to run_esptool, but expect an error.

        Verifies the error is an expected error not an unhandled exception,
        and returns the output from esptool as a string.
        """
        with pytest.raises(subprocess.CalledProcessError) as fail:
            self.run_esptool(args, baud, chip, port)
        failure = fail.value
        assert failure.returncode in [1, 2]  # UnsupportedCmdError and FatalError codes
        return failure.output.decode("utf-8")

    @classmethod
    def setup_class(self):
        print()
        print(50 * "*")
        # Save the current working directory to be restored later
        self.stored_dir = os.getcwd()
        os.chdir(TEST_DIR)

    @classmethod
    def teardown_class(self):
        # Restore the stored working directory
        os.chdir(self.stored_dir)

    def readback(self, offset, length, spi_connection=None):
        """Read contents of flash back, return to caller."""
        dump_file = tempfile.NamedTemporaryFile(delete=False)  # a file we can read into
        try:
            cmd = (
                f"--before default-reset read-flash {offset} {length} {dump_file.name}"
            )
            if spi_connection:
                cmd += f" --spi-connection {spi_connection}"
            self.run_esptool(cmd)
            with open(dump_file.name, "rb") as f:
                rb = f.read()

            rb_len = len(rb)
            assert length == rb_len, (
                f"read-flash length {length} offset {offset:#x} yielded {rb_len} bytes!"
            )
            return rb
        finally:
            dump_file.close()
            os.unlink(dump_file.name)

    def diff(self, readback, compare_to):
        for rb_b, ct_b, offs in zip(readback, compare_to, range(len(readback))):
            assert rb_b == ct_b, (
                f"First difference at offset {offs:#x} Expected {ct_b} got {rb_b}"
            )

    def create_test_data(self, size: int, pattern: int = 0xAA) -> bytearray:
        """Create test data bytearray of specified size filled with pattern byte."""
        return bytearray([pattern] * size)

    def verify_readback(
        self, offset, length, compare_to, is_bootloader=False, spi_connection=None
    ):
        rb = self.readback(offset, length, spi_connection)
        with open(compare_to, "rb") as f:
            ct = f.read()
        if len(rb) != len(ct):
            print(
                f"WARNING: Expected length {len(ct)} doesn't match comparison {len(rb)}"
            )
        print(f"Readback {len(rb)} bytes")
        if is_bootloader:
            # writing a bootloader image to bootloader offset can set flash size/etc,
            # so don't compare the 8 byte header
            assert ct[0] == rb[0], "First bytes should be identical"
            rb = rb[8:]
            ct = ct[8:]
        self.diff(rb, ct)

    def verify_output(self, expected_out: list[bytes]):
        """Verify that at least one element of expected_out is in serial output"""
        # Setting rtscts to true enables hardware flow control.
        # This removes unwanted RTS logic level changes for some machines
        # (and, therefore, chip resets)
        # when the port is opened by the following function.
        # As a result, if an app loaded to RAM, it has a chance to run and send
        # "Hello world" data without unwanted chip reset.
        wait_for_port(arg_port)
        with serial.serial_for_url(arg_port, arg_baud, rtscts=True) as p:
            p.timeout = 5
            output = p.read(200)
            print(f"Output: {output}")
            assert any(item in output for item in expected_out)


# An immediate rerun hit the same port lock, so the rerun waits first. The 5 s
# delay is a guess; its effect is not measured yet.
@pytest.mark.flaky(
    reruns=RERUNS,
    reruns_delay=5,
    only_rerun=TRANSPORT_ERRORS,
    condition=RERUN_ENABLED,
)
class EsptoolTestCase(EsptoolHelpers):
    pass


@pytest.mark.skipif(arg_chip != "esp32", reason="ESP32 only")
class TestFlashEncryption(EsptoolTestCase):
    def valid_key_present(self):
        # Open the port outside try: if it fails, finally would raise
        # UnboundLocalError, which pytest would report as the failure, with the
        # port error only as its context.
        wait_for_port(arg_port)
        esp = esptool.ESP32ROM(arg_port)
        try:
            esp.connect()
            efuse_cls = espefuse.init_commands(esp=esp)
            blk1_rd_en = efuse_cls.efuses["BLOCK1"].is_readable()
            return not blk1_rd_en
        finally:
            esp._port.close()

    def _read_and_compare_encrypted_file(self, address, input_file, should_match=True):
        """
        Read encrypted flash, generate expected encrypted file, and compare them.

        Args:
            address: Flash address to read from
            input_file: Input file to generate expected encrypted file from
            should_match: If True, files must match exactly.
                If False, files must differ.
        """
        try:
            # Get input file size to read the same amount from flash
            input_file_size = os.path.getsize(input_file)
            # Read encrypted flash
            self.run_esptool(
                f"read-flash {address} {input_file_size} "
                "images/read_encrypted_flash.bin"
            )
            # Generate expected encrypted file
            self.run_espsecure(
                f"encrypt-flash-data --address {address} "
                "--keyfile images/aes_key.bin --flash-crypt-conf 0 "
                f"--output images/local_enc.bin {input_file}"
            )

            # Compare the files
            with open("images/read_encrypted_flash.bin", "rb") as file1:
                read_file1 = file1.read()

            with open("images/local_enc.bin", "rb") as file2:
                read_file2 = file2.read()

            # Check file lengths first
            len1 = len(read_file1)
            len2 = len(read_file2)
            if should_match:
                assert len1 == len2, (
                    f"File length mismatch: read from flash has {len1} bytes, "
                    f"expected encrypted file has {len2} bytes"
                )
                for rf1, rf2, i in zip(read_file1, read_file2, range(len(read_file2))):
                    assert rf1 == rf2, (
                        f"File mismatch at byte position {i}: "
                        f"expected 0x{rf2:02x}, got 0x{rf1:02x}"
                    )
            else:
                # For mismatch case, check if files differ (either in length or content)
                if len1 != len2:
                    # Different lengths means they definitely mismatch
                    return
                mismatch = any(rf1 != rf2 for rf1, rf2 in zip(read_file1, read_file2))
                assert mismatch, "Files should mismatch but they are identical"
        finally:
            # Clean up temporary files
            if os.path.exists("images/read_encrypted_flash.bin"):
                os.remove("images/read_encrypted_flash.bin")
            if os.path.exists("images/local_enc.bin"):
                os.remove("images/local_enc.bin")

    def test_blank_efuse_encrypt_write_abort(self):
        """
        since flash crypt config is not set correctly, this test should abort write
        """
        if self.valid_key_present() is True:
            pytest.skip("Valid encryption key already programmed, aborting the test")

        self.run_esptool(
            "write-flash 0x1000 images/bootloader_esp32.bin "
            "0x8000 images/partitions_singleapp.bin "
            "0x10000 images/ram_helloworld/helloworld-esp32.bin"
        )
        output = self.run_esptool_error(
            "write-flash --encrypt 0x10000 images/ram_helloworld/helloworld-esp32.bin"
        )
        assert "Flash encryption key is not programmed".lower() in output.lower()

    @pytest.mark.parametrize("compression", ["compress", "no-compress"])
    def test_blank_efuse_encrypt_write_continue1(self, compression):
        """
        since ignore option is specified, write should happen even though flash crypt
        config is 0
        later encrypted flash contents should be read back & compared with
        precomputed ciphertext
        pass test
        Tests both with and without compression.
        """
        if self.valid_key_present() is True:
            pytest.skip("Valid encryption key already programmed, aborting the test")

        output = self.run_esptool(
            f"write-flash --encrypt --ignore-flash-enc-efuse --{compression} "
            "0x10000 images/ram_helloworld/helloworld-esp32.bin"
        )

        if compression == "compress":
            # Verify that compression was actually used
            assert "compressed" in output, (
                "Compression was not used - output should contain 'compressed'"
            )
            # Check for the pattern "Wrote X bytes (Y compressed)"
            # which indicates compression was used
            match = re.search(r"Wrote (\d+) bytes \((\d+) compressed\)", output)
            assert match is not None, (
                "Compression output format not found. "
                "Expected pattern: 'Wrote X bytes (Y compressed)'"
            )

        self._read_and_compare_encrypted_file(
            0x10000, "images/ram_helloworld/helloworld-esp32.bin", should_match=True
        )
        print("Encrypted write success")

    @pytest.mark.parametrize("compression", ["compress", "no-compress"])
    def test_blank_efuse_encrypt_write_continue2(self, compression):
        """
        since ignore option is specified, write should happen even though flash crypt
        config is 0
        later encrypted flash contents should be read back & compared with
        precomputed ciphertext
        fail test
        Tests both with and without compression.
        """
        if self.valid_key_present() is True:
            pytest.skip("Valid encryption key already programmed, aborting the test")

        # A copy of the image with the same length and one byte of its appended
        # SHA-256 changed, so that the readback cannot match the original
        image_path = IMAGES_FIXTURES_DIR / "ram_helloworld" / "helloworld-esp32.bin"
        image = bytearray(image_path.read_bytes())
        image[-1] ^= 0xFF
        edited_bin = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        try:
            edited_bin.write(image)
            edited_bin.close()

            output = self.run_esptool(
                f"write-flash --encrypt --ignore-flash-enc-efuse --{compression} "
                f"0x10000 {edited_bin.name}"
            )

            if compression == "compress":
                # Verify that compression was actually used
                assert "compressed" in output, (
                    "Compression was not used - output should contain 'compressed'"
                )
                # Check for the pattern "Wrote X bytes (Y compressed)"
                # which indicates compression was used
                match = re.search(r"Wrote (\d+) bytes \((\d+) compressed\)", output)
                assert match is not None, (
                    "Compression output format not found. "
                    "Expected pattern: 'Wrote X bytes (Y compressed)'"
                )

            self._read_and_compare_encrypted_file(
                0x10000,
                "images/ram_helloworld/helloworld-esp32.bin",
                should_match=False,
            )
        finally:
            os.unlink(edited_bin.name)


class TestFlashing(EsptoolTestCase):
    @pytest.mark.quick_test
    def test_short_flash(self):
        self.run_esptool("write-flash 0x0 images/one_kb.bin")
        self.verify_readback(0, 1024, "images/one_kb.bin")

    @pytest.mark.skipif(arg_chip != "esp32", reason="Don't need to test multiple times")
    def test_short_flash_deprecated(self):
        out = self.run_esptool(
            "--before default_reset write_flash 0x0 images/one_kb.bin "
            "--flash_size keep --flash_mode=keep"
        )
        assert (
            "Deprecated: Choice 'default_reset' for option '--before' is deprecated. "
            "Use 'default-reset' instead." in out
        )
        assert (
            "Deprecated: Option '--flash_size' is deprecated. "
            "Use '--flash-size' instead." in out
        )
        assert (
            "Deprecated: Option '--flash_mode' is deprecated. "
            "Use '--flash-mode' instead." in out
        )
        assert (
            "Deprecated: Command 'write_flash' is deprecated. "
            "Use 'write-flash' instead." in out
        )
        self.verify_readback(0, 1024, "images/one_kb.bin")

    @pytest.mark.quick_test
    def test_highspeed_flash(self):
        self.run_esptool("write-flash 0x0 images/fifty_kb.bin", baud=921600)
        self.verify_readback(0, 50 * 1024, "images/fifty_kb.bin")

    def test_adjacent_flash(self):
        self.run_esptool("write-flash 0x0 images/sector.bin 0x1000 images/fifty_kb.bin")
        self.verify_readback(0, 4096, "images/sector.bin")
        self.verify_readback(4096, 50 * 1024, "images/fifty_kb.bin")

    def test_short_flash_hex(self):
        fd, f = tempfile.mkstemp(suffix=".hex")
        try:
            self.run_esptool(f"merge-bin --format hex 0x0 images/one_kb.bin -o {f}")
            # make sure file is closed before running next command (mainly for Windows)
            os.close(fd)
            self.run_esptool(f"write-flash 0x0 {f}")
            self.verify_readback(0, 1024, "images/one_kb.bin")
        finally:
            os.unlink(f)

    def test_adjacent_flash_hex(self):
        fd1, f1 = tempfile.mkstemp(suffix=".hex")
        fd2, f2 = tempfile.mkstemp(suffix=".hex")
        try:
            self.run_esptool(f"merge-bin --format hex 0x0 images/sector.bin -o {f1}")
            # make sure file is closed before running next command (mainly for Windows)
            os.close(fd1)
            self.run_esptool(
                f"merge-bin --format hex 0x1000 images/fifty_kb.bin -o {f2}"
            )
            os.close(fd2)
            self.run_esptool(f"write-flash 0x0 {f1} 0x1000 {f2}")
            self.verify_readback(0, 4096, "images/sector.bin")
            self.verify_readback(4096, 50 * 1024, "images/fifty_kb.bin")
        finally:
            os.unlink(f1)
            os.unlink(f2)

    def test_adjacent_flash_mixed(self):
        fd, f = tempfile.mkstemp(suffix=".hex")
        try:
            self.run_esptool(
                f"merge-bin --format hex 0x1000 images/fifty_kb.bin -o {f}"
            )
            # make sure file is closed before running next command (mainly for Windows)
            os.close(fd)
            self.run_esptool(f"write-flash 0x0 images/sector.bin 0x1000 {f}")
            self.verify_readback(0, 4096, "images/sector.bin")
            self.verify_readback(4096, 50 * 1024, "images/fifty_kb.bin")
        finally:
            os.unlink(f)

    def test_adjacent_independent_flash(self):
        self.run_esptool("write-flash 0x0 images/sector.bin")
        self.verify_readback(0, 4096, "images/sector.bin")
        self.run_esptool("write-flash 0x1000 images/fifty_kb.bin")
        self.verify_readback(4096, 50 * 1024, "images/fifty_kb.bin")
        # writing flash the second time shouldn't have corrupted the first time
        self.verify_readback(0, 4096, "images/sector.bin")

    @pytest.mark.skipif(
        int(os.getenv("ESPTOOL_TEST_FLASH_SIZE", "0")) < 32, reason="needs 32MB flash"
    )
    def test_last_bytes_of_32M_flash(self):
        flash_size = 32 * 1024 * 1024
        image_size = 1024
        offset = flash_size - image_size
        self.run_esptool("write-flash {} images/one_kb.bin".format(hex(offset)))
        # Some of the functions cannot handle 32-bit addresses - i.e. addresses
        # accessing the higher 16MB will manipulate with the lower 16MB flash area.
        offset2 = offset & 0xFFFFFF
        self.run_esptool("write-flash {} images/one_kb_all_ef.bin".format(hex(offset2)))
        self.verify_readback(offset, image_size, "images/one_kb.bin")

    @pytest.mark.skipif(
        int(os.getenv("ESPTOOL_TEST_FLASH_SIZE", "0")) < 32, reason="needs 32MB flash"
    )
    def test_write_larger_area_to_32M_flash(self):
        offset = 18 * 1024 * 1024
        self.run_esptool("write-flash {} images/one_mb.bin".format(hex(offset)))
        # Some of the functions cannot handle 32-bit addresses - i.e. addresses
        # accessing the higher 16MB will manipulate with the lower 16MB flash area.
        offset2 = offset & 0xFFFFFF
        self.run_esptool("write-flash {} images/one_kb_all_ef.bin".format(hex(offset2)))
        self.verify_readback(offset, 1 * 1024 * 1024, "images/one_mb.bin")

    @pytest.mark.skipif(
        int(os.getenv("ESPTOOL_TEST_FLASH_SIZE", "0")) < 32, reason="needs 32MB flash"
    )
    def test_verify_erase_between_32M_flash(self):
        """
        Test writing two 1KB binaries with random data after 16MB boundary and
        verify hashes.
        """
        BASE_OFFSET = 16 * 1024 * 1024  # 16MB boundary
        FILE_SIZE = 1 * 1024  # 1KB

        binary1 = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        binary2 = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")

        try:
            for _ in range(FILE_SIZE):
                binary1.write(struct.pack("B", random.randrange(0, 256)))
                binary2.write(struct.pack("B", random.randrange(0, 256)))
            binary1.close()
            binary2.close()

            output1 = self.run_esptool(f"write-flash {BASE_OFFSET} {binary1.name}")
            assert "Hash of data verified" in output1

            output2 = self.run_esptool(f"write-flash {BASE_OFFSET} {binary2.name}")
            assert "Hash of data verified" in output2

        finally:
            os.unlink(binary1.name)
            os.unlink(binary2.name)

    def test_correct_offset(self):
        """Verify writing at an offset actually writes to that offset."""
        self.run_esptool("write-flash 0x2000 images/sector.bin")
        sleep(0.1)
        three_sectors = self.readback(0, 0x3000)
        last_sector = three_sectors[0x2000:]
        with open("images/sector.bin", "rb") as f:
            ct = f.read()
        assert last_sector == ct

    @pytest.mark.quick_test
    def test_no_compression_flash(self):
        self.run_esptool(
            "write-flash -u 0x0 images/sector.bin 0x1000 images/fifty_kb.bin"
        )
        self.verify_readback(0, 4096, "images/sector.bin")
        self.verify_readback(4096, 50 * 1024, "images/fifty_kb.bin")

    @pytest.mark.quick_test
    @pytest.mark.skipif(arg_chip == "esp8266", reason="Added in ESP32")
    def test_compressed_nostub_flash(self):
        self.run_esptool(
            "--no-stub write-flash -z 0x0 images/sector.bin 0x1000 images/fifty_kb.bin"
        )
        self.verify_readback(0, 4096, "images/sector.bin")
        self.verify_readback(4096, 50 * 1024, "images/fifty_kb.bin")

    def _test_partition_table_then_bootloader(self, args):
        self.run_esptool(args + " 0x4000 images/partitions_singleapp.bin")
        self.verify_readback(0x4000, 96, "images/partitions_singleapp.bin")
        self.run_esptool(args + " 0x1000 images/bootloader_esp32.bin")
        self.verify_readback(0x1000, 7888, "images/bootloader_esp32.bin", True)
        self.verify_readback(0x4000, 96, "images/partitions_singleapp.bin")

    def test_partition_table_then_bootloader(self):
        self._test_partition_table_then_bootloader("write-flash --force")

    def test_partition_table_then_bootloader_no_compression(self):
        self._test_partition_table_then_bootloader("write-flash --force -u")

    def test_partition_table_then_bootloader_nostub(self):
        self._test_partition_table_then_bootloader("--no-stub write-flash --force")

    # note: there is no "partition table then bootloader" test that
    # uses --no-stub and -z, as the ESP32 ROM over-erases and can't
    # flash this set of files in this order.  we do
    # test_compressed_nostub_flash() instead.

    def test_length_not_aligned_4bytes(self):
        self.run_esptool("write-flash 0x0 images/not_4_byte_aligned.bin")

    def test_length_not_aligned_4bytes_no_compression(self):
        self.run_esptool("write-flash -u 0x0 images/not_4_byte_aligned.bin")

    @pytest.mark.quick_test
    @pytest.mark.host_test
    def test_write_overlap(self):
        output = self.run_esptool_error(
            "write-flash 0x0 images/bootloader_esp32.bin 0x1000 images/one_kb.bin"
        )
        assert "Detected overlap at address: 0x1000 " in output

    @pytest.mark.quick_test
    @pytest.mark.host_test
    def test_repeated_address(self):
        output = self.run_esptool_error(
            "write-flash 0x0 images/one_kb.bin 0x0 images/one_kb.bin"
        )
        assert "Detected overlap at address: 0x0 " in output

    @pytest.mark.quick_test
    @pytest.mark.host_test
    def test_write_sector_overlap(self):
        # These two 1KB files don't overlap,
        # but they do both touch sector at 0x1000 so should fail
        output = self.run_esptool_error(
            "write-flash 0xd00 images/one_kb.bin 0x1d00 images/one_kb.bin"
        )
        assert "Detected overlap at address: 0x1d00" in output

    def _esp_mock_for_encryption_check(
        self,
        flash_encryption_enabled=True,
        encrypted_download_disabled=True,
    ):
        """
        Minimal esp mock so write_flash reaches the Production-mode plaintext check.

        Production mode: flash encryption on + UART manual encrypt disabled.
        Development mode: set encrypted_download_disabled=False (plaintext allowed).
        """
        esp = MagicMock()
        esp.get_flash_encryption_enabled.return_value = flash_encryption_enabled
        esp.get_encrypted_download_disabled.return_value = encrypted_download_disabled
        esp.get_flash_crypt_config.return_value = None
        esp.is_flash_encryption_key_valid.return_value = True
        esp.FLASH_ENCRYPTED_WRITE_ALIGN = 16
        esp.FLASH_SECTOR_SIZE = 0x1000
        esp.FLASH_WRITE_SIZE = 0x4000
        esp.WRITE_FLASH_ATTEMPTS = 2
        esp.CHIP_NAME = "esp32"
        esp.IMAGE_CHIP_ID = 0
        esp.secure_download_mode = False
        esp.get_secure_boot_v1_enabled.return_value = False
        esp.IS_STUB = True
        esp.get_major_chip_version.return_value = 0
        esp.get_minor_chip_version.return_value = 0
        esp.get_chip_revision.return_value = 0
        return esp

    @pytest.mark.quick_test
    @pytest.mark.host_test
    def test_write_flash_production_plaintext_guard(self):
        """
        Single cheap pass through write_flash to validate Production-mode guard:
        reject flashing without --force (both image and non-image payloads), allow
        with --force, and allow in Development (UART encrypt not disabled).
        """
        with open(os.path.join(TEST_DIR, "images", "bootloader_esp32.bin"), "rb") as f:
            bootloader = f.read()
        payload_plain = [(0x10000, bootloader)]
        payload_non_image = [(0x20000, b"\x00" * 64)]

        esp_prod = self._esp_mock_for_encryption_check(True, True)
        with pytest.raises(FatalError) as exc_info:
            write_flash(esp_prod, payload_plain, force=False)
        msg = str(exc_info.value)
        assert "Detected flash encryption enabled" in msg
        assert "download manual encrypt disabled" in msg
        with pytest.raises(FatalError):
            write_flash(esp_prod, payload_non_image, force=False)

        try:
            write_flash(esp_prod, payload_plain, force=True)
        except FatalError as e:
            assert "download manual encrypt disabled" not in str(e)
        except Exception:
            pass
        try:
            write_flash(esp_prod, payload_non_image, force=True)
        except FatalError as e:
            assert "download manual encrypt disabled" not in str(e)
        except Exception:
            pass

        esp_dev = self._esp_mock_for_encryption_check(True, False)
        try:
            write_flash(esp_dev, payload_plain, force=False)
        except FatalError as e:
            assert "download manual encrypt disabled" not in str(e)
        except Exception:
            pass

    @pytest.mark.quick_test
    @pytest.mark.host_test
    def test_write_flash_encrypt_files_checks_encrypted_addresses(self, capsys):
        """
        --encrypt-files must validate the files that are actually encrypted:
        an encrypted write requires a 16-byte aligned flash address.
        """
        esp = self._esp_mock_for_encryption_check(False, False)
        with pytest.raises(FatalError, match="Can't perform encrypted flash write"):
            write_flash(
                esp,
                [(0x1000, b"\x00" * 16)],
                encrypt_files=[(0x2001, b"\x00" * 16)],
            )
        # the rejected file must be the encrypted one, not the plaintext one
        assert "0x2001" in capsys.readouterr().err

    @pytest.mark.quick_test
    @pytest.mark.host_test
    def test_write_flash_encrypt_files_allows_unaligned_plaintext(self, capsys):
        """
        A plaintext file at a non-16-byte-aligned address is allowed (esptool
        pads it), so it must not trigger the encrypted-write alignment check
        when --encrypt-files is used.
        """
        esp = self._esp_mock_for_encryption_check(False, False)
        try:
            write_flash(
                esp,
                [(0x1001, b"\x00" * 16)],
                encrypt_files=[(0x2000, b"\x00" * 16)],
            )
        except FatalError as e:
            assert "Can't perform encrypted flash write" not in str(e)
        except Exception:
            pass  # the flash protocol itself needs a real device
        assert "not 16 byte aligned" not in capsys.readouterr().err

    def test_write_no_overlap(self):
        output = self.run_esptool(
            "write-flash 0x0 images/one_kb.bin 0x2000 images/one_kb.bin"
        )
        assert "Detected overlap at address" not in output

    def test_compressible_file(self):
        try:
            input_file = tempfile.NamedTemporaryFile(delete=False)
            file_size = 1024 * 1024
            input_file.write(b"\x00" * file_size)
            input_file.close()
            self.run_esptool(f"write-flash 0x10000 {input_file.name}")
        finally:
            os.unlink(input_file.name)

    def test_compressible_non_trivial_file(self):
        try:
            input_file = tempfile.NamedTemporaryFile(delete=False)
            file_size = 1000 * 1000
            same_bytes = 8000
            for _ in range(file_size // same_bytes):
                input_file.write(
                    struct.pack("B", random.randrange(0, 1 << 8)) * same_bytes
                )
            input_file.close()
            self.run_esptool(f"write-flash 0x10000 {input_file.name}")
        finally:
            os.unlink(input_file.name)

    def test_compression_auto_skipped_when_no_size_reduction(self):
        """
        Test that compression is automatically skipped when it doesn't reduce file size.
        Uses truly random data which is hard to compress.
        """
        try:
            input_file = tempfile.NamedTemporaryFile(delete=False)
            file_size = 64 * 1024  # 64KB of random data
            # Write truly random data that won't compress well
            for _ in range(file_size):
                input_file.write(struct.pack("B", random.randrange(0, 256)))
            input_file.close()

            output = self.run_esptool(
                f"write-flash --compress 0x20000 {input_file.name}"
            )

            # Verify that compression was skipped by checking the output message
            # When compression is used: "Wrote X bytes (Y compressed)"
            # When compression is skipped: "Wrote X bytes" (no "compressed")
            assert "Wrote" in output and "bytes" in output, (
                "Should have 'Wrote X bytes' message"
            )
            assert " compressed)" not in output, (
                f"Compression should have been skipped for random data, "
                f"but output shows compressed format: {output}"
            )
        finally:
            os.unlink(input_file.name)

    @pytest.mark.quick_test
    def test_zero_length(self):
        # Zero length files are skipped with a warning
        output = self.run_esptool(
            "write-flash 0x10000 images/one_kb.bin 0x11000 images/zerolength.bin"
        )
        self.verify_readback(0x10000, 1024, "images/one_kb.bin")
        assert "'images/zerolength.bin' is empty" in output

    @pytest.mark.quick_test
    def test_single_byte(self):
        self.run_esptool("write-flash 0x0 images/onebyte.bin")
        self.verify_readback(0x0, 1, "images/onebyte.bin")

    def test_erase_range_messages(self):
        output = self.run_esptool(
            "write-flash 0x1000 images/sector.bin 0x0FC00 images/one_kb.bin"
        )
        assert "Flash will be erased from 0x00001000 to 0x00001fff..." in output
        assert (
            "Flash address 0x0000fc00 is not aligned to a 0x1000 "
            "byte flash sector. 0xc00 bytes before this address will be erased."
            in output
        )
        assert "Flash will be erased from 0x0000f000 to 0x0000ffff..." in output

    @pytest.mark.skipif(
        arg_chip == "esp8266", reason="chip_id field exist in ESP32 and later images"
    )
    @pytest.mark.skipif(
        arg_chip == "esp32s3", reason="This is a valid ESP32-S3 image, would pass"
    )
    def test_write_image_for_another_target(self):
        bl_offset = esptool.CHIP_DEFS[arg_chip].BOOTLOADER_FLASH_OFFSET
        padding_offset = bl_offset + 0x1000
        output = self.run_esptool_error(
            f"write-flash {bl_offset:#x} images/esp32s3_header.bin "
            f"{padding_offset:#x} images/one_kb.bin"
        )
        assert "'images/esp32s3_header.bin' is not an " in output
        assert "image. Use --force to flash anyway." in output

    @pytest.mark.skipif(
        arg_chip in ["esp8266", "esp32s3"],
        reason="Requires a foreign ESP32-S3 image",
    )
    def test_write_image_for_another_target_outside_bootloader(self):
        """Foreign chip image outside the bootloader: note printed, flash verified"""
        output = self.run_esptool("write-flash 0x10000 images/esp32s3_header.bin")
        expected_chip = esptool.CHIP_DEFS[arg_chip].CHIP_NAME
        assert f"'images/esp32s3_header.bin' is not an {expected_chip} image" in output

    @pytest.mark.skipif(
        arg_chip == "esp8266", reason="chip_id field exist in ESP32 and later images"
    )
    @pytest.mark.skipif(
        arg_chip != "esp32s3", reason="This check happens only on a valid image"
    )
    def test_write_image_for_another_revision(self):
        bl_offset = esptool.CHIP_DEFS[arg_chip].BOOTLOADER_FLASH_OFFSET
        padding_offset = bl_offset + 0x1000
        output = self.run_esptool_error(
            f"write-flash {bl_offset:#x} images/esp32s3_header.bin "
            f"{padding_offset:#x} images/one_kb.bin"
        )
        assert "'images/esp32s3_header.bin' requires chip revision 10" in output
        assert "or higher (this chip is revision" in output
        assert "Use --force to flash anyway." in output

    @pytest.mark.skipif(
        arg_chip != "esp32s3", reason="Requires a valid image with a newer revision"
    )
    def test_write_image_for_another_revision_outside_bootloader(self):
        """Wrong revision image outside the bootloader: note printed, flash verified"""
        output = self.run_esptool("write-flash 0x10000 images/esp32s3_header.bin")
        assert (
            "'images/esp32s3_header.bin' requires chip revision 10 or higher "
            "(this chip is revision" in output
        )

    @pytest.mark.skipif(
        arg_chip != "esp32c3", reason="This check happens only on a valid image"
    )
    def test_flash_with_min_max_rev(self):
        """Use min/max_rev_full field to specify chip revision"""
        bl_offset = esptool.CHIP_DEFS[arg_chip].BOOTLOADER_FLASH_OFFSET
        padding_offset = bl_offset + 0x1000
        output = self.run_esptool_error(
            f"write-flash {bl_offset:#x} images/esp32c3_header_min_rev.bin "
            f"{padding_offset:#x} images/one_kb.bin"
        )
        assert (
            "'images/esp32c3_header_min_rev.bin' "
            "requires chip revision v2.55 or higher" in output
        )
        assert "Use --force to flash anyway." in output

    @pytest.mark.quick_test
    def test_erase_before_write(self):
        output = self.run_esptool("write-flash --erase-all 0x0 images/one_kb.bin")
        assert "Flash memory erased successfully" in output
        assert "Hash of data verified" in output

    @pytest.mark.quick_test
    def test_flash_not_aligned_nostub(self):
        output = self.run_esptool("--no-stub write-flash 0x1 images/one_kb.bin")
        assert (
            "Flash address 0x00000001 is not aligned to a 0x1000 byte flash sector. "
            "0x1 bytes before this address will be erased." in output
        )
        if "ESPTOOL_TEST_USB_OTG" not in os.environ:
            assert "Hard resetting" in output

    @pytest.mark.skipif(arg_preload_port is False, reason="USB-JTAG/Serial only")
    @pytest.mark.skipif(arg_chip != "esp32c3", reason="ESP32-C3 only")
    def test_flash_overclocked(self):
        SYSTEM_BASE_REG = 0x600C0000
        SYSTEM_CPU_PER_CONF_REG = SYSTEM_BASE_REG + 0x008
        SYSTEM_CPUPERIOD_SEL_S = 0
        SYSTEM_CPUPERIOD_MAX = 1  # CPU_CLK frequency is 160 MHz

        SYSTEM_SYSCLK_CONF_REG = SYSTEM_BASE_REG + 0x058
        SYSTEM_SOC_CLK_SEL_S = 10
        SYSTEM_SOC_CLK_MAX = 1

        output = self.run_esptool(
            "--after no-reset-stub write-flash 0x0 images/one_mb.bin", preload=False
        )
        faster = re.search(r"(\d+(\.\d+)?)\s+seconds", output)
        assert faster, "Duration summary not found in the output"

        wait_for_port(arg_port)
        with esptool.cmds.detect_chip(
            port=arg_port, connect_mode="no-reset"
        ) as reg_mod:
            reg_mod.write_reg(
                SYSTEM_SYSCLK_CONF_REG,
                0,
                mask=(SYSTEM_SOC_CLK_MAX << SYSTEM_SOC_CLK_SEL_S),
            )
            sleep(0.1)
            reg_mod.write_reg(
                SYSTEM_CPU_PER_CONF_REG,
                0,
                mask=(SYSTEM_CPUPERIOD_MAX << SYSTEM_CPUPERIOD_SEL_S),
            )

        output = self.run_esptool(
            "--before no-reset write-flash 0x0 images/one_mb.bin", preload=False
        )
        slower = re.search(r"(\d+(\.\d+)?)\s+seconds", output)
        assert slower, "Duration summary not found in the output"
        assert float(slower.group(1)) - float(faster.group(1)) > 1, (
            "Overclocking failed"
        )

    @pytest.mark.skipif(arg_preload_port is False, reason="USB-JTAG/Serial only")
    @pytest.mark.skipif(arg_chip != "esp32c3", reason="ESP32-C3 only")
    def test_flash_watchdogs(self):
        RTC_WDT_ENABLE = 0xC927FA00  # Valid only for ESP32-C3

        wait_for_port(arg_port)
        with esptool.cmds.detect_chip(port=arg_port) as reg_mod:
            # Enable RTC WDT
            reg_mod.write_reg(
                reg_mod.RTC_CNTL_WDTWPROTECT_REG, reg_mod.RTC_CNTL_WDT_WKEY
            )
            reg_mod.write_reg(reg_mod.RTC_CNTL_WDTCONFIG0_REG, RTC_WDT_ENABLE)
            reg_mod.write_reg(reg_mod.RTC_CNTL_WDTWPROTECT_REG, 0)

            # Disable automatic feeding of SWD
            reg_mod.write_reg(
                reg_mod.RTC_CNTL_SWD_WPROTECT_REG, reg_mod.RTC_CNTL_SWD_WKEY
            )
            reg_mod.write_reg(
                reg_mod.RTC_CNTL_SWD_CONF_REG, 0, mask=reg_mod.RTC_CNTL_SWD_AUTO_FEED_EN
            )
            reg_mod.write_reg(reg_mod.RTC_CNTL_SWD_WPROTECT_REG, 0)

            reg_mod.sync_stub_detected = False
            reg_mod.run_stub()

        output = self.run_esptool(
            "--before no-reset --after no-reset-stub flash-id", preload=False
        )
        assert "Stub flasher is already running. No upload is necessary." in output

        sleep(10)  # Wait if RTC WDT triggers

        wait_for_port(arg_port)
        with esptool.cmds.detect_chip(
            port=arg_port, connect_mode="no-reset"
        ) as reg_mod:
            output = reg_mod.read_reg(reg_mod.RTC_CNTL_WDTCONFIG0_REG)
            assert output == 0, "RTC WDT is not disabled"

            output = reg_mod.read_reg(reg_mod.RTC_CNTL_SWD_CONF_REG)
            print(f"RTC_CNTL_SWD_CONF_REG: {output}")
            assert output & 0x80000000, "SWD auto feeding is not disabled"

    def test_binary_already_in_flash(self):
        bin = "images/one_kb.bin"
        addr = 0x7998
        self.run_esptool(f"write-flash {addr} {bin}")
        output = self.run_esptool(f"write-flash --skip-flashed {addr} {bin}")
        assert f"'{bin}' at {addr:#010x} already in flash, skipping write" in output

    @pytest.mark.skipif(
        int(os.getenv("ESPTOOL_TEST_FLASH_SIZE", "0")) < 32, reason="needs 32MB flash"
    )
    def test_binary_already_in_flash_32M_flash(self):
        bin = "images/one_kb.bin"
        addr = 0xFFFFFC
        self.run_esptool(f"write-flash {addr} {bin}")
        output = self.run_esptool(f"write-flash --skip-flashed {addr} {bin}")
        assert f"'{bin}' at {addr:#010x} already in flash, skipping write" in output

    @pytest.mark.quick_test
    def test_fast_reflash_basic(self):
        """Test basic fast reflashing with --diff-with when only small parts changed."""
        # Create old and new binary files
        old_bin = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        new_bin = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        try:
            # Create a 16KB old file (4 sectors) with pattern
            old_data = self.create_test_data(TEST_FILE_SIZE_16KB)
            old_bin.write(old_data)
            old_bin.close()

            # Create new file with only first sector changed
            new_data = bytearray(old_data)
            new_data[0:100] = [0xBB] * 100  # Change first 100 bytes
            new_bin.write(new_data)
            new_bin.close()

            addr = 0x104  # Use intentionally unaligned address
            # Flash old file first
            self.run_esptool(f"write-flash {addr} {old_bin.name}")
            self.verify_readback(addr, TEST_FILE_SIZE_16KB, old_bin.name)

            # Fast reflash with new file
            output = self.run_esptool(
                f"write-flash {addr} {new_bin.name} --diff-with {old_bin.name}"
            )
            assert "Changed data sectors found, fast reflashing..." in output
            assert "Reflashing 1 changed sector at 0x0" in output

            # Verify new content is in flash
            self.verify_readback(addr, TEST_FILE_SIZE_16KB, new_bin.name)
        finally:
            os.unlink(old_bin.name)
            os.unlink(new_bin.name)

    @pytest.mark.skipif(
        arg_chip == "esp8266", reason="ESP8266 ROM can't do MD5 verification"
    )
    def test_fast_reflash_basic_no_stub(self):
        """Test basic fast reflashing with --no-stub."""
        # Create old and new binary files
        old_bin = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        new_bin = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        try:
            # Create a 16KB old file (4 sectors) with pattern
            old_data = self.create_test_data(TEST_FILE_SIZE_16KB)
            old_bin.write(old_data)
            old_bin.close()

            # Create new file with only first sector changed
            new_data = bytearray(old_data)
            new_data[0:100] = [0xBB] * 100  # Change first 100 bytes
            new_bin.write(new_data)
            new_bin.close()

            addr = 0x10000
            # Flash old file first
            self.run_esptool(f"--no-stub write-flash {addr} {old_bin.name}")
            self.verify_readback(addr, TEST_FILE_SIZE_16KB, old_bin.name)

            # Fast reflash with new file
            output = self.run_esptool(
                f"--no-stub write-flash {addr} {new_bin.name} "
                f"--diff-with {old_bin.name}"
            )
            assert "Changed data sectors found, fast reflashing..." in output

            # Verify new content is in flash
            self.verify_readback(addr, TEST_FILE_SIZE_16KB, new_bin.name)
        finally:
            os.unlink(old_bin.name)
            os.unlink(new_bin.name)

    def test_fast_reflash_fallback_and_no_diff_verify(self):
        """Test that fast reflashing falls back to full flash when MD5 doesn't match."""
        # Create old and new binary files
        old_bin = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        new_bin = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        try:
            # Create a 16KB old file
            old_data = self.create_test_data(TEST_FILE_SIZE_16KB)
            old_bin.write(old_data)
            old_bin.close()

            # Create new file with changes
            new_data = bytearray(old_data)
            new_data[0:100] = [0xBB] * 100
            new_bin.write(new_data)
            new_bin.close()

            addr = 0x10000
            # Flash something different first (not the old file)
            different_data = self.create_test_data(TEST_FILE_SIZE_16KB, pattern=0xCC)
            different_bin = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
            different_bin.write(different_data)
            different_bin.close()
            try:
                self.run_esptool(f"write-flash {addr} {different_bin.name}")

                # Flash has different_bin; we assume old_bin, reflash changed sectors,
                # then post-flash MD5 fails and we full reflash
                output = self.run_esptool(
                    f"write-flash {addr} {new_bin.name} --diff-with {old_bin.name}"
                )
                assert (
                    "Reflashing the whole file" in output
                    or "Verification failed after fast reflash" in output
                ), f"Expected fallback to full reflash; output: {output[:600]}"

                # Verify new content is in flash
                self.verify_readback(addr, TEST_FILE_SIZE_16KB, new_bin.name)

                # Fast reflash with --trust-flash-content
                output = self.run_esptool(
                    f"write-flash {addr} {old_bin.name} "
                    f"--diff-with {new_bin.name} --trust-flash-content"
                )
                assert "Changed data sectors found, fast reflashing..." in output
                assert "Reflashing 1 changed sector" in output
                # Verify new content is in flash
                self.verify_readback(addr, TEST_FILE_SIZE_16KB, old_bin.name)
            finally:
                os.unlink(different_bin.name)
        finally:
            os.unlink(old_bin.name)
            os.unlink(new_bin.name)

    def test_trust_flash_content_md5_mismatch_reflashes_whole_file(self):
        """
        With --trust-flash-content, MD5 mismatch after fast reflash runs full reflash.
        """
        old_bin = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        new_bin = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        try:
            old_data = self.create_test_data(TEST_FILE_SIZE_16KB)
            old_bin.write(old_data)
            old_bin.close()

            new_data = bytearray(old_data)
            new_data[0:100] = [0xBB] * 100
            new_bin.write(new_data)
            new_bin.close()

            addr = 0x10000
            # Flash something that is neither old nor new (so diff assumption is wrong)
            wrong_data = self.create_test_data(TEST_FILE_SIZE_16KB, pattern=0xCC)
            wrong_bin = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
            wrong_bin.write(wrong_data)
            wrong_bin.close()
            try:
                self.run_esptool(f"write-flash {addr} {wrong_bin.name}")

                # --trust-flash-content: we assume flash has old_bin, only write diff.
                # Flash actually has wrong_bin, so result will be wrong and MD5 fails.
                # esptool should then reflash the whole file.
                output = self.run_esptool(
                    f"write-flash {addr} {new_bin.name} "
                    f"--diff-with {old_bin.name} --trust-flash-content"
                )
                assert (
                    "Verification failed after fast reflash" in output
                    and "Reflashing the whole image" in output
                )
                self.verify_readback(addr, TEST_FILE_SIZE_16KB, new_bin.name)
            finally:
                os.unlink(wrong_bin.name)
        finally:
            os.unlink(old_bin.name)
            os.unlink(new_bin.name)

    def test_fast_reflash_with_skip(self):
        """Test fast reflashing with 'skip' for one file."""
        old_bin = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        new_bin1 = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        new_bin2 = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        try:
            # Create old and new files
            old_data = self.create_test_data(TEST_FILE_SIZE_8KB)
            new_data1 = bytearray(old_data)
            new_data1[0:50] = [0xBB] * 50
            new_data2 = self.create_test_data(TEST_FILE_SIZE_8KB, pattern=0xCC)

            old_bin.write(old_data)
            old_bin.close()
            new_bin1.write(new_data1)
            new_bin1.close()
            new_bin2.write(new_data2)
            new_bin2.close()

            addr1 = 0x10000
            addr2 = 0x20000

            # Flash old file and second file first
            self.run_esptool(
                f"write-flash {addr1} {old_bin.name} {addr2} {new_bin2.name}"
            )

            # Fast reflash first file, skip second (use 'skip')
            output = self.run_esptool(
                f"write-flash {addr1} {new_bin1.name} {addr2} {new_bin2.name} "
                f"--diff-with {old_bin.name} skip"
            )
            # First file should use fast reflash, second should be normal
            assert "Changed data sectors found, fast reflashing..." in output

            # Verify both contents are in flash
            self.verify_readback(addr1, 8 * 1024, new_bin1.name)
            self.verify_readback(addr2, 8 * 1024, new_bin2.name)
        finally:
            os.unlink(old_bin.name)
            os.unlink(new_bin1.name)
            os.unlink(new_bin2.name)


@pytest.mark.skipif(
    arg_chip in ["esp8266", "esp32"],
    reason="get-security-info command is supported on ESP32S2 and later",
)
class TestSecurityInfo(EsptoolTestCase):
    def test_show_security_info(self):
        res = self.run_esptool("get-security-info")
        assert "Flags" in res
        assert "Crypt Count" in res
        if arg_chip != "esp32c2":
            assert "Key Purposes" in res
        if arg_chip != "esp32s2":
            # Connect outside try: if it fails, finally would raise
            # UnboundLocalError, which pytest would report as the failure, with the
            # connect error only as its context.
            esp = self.connect_esp(
                port=arg_port,
                chip=arg_chip,
                initial_baud=115200,
                connect_attempts=10,
            )
            try:
                assert f"Chip ID: {esp.IMAGE_CHIP_ID}" in res
                assert "API Version" in res
            finally:
                esp._port.close()
        assert "Secure Boot" in res
        assert "Flash Encryption" in res


class TestFlashSizes(EsptoolTestCase):
    def test_high_offset(self):
        self.run_esptool("write-flash -fs 4MB 0x300000 images/one_kb.bin")
        self.verify_readback(0x300000, 1024, "images/one_kb.bin")

    def test_high_offset_no_compression(self):
        self.run_esptool("write-flash -u -fs 4MB 0x300000 images/one_kb.bin")
        self.verify_readback(0x300000, 1024, "images/one_kb.bin")

    def test_large_image(self):
        self.run_esptool("write-flash -fs 4MB 0x280000 images/one_mb.bin")
        self.verify_readback(0x280000, 0x100000, "images/one_mb.bin")

    def test_large_no_compression(self):
        self.run_esptool("write-flash -u -fs 4MB 0x280000 images/one_mb.bin")
        self.verify_readback(0x280000, 0x100000, "images/one_mb.bin")

    @pytest.mark.quick_test
    @pytest.mark.host_test
    def test_invalid_size_arg(self):
        self.run_esptool_error("write-flash -fs 10MB 0x6000 images/one_kb.bin")

    def test_write_past_end_fails(self):
        output = self.run_esptool_error(
            "write-flash -fs 1MB 0x280000 images/one_kb.bin"
        )
        assert "File 'images/one_kb.bin'" in output
        assert "will not fit" in output

    @pytest.mark.skipif(arg_chip != "esp32", reason="Don't need to test multiple times")
    def test_read_past_end_fails(self):
        output = self.run_esptool_error(
            "read-flash 0xffffff 1 out.bin"
        )  # 0xffffff is well past the end of the flash in most cases (16MB)
        assert "Can't access flash regions larger than detected flash size" in output

    def test_write_no_compression_past_end_fails(self):
        output = self.run_esptool_error(
            "write-flash -u -fs 1MB 0x280000 images/one_kb.bin"
        )
        assert "File 'images/one_kb.bin'" in output
        assert "will not fit" in output

    @pytest.mark.skipif(
        arg_chip not in ["esp8266", "esp32", "esp32c3"],
        reason="Don't run on every chip, so other bootloader images are not needed",
    )
    def test_flash_size_keep(self):
        offset = 0x1000 if arg_chip in ["esp32", "esp32s2"] else 0x0

        # this image is configured for 2MB (512KB on ESP8266) flash by default.
        # assume this is not the flash size in use
        image = f"images/bootloader_{arg_chip}.bin"

        with open(image, "rb") as f:
            f.seek(0, 2)
            image_len = f.tell()
        self.run_esptool(f"write-flash -fs keep {offset} {image}")
        # header should be the same as in the .bin file
        self.verify_readback(offset, image_len, image)

    @pytest.mark.skipif(
        arg_chip == "esp8266", reason="ESP8266 does not support read_flash_slow"
    )
    def test_read_nostub_high_offset(self):
        offset = 0x300000
        length = 1024
        self.run_esptool(f"write-flash -fs detect {offset} images/one_kb.bin")
        dump_file = tempfile.NamedTemporaryFile(delete=False)
        # readback with no-stub and flash-size set
        try:
            self.run_esptool(
                f"--no-stub read-flash -fs detect {offset} 1k {dump_file.name}"
            )
            with open(dump_file.name, "rb") as f:
                rb = f.read()
            rb_len = len(rb)
            assert length == rb_len, (
                f"read-flash length {length} offset {offset:#x} yielded {rb_len} bytes!"
            )
        finally:
            dump_file.close()
            os.unlink(dump_file.name)
        # compare files
        with open("images/one_kb.bin", "rb") as f:
            ct = f.read()
        self.diff(rb, ct)


class TestFlashDetection(EsptoolTestCase):
    @pytest.mark.quick_test
    def test_flash_id(self):
        """Test manufacturer and device response of flash detection."""
        res = self.run_esptool("flash-id")
        assert "Manufacturer:" in res
        assert "Device:" in res

    @pytest.mark.quick_test
    def test_flash_id_expand_args(self):
        """
        Test manufacturer and device response of flash detection with expandable arg
        """
        try:
            arg_file = tempfile.NamedTemporaryFile(delete=False)
            arg_file.write(b"flash-id\n")
            arg_file.close()
            res = self.run_esptool(f"@{arg_file.name}")
            assert "Manufacturer:" in res
            assert "Device:" in res
        finally:
            os.unlink(arg_file.name)

    @pytest.mark.quick_test
    def test_flash_id_trace(self):
        """Test trace functionality on flash detection, running without stub"""
        res = self.run_esptool("--trace flash-id")
        # read register command
        assert (
            re.search(r"TRACE \+\d.\d{3}   --- Cmd READ_REG \(0x0a\) .*", res)
            is not None
        )
        # write register command
        assert (
            re.search(r"TRACE \+\d.\d{3}   --- Cmd WRITE_REG \(0x09\) .*", res)
            is not None
        )
        assert re.search(r"TRACE \+\d.\d{3}   Read \d* bytes:", res) is not None
        assert re.search(r"TRACE \+\d.\d{3}   Write \d+ bytes:", res) is not None
        assert (
            re.search(r"TRACE \+\d.\d{3}   Received full packet: .*", res) is not None
        )
        # flasher stub handshake
        assert (
            re.search(r"TRACE \+\d.\d{3}   Received full packet: 4f484149", res)
            is not None
        )
        assert "Manufacturer:" in res
        assert "Device:" in res

    @pytest.mark.quick_test
    def test_flash_sfdp(self):
        """Test manufacturer and device response of flash detection."""
        res = self.run_esptool("read-flash-sfdp 0 4")
        assert "SFDP[0..3]: 0x53 0x46 0x44 0x50" in res
        res = self.run_esptool("read-flash-sfdp 1 3")
        assert "SFDP[1..3]: 0x46 0x44 0x50" in res


@pytest.mark.skipif(
    os.getenv("ESPTOOL_TEST_SPI_CONN") is None, reason="Needs external flash"
)
class TestExternalFlash(EsptoolTestCase):
    conn = os.getenv("ESPTOOL_TEST_SPI_CONN")

    def test_short_flash_to_external_stub(self):
        # First flash internal flash, then external
        self.run_esptool("write-flash 0x0 images/one_kb.bin")
        self.run_esptool(
            f"write-flash --spi-connection {self.conn} 0x0 images/sector.bin"
        )

        self.verify_readback(0, 1024, "images/one_kb.bin")
        self.verify_readback(0, 1024, "images/sector.bin", spi_connection=self.conn)

        # First flash external flash, then internal
        self.run_esptool(
            f"write-flash --spi-connection {self.conn} 0x0 images/one_kb.bin"
        )
        self.run_esptool("write-flash 0x0 images/sector.bin")

        self.verify_readback(0, 1024, "images/sector.bin")
        self.verify_readback(0, 1024, "images/one_kb.bin", spi_connection=self.conn)

    def test_short_flash_to_external_ROM(self):
        # First flash internal flash, then external
        self.run_esptool("--no-stub write-flash 0x0 images/one_kb.bin")
        self.run_esptool(
            f"--no-stub write-flash --spi-connection {self.conn} 0x0 images/sector.bin"
        )

        self.verify_readback(0, 1024, "images/one_kb.bin")
        self.verify_readback(0, 1024, "images/sector.bin", spi_connection=self.conn)

        # First flash external flash, then internal
        self.run_esptool(
            f"--no-stub write-flash --spi-connection {self.conn} 0x0 images/one_kb.bin"
        )
        self.run_esptool("--no-stub write-flash 0x0 images/sector.bin")

        self.verify_readback(0, 1024, "images/sector.bin")
        self.verify_readback(0, 1024, "images/one_kb.bin", spi_connection=self.conn)


@pytest.mark.skipif(
    "ESPTOOL_TEST_USB_OTG" in os.environ,
    reason="USB-OTG tests require --after no-reset for stability.",
)
class TestStubReuse(EsptoolTestCase):
    def test_stub_reuse_with_synchronization(self):
        """Keep the flasher stub running and reuse it the next time."""
        res = self.run_esptool(
            "--after no-reset-stub flash-id"
        )  # flasher stub keeps running after this
        assert "Manufacturer:" in res
        res = self.run_esptool(
            "--before no-reset flash-id",
            preload=False,
        )  # do sync before (without reset it talks to the flasher stub)
        assert "Manufacturer:" in res

    def test_stub_reuse_without_synchronization(self):
        """
        Keep the flasher stub running and reuse it the next time
        without synchronization.
        """
        res = self.run_esptool("--after no-reset-stub flash-id")
        assert "Manufacturer:" in res
        res = self.run_esptool("--before no-reset-no-sync flash-id", preload=False)
        assert "Manufacturer:" in res


class TestErase(EsptoolTestCase):
    @pytest.mark.quick_test
    def test_chip_erase(self):
        self.run_esptool("write-flash 0x10000 images/one_kb.bin")
        self.verify_readback(0x10000, 0x400, "images/one_kb.bin")
        self.run_esptool("erase-flash")
        empty = self.readback(0x10000, 0x400)
        assert empty == b"\xff" * 0x400

    def test_region_erase(self):
        self.run_esptool("write-flash 0x10000 images/one_kb.bin")
        self.run_esptool("write-flash 0x11000 images/sector.bin")
        self.verify_readback(0x10000, 0x400, "images/one_kb.bin")
        self.verify_readback(0x11000, 0x1000, "images/sector.bin")
        # erase only the flash sector containing one_kb.bin
        self.run_esptool("erase-region 0x10000 0x1000")
        self.verify_readback(0x11000, 0x1000, "images/sector.bin")
        empty = self.readback(0x10000, 0x1000)
        assert empty == b"\xff" * 0x1000

    def test_region_erase_all(self):
        res = self.run_esptool("erase-region 0x0 ALL")
        assert re.search(r"Detected flash size: \d+[KM]B", res) is not None

    def test_large_region_erase(self):
        # verifies that erasing a large region doesn't time out
        self.run_esptool("erase-region 0x0 0x100000")

    @pytest.mark.skipif(arg_chip == "esp8266", reason="Not supported on ESP8266")
    def test_region_erase_no_stub(self):
        self.run_esptool("write-flash 0x10000 images/one_kb.bin")
        self.run_esptool("write-flash 0x11000 images/sector.bin")
        self.verify_readback(0x10000, 0x400, "images/one_kb.bin")
        self.verify_readback(0x11000, 0x1000, "images/sector.bin")
        # erase only the flash sector containing one_kb.bin
        self.run_esptool("--no-stub erase-region 0x10000 0x1000")
        self.verify_readback(0x11000, 0x1000, "images/sector.bin")
        empty = self.readback(0x10000, 0x1000)
        assert empty == b"\xff" * 0x1000


class TestSectorBoundaries(EsptoolTestCase):
    def test_end_sector(self):
        self.run_esptool("write-flash 0x10000 images/sector.bin")
        self.run_esptool("write-flash 0x0FC00 images/one_kb.bin")
        self.verify_readback(0x0FC00, 0x400, "images/one_kb.bin")
        self.verify_readback(0x10000, 0x1000, "images/sector.bin")

    def test_end_sector_uncompressed(self):
        self.run_esptool("write-flash -u 0x10000 images/sector.bin")
        self.run_esptool("write-flash -u 0x0FC00 images/one_kb.bin")
        self.verify_readback(0x0FC00, 0x400, "images/one_kb.bin")
        self.verify_readback(0x10000, 0x1000, "images/sector.bin")

    def test_overlap(self):
        self.run_esptool("write-flash 0x20800 images/sector.bin")
        self.verify_readback(0x20800, 0x1000, "images/sector.bin")


class TestVerifyCommand(EsptoolTestCase):
    @pytest.mark.quick_test
    def test_verify_success(self):
        self.run_esptool("write-flash 0x5000 images/one_kb.bin")
        self.run_esptool("verify-flash 0x5000 images/one_kb.bin")

    def test_verify_failure(self):
        self.run_esptool("write-flash 0x6000 images/sector.bin")
        output = self.run_esptool_error("verify-flash --diff 0x6000 images/one_kb.bin")
        assert "Verification failed:" in output
        assert "first at 0x00006000:" in output

    def test_verify_unaligned_length(self):
        self.run_esptool("write-flash 0x0 images/not_4_byte_aligned.bin")
        self.run_esptool("verify-flash 0x0 images/not_4_byte_aligned.bin")


class TestReadIdentityValues(EsptoolTestCase):
    @pytest.mark.quick_test
    def test_read_mac(self):
        output = self.run_esptool("read-mac")
        mac = re.search(r"[0-9a-f:]{17}", output)
        assert mac is not None
        mac = mac.group(0)
        assert mac != "00:00:00:00:00:00"
        assert mac != "ff:ff:ff:ff:ff:ff"

    @pytest.mark.skipif(arg_chip != "esp8266", reason="ESP8266 only")
    def test_read_chip_id(self):
        output = self.run_esptool("chip-id")
        idstr = re.search("Chip ID: 0x([0-9a-f]+)", output)
        assert idstr is not None
        idstr = idstr.group(1)
        assert idstr != "0" * 8
        assert idstr != "f" * 8


class TestMemoryOperations(EsptoolTestCase):
    @pytest.mark.quick_test
    def test_memory_dump(self):
        addr = 0x42000000 if arg_chip == "esp32h4" else 0x50000000
        output = self.run_esptool(f"dump-mem {addr} 128 memout.bin")
        assert f"Dumped 128 bytes from {addr:#x}" in output
        assert "to 'memout.bin'" in output
        os.remove("memout.bin")

    @pytest.fixture
    def test_address(self):
        """
        Return a RAM address suitable for memory read/write tests.
        ESP32-P4 has different RAM ranges. Address 0x4FF90000 is just
        inside the range and unused.
        ESP32-S31 uses 0x2F070000 near the end of HP SRAM, below the ROM stack.
        """
        if arg_chip == "esp32p4":
            return 0x4FF90000
        if arg_chip == "esp32s31":
            return 0x2F070000
        return 0x400C0000

    def test_memory_write(self, test_address):
        output = self.run_esptool(f"write-mem {test_address:#X} 0xabad1dea 0x0000ffff")
        assert "Wrote 0xabad1dea" in output
        assert "mask 0x0000ffff" in output
        assert f"to {test_address:#x}" in output

    def test_memory_read(self, test_address):
        output = self.run_esptool(f"read-mem {test_address:#X}")
        assert f"{test_address:#x} =" in output


class TestKeepImageSettings(EsptoolTestCase):
    """Tests for the -fm keep, -ff keep options for write-flash"""

    @classmethod
    def setup_class(self):
        super().setup_class()
        self.BL_IMAGE = f"images/bootloader_{arg_chip}.bin"
        self.flash_offset = esptool.CHIP_DEFS[arg_chip].BOOTLOADER_FLASH_OFFSET
        with open(self.BL_IMAGE, "rb") as f:
            self.header = f.read(8)

    @pytest.mark.skipif(
        arg_chip not in ["esp8266", "esp32", "esp32c3"],
        reason="Don't run on every chip, so other bootloader images are not needed",
    )
    def test_keep_does_not_change_settings(self):
        # defaults should all be keep
        self.run_esptool(f"write-flash -fs keep {self.flash_offset:#x} {self.BL_IMAGE}")
        self.verify_readback(self.flash_offset, 8, self.BL_IMAGE, False)
        # can also explicitly set all options
        self.run_esptool(
            f"write-flash -fm keep -ff keep -fs keep "
            f"{self.flash_offset:#x} {self.BL_IMAGE}"
        )
        self.verify_readback(self.flash_offset, 8, self.BL_IMAGE, False)
        # verify-flash should also use 'keep'
        self.run_esptool(
            f"verify-flash -fs keep {self.flash_offset:#x} {self.BL_IMAGE}"
        )

    @pytest.mark.skipif(
        arg_chip not in ["esp8266", "esp32", "esp32c3"],
        reason="Don't run for every chip, so other bootloader images are not needed",
    )
    @pytest.mark.quick_test
    def test_detect_size_changes_size(self):
        self.run_esptool(
            f"write-flash -fs detect {self.flash_offset:#x} {self.BL_IMAGE}"
        )
        readback = self.readback(self.flash_offset, 8)
        assert self.header[:3] == readback[:3]  # first 3 bytes unchanged
        assert self.header[3] != readback[3]  # size_freq byte changed
        assert self.header[4:] == readback[4:]  # rest unchanged

    @pytest.mark.skipif(
        arg_chip not in ["esp8266", "esp32"],
        reason="Bootloader header needs to be modifiable - without sha256",
    )
    def test_explicit_set_size_freq_mode(self):
        self.run_esptool(
            f"write-flash -fs 2MB -fm dout -ff 80m "
            f"{self.flash_offset:#x} {self.BL_IMAGE}"
        )

        readback = self.readback(self.flash_offset, 8)
        assert self.header[0] == readback[0]
        assert self.header[1] == readback[1]
        assert (0x3F if arg_chip == "esp8266" else 0x1F) == readback[3]  # size_freq

        assert 3 != self.header[2]  # original image not dout mode
        assert 3 == readback[2]  # value in flash is dout mode

        assert self.header[3] != readback[3]  # size/freq values have changed
        assert self.header[4:] == readback[4:]  # entrypoint address hasn't changed

        # verify-flash should pass if we match params, fail otherwise
        self.run_esptool(
            f"verify-flash -fs 2MB -fm dout -ff 80m "
            f"{self.flash_offset:#x} {self.BL_IMAGE}"
        )
        self.run_esptool_error(f"verify-flash {self.flash_offset:#x} {self.BL_IMAGE}")


@pytest.mark.skipif(
    arg_chip == "esp32h21",
    reason="No RAM helloworld binary available for ESP32-H21.",
)
@pytest.mark.skipif(
    arg_chip in ["esp32s2", "esp32s3", "esp32p4"],
    reason="Not supported on targets with USB-OTG.",
)
class TestLoadRAM(EsptoolTestCase):
    # flashing an application not supporting USB-OTG will make
    # /dev/ttyACM0 disappear and USB-OTG tests will not work anymore

    def verify_output(self, expected_out: list[bytes]):
        """Verify that at least one element of expected_out is in serial output"""
        # Setting rtscts to true enables hardware flow control.
        # This removes unwanted RTS logic level changes for some machines
        # (and, therefore, chip resets)
        # when the port is opened by the following function.
        # As a result, the app loaded to RAM has a chance to run and send
        # "Hello world" data without unwanted chip reset.
        wait_for_port(arg_port)
        with serial.serial_for_url(arg_port, arg_baud, rtscts=True) as p:
            p.timeout = 5
            output = p.read(100)
            print(f"Output: {output}")
            assert any(item in output for item in expected_out)

    @pytest.mark.quick_test
    def test_load_ram(self):
        """Verify load-ram command

        The "hello world" binary programs for each chip print
        "Hello world!\n" to the serial port.
        """
        self.run_esptool(f"load-ram images/ram_helloworld/helloworld-{arg_chip}.bin")
        self.verify_output([b"Hello world!"])

    def test_load_ram_hex(self):
        """Verify load-ram command with hex file as input

        The "hello world" binary programs for each chip print
        "Hello world!\n" to the serial port.
        """
        fd, f = tempfile.mkstemp(suffix=".hex")
        try:
            self.run_esptool(
                f"merge-bin --format hex -o {f} 0x0 "
                f"images/ram_helloworld/helloworld-{arg_chip}.bin"
            )
            # make sure file is closed before running next command (mainly for Windows)
            os.close(fd)
            self.run_esptool(f"load-ram {f}")
            self.verify_output([b"Hello world!"])
        finally:
            os.unlink(f)

    @pytest.mark.skipif(arg_chip == "esp8266", reason="ESP8266 images have no chip ID")
    def test_load_ram_for_another_target(self):
        """Image with a foreign chip ID: warning printed, image still loaded"""
        with open(f"images/ram_helloworld/helloworld-{arg_chip}.bin", "rb") as f:
            image = bytearray(f.read())
        image[12:14] = struct.pack("<H", 0xFFFF)  # chip ID field, unused by any chip
        fd, f = tempfile.mkstemp(suffix=".bin")
        try:
            os.write(fd, image)
            os.close(fd)
            output = self.run_esptool(f"load-ram {f}")
            expected_chip = esptool.CHIP_DEFS[arg_chip].CHIP_NAME
            assert f"is not an {expected_chip} image" in output
            self.verify_output([b"Hello world!"])
        finally:
            os.unlink(f)


class TestDeepSleepFlash(EsptoolTestCase):
    @pytest.mark.skipif(arg_chip != "esp8266", reason="ESP8266 only")
    def test_deep_sleep_flash(self):
        """Regression test for https://github.com/espressif/esptool/issues/351

        ESP8266 deep sleep can disable SPI flash chip,
        stub loader (or ROM loader) needs to re-enable it.

        NOTE: If this test fails, the ESP8266 may need a hard power cycle
        (probably with GPIO0 held LOW) to recover.
        """
        # not even necessary to wake successfully from sleep,
        # going into deep sleep is enough
        # (so GPIO16, etc, config is not important for this test)
        self.run_esptool("write-flash 0x0 images/esp8266_deepsleep.bin", baud=230400)

        sleep(0.25)  # give ESP8266 time to enter deep sleep

        self.run_esptool("write-flash 0x0 images/fifty_kb.bin", baud=230400)
        self.verify_readback(0, 50 * 1024, "images/fifty_kb.bin")


class TestBootloaderHeaderRewriteCases(EsptoolTestCase):
    @pytest.mark.skipif(
        arg_chip not in ["esp8266", "esp32", "esp32c3"],
        reason="Don't run on every chip, so other bootloader images are not needed",
    )
    @pytest.mark.quick_test
    def test_flash_header_rewrite(self):
        bl_offset = esptool.CHIP_DEFS[arg_chip].BOOTLOADER_FLASH_OFFSET
        bl_image = f"images/bootloader_{arg_chip}.bin"

        output = self.run_esptool(
            f"write-flash -fm dout -ff 20m {bl_offset:#x} {bl_image}"
        )
        if arg_chip in ["esp8266", "esp32"]:
            # ESP8266 lacks this feature; ESP32 test image doesn't include it
            assert "Flash parameters set to" in output
        else:
            assert "Flash parameters set to" in output
            # Since SHA recalculation is supported for changed bootloader header
            assert "SHA digest in image updated" in output

    def test_flash_header_no_magic_no_rewrite(self):
        # first image doesn't start with magic byte, second image does
        # but neither are valid bootloader binary images for either chip
        bl_offset = esptool.CHIP_DEFS[arg_chip].BOOTLOADER_FLASH_OFFSET
        for image in ["images/one_kb.bin", "images/one_kb_all_ef.bin"]:
            output = self.run_esptool(
                f"write-flash -fm dout -ff 20m {bl_offset:#x} {image}"
            )
            "not changing any flash settings" in output
            self.verify_readback(bl_offset, 1024, image)


class TestAutoDetect(EsptoolTestCase):
    def _check_output(self, output):
        expected_chip_name = esptool.util.expand_chip_name(arg_chip)
        assert f"Detecting chip type... {expected_chip_name}" in output
        if arg_chip == "esp32c2":
            # chip_name depends on the package, for example ESP8684H.
            expected_chip_name = ""
        assert f"{'Chip type:':<20}{expected_chip_name}" in output

    @pytest.mark.quick_test
    def test_auto_detect(self):
        output = self.run_esptool("chip-id", chip="auto")
        self._check_output(output)


class TestChipDetectionValidation(EsptoolTestCase):
    """Test the chip detection validation logic in ESPLoader.connect() method.

    This tests the section that validates if the connected chip matches the
    specified chip argument, covering scenarios with:
    - Chips that use chip ID detection (ESP32-S3 and later)
    - Chips that use magic value detection (ESP8266, ESP32, ESP32-S2)
    - ESP32-S2 in Secure Download Mode (SDM)
    - Correct chip argument vs wrong chip argument detection
    """

    def _find_different_chip(self, chip_name, detection_method):
        """Find a different chip from the specified chip name
        based on the detection method, except ESP32-S2.

        Args:
            chip_name: The name of the chip to find a different chip for.
            detection_method: The detection method to use.

        Returns:
            The name of the different chip.
        """
        for chip in esptool.CHIP_DEFS:
            if chip != chip_name and chip != "esp32s2":
                if (
                    detection_method == "chip_id"
                    and not esptool.CHIP_DEFS[chip].USES_MAGIC_VALUE
                ):
                    if (
                        esptool.CHIP_DEFS[chip].IMAGE_CHIP_ID
                        != esptool.CHIP_DEFS[chip_name].IMAGE_CHIP_ID
                    ):
                        return chip
                elif (
                    detection_method == "magic_value"
                    and esptool.CHIP_DEFS[chip].USES_MAGIC_VALUE
                ):
                    if (
                        esptool.CHIP_DEFS[chip].MAGIC_VALUE
                        != esptool.CHIP_DEFS[chip_name].MAGIC_VALUE
                    ):
                        return chip

    @pytest.mark.quick_test
    def test_chips_with_chip_id_detection(self):
        # First verify the correct chip works
        output = self.run_esptool(f"--chip {arg_chip} flash-id")
        assert "Stub flasher running." in output

        # Find a different chip with different chip ID to test mismatch detection
        different_chip_id = self._find_different_chip(arg_chip, "chip_id")
        error_output = self.run_esptool_error(f"--chip {different_chip_id} flash-id")
        assert (
            f"This chip is {arg_chip.upper()}, not {different_chip_id.upper()}."
            in error_output
            or "Wrong chip argument?" in error_output
        )

        # Find a different chip with different magic value to test mismatch detection
        different_chip_magic = self._find_different_chip(arg_chip, "magic_value")
        error_output = self.run_esptool_error(f"--chip {different_chip_magic} flash-id")
        assert (
            f"This chip is {arg_chip.upper()}, not {different_chip_magic.upper()}."
            in error_output
            or "Wrong chip argument?" in error_output
        )

        if arg_chip != "esp32s2":
            # ESP32-S2 is special case that has security info, but not chip ID
            error_output = self.run_esptool_error("--chip esp32s2 flash-id")
            assert (
                f"This chip is {arg_chip.upper()}, not ESP32-S2." in error_output
                or "Wrong chip argument?" in error_output
            )


class TestUSBMode(EsptoolTestCase):
    @pytest.mark.quick_test
    def test_usb_mode(self):
        output = self.run_esptool("chip-id")
        expected_usb_mode = (
            "USB-OTG"
            if os.environ.get("ESPTOOL_TEST_USB_OTG") == "1"
            else "USB-Serial/JTAG"
            if arg_preload_port
            else None
        )

        if expected_usb_mode:
            assert "USB mode: " in output
            assert expected_usb_mode in output


@pytest.mark.skipif(
    "ESPTOOL_TEST_USB_OTG" in os.environ or arg_preload_port is not False,
    reason="USB-to-UART bridge only",
)
@pytest.mark.skipif(os.name == "nt", reason="Linux/MacOS only")
class TestVirtualPort(TestAutoDetect):
    def test_auto_detect_virtual_port(self):
        with ESPRFC2217Server() as server:
            output = self.run_esptool(
                "chip-id",
                chip="auto",
                port=f"rfc2217://127.0.0.1:{str(server.port)}?ign_set_control",
            )
            self._check_output(output)

    def test_highspeed_flash_virtual_port(self):
        with ESPRFC2217Server() as server:
            rfc2217_port = f"rfc2217://127.0.0.1:{str(server.port)}?ign_set_control"
            self.run_esptool(
                "write-flash 0x0 images/fifty_kb.bin",
                baud=921600,
                port=rfc2217_port,
            )
        self.verify_readback(0, 50 * 1024, "images/fifty_kb.bin")

    @pytest.fixture
    def pty_port(self):
        import pty

        master_fd, slave_fd = pty.openpty()
        yield os.ttyname(slave_fd)
        os.close(master_fd)
        os.close(slave_fd)

    @pytest.mark.host_test
    def test_pty_port(self, pty_port):
        cmd = [sys.executable, "-m", "esptool", "--port", pty_port, "chip-id"]
        output = subprocess.run(
            cmd,
            cwd=TEST_DIR,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        # no chip connected so command should fail
        assert output.returncode != 0
        output = output.stdout.decode("utf-8")
        print(output)  # for logging
        assert "Chip was NOT reset." in output


@pytest.mark.quick_test
class TestReadWriteMemory(EsptoolTestCase):
    def _test_read_write(self, esp):
        # find the start of one of these named memory regions
        test_addr = None
        for test_region in [
            "RTC_DRAM",
            "RTC_DATA",
            "DRAM",
        ]:  # find a probably-unused memory type
            region = esp.get_memory_region(test_region)
            if region:
                if arg_chip == "esp32c61":
                    # Write into the "BYTE_ACCESSIBLE" space and after the stub
                    region = esp.get_memory_region("DRAM")
                    test_addr = region[1] - 0x2FFFF
                elif arg_chip == "esp32c2":
                    # Write at the end of DRAM on ESP32-C2 to avoid overwriting the stub
                    test_addr = region[1] - 8
                elif arg_chip == "esp32h4":
                    # Write into the "BYTE_ACCESSIBLE" space and after the stub
                    region = esp.get_memory_region("BYTE_ACCESSIBLE")
                    test_addr = region[1] - 8
                else:
                    test_addr = region[0]
                break

        print(f"Using test address {test_addr:#x}")

        val = esp.read_reg(test_addr)  # verify we can read this word at all

        try:
            esp.write_reg(test_addr, 0x1234567)
            assert esp.read_reg(test_addr) == 0x1234567

            esp.write_reg(test_addr, 0, delay_us=100)
            assert esp.read_reg(test_addr) == 0

            esp.write_reg(test_addr, 0x555, delay_after_us=100)
            assert esp.read_reg(test_addr) == 0x555
        finally:
            esp.write_reg(test_addr, val)  # write the original value, non-destructive
            esp._port.close()

    def test_read_write_memory_rom(self):
        # Connect outside try: if it fails, finally would raise
        # UnboundLocalError, which pytest would report as the failure, with the
        # connect error only as its context.
        esp = self.connect_esp(
            port=arg_port,
            chip=arg_chip,
            initial_baud=115200,
            connect_attempts=10,
        )
        try:
            self._test_read_write(esp)
        finally:
            esp._port.close()

    def test_read_write_memory_stub(self):
        # Connect outside try: if it fails, finally would raise
        # UnboundLocalError, which pytest would report as the failure, with the
        # connect error only as its context.
        esp = self.connect_esp(
            port=arg_port,
            chip=arg_chip,
            initial_baud=115200,
            connect_attempts=10,
        )
        try:
            esp = esp.run_stub()
            self._test_read_write(esp)
        finally:
            esp._port.close()

    @pytest.mark.skipif(
        arg_chip != "esp32", reason="Could be unsupported by different flash"
    )
    def test_read_write_flash_status(self):
        """Read flash status and write back the same status"""
        res = self.run_esptool("read-flash-status")
        match = re.search(r"Flash memory status: (0x[\d|a-f]*)", res)
        assert match is not None
        res = self.run_esptool(f"write-flash-status {match.group(1)}")
        assert f"Initial flash memory status: {match.group(1)}" in res
        assert f"Setting flash memory status: {match.group(1)}" in res
        assert f"After flash memory status:   {match.group(1)}" in res

    def test_read_chip_description(self):
        # Connect outside try: if it fails, finally would raise
        # UnboundLocalError, which pytest would report as the failure, with the
        # connect error only as its context.
        esp = self.connect_esp(
            port=arg_port,
            chip=arg_chip,
            initial_baud=115200,
            connect_attempts=10,
        )
        try:
            chip = esp.get_chip_description()
            assert "unknown" not in chip.lower()
        finally:
            esp._port.close()

    def test_read_get_chip_features(self):
        # Connect outside try: if it fails, finally would raise
        # UnboundLocalError, which pytest would report as the failure, with the
        # connect error only as its context.
        esp = self.connect_esp(
            port=arg_port,
            chip=arg_chip,
            initial_baud=115200,
            connect_attempts=10,
        )
        try:
            if hasattr(esp, "get_flash_cap") and esp.get_flash_cap() == 0:
                esp.get_flash_cap = MagicMock(return_value=1)
            if hasattr(esp, "get_psram_cap") and esp.get_psram_cap() == 0:
                esp.get_psram_cap = MagicMock(return_value=1)

            features = ", ".join(esp.get_chip_features())
            assert "Unknown Embedded Flash" not in features
            assert "Unknown Embedded PSRAM" not in features
        finally:
            esp._port.close()


@pytest.mark.skipif(
    "ESPTOOL_TEST_USB_OTG" in os.environ or arg_preload_port is not False,
    reason="Boot mode strapping pin pulled constantly low, "
    "can't reset out of bootloader",
)
class TestReset(EsptoolTestCase):
    # On esp32c5_32mb the serial read after the watchdog reset sometimes gets no
    # bytes, and a manual job retry passed in 9 of 9 cases. The cause is not
    # known yet. The failure is an assertion, so it needs an unfiltered mark.
    # A method mark replaces the class mark, including its delay and condition.
    @pytest.mark.flaky(reruns=RERUNS, reruns_delay=5, condition=RERUN_ENABLED)
    def test_watchdog_reset(self):
        # Erase the bootloader to get "invalid header" output + test watchdog reset
        res = self.run_esptool("--after watchdog-reset erase-region 0x0 0x4000")
        from esptool.targets import CHIP_DEFS

        if not CHIP_DEFS[arg_chip].WATCHDOG_RESET_SUPPORTED:
            assert "Watchdog hard reset is not supported" in res
            assert "Hard resetting via RTS pin..." in res
        else:
            assert "Hard resetting with a watchdog..." in res
            # If there is no output, the chip did not reset
            # Mangled bytes are for C2 26 MHz when the baudrate doesn't match
            self.verify_output(
                [b"invalid header", b"\x02b\xe2n\x9e\xe0p\x12n\x9c\x0cn"]
            )


@pytest.mark.skipif(arg_chip != "esp32", reason="Don't need to test multiple times")
@pytest.mark.quick_test
class TestConfigFile(EsptoolTestCase):
    class ConfigFile:
        """
        A class-based context manager to create
        a custom config file and delete it after usage.
        """

        def __init__(self, file_path, file_content):
            self.file_path = file_path
            self.file_content = file_content

        def __enter__(self):
            with open(self.file_path, "w") as cfg_file:
                cfg_file.write(self.file_content)
                return cfg_file

        def __exit__(self, exc_type, exc_value, exc_tb):
            os.unlink(self.file_path)
            assert not os.path.exists(self.file_path)

    dummy_config = (
        "[esptool]\nconnect_attempts = 5\nreset_delay = 1\nserial_write_timeout = 12"
    )

    @pytest.mark.host_test
    def test_load_config_file(self):
        # Test a valid file is loaded
        config_file_path = os.path.join(os.getcwd(), "esptool.cfg")
        with self.ConfigFile(config_file_path, self.dummy_config):
            output = self.run_esptool("version")
            assert f"Loaded custom configuration from {config_file_path}" in output
            assert "Ignoring unknown config option" not in output
            assert "Ignoring invalid config file" not in output

        # Test invalid files are ignored
        # Wrong section header, no config gets loaded
        with self.ConfigFile(config_file_path, "[wrong section name]"):
            output = self.run_esptool("version")
            assert f"Loaded custom configuration from {config_file_path}" not in output

        # Correct header, but options are unparsable
        faulty_config = "[esptool]\nconnect_attempts = 5\nconnect_attempts = 9\n"
        with self.ConfigFile(config_file_path, faulty_config):
            output = self.run_esptool("version")
            assert f"Ignoring invalid config file {config_file_path}" in output
            assert (
                "option 'connect_attempts' in section 'esptool' already exists"
                in output
            )

        # Correct header, unknown option (or a typo).
        faulty_config = "[esptool]\nconnect_attempts = 9\ntimoout = 2\nbits = 2"
        with self.ConfigFile(config_file_path, faulty_config):
            output = self.run_esptool("version")
            assert "Ignoring unknown config options: bits, timoout" in output

        # Test other config files (setup.cfg, tox.ini) are loaded
        config_file_path = os.path.join(os.getcwd(), "tox.ini")
        with self.ConfigFile(config_file_path, self.dummy_config):
            output = self.run_esptool("version")
            assert f"Loaded custom configuration from {config_file_path}" in output

    @pytest.mark.host_test
    def test_load_config_file_with_env_var(self):
        config_file_path = os.path.join(TEST_DIR, "custom_file.ini")
        with self.ConfigFile(config_file_path, self.dummy_config):
            # Try first without setting the env var, check that no config gets loaded
            output = self.run_esptool("version")
            assert f"Loaded custom configuration from {config_file_path}" not in output

            # Set the env var and try again, check that config was loaded
            tmp = os.environ.get("ESPTOOL_CFGFILE")  # Save the env var if it is set

            os.environ["ESPTOOL_CFGFILE"] = config_file_path
            output = self.run_esptool("version")
            assert f"Loaded custom configuration from {config_file_path}" in output
            assert "(set with ESPTOOL_CFGFILE)" in output

            if tmp is not None:  # Restore the env var or unset it
                os.environ["ESPTOOL_CFGFILE"] = tmp
            else:
                os.environ.pop("ESPTOOL_CFGFILE", None)

    def test_custom_reset_sequence(self):
        # This reset sequence will fail to reset the chip to bootloader,
        # the flash-id operation should therefore fail.
        # Also tests the number of connection attempts.
        reset_seq_config = (
            "[esptool]\n"
            "custom_reset_sequence = D0|W0.1|R1|R0|W0.1|R1|R0\n"
            "connect_attempts = 1\n"
        )
        config_file_path = os.path.join(os.getcwd(), "esptool.cfg")
        with self.ConfigFile(config_file_path, reset_seq_config):
            output = self.run_esptool_error("flash-id")
            assert f"Loaded custom configuration from {config_file_path}" in output
            assert "A fatal error occurred: Failed to connect to" in output
            # Connection attempts are represented with dots,
            # there are enough dots for two attempts here, but only one is executed
            assert "Connecting............." not in output

        # Test invalid custom_reset_sequence format is not accepted
        invalid_reset_seq_config = "[esptool]\ncustom_reset_sequence = F0|R1|C0|A5\n"
        with self.ConfigFile(config_file_path, invalid_reset_seq_config):
            output = self.run_esptool_error("flash-id")
            assert f"Loaded custom configuration from {config_file_path}" in output
            assert "Invalid custom reset sequence option format:" in output

    def test_open_port_attempts(self):
        # Test that the open_port_attempts option is loaded correctly
        connect_attempts = 5
        config = (
            "[esptool]\n"
            f"open_port_attempts = {connect_attempts}\n"
            "connect_attempts = 1\n"
            "custom_reset_sequence = D0\n"
        )  # Invalid reset sequence to make sure connection fails
        config_file_path = os.path.join(os.getcwd(), "esptool.cfg")
        with self.ConfigFile(config_file_path, config):
            output = self.run_esptool_error("flash-id")
            assert f"Loaded custom configuration from {config_file_path}" in output
            assert "Retrying failed connection" in output
            for _ in range(connect_attempts):
                assert "Connecting........" in output


@pytest.mark.skipif(
    "ESPTOOL_TEST_USB_OTG" in os.environ,
    reason="May cause port disappearing in USB-OTG mode on CI.",
)
class TestESPObjectOperations(EsptoolTestCase):
    def capture_stdout(test_function):
        """Decorator to capture stdout."""

        def wrapper(*args, **kwargs):
            with patch("sys.stdout", new=StringIO()) as fake_out:
                test_function(*args, **kwargs, fake_out=fake_out)

        return wrapper

    @pytest.mark.skipif(
        arg_chip in ["esp32s2", "esp32p4"],
        reason="ESP32-S2 attaches the flash even without explicit attach",
    )
    @pytest.mark.quick_test
    @capture_stdout
    def test_attach_flash(self, fake_out):
        wait_for_port(arg_port)
        with esptool.CHIP_DEFS[arg_chip](port=arg_port) as esp:
            # Try communicating with the flash chip without attaching it
            esp.connect()
            flash_id(esp)
            read_flash_sfdp(esp, 0, 4)
            output_pre = fake_out.getvalue()
            # Clear the output buffer
            fake_out.truncate(0)
            fake_out.seek(0)
            # Attach the flash chip and try again
            attach_flash(esp)
            flash_id(esp)
            read_flash_sfdp(esp, 0, 4)
            reset_chip(esp, "hard-reset")
            output_post = fake_out.getvalue()
        assert "Detected flash size: Unknown" in output_pre
        assert "Device: ffff" in output_pre or "Device: 0000" in output_pre
        assert (
            "SFDP[0..3]: 0xff 0xff 0xff 0xff" in output_pre
            or "SFDP[0..3]: 0x00 0x00 0x00 0x00" in output_pre
        )
        assert "Detected flash size: Unknown" not in output_post
        assert "Device: ffff" not in output_post
        assert "SFDP[0..3]: 0x53 0x46 0x44 0x50" in output_post

    @pytest.mark.quick_test
    @capture_stdout
    def test_stub_run(self, fake_out):
        with self.connect_esp(port=arg_port, chip=arg_chip) as esp:
            esp = esp.run_stub()
            read_mac(esp)
            reset_chip(esp, "hard-reset")
            output = fake_out.getvalue()
        assert "Stub flasher running" in output
        assert "MAC:" in output

    @capture_stdout
    def test_flash_operations(self, fake_out):
        with self.connect_esp(port=arg_port) as esp:  # Test with chip autodetection
            esp = esp.run_stub()
            try:
                attach_flash(esp)
                with open("images/one_kb.bin", "rb") as input:
                    write_flash(esp, [(0x0, input), (0x2000, input)])
                    read_flash(esp, 0x0, 0x2400, "output.bin")
                    verify_flash(esp, [(0x0, input), (0x2000, input)])
                with open("output.bin", "rb") as output:
                    verify_flash(esp, [(0x0, output)])
                erase_flash(esp)
                read_flash(esp, 0x0, 0x10, "output.bin")
            finally:
                reset_chip(esp, "hard-reset")
                # output.bin is missing when an earlier step failed, and the
                # FileNotFoundError would replace that error.
                with contextlib.suppress(FileNotFoundError):
                    os.remove("output.bin")
        output = fake_out.getvalue()
        assert "Stub flasher running" in output
        assert "Hash of data verified" in output
        assert "Read 9216 bytes" in output
        assert "Verification successful (digest matched)" in output
        assert "Flash memory erased successfully" in output
        assert "Hard resetting" in output

    @pytest.mark.quick_test
    @pytest.mark.host_test
    @capture_stdout
    def test_non_esp_operations(self, fake_out):
        image_info("images/bootloader_esp32.bin")
        with open("images/one_kb.bin", "rb") as input:
            try:
                merge_bin([(0x0, input), (0x2000, input)], arg_chip, "output.bin")
            finally:
                os.remove("output.bin")
        version()
        output = fake_out.getvalue()
        assert "Detected image type: ESP32" in output
        assert "Checksum: 0x83 (valid)" in output
        assert "Wrote 0x2400 bytes to file 'output.bin'" in output
        assert esptool.__version__ in output

    @pytest.mark.skipif(
        "ESPTOOL_TEST_USB_OTG" in os.environ,
        reason="Hard resets can cause port disappearing in USB-OTG mode.",
    )
    def test_fast_reflash_api_direct(self):
        """
        Test fast reflashing using the esptool API directly
        (write_flash with diff_with and no_diff_verify).
        """
        old_bin = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        new_bin = tempfile.NamedTemporaryFile(delete=False, suffix=".bin")
        try:
            # Create a 16KB old file (4 sectors) with pattern
            old_data = self.create_test_data(TEST_FILE_SIZE_16KB)
            old_bin.write(old_data)
            old_bin.close()

            # Create new file with only first sector changed
            new_data = bytearray(old_data)
            new_data[0:100] = [0xBB] * 100  # Change first 100 bytes
            new_bin.write(new_data)
            new_bin.close()

            addr = 0x10000
            # Use API directly to flash old file first
            with self.connect_esp(port=arg_port) as esp:
                esp = esp.run_stub()
                try:
                    attach_flash(esp)
                    # Read old file into bytes
                    with open(old_bin.name, "rb") as f:
                        old_bytes = f.read()
                    write_flash(esp, [(addr, old_bytes)])

                    # Fast reflash with new file using API - with diff_with
                    with open(new_bin.name, "rb") as f:
                        new_bytes = f.read()
                    write_flash(
                        esp,
                        [(addr, new_bytes)],
                        diff_with=[old_bytes],
                        no_diff_verify=False,
                    )

                    # Verify new content is in flash
                    read_data = read_flash(esp, addr, TEST_FILE_SIZE_16KB)
                    assert read_data == new_bytes, "Flash content should match new file"
                finally:
                    reset_chip(esp, "hard-reset")

            # Test with no_diff_verify=True
            with self.connect_esp(port=arg_port) as esp:
                esp = esp.run_stub()
                try:
                    attach_flash(esp)
                    # Flash old file again
                    with open(old_bin.name, "rb") as f:
                        old_bytes = f.read()
                    write_flash(esp, [(addr, old_bytes)])

                    # Fast reflash with no_diff_verify=True
                    with open(new_bin.name, "rb") as f:
                        new_bytes = f.read()
                    write_flash(
                        esp,
                        [(addr, new_bytes)],
                        diff_with=[old_bytes],
                        no_diff_verify=True,
                    )

                    # Verify new content is in flash
                    read_data = read_flash(esp, addr, TEST_FILE_SIZE_16KB)
                    assert read_data == new_bytes, "Flash content should match new file"
                finally:
                    reset_chip(esp, "hard-reset")
        finally:
            os.unlink(old_bin.name)
            os.unlink(new_bin.name)

    @pytest.mark.quick_test
    @capture_stdout
    def test_connect_esp_change_baud(self, fake_out):
        # connect_esp() opens the port at the ROM sync rate; the documented
        # follow-up is to run the stub and then esp.change_baud() to raise the
        # operational rate (ESP8266 ROM can't change baud, only the stub can).
        with self.connect_esp(port=arg_port, chip=arg_chip) as esp:
            esp = esp.run_stub()
            esp.change_baud(460800)
            assert esp.get_baud() == 460800
            read_mac(esp)  # Confirm the link still works at the new rate
            reset_chip(esp, "hard-reset")
        output = fake_out.getvalue()
        assert "Changing baud rate to 460800" in output
        assert "MAC:" in output

    def test_flash_id_and_status_after_read(self):
        with self.connect_esp(port=arg_port, chip=arg_chip) as esp:
            try:
                esp = esp.run_stub()
                attach_flash(esp)
                flash_id = esp.flash_id(cache=False)
                status = esp.read_status(2)
                # attach_flash() already ran RDID and SFDP reads, which could leave
                # stale data in W0 before the reference values are taken
                assert flash_id <= 0xFFFFFF
                assert status <= 0xFFFF
                erase_region(esp, 0x0, 0x1000)
                # Erased flash reads 0xFF, so leftover read data sets the upper bits
                assert esp.read_flash(0x0, 4) == b"\xff" * 4
                assert esp.flash_id(cache=False) == flash_id
                assert esp.read_status(2) == status
            finally:
                reset_chip(esp, "hard-reset")


@pytest.mark.host_test
@pytest.mark.skipif(os.name == "nt", reason="Runs the .py scripts directly, Unix only")
class TestOldScripts:
    def _run_old_script_help(self, script: str) -> str:
        output = subprocess.check_output([script, "-h"], stderr=subprocess.STDOUT)
        return output.decode("utf-8")

    def test_esptool_py(self):
        output = self._run_old_script_help("esptool.py")
        assert "esptool.py" in output
        assert "DEPRECATED" in output

    def test_espefuse_py(self):
        output = self._run_old_script_help("espefuse.py")
        assert "espefuse.py" in output
        assert "DEPRECATED" in output

    def test_espsecure_py(self):
        output = self._run_old_script_help("espsecure.py")
        assert "espsecure.py" in output
        assert "DEPRECATED" in output

    def test_esp_rfc2217_server_py(self):
        output = self._run_old_script_help("esp_rfc2217_server.py")
        assert "esp_rfc2217_server.py" in output
        assert "DEPRECATED" in output


@pytest.mark.host_test
class TestDeprecatedAliases:
    """The deprecated aliases must keep forwarding to their replacements so
    downstream scripts don't break (no hardware required)."""

    def test_connect_loop_forwards_to_connect_with_retries(self):
        sentinel = object()
        with patch("esptool.connect_with_retries", return_value=sentinel) as mocked:
            result = esptool.connect_loop("port", 1, "esp32", 2, trace=True)
        mocked.assert_called_once_with("port", 1, "esp32", 2, trace=True)
        assert result is sentinel

    def test_get_default_connected_device_forwards_to_connect_first_available(self):
        sentinel = object()
        with patch("esptool.connect_first_available", return_value=sentinel) as mocked:
            result = esptool.get_default_connected_device(["port"], None, 2, 115200)
        mocked.assert_called_once_with(["port"], None, 2, 115200)
        assert result is sentinel


@pytest.mark.host_test
class TestPortFilter(EsptoolHelpers):
    def test_port_filter_name(self):
        """Test CLI with --port-filter non-existent name option"""
        output = self.run_esptool_error(
            "--port-filter name=NonExistentChip flash-id", port=None
        )
        # The command should fail due to no device found, not due to parsing error
        assert "Unknown port filter key" not in output
        # Should fail with device connection error instead
        assert "Found 0 serial ports..." in output

    def test_port_filter_invalid_key_error(self):
        """Test CLI with invalid --port-filter key still shows correct error"""
        output = self.run_esptool_error(
            "--port-filter invalidkey=123 flash-id", port=None
        )
        assert "Unknown port filter key" in output

    def test_port_filter_missing_equal_sign(self):
        """Test CLI with missing equal sign in --port-filter option"""
        output = self.run_esptool_error("--port-filter name123 flash-id", port=None)
        assert "Expected key=value" in output


@pytest.mark.host_test
class TestSlipReaderRead:
    """Host-level unit tests for ESPLoader.read() (no hardware required)."""

    @staticmethod
    def _make_esp():
        """Return a bare ESPLoader whose only wired-up attribute is a stand-in
        slip_reader generator.

        ``read()`` only touches ``self._slip_reader``, so no port or hardware is
        needed and the instance can be built without running ``__init__``.
        """
        esp = ESPLoader.__new__(ESPLoader)

        def fake_slip_reader():
            # Mirror the real slip_reader: it never returns, it only ever exits
            # by raising. After the raise the generator is exhausted, so a
            # subsequent next() would yield a bare StopIteration. The yield
            # below is unreachable but makes this a generator function.
            raise FatalError("No serial data received.")
            yield  # unreachable; only present to make this a generator function

        esp._slip_reader = fake_slip_reader()
        return esp

    def test_read_on_exhausted_slip_reader_raises_fatalerror(self):
        """The first read() surfaces the generator's own FatalError; the second
        read() (generator now exhausted) must also raise FatalError, not the
        bare StopIteration that next() would otherwise produce.
        """
        esp = self._make_esp()

        # First read(): propagates the generator's descriptive FatalError.
        with pytest.raises(FatalError):
            esp.read()

        # Second read(): the generator is exhausted. Without the guard this
        # would be a bare StopIteration; with it, an actionable FatalError.
        with pytest.raises(FatalError):
            esp.read()

    def test_read_does_not_leak_stopiteration_through_generator(self):
        """Calling the exhausted read() from inside a caller generator must
        raise FatalError, proving the PEP 479 "RuntimeError: generator raised
        StopIteration" is gone (this reproduces the exact CI failure).
        """
        esp = self._make_esp()

        # Drain the reader so the next read() hits the exhausted generator.
        with pytest.raises(FatalError):
            esp.read()

        def caller():
            # If read() leaked a bare StopIteration, crossing this generator
            # boundary would turn it into RuntimeError (PEP 479), not FatalError.
            yield esp.read()

        with pytest.raises(FatalError):
            next(caller())

    def test_run_stub_failure_links_troubleshooting_guide_once(self):
        """When the stub never sends its OHAI greeting, run_stub() must raise a
        FatalError that names the stub-start failure and links the
        troubleshooting guide exactly once (the read() failure is chained, not
        embedded into the message).
        """
        esp = self._make_esp()
        # Drain the reader so the OHAI read inside run_stub() hits the exhausted
        # generator, mirroring mem_finish() having swallowed the MEM_END timeout.
        with pytest.raises(FatalError):
            esp.read()

        esp.CHIP_NAME = "ESP32"  # avoid the ESP32-S3 secure-boot branch
        esp.sync_stub_detected = False
        esp.STUB_CLASS = None
        esp.mem_finish = MagicMock()  # upload is done; don't touch the port

        stub = MagicMock()
        stub.text = stub.data = None  # nothing to upload
        stub.plugin_segments = []
        stub.entry = 0

        with pytest.raises(FatalError) as excinfo:
            esp.run_stub(stub)

        message = str(excinfo.value)
        assert message.startswith("Failed to start stub flasher")
        assert message.count(TROUBLESHOOTING_GUIDE_URL) == 1


@pytest.mark.host_test
class TestTruncatedStatusResponse:
    """Host tests for responses too short to hold the two status bytes."""

    @pytest.mark.parametrize("data", [b"", b"\x00", b"\x01"])
    def test_check_command_reports_short_response(self, data):
        esp = MagicMock(spec=ESPLoader)
        esp.command.return_value = (0, data)

        with pytest.raises(
            FatalError, match=f"Only got {len(data)} byte status response"
        ):
            ESPLoader.check_command(esp, "test op")

    def test_check_command_still_reports_two_byte_status(self):
        esp = MagicMock(spec=ESPLoader)
        # Shorter than resp_data_len + status, but the status itself is whole.
        esp.command.return_value = (0, b"\x01\x05")

        with pytest.raises(FatalError, match="result was 0105"):
            ESPLoader.check_command(esp, "test op", resp_data_len=4)

    def test_command_ignores_mismatched_op_with_short_data(self):
        esp = ESPLoader.__new__(ESPLoader)
        esp._trace_enabled = False
        esp._port = MagicMock()
        esp._port.timeout = 1
        esp.write = MagicMock()
        # Response for a different op, with only one data byte: it cannot be
        # the two-byte invalid-message status, so command() keeps retrying
        # and finally reports the mismatch instead of indexing past the data.
        packet = struct.pack("<BBHI", 1, 0xFF, 1, 0) + b"\x01"
        esp.read = MagicMock(return_value=packet)

        with pytest.raises(FatalError, match="Response doesn't match request"):
            esp.command(op=0x08)


@pytest.mark.host_test
class TestSpiflashCommandMask:
    """Host tests for ESPLoader.run_spiflash_command() result masking."""

    SPI_W0_REG = ESP32P4ROM.SPI_REG_BASE + ESP32P4ROM.SPI_W0_OFFS

    # W0 after a 24-bit RDID on ESP32-P4 rev3.2 following a flash read: the
    # upper byte is left over from the earlier read.
    RDID_W0_WITH_JUNK = 0x6F1940C8

    @classmethod
    def _make_loader(cls, w0_values):
        """Return a mock loader whose W0 reads yield w0_values in order."""
        loader = MagicMock()
        for attr in (
            "SPI_REG_BASE",
            "SPI_USR_OFFS",
            "SPI_USR1_OFFS",
            "SPI_USR2_OFFS",
            "SPI_MOSI_DLEN_OFFS",
            "SPI_MISO_DLEN_OFFS",
            "SPI_W0_OFFS",
            "SPI_ADDR_REG_MSB",
        ):
            setattr(loader, attr, getattr(ESP32P4ROM, attr))
        w0_iter = iter(w0_values)

        def read_reg(addr):
            # SPI_CMD_REG reads 0, so the command is reported as completed.
            return next(w0_iter) if addr == cls.SPI_W0_REG else 0

        loader.read_reg.side_effect = read_reg
        loader.run_spiflash_command.side_effect = lambda *args, **kwargs: (
            ESPLoader.run_spiflash_command(loader, *args, **kwargs)
        )
        return loader

    @pytest.mark.parametrize(
        "read_bits, expected",
        [
            (24, 0x1940C8),
            (8, 0xC8),
            (32, RDID_W0_WITH_JUNK),
        ],
    )
    def test_result_masked_to_read_bits(self, read_bits, expected):
        loader = self._make_loader([self.RDID_W0_WITH_JUNK])
        result = ESPLoader.run_spiflash_command(loader, 0x9F, read_bits=read_bits)
        assert result == expected

    def test_read_status_ignores_junk_above_status_byte(self):
        # Each 8-bit RDSR/RDSR2 read returns a valid low byte with junk above it.
        loader = self._make_loader([0x6F1940C8, 0x5F194002])
        assert ESPLoader.read_status(loader, num_bytes=2) == 0x02C8


@pytest.mark.host_test
class TestMissingUsbDescriptors(EsptoolHelpers):
    """A pty is a real port that pySerial cannot resolve a VID/PID for, so it
    exercises the fallback decision without any hardware or mocking."""

    @pytest.fixture
    def pty_port(self):
        import pty

        master_fd, slave_fd = pty.openpty()
        yield os.ttyname(slave_fd)
        os.close(master_fd)
        os.close(slave_fd)

    def _mocked_chip(self, chip, monkeypatch, vid_pid_result):
        def lookup(_name):
            if isinstance(vid_pid_result, Exception):
                raise vid_pid_result
            return vid_pid_result

        monkeypatch.setattr("esptool.loader.get_port_vid_pid", lookup)
        port = MagicMock()
        port.name = "/dev/ttyUSB0"
        port.port = "/dev/ttyUSB0"
        return esptool.CHIP_DEFS[chip](port)

    def _assert_rom_ram_capped_stub_uncapped(self, esp):
        assert esp.use_usb_otg_block()
        esp._post_connect()
        assert esp.ESP_RAM_BLOCK == esp.USB_OTG_BLOCK_SIZE

        stub = esp.STUB_CLASS(esp)
        assert not stub.use_usb_otg_block()
        assert stub.ESP_RAM_BLOCK == ESPLoader.ESP_RAM_BLOCK
        assert stub.FLASH_WRITE_SIZE == 0x4000

    @pytest.mark.skipif(os.name == "nt", reason="Needs a pty, Linux/MacOS only")
    def test_usb_otg_capable_chip_lowers_rom_ram_block(self, pty_port):
        with esptool.CHIP_DEFS["esp32s3"](pty_port) as esp:
            assert esp.get_usb_vid_pid() == (None, None)
            self._assert_rom_ram_capped_stub_uncapped(esp)

    @pytest.mark.skipif(os.name == "nt", reason="Needs a pty, Linux/MacOS only")
    def test_chip_without_usb_otg_keeps_block_size(self, pty_port):
        with esptool.CHIP_DEFS["esp32c3"](pty_port) as esp:
            assert esp.get_usb_vid_pid() == (None, None)
            assert not esp.use_usb_otg_block()
            esp._post_connect()
            assert esp.ESP_RAM_BLOCK == ESPLoader.ESP_RAM_BLOCK

    def test_usb_otg_chip_caps_rom_ram_only_without_descriptors(self, monkeypatch):
        esp = self._mocked_chip(
            "esp32s2",
            monkeypatch,
            PortVidPidNotFoundError("/dev/ttyUSB0 is not listed by pyserial"),
        )
        self._assert_rom_ram_capped_stub_uncapped(esp)

    def test_detected_usb_otg_caps_rom_ram_only(self, monkeypatch):
        chip = esptool.CHIP_DEFS["esp32s2"]
        esp = self._mocked_chip(
            "esp32s2",
            monkeypatch,
            (ESPLoader.ESPRESSIF_VID, chip.IMAGE_CHIP_ID),
        )
        self._assert_rom_ram_capped_stub_uncapped(esp)

    def test_non_otg_chip_does_not_cap_block_size(self, monkeypatch):
        esp = self._mocked_chip(
            "esp32c3",
            monkeypatch,
            PortVidPidNotFoundError("/dev/ttyUSB0 is not listed by pyserial"),
        )
        assert not esp.use_usb_otg_block()
        assert esp.ESP_RAM_BLOCK == ESPLoader.ESP_RAM_BLOCK


@pytest.mark.skipif(
    arg_chip != "esp32s3" or os.environ.get("ESPTOOL_TEST_USB_OTG") != "1",
    reason="ESP32-S3 in USB-OTG mode only",
)
class TestMissingUsbDescriptorsUsbOtg(EsptoolTestCase):
    """Flashing over USB-OTG has to work when the VID/PID cannot be resolved.

    A board attached to the host always has USB descriptors, so the lookup
    failure of a port exposed by a hypervisor or a socat bridge is emulated.
    """

    def test_write_flash_without_usb_descriptors(self, monkeypatch):
        def no_vid_pid(port_name):
            raise PortVidPidNotFoundError(f"{port_name!r} is not listed by pyserial")

        monkeypatch.setattr("esptool.loader.get_port_vid_pid", no_vid_pid)
        image = os.path.join(TEST_DIR, "images", "fifty_kb.bin")
        with patch("sys.stdout", new=StringIO()) as fake_out:
            esptool.main(
                [
                    "--port",
                    arg_port,
                    "--baud",
                    str(arg_baud),
                    "--after",
                    "no-reset-stub",
                    "write-flash",
                    "0x0",
                    image,
                ]
            )
            output = fake_out.getvalue()
        print(output)
        sleep(0.5)  # Wait for the port to enumerate between tests

        # USB-OTG is not detected; stub upload still uses the smaller RAM block.
        assert "Failed to get VID/PID" in output
        assert "Stub flasher running." in output
        assert "Hash of data verified." in output
        self.verify_readback(0, 50 * 1024, "images/fifty_kb.bin")


@pytest.mark.host_test
class TestExpandFileArguments:
    @pytest.mark.parametrize(
        "encoding, user",
        [
            ("utf-8", "홍길동"),
            ("utf-8-sig", "홍길동"),
            # Not UTF-8, so read with the locale encoding
            ("cp1252", "José"),
        ],
    )
    def test_file_encoding(self, tmp_path, monkeypatch, encoding, user):
        # Paths in an @file often contain the user's name
        image = f"C:/Users/{user}/blink/build/blink.bin"
        args_file = tmp_path / "flash_args"
        args_file.write_text(f'write-flash 0x10000 "{image}"\n', encoding=encoding)

        real_open = open

        def locale_open(file, mode="r", *args, **kwargs):
            # Simulate a Windows locale encoding that can't decode UTF-8 text
            if "b" not in mode and not args and "encoding" not in kwargs:
                kwargs["encoding"] = "cp1252"
            return real_open(file, mode, *args, **kwargs)

        monkeypatch.setattr(esptool, "open", locale_open, raising=False)
        # The echoed command line can't be encoded by a legacy Windows console
        monkeypatch.setattr(esptool.log, "print", lambda *args, **kwargs: None)
        assert esptool.expand_file_arguments([f"@{args_file}"]) == [
            "write-flash",
            "0x10000",
            image,
        ]
