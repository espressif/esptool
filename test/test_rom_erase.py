# SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
# SPDX-License-Identifier: GPL-2.0-or-later

from unittest.mock import Mock

import pytest

from esptool import loader
from esptool.targets.esp32c2 import ESP32C2ROM

pytestmark = pytest.mark.host_test


@pytest.fixture
def rom(monkeypatch):
    esp = object.__new__(ESP32C2ROM)
    esp.check_command = Mock()
    monkeypatch.setattr(loader, "log", Mock())
    monkeypatch.setattr(loader, "time", Mock())
    monkeypatch.setattr(loader, "ERASE_REGION_TIMEOUT_PER_MB", 40)
    monkeypatch.setattr(loader, "MAX_TIMEOUT", 10)
    return esp


@pytest.mark.parametrize("compressed", [False, True])
@pytest.mark.parametrize(
    "elapsed,level", [(7.99, None), (8, "Slow"), (9.5, "Slow"), (9.51, "Critical")]
)
def test_erase_thresholds(rom, compressed, elapsed, level):
    loader.time.monotonic.side_effect = [0, elapsed]
    if compressed:
        assert rom.flash_defl_begin(300001, 1024, 65536) == 1
        size = 300032
    else:
        assert rom.flash_begin(300001, 65536) == 293
        size = 300001
    assert rom.check_command.call_args.kwargs["timeout"] == pytest.approx(
        size * 40 / 1e6
    )
    loader.log.print.assert_called_with(f"Took {elapsed:.2f}s to erase flash block.")
    if level:
        loader.log.warn.assert_called_once_with(
            f"{level} ROM erase time at 0x10000 ({size} bytes): "
            f"{elapsed:.3f}s ({elapsed / 10:.1%} of 10.000s timeout)."
        )
    else:
        loader.log.warn.assert_not_called()


def test_erase_failure(rom, monkeypatch):
    monkeypatch.setattr(loader, "ERASE_REGION_TIMEOUT_PER_MB", 30)
    loader.time.monotonic.side_effect = [0, 3.814]
    error = loader.FatalError("No reply")
    rom.check_command.side_effect = error
    with pytest.raises(loader.FatalError) as caught:
        rom.flash_begin(126992, 65536)
    assert caught.value is error
    rom.check_command.assert_called_once()
    loader.log.warn.assert_called_once_with(
        "ROM flash begin failed at 0x10000 (126992 bytes) "
        "after 3.814s (timeout 3.810s)."
    )


def test_skip_timing(rom):
    rom.flash_begin(0, 0)
    rom.flash_begin(1024, 0, logging=False)
    rom.IS_STUB = True
    rom.flash_begin(1024, 0)
    rom.flash_defl_begin(1024, 512, 0)
    assert rom.check_command.call_count == 4
    loader.time.monotonic.assert_not_called()
    loader.log.warn.assert_not_called()
