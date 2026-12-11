"""Tests for firehose reads from loaders that send the data before the ACK.

No phone is needed. FakeLoader plays the device behind two fake USB endpoints, and the
real usb_class and firehose code run on top of it, so reads time out and retry the same
way as on a real cable.

A normal loader answers a <read> with an ACK (rawmode="true"), then the data, then a
second ACK (rawmode="false"). Some TCL / KaiOS loaders skip the first ACK and send the
data straight away (#740, #808). These tests cover both kinds.
"""
import array
import hashlib
import logging
import re

import pytest
import usb.core

from edlclient.Library.Connection.usblib import usb_class
from edlclient.Library.firehose import firehose
from edlclient.Library.xmlparser import xmlparser

SECTOR = 512
XML_HEAD = b'<?xml version="1.0" encoding="UTF-8" ?>'


class HostWouldHang(BaseException):
    """The host is waiting for bytes that the device will never send.

    usbread() retries a timed-out read forever when it starts at the firehose timeout
    of 50 ms, so on a real cable this is a silent hang. It is a BaseException so that
    no "except Exception" in the code under test can swallow it.
    """


def xml_response(value, rawmode):
    return XML_HEAD + f'<data><response value="{value}" rawmode="{rawmode}" /></data>'.encode()


def xml_log(text):
    return XML_HEAD + f'<data><log value="{text}" /></data>'.encode()


class FakeLoader:
    """The device side of a firehose session.

    data_first=False is a normal loader. data_first=True is the TCL / KaiOS kind.
    Every reply is queued as separate USB transfers, the way the device sends them.
    """

    def __init__(self, disk, data_first):
        self.disk = bytearray(disk)
        self.data_first = data_first
        self.to_host = []           # transfers the host has not read yet
        self.write_left = 0         # raw bytes still expected for a running <program>
        self.write_pos = 0
        self.wrote_before_ack = False

    def receive(self, payload):
        if self.write_left:
            self.take_write_data(payload)
        elif b"<read " in payload:
            self.reply_read(payload)
        elif b"<program " in payload:
            self.start_program(payload)
        else:
            self.to_host.append(xml_response("ACK", "false"))

    @staticmethod
    def attr(payload, name):
        return int(re.search(name.encode() + rb'="(\d+)"', payload).group(1))

    def reply_read(self, payload):
        start = self.attr(payload, "start_sector") * SECTOR
        size = self.attr(payload, "num_partition_sectors") * SECTOR
        if start + size > len(self.disk):
            self.to_host.append(xml_log("ERROR: read past the end of the disk"))
            self.to_host.append(xml_response("NAK", "false"))
            return
        if not self.data_first:
            self.to_host.append(xml_response("ACK", "true"))
        for pos in range(start, start + size, 1024 * 1024):
            self.to_host.append(bytes(self.disk[pos:min(pos + 1024 * 1024, start + size)]))
        self.to_host.append(xml_log("INFO: read finished"))
        self.to_host.append(xml_response("ACK", "false"))

    def start_program(self, payload):
        self.write_pos = self.attr(payload, "start_sector") * SECTOR
        self.write_left = self.attr(payload, "num_partition_sectors") * SECTOR
        self.to_host.append(xml_response("ACK", "true"))

    def take_write_data(self, payload):
        if not payload:
            return  # zero length packet, the host sends one after each block
        if self.to_host:
            # The host sent data without reading our "go ahead" ACK first.
            self.wrote_before_ack = True
        self.disk[self.write_pos:self.write_pos + len(payload)] = payload
        self.write_pos += len(payload)
        self.write_left -= len(payload)
        if self.write_left <= 0:
            self.write_left = 0
            self.to_host.append(xml_response("ACK", "false"))


class FakeEndpointOut:
    def __init__(self, loader):
        self.loader = loader

    def write(self, data):
        self.loader.receive(bytes(data))
        return len(data) or 1


class FakeEndpointIn:
    wMaxPacketSize = 512

    def __init__(self, loader):
        self.loader = loader

    def read(self, buffer, timeout):
        queue = self.loader.to_host
        if not queue:
            # Nothing to read. usbread() adds 1 ms per retry, so a timeout far above
            # the 50 ms it starts with means it has been retrying on an empty pipe.
            if timeout is not None and timeout > 150:
                raise HostWouldHang("the host keeps reading, but the device has nothing left to send")
            raise usb.core.USBError("Operation timed out", errno=110)
        count = min(len(buffer), len(queue[0]))
        buffer[:count] = array.array("B", queue[0][:count])
        if count == len(queue[0]):
            queue.pop(0)
        else:
            queue[0] = queue[0][count:]
        return count


def make_disk(sectors):
    """A disk where every sector is different, so a wrong offset is caught."""
    return b"".join(hashlib.sha512(str(i).encode()).digest() * 8 for i in range(sectors))


def connect(disk, data_first, skipresponse=False):
    loader = FakeLoader(disk, data_first)
    cdc = usb_class(loglevel=logging.INFO)
    cdc.EP_IN = FakeEndpointIn(loader)
    cdc.EP_OUT = FakeEndpointOut(loader)
    cdc.maxsize = FakeEndpointIn.wMaxPacketSize
    cdc.timeout = 50  # what firehose.connect() sets on every platform
    cfg = firehose.Cfg()
    cfg.SECTOR_SIZE_IN_BYTES = SECTOR
    cfg.MemoryName = "eMMC"
    args = {"--memory": None, "--gpt-num-part-entries": 0, "--gpt-part-entry-size": 0,
            "--gpt-part-entry-start-lba": 0}
    fh = firehose(cdc=cdc, xml=xmlparser(), cfgobj=cfg, loglevel=logging.INFO, devicemodel="",
                  serial=0, skipresponse=skipresponse, luns=[0], args=args)
    return fh, loader


def probe(fh):
    """The one-sector read that configure() does first on every connect."""
    return fh.cmd_read_buffer(0, 1, 1, False)


@pytest.fixture
def disk():
    return make_disk(8192)  # 4 MiB, so a file read needs more than one USB buffer


@pytest.mark.parametrize("data_first", [False, True], ids=["normal-loader", "data-first-loader"])
def test_probe_returns_the_sector(disk, data_first):
    """Before the fix the data-first loader raised a TypeError here (#740)."""
    fh, _ = connect(disk, data_first)
    rsp = probe(fh)
    assert rsp.resp
    assert bytes(rsp.data) == disk[SECTOR:2 * SECTOR]


@pytest.mark.parametrize("data_first", [False, True], ids=["normal-loader", "data-first-loader"])
def test_only_a_data_first_loader_switches_to_streaming(disk, data_first):
    """A normal loader must stay on the normal read path, or its first ACK would be saved as data."""
    fh, _ = connect(disk, data_first)
    probe(fh)
    assert fh.read_data_before_ack is data_first


@pytest.mark.parametrize("data_first", [False, True], ids=["normal-loader", "data-first-loader"])
def test_read_to_file_matches_the_disk(disk, data_first, tmp_path):
    """r, rs and rl go through cmd_read. Before the fix this hung on a data-first loader."""
    fh, _ = connect(disk, data_first)
    probe(fh)
    out = tmp_path / "dump.bin"
    assert fh.cmd_read(0, 16, 6000, str(out), display=False) is True
    assert out.read_bytes() == disk[16 * SECTOR:6016 * SECTOR]


@pytest.mark.parametrize("data_first", [False, True], ids=["normal-loader", "data-first-loader"])
def test_buffer_reads_after_the_probe(disk, data_first):
    """get_gpt and printgpt read through cmd_read_buffer, several times in a row."""
    fh, _ = connect(disk, data_first)
    probe(fh)
    for start, count in [(0, 1), (2, 32), (100, 3)]:
        rsp = fh.cmd_read_buffer(0, start, count, False)
        assert rsp.resp
        assert bytes(rsp.data) == disk[start * SECTOR:(start + count) * SECTOR]


def test_failed_read_is_reported_on_a_data_first_loader(disk, tmp_path):
    """A read past the end of the disk must come back as an error, not hang.

    Once reads are streamed the loader's NAK arrives where the data should be. If the
    host took it for data it would save it to the file and then wait for the rest.
    """
    fh, _ = connect(disk, data_first=True)
    probe(fh)
    past_the_end = len(disk) // SECTOR
    rsp = fh.cmd_read_buffer(0, past_the_end, 1, False)
    assert not rsp.resp
    assert "ERROR: read past the end of the disk" in rsp.error
    out = tmp_path / "dump.bin"
    assert not fh.cmd_read(0, past_the_end, 8, str(out), display=False)
    assert not out.exists()  # the NAK text must not be saved as if it were data
    # The next read must work, so the NAK did not leave stray bytes in the pipe.
    assert bytes(probe(fh).data) == disk[SECTOR:2 * SECTOR]


def test_data_that_looks_like_xml_is_still_data(tmp_path):
    """A sector may start with "<?xml" (an XML file on the disk). That is not a NAK."""
    sector = (XML_HEAD + b'<data><response value="NAK" /></data>').ljust(SECTOR, b" ")
    disk = make_disk(4) + sector + make_disk(4)
    fh, _ = connect(disk, data_first=True)
    probe(fh)
    rsp = fh.cmd_read_buffer(0, 4, 1, False)
    assert rsp.resp
    assert bytes(rsp.data) == sector
    # Three sectors: the first 512 bytes alone read like a NAK, but more data follows.
    rsp = fh.cmd_read_buffer(0, 4, 3, False)
    assert rsp.resp
    assert bytes(rsp.data) == disk[4 * SECTOR:7 * SECTOR]
    out = tmp_path / "dump.bin"
    assert fh.cmd_read(0, 4, 2, str(out), display=False) is True
    assert out.read_bytes() == disk[4 * SECTOR:6 * SECTOR]


def test_skipresponse_option_still_works(disk, tmp_path):
    """--skipresponse was the workaround for these loaders. It must keep working."""
    fh, _ = connect(disk, data_first=True, skipresponse=True)
    assert bytes(probe(fh).data) == disk[SECTOR:2 * SECTOR]
    out = tmp_path / "dump.bin"
    assert fh.cmd_read(0, 16, 6000, str(out), display=False) is True
    assert out.read_bytes() == disk[16 * SECTOR:6016 * SECTOR]


def test_writes_still_wait_for_the_ack(disk):
    """Streaming is for reads only. A write must read the loader's ACK before it sends data."""
    fh, loader = connect(disk, data_first=True)
    probe(fh)
    new_data = b"\xa5" * (4 * SECTOR)
    assert fh.cmd_program_buffer(0, 8, new_data, display=False) is True
    assert not loader.wrote_before_ack
    assert bytes(loader.disk[8 * SECTOR:12 * SECTOR]) == new_data
    assert fh.skipresponse is False


def test_gpt_retry_does_not_change_writes(disk, monkeypatch):
    """get_gpt retries a failed read the streaming way. That must not leak into writes (#808).

    Before the fix the retry set skipresponse for the rest of the session, so later
    writes and erases stopped waiting for their ACK.
    """
    fh, loader = connect(disk, data_first=True)
    real_read = fh.cmd_read_buffer
    calls = []

    def fail_once(*args, **kwargs):
        calls.append(args)
        if len(calls) == 1:
            raise TypeError("first read fails")
        return real_read(*args, **kwargs)

    monkeypatch.setattr(fh, "cmd_read_buffer", fail_once)
    fh.get_gpt(0, 0, 0, 0)
    assert len(calls) > 1
    assert fh.skipresponse is False
    assert fh.cmd_program_buffer(0, 8, b"\x5a" * SECTOR, display=False) is True
    assert not loader.wrote_before_ack


def test_short_reply_is_an_error_not_a_hang(disk):
    """If the first data-first reply is cut short we say so and do not wait for the rest."""
    fh, loader = connect(disk, data_first=True)
    real_reply = loader.reply_read

    def cut_short(payload):
        real_reply(payload)
        loader.to_host[0] = loader.to_host[0][:100]

    loader.reply_read = cut_short
    rsp = probe(fh)
    assert not rsp.resp
    assert fh.read_data_before_ack is False


def test_reply_without_a_response_is_an_error_not_a_hang(disk):
    """The loader sends the sector and then goes quiet: no log, no ACK.

    xmlsend gives up after a short wait and hands back what it has. Without a response
    in it there is nothing more to wait for, so the read must fail with a message.
    """
    fh, loader = connect(disk, data_first=True)
    real_reply = loader.reply_read

    def data_only(payload):
        real_reply(payload)
        del loader.to_host[1:]  # keep the sector, drop the log and the ACK

    loader.reply_read = data_only
    rsp = probe(fh)
    assert not rsp.resp
    assert "without a response" in " ".join(rsp.error)
    assert fh.read_data_before_ack is False


def test_gpt_retry_does_not_change_later_reads(disk, monkeypatch, tmp_path):
    """get_gpt streams its one retry. On a normal loader the reads after it must not be streamed.

    A normal loader sends an ACK before the data. A streamed read would save that ACK
    into the dump as if it were data, for the rest of the session.
    """
    fh, _ = connect(disk, data_first=False)
    real_read = fh.cmd_read_buffer
    calls = []

    def fail_once(*args, **kwargs):
        calls.append(args)
        if len(calls) == 1:
            raise KeyError("first read fails")
        return real_read(*args, **kwargs)

    monkeypatch.setattr(fh, "cmd_read_buffer", fail_once)
    fh.get_gpt(0, 0, 0, 0)
    assert len(calls) > 1
    rsp = fh.cmd_read_buffer(0, 2, 32, False)
    assert rsp.resp
    assert bytes(rsp.data) == disk[2 * SECTOR:34 * SECTOR]
    out = tmp_path / "dump.bin"
    assert fh.cmd_read(0, 16, 6000, str(out), display=False) is True
    assert out.read_bytes() == disk[16 * SECTOR:6016 * SECTOR]
    assert fh.read_data_before_ack is False
