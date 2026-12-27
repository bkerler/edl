"""Tests for the size check before a partition is written.

A sparse image is written unpacked, so its unpacked size has to fit, not the
size of its file. No device is needed: a stand-in firehose records the writes.
"""
import os
from struct import pack
from types import SimpleNamespace

import pytest

from edlclient.Library.firehose_client import firehose_client

SECTOR = 4096
PART_SECTORS = 16
START = 1000


def raw_image(path, sectors):
    path.write_bytes(b"\xAA" * (sectors * SECTOR))
    return str(path)


def sparse_image(path, sectors):
    """A sparse image of one data block and a "don't care" chunk for the rest."""
    data = pack("<I4H4I", 0xED26FF3A, 1, 0, 28, 12, SECTOR, sectors, 2, 0)
    data += pack("<2H2I", 0xCAC1, 0, 1, 12 + SECTOR) + b"\xAA" * SECTOR
    data += pack("<2H2I", 0xCAC3, 0, sectors - 1, 12)
    path.write_bytes(data)
    assert os.path.getsize(path) < PART_SECTORS * SECTOR
    return str(path)


class Firehose:
    modules = None
    cfg = SimpleNamespace(SECTOR_SIZE_IN_BYTES=SECTOR, MemoryName="ufs")

    def __init__(self):
        self.written = []

    def detect_partition(self, _options, _name):
        return [True, 4, SimpleNamespace(sector=START, sectors=PART_SECTORS)]

    def get_gpt(self, *_args):
        part = SimpleNamespace(name="part", sector=START, sectors=PART_SECTORS)
        return b"", SimpleNamespace(partentries={"part": part})

    def getlunsize(self, _lun):
        return 100000

    def cmd_program(self, lun, start_sector, filename):
        self.written.append((lun, start_sector, os.path.basename(filename)))
        return True


@pytest.fixture
def client():
    errors = []
    ignore = lambda *_: None  # noqa: E731
    return SimpleNamespace(firehose=Firehose(), errors=errors, error=errors.append,
                           info=ignore, warning=ignore, printer=ignore,
                           check_param=lambda _: True, getluns=lambda _: [4],
                           find_bootable_partition=lambda *_: -1)


def write(client, image):
    return firehose_client.handle_firehose(
        client, "w", {"<partitionname>": "part", "<filename>": image, "--lun": None})


def write_all(client, directory):
    return firehose_client.handle_firehose(
        client, "wl", {"<directory>": str(directory), "--skip": None, "--gpt-num-part-entries": "0",
                       "--gpt-part-entry-size": "0", "--gpt-part-entry-start-lba": "0"})


def qfil(client, directory, entries):
    programs = "".join(
        f'<program SECTOR_SIZE_IN_BYTES="{SECTOR}" filename="{name}" label="{name}" {limit} '
        f'physical_partition_number="4" start_sector="{START}"/>' for name, limit in entries)
    (directory / "rawprogram4.xml").write_text(f"<data>{programs}</data>")
    (directory / "patch4.xml").write_text("<patches></patches>")
    return firehose_client.handle_firehose(
        client, "qfil", {"<rawprogram>": "rawprogram4.xml", "<patch>": "patch4.xml",
                         "<imagedir>": str(directory)})


@pytest.mark.parametrize("make", [raw_image, sparse_image])
def test_w_takes_an_image_that_fits(client, tmp_path, make):
    assert write(client, make(tmp_path / "part.img", PART_SECTORS))
    assert client.firehose.written == [(4, START, "part.img")]


@pytest.mark.parametrize("make", [raw_image, sparse_image])
def test_w_refuses_an_image_that_does_not_fit(client, tmp_path, make):
    if make is raw_image:
        image = make(tmp_path / "part.img", PART_SECTORS + 1)
    else:
        image = make(tmp_path / "part.img", PART_SECTORS * 8)
    assert not write(client, image)
    assert client.firehose.written == []
    assert f"only has {PART_SECTORS}" in client.errors[0]


def test_wl_takes_a_sparse_image_that_fits(client, tmp_path):
    sparse_image(tmp_path / "part.img", PART_SECTORS)
    assert write_all(client, tmp_path)
    assert client.firehose.written == [(4, START, "part.img")]


def test_wl_refuses_a_sparse_image_that_does_not_fit(client, tmp_path):
    sparse_image(tmp_path / "part.img", PART_SECTORS + 1)
    assert not write_all(client, tmp_path)
    assert client.firehose.written == []


@pytest.mark.parametrize("make", [raw_image, sparse_image])
def test_qfil_skips_an_image_that_does_not_fit(client, tmp_path, make):
    make(tmp_path / "big.img", PART_SECTORS + 1)
    make(tmp_path / "ok.img", PART_SECTORS)
    limit = f'num_partition_sectors="{PART_SECTORS}"'
    assert not qfil(client, tmp_path, [("big.img", limit), ("ok.img", limit)])
    assert client.firehose.written == [(4, START, "ok.img")]
    assert "big.img" in client.errors[0]


@pytest.mark.parametrize("limit", ['num_partition_sectors="0"', ""])
def test_qfil_without_a_limit(client, tmp_path, limit):
    sparse_image(tmp_path / "userdata.img", PART_SECTORS * 8)
    assert qfil(client, tmp_path, [("userdata.img", limit)])
    assert client.firehose.written == [(4, START, "userdata.img")]
