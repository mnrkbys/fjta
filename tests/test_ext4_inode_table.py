from argparse import Namespace

import pytest

from journalparser.ext4 import BgInodeTable, JournalParserExt4
from journalparser.structs.ext4_structs import S_IFREG, ext4_inode

BLOCK_SIZE = 4096
INODE_SIZE = 256
INODES_PER_BLOCK = BLOCK_SIZE // INODE_SIZE
INODES_PER_GROUP = 8192
INODE_TABLE_LEN = INODES_PER_GROUP // INODES_PER_BLOCK


class _DummyImage:
    def read(self, offset: int, size: int) -> bytes:
        _ = offset, size
        return b""

    def get_size(self) -> int:
        return 0

    def close(self) -> None:
        return


def _build_parser() -> JournalParserExt4:
    args = Namespace(offset=0, debug=False, special_inodes=False, no_progress=True, output=None)
    parser = JournalParserExt4(_DummyImage(), None, args)
    parser.s_inode_size = INODE_SIZE
    parser.s_inodes_per_group = INODES_PER_GROUP
    return parser


def _build_inode_block() -> bytes:
    """Return an inode table block in which every inode is a regular file."""
    inode = bytearray(INODE_SIZE)
    inode[0:2] = (S_IFREG | 0o644).to_bytes(2, "little")
    inode[0x80:0x82] = (ext4_inode.sizeof() - 128).to_bytes(2, "little")
    return bytes(inode) * INODES_PER_BLOCK


@pytest.mark.parametrize(
    ("group", "table_head", "block_in_table"),
    [
        (0, 37, 0),
        (0, 37, 36),  # last block before t_blocknr reaches 2 * table_head
        (0, 37, 37),  # first block after it
        (0, 37, 131),  # inodes 2097-2112
        (0, 37, INODE_TABLE_LEN - 1),
        (1, 549, 0),
        (1, 549, INODE_TABLE_LEN - 1),
    ],
)
def test_inode_numbers_follow_position_in_inode_table(group: int, table_head: int, block_in_table: int) -> None:
    parser = _build_parser()
    inode_table = BgInodeTable(table_head, INODE_TABLE_LEN)

    parsed = parser._parse_inode_table(table_head + block_in_table, group, inode_table, _build_inode_block())  # noqa: SLF001
    inode_nums = [inode_num for inode_num, _, _ in parsed]

    first = group * INODES_PER_GROUP + block_in_table * INODES_PER_BLOCK + 1
    assert inode_nums == list(range(first, first + INODES_PER_BLOCK))
