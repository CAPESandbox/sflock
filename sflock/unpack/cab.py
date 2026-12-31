# Copyright (C) 2017-2018 Jurriaan Bremer.
# Copyright (C) 2018 Hatching B.V.
# This file is part of SFlock - http://www.sflock.org/.
# See the file 'docs/LICENSE.txt' for copying permission.

import os

from sflock.abstracts import Unpacker
from sflock.misc import data_file

zip7_binary = data_file(b"7zz.elf")


class CabFile(Unpacker):
    name = "cabfile"
    exe = zip7_binary
    exts = b".cab"
    magic = "Microsoft Cabinet archive"

    def unpack(self, password=None, duplicates=None):
        dirpath = self.mkdtemp()

        if self.f.filepath:
            filepath = os.path.abspath(self.f.filepath)
            temporary = False
        else:
            filepath = self.temp_path(".cab")
            temporary = True

        ret = self.zipjail(filepath, dirpath, "x", "-mmt=off", "-o%s" % dirpath, filepath)
        if not ret:
            return []

        if temporary:
            os.unlink(filepath)

        return self.process_directory(dirpath, duplicates)
