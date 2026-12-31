# Copyright (C) 2016 Jurriaan Bremer.
# Copyright (C) 2018 Hatching B.V.
# This file is part of SFlock - http://www.sflock.org/.
# See the file 'docs/LICENSE.txt' for copying permission.

import os

from sflock.abstracts import Unpacker


class ZpaqFile(Unpacker):
    name = "zpaq"
    exe = "/usr/bin/zpaq"
    exts = b".zpaq"
    magic = "ZPAQ file"

    def unpack(self, password=None, duplicates=None):
        dirpath = self.mkdtemp()
        original_path = self.f.filepath
        if self.f.filepath:
            if not self.f.filepath.endswith(b".zpaq"):
                os.rename(self.f.filepath, self.f.filepath + b".zpaq")
                self.f.filepath = self.f.filepath + b".zpaq"
            filepath = os.path.abspath(self.f.filepath)
            temporary = False
        else:
            filepath = self.temp_path(b".zpaq")
            temporary = True

        ret = self.zipjail(filepath, dirpath, "x", filepath, "-to", dirpath)

        if temporary:
            os.unlink(filepath)

        if original_path != self.f.filepath:
            os.rename(self.f.filepath, original_path)
            self.f.filepath = original_path

        if not ret:
            return []

        return self.process_directory(dirpath, duplicates)
