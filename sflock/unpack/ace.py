# Copyright (C) 2016 Jurriaan Bremer.
# Copyright (C) 2018 Hatching B.V.
# This file is part of SFlock - http://www.sflock.org/.
# See the file 'docs/LICENSE.txt' for copying permission.

import io
import os

import acefile

from sflock.abstracts import File, Unpacker
from sflock.config import MAX_TOTAL_SIZE


class AceFile(Unpacker):
    name = "acefile"
    exts = b".ace"
    magic = "ACE archive"

    def supported(self):
        return True

    def unpack(self, password=None, duplicates=None):
        entries, total_size = [], 0
        pwd = password.decode("utf-8", "surrogateescape") if isinstance(password, bytes) else password
        source = os.fsdecode(self.f.filepath) if self.f.filepath else io.BytesIO(self.f.contents)

        try:
            with acefile.open(source) as archive:
                for member in archive:
                    if member.is_dir() or member.size < 0:
                        continue

                    if total_size + member.size >= MAX_TOTAL_SIZE:
                        self.f.error = "files_too_large"
                        return []

                    contents = archive.read(member, pwd=pwd)
                    total_size += len(contents)
                    if total_size >= MAX_TOTAL_SIZE:
                        self.f.error = "files_too_large"
                        return []

                    try:
                        relapath = member.filename.encode("utf-8", "surrogateescape")
                    except UnicodeEncodeError:
                        relapath = member.filename.encode("utf-8", "replace")

                    entries.append(File(relapath=relapath, contents=contents, password=password))
        except (acefile.AceError, OSError, EOFError) as e:
            self.f.mode = "failed"
            self.f.error = e
            return []

        if not entries:
            self.f.mode = "failed"
            self.f.error = "no files extracted"

        return self.process(entries, duplicates, password)
