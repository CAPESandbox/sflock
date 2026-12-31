# Copyright (C) 2015-2018 Jurriaan Bremer.
# Copyright (C) 2018 Hatching B.V.
# This file is part of SFlock - http://www.sflock.org/.
# See the file 'docs/LICENSE.txt' for copying permission.

import hashlib
import io
import logging
import magic
import ntpath
import olefile
import os
import re
import shutil
import subprocess
import tempfile
import weakref

from sflock.config import MAX_IDENT_SCAN_SIZE, iter_passwords
from sflock.exception import UnpackException
from sflock.misc import data_file, make_list
from sflock.pick import package, platform

log = logging.getLogger(__name__)


class Unpacker(object):
    """Abstract class for Unpacker engines."""

    name = None
    exe = None
    exts = ()
    package = None
    # ToDo this is name overlap, but if we change it, it breaks everything
    magic = None

    # Initiated at runtime - contains each Unpacker subclass.
    plugins = {}
    extensions = {}
    magics = {}

    def __init__(self, f):
        self.f = f
        self.init()

    def init(self):
        pass

    def supported(self):
        return os.path.exists(self.exe)

    def zipjail(self, filepath, dirpath, *args):
        zipjail = data_file(b"zipjail.elf")
        # Consider for future make c=X as argument. If we have many children it will give one clone per child
        # Popen accepts a mix of str/bytes argv entries on POSIX (os.fsencode per item).
        p = subprocess.Popen(
            [zipjail, filepath, dirpath, "-c=30", "--", self.exe, *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        # https://github.com/CAPESandbox/sflock/pull/60
        # return_code = p.wait()
        _, err = p.communicate()
        return_code = p.returncode

        if b"Excessive writing caused incomplete unpacking!" in err:
            self.f.error = "files_too_large"
            return False

        if return_code == 124 or b"zipjail: timed out" in err:
            self.f.error = "timeout"
            return False

        if b"zipjail: blocked system call" in err:
            self.f.error = "sandbox_violation"
            return False

        if return_code in (64, 125) or b"zipjail: Landlock is unavailable" in err:
            self.f.error = "sandbox_error"
            return False

        # Landlock enforces filesystem confinement in the kernel (returning EACCES
        # to the child on out-of-tree writes). Normal child exit codes (< 126, e.g.
        # 7zz returning 2 on corrupt archives) still let process_directory() classify
        # the result as failed/partial, matching the prior zipjail contract.
        return return_code < 126

    def handles(self):
        if self.f.filename and self.f.filename.lower().endswith(self.exts):
            return True

        if self.f.package and self.f.package in make_list(self.package or []):
            return True

        for file_magic in make_list(self.magic or []):
            if file_magic in self.f.magic:
                return True
        return False

    def decrypt(self, *args, **kwargs):
        raise NotImplementedError

    @staticmethod
    def guess(f):
        """Guesses the unpacker based on the filename and/or contents."""
        """
        if f.filename:
            for ext, plugin in Unpacker.extensions.items():
                if f.filename.lower().endswith(ext):
                    yield plugin.name

        for magic, plugin in Unpacker.magics.items():
            if not magic:
                continue
            if magic in f.magic:
                yield plugin.name
        """
        for plugin in Unpacker.plugins.values():
            if plugin(f).handles():
                yield plugin.name

    def unpack(self, password=None, duplicates=None):
        raise NotImplementedError

    def mkdtemp(self):
        """Creates a temporary directory owned by `self.f`.

        Registered immediately, so it is removed on `self.f.close()`/GC even
        if `unpack()` bails out early, and right away by `process()` when the
        unpacker yields no children.
        """
        dirpath = tempfile.mkdtemp()
        if self.f is not None:
            self.f.temp_dirs.append(dirpath)
        return dirpath

    def temp_path(self, suffix=""):
        """On-disk copy of `self.f` inside an owned temporary directory (see
        `mkdtemp`). Callers may still unlink it early."""
        dirpath = self.mkdtemp()
        if isinstance(suffix, bytes):
            dirpath = os.fsencode(dirpath)
        return self.f.temp_path(suffix, dir=dirpath)

    def process(self, entries, duplicates, password=None):
        """Recursively unpacks embedded archives if found."""
        if duplicates is None:
            duplicates = []

        ret = []
        for f in entries:
            for unpacker in Unpacker.guess(f):
                plugin = self.plugins[unpacker](f)
                if plugin.supported():
                    f.children = plugin.unpack(password, duplicates)
                    # TODO Improve this. The following is simply a guesstimate
                    # towards which unpacker is actually used. If there are
                    # multiple unpackers eligible for the current file, but
                    # neither unpacks anything, then f.unpacker will be set to
                    # the last available unpacker.
                    f.unpacker = unpacker
                    f.metadata = plugin.get_metadata()
                    if f.children:
                        break
                    # Nothing references files in a failed unpacker's
                    # directories; reclaim them now rather than at close/GC.
                    _cleanup_temp_dirs(f.temp_dirs)

            if f.sha256 not in duplicates:
                duplicates.append(f.sha256)
            else:
                f.duplicate = True

            f.parent = self.f
            ret.append(f)
            if self.f:
                self.f.filepaths.append(f.relapath)
        return ret

    @staticmethod
    def single(f, password, duplicates):
        return Unpacker(None).process([f], duplicates, password)

    def process_directory(self, dirpath, duplicates, password=None):
        """Enumerates a directory and returns data after calling the process
        function. Extracted files are read lazily from `dirpath`, which is
        owned by `self.f` and removed on `self.f.close()` (or on garbage
        collection / interpreter exit)."""
        entries = []
        if duplicates is None:
            duplicates = []

        if not os.listdir(dirpath):
            self.f.mode = "failed"
            self.f.error = "no files extracted"

        for dirpath2, _, filepaths in os.walk(dirpath):
            for filepath in filepaths:
                filepath = os.path.join(dirpath2, filepath)
                entries.append(File(relapath=filepath[len(dirpath) + 1 :], password=password, temp_filepath=filepath))

        if dirpath not in self.f.temp_dirs:
            self.f.temp_dirs.append(dirpath)
        return self.process(entries, duplicates, password)

    def bruteforce(self, passwords, *args, **kwargs):
        if type(passwords) is str:
            passwords = [passwords]
        elif not passwords:
            passwords = []

        for password in iter_passwords():
            if password not in passwords:
                passwords.append(password)

        passwords.insert(0, None)
        for password in passwords:
            value = self.decrypt(password, *args, **kwargs)
            if value:
                return value

    def get_metadata(self):
        return []


class Decoder(object):
    """Abstract class for Decoder engines."""

    # Initiated at runtime - contains each Decoder subclass.
    plugins = {}

    def __init__(self, f, password):
        self.f = f
        self.password = password
        self.init()

    def init(self):
        pass


def _cleanup_temp_dirs(temp_dirs):
    """Removes extraction directories. Module-level (not a bound method) so
    that weakref.finalize does not keep the owning File alive."""
    while temp_dirs:
        d = temp_dirs.pop()
        try:
            shutil.rmtree(d)
        except FileNotFoundError:
            pass
        except OSError as e:
            log.warning("Failed to remove temporary directory %r: %s", d, e)


class File(object):
    """Abstract class for all file operations.

    The `filepath` represents any filepath accessible on the disk.
    The `relapath` is a relative path representative for the archive file.
    The `filename` is the actual filename of the file.
    The `extrpath` determines the extraction path and may be used for read().
    """

    def __init__(
        self,
        filepath=None,
        contents=None,
        relapath=None,
        filename=None,
        mode=None,
        password=None,
        description=None,
        selected=None,
        stream=None,
        platform=None,
        temp_filepath=None,
    ):
        if isinstance(relapath, str):
            try:
                relapath = relapath.encode("utf-8", "surrogateescape")
            except UnicodeEncodeError:
                relapath = relapath.encode("utf-8", "replace")

        if isinstance(filepath, str):
            try:
                filepath = filepath.encode("utf-8", "surrogateescape")
            except UnicodeEncodeError:
                filepath = filepath.encode("utf-8", "replace")

        self.filepath = filepath
        self.relapath = relapath
        self.mode = mode
        self.error = None
        self.description = description
        self.password = password
        self.children = []
        # Extraction directories owned by this file (populated by
        # Unpacker.process_directory). Removed on close(), GC, or exit.
        self.temp_dirs = []
        self._finalizer = weakref.finalize(self, _cleanup_temp_dirs, self.temp_dirs)
        self.duplicate = False
        self.unpacker = None
        self.parent = None
        self.preview = True
        self.metadata = []

        # Extract the filename from any of the available path components.
        self.filename = ntpath.basename(filename or self.relapath or self.filepath or b"").rstrip(b"\x00") or None

        self._contents = contents
        self._package = None
        # Backing file inside a parent's extraction directory. Unlike
        # `filepath` it is not exposed to unpackers/consumers as a stable
        # on-disk location, since it disappears when the parent is closed.
        self._temp_filepath = temp_filepath
        self._platform = platform
        self._selected = selected
        self._sha256 = None
        self._mime = None
        self._magic = None
        self._mime_human = None
        self._magic_human = None
        self._stream = stream
        self._ole = None
        self._ole_tried = False
        self._header = None
        self._scan_buffer = None

        # Filepaths of all child entries if this is an archive.
        self.filepaths = []

    @classmethod
    def from_path(self, filepath, relapath=None, filename=None, password=None):
        return File(filepath=filepath, stream=open(filepath, "rb"), relapath=relapath, filename=filename, password=password)

    def _open_backing(self):
        """Opens the on-disk backing file, or returns None if there is none.

        A missing user-supplied `filepath` raises as usual. A missing
        extraction temp file (its owning parent was closed) yields None, which
        matches the pre-lazy behaviour of a closed child stream.
        """
        if self.filepath:
            return open(self.filepath, "rb")
        if self._temp_filepath:
            try:
                return open(self._temp_filepath, "rb")
            except FileNotFoundError:
                return None
        return None

    def open(self):
        """Returns a new readable binary file object owned by the caller (use
        as a context manager). Streams from disk when the data is only
        file-backed; otherwise wraps the in-memory contents."""
        if self._contents is None:
            fh = self._open_backing()
            if fh is not None:
                return fh
        return io.BytesIO(self.contents or b"")

    def temp_path(self, suffix="", dir=None):
        # TODO Depending on use-case we may not need a full copy. Perhaps
        # abstract away the "if self.f.filepath ... else ..." logic?
        fd, filepath = tempfile.mkstemp(suffix=suffix, dir=dir)
        with os.fdopen(fd, "wb") as dst, self.open() as src:
            shutil.copyfileobj(src, dst)
        return filepath

    @property
    def contents(self):
        if self._contents is None:
            if self._stream is not None:
                self._stream.seek(0)
                self._contents = self._stream.read()
            else:
                fh = self._open_backing()
                if fh is not None:
                    with fh:
                        self._contents = fh.read()
        return self._contents

    @property
    def stream(self):
        """Seekable stream positioned at 0. Returns the caller-supplied stream
        if any; otherwise an in-memory copy. Never opens a long-lived fd."""
        if self._stream is not None:
            self._stream.seek(0)
            return self._stream
        return io.BytesIO(self.contents or b"")

    def _read_head(self, size):
        if self._contents is not None:
            return self._contents[:size]
        if self._stream is not None:
            self._stream.seek(0)
            return self._stream.read(size)
        fh = self._open_backing()
        if fh is None:
            return b""
        with fh:
            return fh.read(size)

    def _read_tail(self, offset, size):
        if self._contents is not None:
            return self._contents[offset : offset + size]
        if self._stream is not None:
            self._stream.seek(offset)
            return self._stream.read(size)
        fh = self._open_backing()
        if fh is None:
            return b""
        with fh:
            fh.seek(offset)
            return fh.read(size)

    @property
    def sha256(self):
        if not self._sha256:
            h = hashlib.sha256()
            if self._contents is not None:
                h.update(self._contents)
            else:
                fh = self._stream
                if fh is not None:
                    fh.seek(0)
                else:
                    fh = self._open_backing()
                if fh is not None:
                    try:
                        for buf in iter(lambda: fh.read(0x10000), b""):
                            h.update(buf)
                    finally:
                        if fh is not self._stream:
                            fh.close()
            self._sha256 = h.hexdigest()
        return self._sha256

    @property
    def header(self):
        if not self._header and self.filesize:
            self._header = self._read_head(1024 * 1024)
        return self._header or b""

    @property
    def scan_buffer(self):
        """Head of the file, for content-sniffing identifiers. Bounded so
        that identification stays cheap on very large files."""
        if self._scan_buffer is None:
            self._scan_buffer = self._read_head(MAX_IDENT_SCAN_SIZE)
        return self._scan_buffer or b""

    def _magic_lookup(self, mime=False):
        res = magic.from_buffer(self.header, mime=mime)
        if res in (None, "", "data", "application/octet-stream"):
            for path in (self.filepath, self._temp_filepath):
                if path and os.path.exists(path):
                    try:
                        file_res = magic.from_file(path, mime=mime)
                        if file_res:
                            return file_res
                    except Exception:
                        pass
            fd = -1
            tmp = None
            try:
                if hasattr(os, "memfd_create"):
                    fd = os.memfd_create("sflock_magic", 0)
                else:
                    tmp = tempfile.TemporaryFile()
                    fd = tmp.fileno()
                head = self.header
                os.write(fd, head)
                total = self.filesize
                if total > len(head):
                    os.ftruncate(fd, total)
                    tail_off = max(len(head), total - 1024 * 1024)
                    tail = self._read_tail(tail_off, total - tail_off)
                    if tail:
                        os.lseek(fd, tail_off, os.SEEK_SET)
                        os.write(fd, tail)
                os.lseek(fd, 0, os.SEEK_SET)
                fd_res = magic.from_descriptor(fd, mime=mime)
                if fd_res:
                    return fd_res
            except Exception:
                pass
            finally:
                if tmp is not None:
                    try:
                        tmp.close()
                    except OSError:
                        pass
                elif fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
        return res

    @property
    def magic(self):
        if not self._magic and self.filesize:
            self._magic = self._magic_lookup(mime=False)
        return self._magic or ""

    @property
    def mime(self):
        if not self._mime and self.filesize:
            self._mime = self._magic_lookup(mime=True)
        return self._mime or ""

    @property
    def magic_human(self):
        if not self._magic_human:
            magic = self.magic or ""
            if "," in magic:
                spl = magic.split(",")
                magic = "%s (%s)" % (spl[0], ",".join(spl[1:3]).strip())

            self._magic_human = magic
        return self._magic_human or ""

    @property
    def mime_human(self):
        if not self._mime_human:
            mime = self.mime or ""
            if "/" in mime:
                mime = mime.split("/", 1)[1]

                if mime.startswith("x-"):
                    mime = mime[2:]

                mime = mime.replace("-", " ")

            self._mime_human = mime
        return self._mime_human or ""

    @property
    def parentdirs(self):
        if not self.relapath:
            return []

        dirname = os.path.dirname(self.relapath.replace(b"\\", b"/"))
        return dirname.split(b"/") if dirname else []

    @property
    def filesize(self):
        if self._contents is not None:
            return len(self._contents)
        if self._stream is not None:
            self._stream.seek(0, os.SEEK_END)
            return self._stream.tell()
        if self.filepath:
            return os.path.getsize(self.filepath)
        if self._temp_filepath:
            try:
                return os.path.getsize(self._temp_filepath)
            except FileNotFoundError:
                return 0
        return 0

    @property
    def package(self):
        if self._package is None:
            self._package = package(self)
        return self._package

    @package.setter
    def package(self, value):
        self._package = value

    @property
    def platform(self):
        if self._platform is None:
            self._platform = platform(self)
        return self._platform

    @platform.setter
    def platform(self, value):
        self._platform = value

    @property
    def selected(self):
        if self._selected is None:
            self._selected = bool(self.package)
        return self._selected

    @selected.setter
    def selected(self, value):
        self._selected = value

    @property
    def extrpath(self):
        ret, child = [], self
        while child.parent:
            ret.insert(0, child.relapath)
            child = child.parent
        return ret

    @property
    def relaname(self):
        if not self.relapath:
            return
        # TODO Strip absolute paths for Windows.
        # TODO Normalize relative paths.
        return self.relapath.lstrip(b"\\/").rstrip(b"\x00")

    @property
    def ole(self):
        if not self._ole_tried:
            try:
                self._ole = olefile.OleFileIO(self.stream)
            except IOError:
                pass
            self._ole_tried = True
        return self._ole

    def close(self):
        """Releases the stream and removes extraction directories for this
        file and its whole subtree.

        Terminal: extracted descendants are backed by files inside those
        directories, so read any `contents` you need *before* calling close().
        Afterwards, un-cached descendants report `contents is None` /
        `filesize == 0`. Streams are closed before directories are removed so
        that rmtree also succeeds on Windows.
        """
        if self._stream:
            self._stream.close()
            self._stream = None
        for child in self.children:
            child.close()
        # Runs _cleanup_temp_dirs once and unregisters the GC/atexit hook.
        self._finalizer()

    def raise_no_ole(self, message):
        if self.ole is None:
            raise UnpackException(message)

    def to_dict(self):
        return {
            "filename": self.filename,
            "relapath": self.relapath,
            "relaname": self.relaname,
            "filepath": self.filepath,
            "extrpath": self.extrpath,
            "parentdirs": self.parentdirs,
            "duplicate": self.duplicate,
            "size": self.filesize,
            "children": [child.to_dict() for child in self.children],
            "type": "container" if self.children else "file",
            "finger": {
                "magic": self.magic,
                "mime": self.mime,
                "mime_human": self.mime_human,
                "magic_human": self.magic_human,
            },
            "password": self.password,
            "sha256": self.sha256,
            "platform": self.platform,
            "package": self.package,
            "selected": self.selected,
            "preview": self.preview,
            "error": self.error,
        }

    def astree(self, finger=True, sanitize=False):
        ret = {
            "duplicate": self.duplicate,
            "password": self.password,
            "filename": self.filename,
            "relapath": self.relapath,
            "relaname": self.relaname,
            "extrpath": self.extrpath,
            "size": self.filesize,
            "platform": self.platform,
            "package": self.package,
            "selected": self.selected,
            "type": "container" if self.children else "file",
            "children": [],
            "preview": self.preview,
            "error": self.error,
        }

        if not sanitize:
            ret["filepath"] = self.filepath

        if finger:
            ret["finger"] = {
                "mime": self.mime,
                "mime_human": self.mime_human,
                "magic": self.magic,
                "magic_human": self.magic_human,
            }

        def findentry(entry, name):
            for idx in range(len(entry)):
                if entry[idx]["filename"] == name:
                    return entry[idx]

            entry.append(
                {
                    "type": "directory",
                    "filename": name,
                    "children": [],
                    "preview": True,
                }
            )
            return entry[-1]

        for child in self.children:
            entry = ret["children"]
            for part in child.parentdirs:
                entry = findentry(entry, part)["children"]
            entry.append(child.astree(finger=finger, sanitize=sanitize))

        return ret

    def extract(self, dirpath, filename=None, preserve=False):
        """Extract one or all files into a directory, note that directory
        hierarchy is by default not preserved with this function."""
        for child in self.children:
            if filename and child.relapath != filename:
                continue

            if not preserve:
                filepath = os.path.join(dirpath, child.filename)
            else:
                filepath = os.path.abspath(os.path.join(dirpath, child.relaname))
                # Avoid path traversal.
                if not filepath.startswith(dirpath):
                    continue
                if not os.path.exists(os.path.dirname(filepath)):
                    os.mkdir(os.path.dirname(filepath))

            with child.open() as src, open(filepath, "wb") as dst:
                shutil.copyfileobj(src, dst, 1024 * 1024)
            child.extract(dirpath, preserve=preserve)

    def read(self, relapath, stream=False):
        """Extract a single file from a possibly nested archive. See also the
        `extrpath` field of an embedded document."""
        if isinstance(relapath, (str, bytes)):
            relapath = (relapath,)

        relapath, nextpath = relapath[0], relapath[1:]
        for child in self.children:
            if child.relapath == relapath:
                if nextpath:
                    return child.read(nextpath)
                return child.stream if stream else child.contents

    def get_child(self, relaname, regex=False):
        if not regex:
            relaname = b"%s$" % re.escape(relaname)

        for child in self.children:
            if child.relaname and re.match(relaname, child.relaname):
                return child
