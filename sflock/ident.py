# Copyright (C) 2017-2018 Jurriaan Bremer.
# This file is part of SFlock - http://www.sflock.org/.
# See the file 'docs/LICENSE.txt' for copying permission.
import os
import re
import zipfile
from collections import OrderedDict

import pefile
from sflock.auxiliary.decode_vbe_jse import decode_file as vbe_decode_file


try:
    import yara_x

    cur_dir = os.path.dirname(os.path.abspath(__file__))

    def _compile_rules(name):
        with open(os.path.join(cur_dir, "data", "yara", name), encoding="utf-8") as fh:
            return yara_x.compile(fh.read())

    shellcode_rules = _compile_rules("shellcodes.yar")
    archives_rules = _compile_rules("archives.yar")
    HAVE_YARA = True
except ImportError:
    HAVE_YARA = False


def _yara_matches(rules, data):
    """Identifiers of rules matching `data`."""
    return {rule.identifier for rule in rules.scan(data).matching_rules}


try:
    from unicorn import Uc, UC_MODE_32, UC_MODE_64, UC_ARCH_X86, UC_HOOK_CODE, unicorn
    from unicorn.x86_const import UC_X86_REG_ESP

    HAVE_UNICORN = True
except ImportError:
    HAVE_UNICORN = False

shellcode_code_base = 0x100000
shellcode_threshold = 0x100
shellcode_limit = 0x100000

file_extensions = OrderedDict(
    [
        ("access", (b".accdr",)),
        ("msi", (b".msi", b".msp", b".appx")),
        ("msix", (b".msix", b".msixbundle")),
        ("pub", (b".pub",)),
        ("doc", (b".doc", b".dot", b".docx", b".dotx", b".docm", b".dotm", b".docb", b".rtf", b".mht", b".mso", b".wbk", b".wiz")),
        (
            "xls",
            (
                b".xls",
                b".xlt",
                b".xlm",
                b".xlsx",
                b".xltx",
                b".xlsm",
                b".xltm",
                b".xlsb",
                b".xla",
                b".xlam",
                b".xll",
                b".xlw",
                b".slk",
                b".csv",
            ),
        ),
        (
            "ppt",
            (
                b".ppt",
                b".ppa",
                b".pot",
                b".pps",
                b".pptx",
                b".pptm",
                b".potx",
                b".potm",
                b".ppam",
                b".ppsx",
                b".ppsm",
                b".sldx",
                b".sldm",
            ),
        ),
        ("jar", (b".jar",)),
        # ("rar", (b".rar",)),
        ("reg", (b".reg",)),
        ("swf", (b".swf", b".fws")),
        ("python", (b".py", b".pyc", b".pyw")),
        ("ps1", (b".ps1",)),
        # ("msg", (b".msg",, b".rpmsg")),
        # ("eml", (b".eml", b".ics")),
        ("js", (b".js", b".jse")),
        ("nodejs", (b".mjs", b".cjs")),
        ("ie", (b".url")),
        ("html", (b"html")),  # b".htm")),
        ("xps", (b".xps",)),
        ("hta", (b".hta",)),
        ("mht", (b".mht",)),
        ("lnk", (b".lnk",)),
        ("chm", (b".chm",)),
        ("hwp", (b".hwp", b".hwpx", b".hwt", b".hml")),
        ("inp", (b".inp", b".int")),
        ("xslt", (b".xsl", b".xslt")),
        ("wsf", (b".wsf",)),
        ("pdf", (b".pdf",)),
        ("vbs", (b".vbs", b".vbe")),
        ("msbuild", (b".csproj", b".vbproj", b".vcxproj", b".dbproj", b".fsproj")),
        ("zip", (b".zip",)),
        ("cpl", (b".cpl",)),
        ("ichitaro", (b".jtd", b".jtdc", b".jttc", b".jtt")),
        ("inf", (b".inf",)),
        ("one", (b".one", b".onetoc2")),
        ("zpaq", (b".zpaq",)),
        ("pgp", (b".gpg", b".pgp")),
    ]
)

trusted_archive_mimes = OrderedDict(
    [
        ("application/x-iso9660-image", "iso"),
    ]
)

mimes = OrderedDict(
    [
        ("application/x-lzh-compressed", "lzh"),
        ("application/x-iso9660-image", "iso"),
        ("application/zip", "zip"),
        ("application/gzip", "gzip"),
        ("text/x-python", "py"),
        ("application/x-rar", "rar"),
        ("application/x-7z-compressed", "7z"),
        ("application/zlib", "7z"),
        ("application/x-bzip2", "bzip2"),
        ("application/x-tar", "tar"),
        ("application/java-archive", "jar"),
        ("application/x-dosexec", "exe"),
        ("application/vnd.ms-cab-compressed", "cab"),
        ("application/pdf", "pdf"),
        ("application/x-setupscript", "inf"),
        ("text/html", "html"),
    ]
)

trusted_archive_magics = OrderedDict(
    [
        ("ISO 9660", "iso"),
    ]
)

exec_magics = OrderedDict(
    [
        ("PE32 executable (DLL)", "dll"),
        ("PE32+ executable (DLL)", "dll"),
        ("MS-DOS executable PE32 executable (DLL)", "dll"),
        ("PE32 executable", "exe"),
        ("PE32+ executable", "exe"),
        ("MS-DOS executable, MZ for MS-DOS", "exe"),
    ]
)

magics = OrderedDict(
    [
        # ToDo msdos
        ("ACE archive data", "ace"),
        ("PE32 executable (DLL)", "dll"),
        ("PE32+ executable (DLL)", "dll"),
        ("MS-DOS executable PE32 executable (DLL)", "dll"),
        ("PE32 executable", "exe"),
        ("PE32+ executable", "exe"),
        ("MS-DOS executable, MZ for MS-DOS", "exe"),
        ("Microsoft PowerPoint", "ppt"),
        ("Microsoft Office Excel", "xls"),
        ("Microsoft Excel", "xls"),
        ("Rich Text Format", "doc"),
        ("Microsoft Office Word", "doc"),
        ("Microsoft Word", "doc"),
        ("Microsoft OOXML", "doc"),
        # ("MIME entity", "doc"),
        ("Microsoft Disk Image", "vhd"),
        ("PDF document", "pdf"),
        ("Windows imaging (WIM) image", "wim"),
        ("Nullsoft Installer", "nsis"),
        ("MSI Installer", "msi"),
        ("Java Jar", "jar"),
        ("Java archive", "jar"),
        ("RAR archive", "rar"),
        ("Macromedia Flash", "swf"),
        ("Python script", "python"),
        ("MS Windows 95 Internet shortcut", "html"),
        ("Windows URL shortcut", "html"),
        ("MS Windows shortcut", "lnk"),
        ("MS Windows HtmlHelp Data", "chm"),
        ("Hangul (Korean) Word Processor File", "hwp"),
        ("XSL stylesheet", "xslt"),
        # ("RFC 822 mail", "eml"),
        # ("old news", "eml"),
        # ("mail forwarding", "eml"),
        # ("smtp mail", "eml"),
        # ("news", "eml"),
        # ("news or mail", "eml"),
        # ("saved news", "eml"),
        # ("MIME entity", "eml"),
        # ("rpmsg Restricted Permission Message", "msg"),
        ("Java Jar archive", "jar"),
        ("META-INF/MANIFEST.MF", "jar"),
        ("Java Jar file data (zip)", "jar"),
        ("Java archive data (JAR)", "jar"),
        ("HTML", "html"),
        ("ZPAQ file", "zpaq"),
        # https://github.com/file/file/blob/master/magic/Magdir/pgp
        ("PGP ", "pgp"),
    ]
)


def is_executable(f):
    return f.header.startswith((b"MZ", b"\x7fELF"))


def have_enough_memory_for_unicorn():
    """
    Avoid unicorn calling exit(1) due to memory leak.
    - https://github.com/unicorn-engine/unicorn/issues/1766
    - https://github.com/unicorn-engine/unicorn/pull/1629
    """
    try:
        from mmap import mmap, MAP_ANON, MAP_PRIVATE, PROT_EXEC, PROT_READ, PROT_WRITE

        mm = mmap(
            -1,
            1024 * 1024 * 1024,
            MAP_PRIVATE | MAP_ANON,
            PROT_WRITE | PROT_READ | PROT_EXEC,
        )
        mm.close()
        return True
    except OSError:
        return False


def detect_shellcode(f):

    if f.contents[6:10] == b"JFIF":
        return
    """
    if HAVE_YARA:
        if _yara_matches(shellcode_rules, f.contents):
            return "Shellcode"
    """
    global shellcode_count32, shellcode_count64, shellcode_last_address
    shellcode_count32 = 0
    shellcode_count64 = 0
    shellcode_last_address = 0

    if not HAVE_UNICORN:
        return False

    if not have_enough_memory_for_unicorn():
        print("not enough memory for unicorn")
        return False

    emulate(f.contents, UC_MODE_64)
    if shellcode_last_address - shellcode_code_base < shellcode_threshold:
        shellcode_count64 = 0
    last_address = 0
    emulate(f.contents, UC_MODE_32)
    if last_address - shellcode_code_base < shellcode_threshold:
        shellcode_count32 = 0
    if shellcode_count64 > shellcode_threshold and shellcode_count64 > shellcode_count32:
        return "Shellcode_x64"
    elif shellcode_count32 > shellcode_threshold and shellcode_count32 > shellcode_count64:
        return "Shellcode"
    return False


def hook_instr(uc, address, size, mode):
    global shellcode_count32, shellcode_count64, shellcode_last_address
    if mode == UC_MODE_32:
        shellcode_count32 += 1
    elif mode == UC_MODE_64:
        shellcode_count64 += 1
    shellcode_last_address = address


def emulate(data, mode):
    try:
        stack = 0x90000
        uc = Uc(UC_ARCH_X86, mode)
        uc.mem_map(stack, 0x1000 * 10)
        uc.mem_map(shellcode_code_base, 0x100000)
        uc.mem_write(shellcode_code_base, data)
        uc.reg_write(UC_X86_REG_ESP, stack + 0x1000)
        uc.hook_add(UC_HOOK_CODE, hook_instr, user_data=mode)
        uc.emu_start(shellcode_code_base, shellcode_code_base + len(data), 0, shellcode_limit)
    except unicorn.UcError:
        pass


def inp(f):
    if b"InPage Arabic Document" in f.contents:
        return "inp"


def mso(f):
    if b"mso-application" in f.contents and b"Word.Document" in f.contents:
        return "doc"


def sct(f):
    if f.filename and f.filename.endswith(b".sct"):
        if re.search(rb"(?is)<\?XML.*?<scriptlet.*?<registration", f.contents):
            return "sct"
        else:
            return "hta"


def xxe(f):
    STRINGS = [
        b"XXEncode",
        b"begin",
        b"+",
    ]

    found = 0
    for string in STRINGS:
        found += f.contents.count(string)

    if found >= 300 and b"XXEncode" in f.contents and b"begin" in f.contents:
        return "xxe"


def hta(f):
    STRINGS = [
        b"<head",
        b"<title",
        b"<body",
        b"SINGLEINSTANCE",
        b"<script",
        b"<input",
        b"WINDOWSTATE",
        b"APPLICATIONNAME",
        b"SCROLL",
        b"</",
    ]

    MANDATORY_STRINGS = [b"HTA:APPLICATION", b"<head", b"<body"]

    # Make sure all mandatory strings are found
    for string in MANDATORY_STRINGS:
        if string not in f.contents:
            return

    found = 0
    for string in STRINGS:
        found += f.contents.count(string)

    if found >= 10:
        return "hta"


def office_one(f):
    if f.contents.startswith(b"\xE4\x52\x5C\x7B\x8C\xD8\xA7\x4D\xAE\xB1\x53\x78\xD0\x29\x96\xD3"):
        return "one"


def office_webarchive(f):
    STRINGS = [
        b"<o:Pages>",
        b"<o:DocumentProperties>",
        b"<o:Words>",
        b"<o:Characters>",
        b"<o:Lines>",
        b"<o:Paragraphs>",
        b"Content-Location:",
        b"Content-Transfer-Encoding:",
        b"Content-Type:",
        b"<o:OfficeDocumentSettings>",
    ]

    MANDATORY_STRINGS = [
        b"MIME-Version:",
        b"------=_NextPart_",
        b"<w:WordDocument>",
        b"text/html",
    ]

    # Make sure all mandatory strings are found
    for string in MANDATORY_STRINGS:
        if string not in f.contents:
            return

    found = 0
    for string in STRINGS:
        found += f.contents.count(string)

    if found >= 10:
        return "doc"


def office_activemime(f):
    if f.contents.startswith((b"QWN0aXZlTWltZQ", b"ActiveMime")):
        return "doc"


def msix(f):
    if not f.scan_buffer.startswith(b"PK"):
        return
    try:
        with f.open() as fh:
            names = zipfile.ZipFile(fh).namelist()
    except Exception:
        return
    basenames = {name.rsplit("/", 1)[-1] for name in names}
    if {"Registry.dat", "AppxManifest.xml"} <= basenames or "AppxBundleManifest.xml" in basenames:
        return "msix"


def office_zip(f):
    if not f.get_child(b"[Content_Types].xml"):
        return

    if f.get_child(b"workbook.bin"):
        return "xls"

    # Shortcut for PowerPoint files.
    if f.get_child(b"ppt/presentation.xml"):
        return "ppt"

    if not f.get_child(b"docProps/app.xml"):
        return

    packages = {
        b"Microsoft Office Word": "doc",
        b"Microsoft Excel": "xls",
    }

    application = re.search(b"<application>(.*)</application>", f.read(b"docProps/app.xml"), re.I)
    if not application:
        return

    return packages.get(application.group(1))


def office_ole(f):
    files = f.ole and f.ole.listdir() or []
    if ["WordDocument"] in files:
        return "doc"
    if ["Workbook"] in files:
        return "xls"


def powershell(f):
    POWERSHELL_STRS = [
        b"$PSHOME",
        b"Get-WmiObject",
        b"Write-",
        b"new-object",
        b"Start-Process",
        b"Copy-Item",
        b"Set-ItemProperty",
        b"Select-Object",
        b"Set-StrictMode",
    ]

    found = 0
    for s in POWERSHELL_STRS:
        if s in f.contents:
            found += 1

    if found > 1:
        return "ps1"

# Each pattern is paired with the literal substring(s) that must be present
# for it to have any chance of matching. Most of these patterns are \b-anchored,
# which defeats re's literal-prefix optimization and makes them scan at ~60
# MB/s instead of the ~3500 MB/s of a plain substring search; gating on the
# (much cheaper) literal first avoids running the regex at all on the
# overwhelming majority of non-matching content.
nodejs_patterns = {
    "Explicit Directives (Highest Confidence)": [
        # Catches #!/usr/bin/env node
        ((b"node",), rb"^#!.*\bnode\b"),
        # Catches import ... from 'node:fs' or 'node:child_process'
        ((b"node:",), rb"['\"]node:[a-zA-Z_\/]+['\"]"),
    ],

    "Module Imports": [
        # Catches require('child_process') OR from 'child_process'
        ((b"child_process",), rb"(?:require\s*\(|from\s+)['\"]child_process['\"]"),
        # Catches require('fs'), require('fs/promises'), from 'fs', etc.
        ((b"'fs", b'"fs', b"'path", b'"path'), rb"(?:require\s*\(|from\s+)['\"](fs|fs\/promises|path)['\"]"),
        # Catches require('net'), require('os'), require('dgram'), etc.
        (
            (b"'net", b'"net', b"'os", b'"os', b"'dgram", b'"dgram', b"'dns", b'"dns', b"'tls", b'"tls', b"'http", b'"http'),
            rb"(?:require\s*\(|from\s+)['\"](net|os|dgram|dns|tls|http|https)['\"]",
        ),
    ],

    "Core Globals": [
        # Robust process detection
        ((b"process.",), rb"\bprocess\.(env|argv|cwd|exit|platform|versions|nextTick)\b"),
        ((b"global.",), rb"\bglobal\.(?!\.)"),
        # Legacy Buffer usage
        ((b"Buffer.",), rb"\bBuffer\.(from|alloc|allocUnsafe|concat)\b"),
        ((b"__dirname",), rb"\b__dirname\b"),
        ((b"__filename",), rb"\b__filename\b"),
    ],

    "System Execution (Critical)": [
        # Bare calls only (destructured from child_process): a member call
        # such as JScript's regex.exec( says nothing about Node.
        ((b"spawn(",), rb"(?<![.\w$])spawn\("),
        ((b"exec(",), rb"(?<![.\w$])exec\("),
        ((b"execSync(",), rb"(?<![.\w$])execSync\("),
        ((b"fork(",), rb"(?<![.\w$])fork\("),
    ],

    "File System Access": [
        ((b"fs.readFile",), rb"\bfs\.readFile"),
        ((b"fs.writeFile",), rb"\bfs\.writeFile"),
        ((b"fs.promises.",), rb"\bfs\.promises\."),
    ],

    "Networking & OS": [
        ((b"net.createServer",), rb"\bnet\.createServer"),
        ((b"net.connect",), rb"\bnet\.connect"),
        ((b"os.cpus",), rb"\bos\.cpus"),
        ((b"os.userInfo",), rb"\bos\.userInfo"),
        ((b"os.networkInterfaces",), rb"\bos\.networkInterfaces"),
    ],

    "Module System": [
        # CommonJS exports (Node specific vs Browser ES modules)
        ((b"module.exports",), rb"\bmodule\.exports\b"),
        ((b"exports.",), rb"\bexports\.\w+\s*="),
    ],
}
# Categories whose match immediately identifies Node.js without a second API hit.
_NODEJS_DECISIVE_CATEGORIES = frozenset({"Explicit Directives (Highest Confidence)", "Module Imports"})

nodejs_compiled_patterns = {}
for category, patterns in nodejs_patterns.items():
    nodejs_compiled_patterns[category] = [(literals, re.compile(p)) for literals, p in patterns]

# Windows Script Host objects. Node.js has none of them, so a script using
# them needs wscript/cscript unless it loads Node modules (see nodejs()).
WSH_MARKERS = (b"WScript.", b"GetObject(")
_WSH_ACTIVEX_RE = re.compile(rb"\bActiveXObject\s*\(")


def wsh_script(f):
    buf = f.scan_buffer
    return any(marker in buf for marker in WSH_MARKERS) or (
        b"ActiveXObject" in buf and _WSH_ACTIVEX_RE.search(buf) is not None
    )


_JS_SHEBANG_RE = re.compile(rb"^#!\s*(?:\S+/env\s+(?:-\S+\s+)*)?(?:\S*/)?(bun|deno|node)\b")
_JS_SHEBANG_RUNTIMES = {b"bun": "bun", b"deno": "deno", b"node": "nodejs"}


def _js_shebang(buf):
    if not buf.startswith(b"#!"):
        return None
    match = _JS_SHEBANG_RE.match(buf.split(b"\n", 1)[0][:256])
    if match:
        return _JS_SHEBANG_RUNTIMES[match.group(1)]
    return None


# Bun and Deno globals and module imports, which Node lacks:
# (runtime, literal, global API pattern, literal, import pattern).
bun_deno_patterns = (
    (
        "bun",
        b"Bun.",
        re.compile(rb"(?:(?<![.\w$])|(?<=\bglobalThis\.))Bun\.(\w+)"),
        b"bun",
        re.compile(rb"(?:require\s*\(|\bimport\s*\(|\b(?:import|from)\s*)['\"]bun(?::\w+)?['\"]"),
    ),
    (
        "deno",
        b"Deno.",
        re.compile(rb"(?:(?<![.\w$])|(?<=\bglobalThis\.))Deno\.(\w+)"),
        b"jsr:",
        re.compile(rb"(?:\bimport\s*\(|\b(?:import|from)\s*)['\"]jsr:[^'\"\s]+['\"]"),
    ),
)
# Libraries that run anywhere check for the runtime or read basic host info with these.
bun_deno_feature_checks = {
    b"version",
    b"build",
    b"revision",
    b"noColor",
    b"env",
    b"args",
    b"argv",
    b"stdout",
    b"stderr",
    b"stdin",
    b"cwd",
    b"pid",
    b"main",
}


def bun_deno(f):
    buf = f.scan_buffer
    if not buf or b"\x00" in buf[:4096]:
        return

    shebang = _js_shebang(buf)
    if shebang == "nodejs":
        return
    if shebang:
        return shebang

    # Two different APIs, or an import of a runtime module.
    for runtime, api_literal, api, import_literal, imports in bun_deno_patterns:
        score = 0
        if api_literal in buf:
            score += len(set(api.findall(buf)) - bun_deno_feature_checks)
        if import_literal in buf and imports.search(buf):
            score += 2
        if score >= 2:
            return runtime


def nodejs(f):
    buf = f.scan_buffer
    if not buf or b"\x00" in buf[:4096]:
        return

    # Loading a Node module (node shebang, node: specifier, require/import of
    # a builtin) settles it: JScript can't, even a Node dropper carrying a WSH
    # payload as a string. Otherwise two other Node APIs are needed - a JScript
    # helper named exec( or a UMD global. wrapper alone is not Node - and no
    # WSH objects.
    wsh = wsh_script(f)
    apis = 0
    for category, pattern_list in nodejs_compiled_patterns.items():
        decisive = category in _NODEJS_DECISIVE_CATEGORIES
        for literals, pattern in pattern_list:
            if not any(literal in buf for literal in literals) or not pattern.search(buf):
                continue
            if decisive:
                return "nodejs"
            apis += 1
            if apis >= 2 and not wsh:
                return "nodejs"


browser_patterns = {
    "DOM": [
        ((b"window",), rb"\bwindow\b"),
        ((b"document",), rb"\bdocument\b"),
        ((b"navigator",), rb"\bnavigator\b"),
        ((b"screen",), rb"\bscreen\b"),
        ((b"location.",), rb"\blocation\.(?:href|hostname|search)\b"),
    ],
    "APIs": [
        ((b"XMLHttpRequest",), rb"\bXMLHttpRequest\b"),
        ((b"fetch",), rb"\bfetch\b"),
        ((b"localStorage",), rb"\blocalStorage\b"),
        ((b"sessionStorage",), rb"\bsessionStorage\b"),
        ((b"AudioContext",), rb"\bAudioContext\b"),
        ((b"webkitAudioContext",), rb"\bwebkitAudioContext\b"),
        ((b"HTMLCanvasElement",), rb"\bHTMLCanvasElement\b"),
        ((b"Notification",), rb"\bNotification\b"),
        ((b"addEventListener",), rb"\baddEventListener\b"),
        ((b"querySelector",), rb"\bquerySelector\b"),
        ((b"createElement",), rb"\bcreateElement\b"),
        ((b"appendChild",), rb"\bappendChild\b"),
        ((b"postMessage",), rb"\bpostMessage\b"),
        ((b"srcdoc",), rb"\bsrcdoc\b"),
        ((b"execCommand",), rb"\bexecCommand\b"),
        ((b"cookie",), rb"\bcookie\b"),
        ((b"history",), rb"\bhistory\b"),
    ]
}

wsh_patterns = {
    "WSH": [
        ((b"WScript",), rb"\bWScript\b"),
        ((b"ActiveXObject",), rb"\bActiveXObject\b"),
        ((b"CreateObject",), rb"WScript\.CreateObject"),
        ((b"Shell",), rb"WScript\.Shell"),
        ((b"FileSystemObject",), rb"Scripting\.FileSystemObject"),
        ((b"Echo",), rb"WScript\.Echo"),
        ((b"Quit",), rb"WScript\.Quit"),
        ((b"Sleep",), rb"WScript\.Sleep"),
        ((b"Arguments",), rb"WScript\.Arguments"),
        ((b"ADODB.Stream", b"adodb.stream"), rb"ADODB\.Stream"),
        ((b"MSXML2.XMLHTTP", b"msxml2.xmlhttp"), rb"MSXML2\.XMLHTTP"),
    ]
}

obfuscation_patterns = {
    "Obfuscation": [
        ((b"fromCharCode",), rb"String\.fromCharCode"),
        ((b" ^ ",), rb"\s\^\s"),
        ((b"unescape",), rb"unescape\s*\("),
        ((b"atob",), rb"atob\s*\("),
        ((b"btoa",), rb"btoa\s*\("),
        ((b"TextDecoder",), rb"TextDecoder"),
        ((b"eval",), rb"eval\s*\("),
        ((b"Function",), rb"Function\s*\("),
    ]
}

browser_compiled_patterns = {}
for category, patterns in browser_patterns.items():
    browser_compiled_patterns[category] = [(literals, re.compile(p, re.IGNORECASE)) for literals, p in patterns]

wsh_compiled_patterns = {}
for category, patterns in wsh_patterns.items():
    wsh_compiled_patterns[category] = [(literals, re.compile(p, re.IGNORECASE)) for literals, p in patterns]

obfuscation_compiled_patterns = {}
for category, patterns in obfuscation_patterns.items():
    obfuscation_compiled_patterns[category] = [(literals, re.compile(p, re.IGNORECASE)) for literals, p in patterns]

def javascript_runtime_analyze(f, include_browser=True):
    buf = f.scan_buffer
    if not buf:
        return {}

    buf_lower = buf.lower()
    scores = {"Browser": 0, "NodeJS": 0, "WSH": 0}

    # 1. NodeJS score
    for category, pattern_list in nodejs_compiled_patterns.items():
        for literals, pattern in pattern_list:
            if not any(literal in buf for literal in literals):
                continue
            matches = pattern.findall(buf)
            if matches:
                scores["NodeJS"] += len(matches)

    # 2. Browser score
    if include_browser:
        for category, pattern_list in browser_compiled_patterns.items():
            for literals, pattern in pattern_list:
                # We lowercase the buffer for literals if we are case-insensitive, but it's okay standard literals are case matching mostly
                # wait, pattern is ignorecase, we can just check ignorecase literals
                if not any(literal.lower() in buf_lower for literal in literals):
                    continue
                matches = pattern.findall(buf)
                if matches:
                    scores["Browser"] += len(matches)

    # 3. WSH score
    for category, pattern_list in wsh_compiled_patterns.items():
        for literals, pattern in pattern_list:
            if not any(literal.lower() in buf_lower for literal in literals):
                continue
            matches = pattern.findall(buf)
            if matches:
                scores["WSH"] += len(matches)

    # 4. Obfuscation detection
    obf_detected = False
    for category, pattern_list in obfuscation_compiled_patterns.items():
        for literals, pattern in pattern_list:
            if not any(literal.lower() in buf_lower for literal in literals):
                continue
            if pattern.search(buf):
                obf_detected = True
                break
        if obf_detected:
            break

    # 5. Determine primary target environment
    total_score = sum(scores.values())
    if total_score == 0:
        target_env = "Universal"
        confidence = "High" if len(buf.strip()) > 0 else "Low"
    else:
        primary_env = max(scores, key=scores.get)
        ratio = float(scores[primary_env]) / total_score
        confidence = "High" if ratio >= 0.7 else "Moderate"
        target_env = primary_env

    return {
        "target_environment": target_env,
        "confidence": confidence,
        "scores": scores,
        "obfuscation_detected": obf_detected,
    }

autoit_patterns = {
    # Word boundaries matter: "EndFunc"/"SetError" etc. are substrings of
    # unrelated identifiers like "appendFunction"/"resetError".
    "Func Block Syntax": rb"\bEndFunc\b",
    "AutoIt-only Builtins": (
        rb"\b(?:DllStruct(?:Create|SetData|GetData)|FileInstall|"
        rb"AdlibRegister|HotKeySet|StringToBinary|BinaryToString|SetError)\b"
    ),
    "Macro Syntax": (
        rb"@(?:(?:Temp|Script|Windows|System|AppData|ProgramFiles)Dir|Comspec|OSVersion)\b"
    ),
}
autoit_compiled_patterns = {category: re.compile(pattern, re.I) for category, pattern in autoit_patterns.items()}


def autoit(f):
    """Detect decompiled/plaintext AutoIt v3 source regardless of extension."""
    if not f.contents:
        return

    # Limit both checks to the first 2MB. This safely covers large PE stubs (which contain the AU3!EA06 overlay) 
    # and heavily padded raw scripts, while preventing CPU exhaustion on huge files.
    content_slice = f.contents[:2097152]
    if content_slice.startswith(b"AU3!EA06") or (content_slice.startswith(b"MZ") and b"AU3!EA06" in content_slice):
        return "autoit"

    hits = sum(1 for pattern in autoit_compiled_patterns.values() if pattern.search(content_slice))

    if hits >= 2:
        return "autoit"


def javascript(f):
    buf = f.scan_buffer
    if not buf:
        return

    # Reject obvious binary formats early
    if buf.startswith((b"PK\x03\x04", b"MZ", b"\x7fELF", b"Rar!", b"7z\xbc\xaf\x27\x1c", b"\xd0\xcf\x11\xe0")):
        return

    # Text, not a binary that happens to contain a few of the strings below.
    if b"\x00" in buf[:4096]:
        return

    analysis = javascript_runtime_analyze(f, include_browser=False)
    js_score = 0
    obf = False

    if analysis:
        # Browser patterns are common English words (window, history,
        # cookie...), so they are not evidence of a script on their own.
        scores = analysis.get("scores", {})
        js_score = scores.get("NodeJS", 0) + scores.get("WSH", 0)
        obf = analysis.get("obfuscation_detected")

    JS_STRS = [
        b"var ",
        b"function ",
        b"eval",
        b" true",
        b" false",
        b" null",
        b"Math",
        b"alert(",
        b"charAt",
        b"decodeURIComponent",
        b"charCodeAt",
        b"toString",
    ]

    found = 0
    for s in JS_STRS:
        if s in buf:
            found += 1

    # Heuristic: require a combination of basic javascript strings AND runtime APIs, or a strong match from either.
    if found >= 5:
        return "js"
    if js_score >= 3:
        return "js"
    if found >= 2 and js_score >= 1:
        return "js"
    if obf and (found >= 2 or js_score >= 1):
        return "js"


def wsf(f):
    match = re.search(rb'<script\s+language="(J|VB|Perl)Script"', f.contents, re.I)
    if match:
        return "wsf"


def pub(f):
    PUB_STRS = [
        b"Microsoft Publisher",
        b"MSPublisher",
    ]
    found = 0
    for s in PUB_STRS:
        if s in f.contents:
            found += 1

    if found >= 1:
        return "pub"


def visualbasic(f):
    VB_STRS = [
        b"Dim ",
        b"\x00D\x00i\x00m\x00 ",
        b"dim ",
        b" \x00d\x00i\x00m\x00 ",
        b"Set ",
        b"Attribute ",
        b"Public ",
        b"If",
        b"Else",
        b"End If",
        b"End Function",
        b"End Sub",
        b"VBA",
        b"On Error",
    ]

    found = 0
    for s in VB_STRS:
        if s in f.contents:
            found += 1

    if found > 5:
        return "vbs"
    return


def java(f):
    if not f.get_child(b"META-INF/MANIFEST.MF") and b"META-INF/MANIFEST.MF" not in f.contents:
        return
    if f.get_child(b"AndroidManifest.xml"):
        return
    return "jar"


def android(f):
    if not f.get_child(b"AndroidManifest.xml"):
        return
    if not f.get_child(b"classes.dex"):
        return
    return "apk"


def dmg(f):
    if any([child.magic == "AppleDouble encoded Macintosh file" for child in f.children or []]):
        return "dmg"


def vbe_jse(f):
    if b"#@~^" in f.contents[:100]:
        data = vbe_decode_file("", f.contents)
        if data:
            if re.findall(rb"\s?Dim\s", data, re.I) or re.findall(rb"\s\x00D\x00i\x00m\x00\s", data, re.I):
                return "vbs"
            else:
                return "js"
        else:
            return "vbejse"


def udf(f):
    if HAVE_YARA:
        if "archive_udf" in _yara_matches(archives_rules, f.header):
            return "udf"


def inf(f):
    STRINGS = [
        # b"[version]",
        b"Signature=",
        b"AdvancedINF=",
        b"[DefaultInstall_SingleUser]",
        b"[DefaultInstall]",
    ]

    found = 0
    for string in STRINGS:
        found += f.contents.count(string)

    if found >= 3:
        return "inf"


def identify(f, check_shellcode: bool = False):
    if not f.header:
        return

    if is_executable(f):
        # to reduce number of checks
        for magic_types in exec_magics:
            if f.magic.startswith(magic_types):
                # MS-DOS executable PE32 executable (DLL) (GUI) Intel 80386, for MS Windows
                #   MZ for MS-DOS -> MS-DOS executable
                #       MZ for MS-DOS -> but is DLL
                package = exec_magics[magic_types]
                if package in ("exe", "dll"):
                    pe = pefile.PE(data=f.header, fast_load=True)
                    return "dll" if pe.is_dll() else "exe"
        return None

    if f.filename:
        filename = f.filename.lower()
        for package, extensions in file_extensions.items():
            if filename.endswith(extensions) and not f.header.startswith(b"MZ"):
                # .jse is encoded JScript, which only wscript can run.
                if package in ("js", "nodejs") and not filename.endswith(b".jse"):
                    runtime = bun_deno(f)
                    if runtime:
                        return runtime
                if package == "js" and filename.endswith(b".js") and nodejs(f):
                    return "nodejs"
                return package

    for identifier in identifiers_special:
        package = identifier(f)
        if package:
            return package

    # Trusted mimes and magics should be applied before identifiers which could run on files within archives
    if f.mime in trusted_archive_mimes:
        if f.mime == "application/zip" and not java(f):
            return trusted_archive_mimes[f.mime]
        else:
            return trusted_archive_mimes[f.mime]

    for magic_types in trusted_archive_magics:
        if f.magic.startswith(magic_types):
            return trusted_archive_magics[magic_types]

    for identifier in identifiers:
        package = identifier(f)
        if package:
            return package

    for magic_types in magics:
        if f.magic.startswith(magic_types):
            # MS-DOS executable PE32 executable (DLL) (GUI) Intel 80386, for MS Windows
            #   MZ for MS-DOS -> MS-DOS executable
            #       MZ for MS-DOS -> but is DLL
            package = magics[magic_types]
            if package in ("exe", "dll"):
                pe = pefile.PE(data=f.header, fast_load=True)
                return "dll" if pe.is_dll() else "exe"
            return magics[magic_types]
    if f.mime in mimes:
        return mimes[f.mime]

    if check_shellcode:
        return detect_shellcode(f)


identifiers_special = [
    msix,
]

identifiers = [
    udf,
    dmg,
    office_zip,
    office_ole,
    office_one,
    office_webarchive,
    office_activemime,
    hta,
    autoit,
    powershell,
    bun_deno,
    nodejs,
    visualbasic,
    javascript,
    android,
    java,
    wsf,
    xxe,
    pub,
    vbe_jse,
    sct,
    inp,
    inf,
]
