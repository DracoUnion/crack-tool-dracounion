#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
wizcrypto — 统一 Python CLI 密码学工具箱 (pure stdlib)
==================================================

把 crack-tool-py 里分散的密码学工具汇总到单一 CLI, 按子命令组织.

涵盖功能域 (对应 crack-tool-py 工具):
  哈希/校验:        PYG密码学综合工具 / Hash文件校验器 / keygencreator
                    -> md5/sha1/sha224/sha256/sha384/sha512/sha3_*/blake2*/adler32/crc32
                    -> filehash (流式文件哈希)
  编码:             base64 / hex (enc/dec)
  对称加密:         DES-ECB (pygkeygenmaker / keygencreator, 纯标准库)
                    AES (PYG, ecb/cbc/cfb/ofb/ctr, 可选 cryptography 库)
  非对称/数学:      RSA 模幂 (base^exp mod mod)
  密钥生成模板:     keygencreator (INI key=value + embedded python)
                    pygkeygenmaker (.pykg Pascal 子集解释器)
  PE 签名扫描:      Hash&CryptoDetector (编译器/壳/保护/加密特征)
  自测:             selftest (MD5/Base64/DES/SAR-SAL 标准向量)

用法:
  python -m wizcrypto <子命令> [参数] [选项]
  python -m wizcrypto --help
  python -m wizcrypto <子命令> --help

示例:
  python -m wizcrypto md5 "hello"
  python -m wizcrypto hash sha256 @setup.exe
  python -m wizcrypto filehash md5 a.exe b.exe
  python -m wizcrypto base64 enc "Man"
  python -m wizcrypto hex dec 4d616e
  python -m wizcrypto des enc "HelloPYG" PYG
  python -m wizcrypto des dec 85E813540F0AB405 133457799BBCDFF1
  python -m wizcrypto rsa modpow 5 13 23
  python -m wizcrypto aes enc 0123456789abcdef0123456789abcdef "Hello" --key-format hex
  python -m wizcrypto keygen tpl.ini --name Alice
  python -m wizcrypto run script.py --name Bob --count 3
  python -m wizcrypto info tpl.ini
  python -m wizcrypto scan suspicious.exe --deep --json
  python -m wizcrypto selftest

输入约定: 文本参数若以 "@" 开头, 则从该文件读取原始字节 (如 @setup.exe).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Callable, Dict, List, Optional

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

_HERE = os.path.dirname(os.path.abspath(__file__))
_PARENT = os.path.dirname(_HERE)
if _PARENT not in sys.path:
    sys.path.insert(0, _PARENT)

from wizcrypto import (  # noqa: E402
    EXIT_FAILURE, EXIT_SUCCESS, EXIT_USAGE, __version__,
)
from wizcrypto import crypto as crypto_mod  # noqa: E402
from wizcrypto import aes as aes_mod  # noqa: E402
from wizcrypto import filehash as filehash_mod  # noqa: E402
from wizcrypto import scan as scan_mod  # noqa: E402
from wizcrypto import templates as templates_mod  # noqa: E402
from wizcrypto import pascal as pascal_mod  # noqa: E402


# --------------------------------------------------------------------------- #
# 输出辅助
# --------------------------------------------------------------------------- #
def _print(obj: Any, as_json: bool = False) -> None:
    if as_json:
        print(json.dumps(obj, ensure_ascii=False, indent=2))
    else:
        print(obj)


def _print_table(rows: List[List[str]], headers: List[str], as_json: bool = False) -> None:
    if as_json:
        _print([dict(zip(headers, r)) for r in rows], as_json=True)
        return
    if not rows:
        print("(none)")
        return
    widths = [len(h) for h in headers]
    for r in rows:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], len(str(c)))
    line = "  ".join(h.ljust(w) for h, w in zip(headers, widths))
    print(line)
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print("  ".join(str(c).ljust(w) for c, w in zip(r, widths)))


# --------------------------------------------------------------------------- #
# 输入读取 (@file 读原始字节, 否则按 UTF-8 编码)
# --------------------------------------------------------------------------- #
def read_input(spec: str) -> bytes:
    if spec.startswith("@"):
        path = spec[1:]
        if not os.path.isfile(path):
            print("Error: file not found: %s" % path, file=sys.stderr)
            sys.exit(EXIT_FAILURE)
        with open(path, "rb") as f:
            return f.read()
    return spec.encode("utf-8")


# --------------------------------------------------------------------------- #
# 子命令实现
# --------------------------------------------------------------------------- #
def cmd_hash(args) -> int:
    try:
        data = read_input(args.text)
        print(crypto_mod.hash_data(args.algo, data))
    except ValueError as e:
        print("Error: %s" % e, file=sys.stderr)
        print("supported: %s" % ", ".join(sorted(crypto_mod.HASH_ALGOS)),
              file=sys.stderr)
        return EXIT_FAILURE
    return EXIT_SUCCESS


def cmd_filehash(args) -> int:
    algos, err = filehash_mod.resolve_algos(args.algo)
    if err:
        print("Error: %s" % err, file=sys.stderr)
        return EXIT_FAILURE
    out_lines: List[str] = []
    for path in args.file:
        if not os.path.isfile(path):
            print("Error: file not found: %s" % path, file=sys.stderr)
            continue
        try:
            size, result = filehash_mod.compute_hashes(path, algos)
        except OSError as e:
            print("Error: cannot read %s: %s" % (path, e), file=sys.stderr)
            continue
        out_lines.append(filehash_mod.fmt_result(path, size, result, algos))
        out_lines.append("")
    output = "\n".join(out_lines).rstrip() + "\n"
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(output)
        except OSError as e:
            print("Error: cannot write %s: %s" % (args.output, e), file=sys.stderr)
            return EXIT_FAILURE
    else:
        sys.stdout.write(output)
    return EXIT_SUCCESS


def cmd_adler32(args) -> int:
    data = read_input(args.text)
    print(crypto_mod.adler32(data))
    return EXIT_SUCCESS


def cmd_crc32(args) -> int:
    data = read_input(args.text)
    print(crypto_mod.crc32(data))
    return EXIT_SUCCESS


def cmd_base64(args) -> int:
    data = read_input(args.text)
    if args.mode == "enc":
        print(crypto_mod.b64_encode(data))
    else:
        try:
            raw = crypto_mod.b64_decode(args.text)
        except Exception as e:
            print("Error: invalid base64: %s" % e, file=sys.stderr)
            return EXIT_FAILURE
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.write(b"\n")
    return EXIT_SUCCESS


def cmd_hex(args) -> int:
    data = read_input(args.text)
    if args.mode == "enc":
        print(crypto_mod.hex_encode(data))
    else:
        try:
            raw = crypto_mod.hex_decode(args.text)
        except ValueError as e:
            print("Error: invalid hex: %s" % e, file=sys.stderr)
            return EXIT_FAILURE
        sys.stdout.buffer.write(raw)
        sys.stdout.buffer.write(b"\n")
    return EXIT_SUCCESS


def cmd_des(args) -> int:
    data = read_input(args.text)
    key = args.key.encode("latin-1") if args.key else crypto_mod._DEFAULT_DES_KEY
    try:
        if args.decrypt:
            out = crypto_mod.des_decrypt(data.decode("utf-8", errors="replace"), key)
            print(out)
        else:
            out = crypto_mod.des_encrypt(data.decode("utf-8", errors="replace"), key)
            print(out)
    except ValueError as e:
        print("Error: %s" % e, file=sys.stderr)
        return EXIT_FAILURE
    return EXIT_SUCCESS


def cmd_rsa(args) -> int:
    if args.rsa_cmd != "modpow":
        print("Error: unknown rsa subcommand: %s" % args.rsa_cmd, file=sys.stderr)
        return EXIT_USAGE
    try:
        print(crypto_mod.rsa_modpow(args.base, args.exp, args.mod))
    except ValueError as e:
        print("Error: %s" % e, file=sys.stderr)
        return EXIT_FAILURE
    return EXIT_SUCCESS


def cmd_aes(args) -> int:
    if not aes_mod.CRYPTOGRAPHY:
        print("Error: cryptography 库未安装, 请先执行: pip install cryptography",
              file=sys.stderr)
        return EXIT_FAILURE
    try:
        if args.action == "enc":
            out = aes_mod.aes_encrypt(args.key, args.key_format, args.text,
                                      args.mode, args.iv, args.iv_format, args.pad)
            print(out)
        else:
            raw = read_input(args.text) if args.text.startswith("@") else args.text
            out = aes_mod.aes_decrypt(args.key, args.key_format, raw,
                                      args.mode, args.iv, args.iv_format, args.pad)
            try:
                sys.stdout.buffer.write(out)
                sys.stdout.buffer.write(b"\n")
            except Exception:
                print(out.hex())
    except (ValueError, RuntimeError) as e:
        print("Error: %s" % e, file=sys.stderr)
        return EXIT_FAILURE
    return EXIT_SUCCESS


def cmd_keygen(args) -> int:
    try:
        with open(args.template, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        print("Error: cannot read template: %s" % exc, file=sys.stderr)
        return EXIT_FAILURE
    parsed = templates_mod.parse_template(text)
    key = templates_mod.evaluate_template(parsed, args.name)
    print(key)
    return EXIT_SUCCESS


def cmd_run(args) -> int:
    try:
        with open(args.script, "r", encoding="utf-8", errors="replace") as fh:
            code = fh.read()
    except OSError as exc:
        print("Error: cannot read script: %s" % exc, file=sys.stderr)
        return EXIT_FAILURE
    count = max(1, args.count)
    blocks = templates_mod._extract_py_blocks(code)
    if blocks:
        code = "\n".join(blocks)
    for i in range(count):
        name = args.name if (count == 1 or i == 0) else "%s%d" % (args.name, i)
        key = templates_mod._run_py_block(code, name, i)
        print(key)
    return EXIT_SUCCESS


def cmd_info(args) -> int:
    try:
        with open(args.template, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        print("Error: cannot read template: %s" % exc, file=sys.stderr)
        return EXIT_FAILURE
    parsed = templates_mod.parse_template(text)
    print("== template: %s ==" % args.template)
    print("detected : %s" % ("embedded-python" if parsed["is_python"]
                         else "key=value sections"))
    if parsed["py_blocks"]:
        print("py blocks: %d" % len(parsed["py_blocks"]))
        for n, blk in enumerate(parsed["py_blocks"]):
            first = blk.strip().splitlines()[0] if blk.strip() else ""
            print("  [%d] %s" % (n, first[:70]))
    if parsed["has_function"]:
        print("function : yes (generate/keygen/make_key/...)")
    print("sections : %d" % len(parsed["sections"]))
    for sec, kv in parsed["sections"].items():
        print("  [%s]" % sec)
        for k, v in kv.items():
            print("    %s = %s" % (k, v))
    sample = "DemoUser"
    print("sample gen --name %s -> %s" % (sample, templates_mod.evaluate_template(parsed, sample)))
    return EXIT_SUCCESS


def cmd_scan(args) -> int:
    return scan_mod.cmd_scan(args)


def cmd_pykg(args) -> int:
    """Run a .pykg template (pygkeygenmaker style)."""
    try:
        sub = getattr(args, "pykg_cmd", None)
        if sub == "gen":
            serial, _text, _env = pascal_mod.run_pykg(args.template, args.name, args.machine)
            print(serial)
            return EXIT_SUCCESS
        if sub == "run":
            text = pascal_mod.extract_pykg_source(args.template)
            py = pascal_mod.extract_embedded_python(text)
            count = max(1, args.count)
            if py is not None:
                g = {
                    "name": args.name,
                    "count": count,
                    "print": print,
                    "len": len, "ord": ord, "int": int, "str": str,
                }
                out: List[str] = []
                def _print(*a, **k):
                    out.append(" ".join(str(x) for x in a))
                g["print"] = _print
                try:
                    exec(py, g)
                except Exception as exc:
                    print("Error running embedded python: %s" % exc, file=sys.stderr)
                    return EXIT_FAILURE
                for line in out:
                    print(line)
                return EXIT_SUCCESS
            for _ in range(count):
                serial, _env = pascal_mod.parse_and_run(text, args.name, args.machine)
                print(serial)
            return EXIT_SUCCESS
        if sub == "info":
            text = pascal_mod.extract_pykg_source(args.template)
            print("template:", args.template)
            print("--- extracted pascal source ---")
            print(text)
            print("--- end ---")
            return EXIT_SUCCESS
    except FileNotFoundError as e:
        print("Error: %s" % e, file=sys.stderr)
        return EXIT_FAILURE
    except Exception as e:
        print("Error: %s" % e, file=sys.stderr)
        return EXIT_FAILURE
    return EXIT_FAILURE


def cmd_selftest(args) -> int:
    return pascal_mod.cmd_selftest()


# --------------------------------------------------------------------------- #
# 参数构建
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wizcrypto",
        description="Unified Python CLI crypto toolkit (pure stdlib): "
                    "hash/adler32/crc32/base64/hex/DES/AES/RSA modpow, "
                    "keygen templates (.ini/.pykg), PE signature scan, selftest.",
    )
    p.add_argument("--version", action="store_true", help="show version")
    sub = p.add_subparsers(dest="command")

    def add_text_input(ap, with_algo: bool = False):
        ap.add_argument("text", help="text or @file (read file bytes)")
        if with_algo:
            ap.add_argument("algo", help="hash algorithm")

    # ---- hash / adler32 / crc32 ----
    for algo in sorted(crypto_mod.HASH_ALGOS):
        sp = sub.add_parser(algo, help="compute %s hash" % algo.upper())
        sp.add_argument("text", help="text or @file")
        sp.set_defaults(func=cmd_hash, algo=algo)

    sp = sub.add_parser("hash", help="compute hash with explicit algorithm")
    sp.add_argument("algo", help="hash algorithm")
    sp.add_argument("text", help="text or @file")
    sp.set_defaults(func=cmd_hash)

    sp = sub.add_parser("adler32", help="Adler32 checksum")
    sp.add_argument("text", help="text or @file")
    sp.set_defaults(func=cmd_adler32)

    sp = sub.add_parser("crc32", help="CRC32 checksum")
    sp.add_argument("text", help="text or @file")
    sp.set_defaults(func=cmd_crc32)

    # ---- filehash ----
    sp = sub.add_parser("filehash", help="streaming multi-file hash (crc32/md5/sha1/all)")
    sp.add_argument("algo", help="crc32 / md5 / sha1 / all (comma-separated)")
    sp.add_argument("file", nargs="+", help="file path(s)")
    sp.add_argument("--output", help="write result to text file")
    sp.set_defaults(func=cmd_filehash)

    # ---- base64 / hex ----
    sp = sub.add_parser("base64", help="Base64 encode/decode")
    sp.add_argument("mode", choices=["enc", "dec"], help="enc or dec")
    sp.add_argument("text", help="text or @file")
    sp.set_defaults(func=cmd_base64)

    sp = sub.add_parser("hex", help="hex encode/decode")
    sp.add_argument("mode", choices=["enc", "dec"], help="enc or dec")
    sp.add_argument("text", help="text or @file")
    sp.set_defaults(func=cmd_hex)

    # ---- des ----
    sp = sub.add_parser("des", help="DES-ECB encrypt/decrypt")
    sp.add_argument("mode", choices=["enc", "dec"], help="enc or dec")
    sp.add_argument("key", nargs="?", default=None, help="DES key (default 'keygen12')")
    sp.add_argument("text", help="text or @file")
    sp.add_argument("--decrypt", action="store_true", help="DES decrypt instead")
    sp.set_defaults(func=cmd_des)

    # ---- rsa ----
    sp = sub.add_parser("rsa", help="RSA modular exponentiation (no padding)")
    rsa_sub = sp.add_subparsers(dest="rsa_cmd")
    sp_mp = rsa_sub.add_parser("modpow", help="base^exp mod mod")
    sp_mp.add_argument("base")
    sp_mp.add_argument("exp")
    sp_mp.add_argument("mod")
    sp_mp.set_defaults(func=cmd_rsa)

    # ---- aes ----
    sp = sub.add_parser("aes", help="AES encrypt/decrypt (needs cryptography)")
    aes_sub = sp.add_subparsers(dest="aes_cmd", required=True)
    for action in ("enc", "dec"):
        sp_a = aes_sub.add_parser(action, help="AES %s" % action.upper())
        sp_a.add_argument("key", help="key (16/24/32 bytes)")
        sp_a.add_argument("text", help="plaintext (UTF-8) or hex ciphertext / @file")
        sp_a.set_defaults(func=cmd_aes, action=action)
        for sp_a_ in (sp_a,):
            sp_a_.add_argument("--mode", choices=["ecb", "cbc", "cfb", "ofb", "ctr"],
                               default="cbc", help="mode (default cbc)")
            sp_a_.add_argument("--iv", default="00000000000000000000000000000000",
                               help="IV (hex or UTF-8, default all-zero)")
            sp_a_.add_argument("--key-format", choices=["utf8", "hex"], default="utf8",
                               help="key input format (default utf8)")
            sp_a_.add_argument("--iv-format", choices=["utf8", "hex"], default="hex",
                               help="IV input format (default hex)")
            sp_a_.add_argument("--pad", choices=["pkcs7", "none"], default="pkcs7",
                               help="padding (ecb/cbc default pkcs7; stream modes none)")

    # ---- keygen / run / info (ini template) ----
    sp = sub.add_parser("keygen", help="generate serial from template (+ name)")
    sp.add_argument("template", help="template file (INI and/or embedded python)")
    sp.add_argument("--name", required=True, help="user name to key")
    sp.set_defaults(func=cmd_keygen)

    sp = sub.add_parser("run", help="run python algorithm template")
    sp.add_argument("script", help="python script defining generate(name)")
    sp.add_argument("--name", required=True, help="user name to key")
    sp.add_argument("--count", type=int, default=1, help="number of keys (default 1)")
    sp.set_defaults(func=cmd_run)

    sp = sub.add_parser("info", help="dump parsed template structure")
    sp.add_argument("template", help="template file")
    sp.set_defaults(func=cmd_info)

    # ---- pykg (pygkeygenmaker style) ----
    sp = sub.add_parser("pykg", help=".pykg template (pygkeygenmaker style)")
    pykg_sub = sp.add_subparsers(dest="pykg_cmd", required=True)
    sp_g = pykg_sub.add_parser("gen", help="generate serial from .pykg template")
    sp_g.add_argument("template"); sp_g.add_argument("--name", required=True)
    sp_g.add_argument("--machine", default="", help="machine code (default empty)")
    sp_g.set_defaults(func=cmd_pykg)
    sp_r = pykg_sub.add_parser("run", help="run .pykg template (embedded python or pascal)")
    sp_r.add_argument("template"); sp_r.add_argument("--name", required=True)
    sp_r.add_argument("--count", type=int, default=1); sp_r.add_argument("--machine", default="")
    sp_r.set_defaults(func=cmd_pykg)
    sp_i = pykg_sub.add_parser("info", help="dump extracted .pykg pascal source")
    sp_i.add_argument("template"); sp_i.set_defaults(func=cmd_pykg)

    # ---- scan ----
    sp = sub.add_parser("scan", help="PE hash/crypto/compiler/packer signature scan")
    sp.add_argument("file", help="PE file to scan")
    sp.add_argument("--deep", action="store_true", help="deep scan: locate crypto feature bytes")
    sp.add_argument("--json", action="store_true", help="JSON output")
    sp.set_defaults(func=cmd_scan)

    # ---- selftest ----
    sp = sub.add_parser("selftest", help="verify crypto helpers against known vectors")
    sp.set_defaults(func=cmd_selftest)

    return p


_HANDLERS: Dict[str, Callable] = {
    "hash": cmd_hash, "adler32": cmd_adler32, "crc32": cmd_crc32,
    "filehash": cmd_filehash, "base64": cmd_base64, "hex": cmd_hex,
    "des": cmd_des, "rsa": cmd_rsa, "aes": cmd_aes,
    "keygen": cmd_keygen, "run": cmd_run, "info": cmd_info,
    "pykg": cmd_pykg, "scan": cmd_scan, "selftest": cmd_selftest,
}


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]
    argv = list(argv)
    if len(argv) >= 1 and argv[0] == "--version":
        print("wizcrypto %s" % __version__)
        return EXIT_SUCCESS
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return EXIT_USAGE
    func = getattr(args, "func", None)
    if func is None:
        print("unknown command: %s" % args.command, file=sys.stderr)
        return EXIT_USAGE
    try:
        return func(args)
    except BrokenPipeError:
        return EXIT_SUCCESS
    except Exception as e:  # pragma: no cover
        print("error: %s" % e, file=sys.stderr)
        return EXIT_FAILURE


if __name__ == "__main__":
    sys.exit(main())
