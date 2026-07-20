#!/usr/bin/env python3
import os
import sys
import json
import hashlib
import binascii
import argparse

def compute_crc32(data: bytes) -> int:
    return binascii.crc32(data) & 0xffffffff

def main():
    parser = argparse.ArgumentParser(description="Deterministic builder for Subspace Lua Channel Package")
    parser.add_argument("--version", help="Compatibility flag; only 1.2.0 is accepted")
    parser.add_argument("--output", default="subspace-channel.zip", help="Output ZIP file name")
    args = parser.parse_args()

    # Determine directories
    repo_dir = os.path.dirname(os.path.abspath(__file__))
    manifest_path = os.path.join(repo_dir, "manifest.json")
    plugin_path = os.path.join(repo_dir, "src/plugin.lua")

    if not os.path.exists(manifest_path):
        print(f"Error: manifest.json not found at {manifest_path}", file=sys.stderr)
        sys.exit(1)
    if not os.path.exists(plugin_path):
        print(f"Error: src/plugin.lua not found at {plugin_path}", file=sys.stderr)
        sys.exit(1)

    # Read manifest
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    # Diagnostics has one immutable evolved package version. Refuse a stale
    # manifest or an override that could produce an incompatible release marker.
    version = "1.2.0"
    if args.version and args.version != version:
        print(f"Error: only package version {version} is supported.", file=sys.stderr)
        sys.exit(1)
    if manifest.get("packageVersion") != version:
        print(f"Error: manifest packageVersion must be {version}.", file=sys.stderr)
        sys.exit(1)

    # Read the sole canonical Lua source and substitute the deterministic
    # release marker. No generated, native, bytecode, or non-Lua files enter
    # the archive.
    with open(plugin_path, "r", encoding="utf-8", newline="") as f:
        plugin_src = f.read()
    plugin_built = plugin_src.replace("{{RELEASE_MARKER}}", version)

    manifest_bytes = json.dumps(
        manifest,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    plugin_bytes = plugin_built.encode("utf-8")

    # Define ZIP entries in canonical source order. The archive contains no
    # directory records: only the manifest and Lua source bytes are shipped.
    entries = [
        ("manifest.json", manifest_bytes, 0x81a40000, False),
        ("lua/plugin.lua", plugin_bytes, 0x81a40000, False),
    ]

    # Create ZIP archive
    output_path = os.path.join(repo_dir, args.output)
    if os.path.exists(output_path):
        os.remove(output_path)

    # We manually write EOCD and entries to be byte-for-byte matching test fixtures
    # as Python's zipfile can insert optional fields (like data descriptor) depending on Python version.
    # To match strictUnixStoredZip exactly, let's write a simple implementation in Python!
    
    # We will build the zip byte buffer
    zip_buf = bytearray()
    central_entries = []

    for name, data, unix_attr, is_dir in entries:
        offset = len(zip_buf)
        name_bytes = name.encode("utf-8")
        crc = compute_crc32(data) if not is_dir else 0
        size = len(data) if not is_dir else 0

        # Write local file header
        zip_buf.extend(b"\x50\x4b\x03\x04") # signature
        zip_buf.extend(b"\x14\x00")         # version needed (20)
        zip_buf.extend(b"\x00\x00")         # flags (no data descriptor, no encryption)
        zip_buf.extend(b"\x00\x00")         # compression method (0 = stored)
        zip_buf.extend(b"\x00\x00\x00\x00") # last mod file time and date (0 for determinism)
        zip_buf.extend(crc.to_bytes(4, byteorder="little"))
        zip_buf.extend(size.to_bytes(4, byteorder="little"))
        zip_buf.extend(size.to_bytes(4, byteorder="little"))
        zip_buf.extend(len(name_bytes).to_bytes(2, byteorder="little"))
        zip_buf.extend(b"\x00\x00")         # extra field length (0)
        zip_buf.extend(name_bytes)
        if not is_dir:
            zip_buf.extend(data)

        central_entries.append((name_bytes, crc, size, offset, unix_attr))

    central_offset = len(zip_buf)

    # Write central directory
    for name_bytes, crc, size, offset, unix_attr in central_entries:
        zip_buf.extend(b"\x50\x4b\x01\x02") # signature
        zip_buf.extend(b"\x14\x03")         # version made by (3 = UNIX host OS, 20 = spec)
        zip_buf.extend(b"\x14\x00")         # version needed to extract (20)
        zip_buf.extend(b"\x00\x00")         # gp flags (0)
        zip_buf.extend(b"\x00\x00")         # compression method (0 = stored)
        zip_buf.extend(b"\x00\x00\x00\x00") # last mod file time and date (0)
        zip_buf.extend(crc.to_bytes(4, byteorder="little"))
        zip_buf.extend(size.to_bytes(4, byteorder="little"))
        zip_buf.extend(size.to_bytes(4, byteorder="little"))
        zip_buf.extend(len(name_bytes).to_bytes(2, byteorder="little"))
        zip_buf.extend(b"\x00\x00")         # extra field length (0)
        zip_buf.extend(b"\x00\x00")         # file comment length (0)
        zip_buf.extend(b"\x00\x00")         # disk number start (0)
        zip_buf.extend(b"\x00\x00")         # internal file attributes (0)
        zip_buf.extend(unix_attr.to_bytes(4, byteorder="little"))
        zip_buf.extend(offset.to_bytes(4, byteorder="little"))
        zip_buf.extend(name_bytes)

    central_size = len(zip_buf) - central_offset

    # Write end of central directory
    zip_buf.extend(b"\x50\x4b\x05\x06") # signature
    zip_buf.extend(b"\x00\x00")         # number of this disk
    zip_buf.extend(b"\x00\x00")         # disk where central directory starts
    zip_buf.extend(len(entries).to_bytes(2, byteorder="little")) # number of central directory records on this disk
    zip_buf.extend(len(entries).to_bytes(2, byteorder="little")) # total number of central directory records
    zip_buf.extend(central_size.to_bytes(4, byteorder="little"))
    zip_buf.extend(central_offset.to_bytes(4, byteorder="little"))
    zip_buf.extend(b"\x00\x00")         # comment length (0)

    # Write file
    with open(output_path, "wb") as f:
        f.write(zip_buf)

    # Compute digest
    sha256 = hashlib.sha256(zip_buf).hexdigest()

    print(f"Successfully assembled {args.output}")
    print(f"Version: {version}")
    print(f"SHA-256: {sha256}")

if __name__ == "__main__":
    main()
