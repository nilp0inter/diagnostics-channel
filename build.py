#!/usr/bin/env python3
import os
import sys
import json
import zipfile
import hashlib
import binascii
import argparse

def compute_crc32(data: bytes) -> int:
    return binascii.crc32(data) & 0xffffffff

def main():
    parser = argparse.ArgumentParser(description="Deterministic builder for Subspace Lua Channel Package")
    parser.add_argument("--version", help="Override package version in manifest.json")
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

    # Override version if requested
    version = args.version if args.version else manifest.get("packageVersion")
    if not version:
        print("Error: packageVersion not specified in manifest.json and no override given.", file=sys.stderr)
        sys.exit(1)

    manifest["packageVersion"] = version

    # Read and replace placeholder in plugin.lua
    with open(plugin_path, "r", encoding="utf-8") as f:
        plugin_src = f.read()

    plugin_built = plugin_src.replace("{{RELEASE_MARKER}}", version)

    # Convert to bytes
    manifest_bytes = json.dumps(manifest, separators=(',', ':')).encode("utf-8")
    plugin_bytes = plugin_built.encode("utf-8")

    # Fixed time for determinism
    date_time = (2026, 7, 18, 0, 0, 0)

    # Define ZIP entries
    # Permissions in ZipInfo: external_attr is unixMode << 16
    # REGULAR_FILE_0644 = 0o100644 = 0x81a4 => external_attr = 0x81a40000
    # DIRECTORY_0755 = 0o040755 = 0x41ed => external_attr = 0x41ed0000
    entries = [
        ("manifest.json", manifest_bytes, 0x81a40000, False),
        ("lua/", b"", 0x41ed0000, True),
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
