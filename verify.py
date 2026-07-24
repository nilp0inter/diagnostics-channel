#!/usr/bin/env python3
import os
import sys
import json
import struct
import unicodedata
import re

PERCENT_REGEX = re.compile(r"%[0-9a-fA-F]{2}")
MODULE_REGEX = re.compile(r"^lua/([a-z][a-z0-9_]*/)*[a-z][a-z0-9_]*\.lua$")
CANONICAL_MODULE_REGEX = re.compile(r"^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*$")
REPOSITORY_ID_REGEX = re.compile(r"^[1-9][0-9]*$")
ALLOWED_EXTRA_IDS = {0x5455, 0x7875, 0x7855, 0x4b46, 0x7075}

# Generous bounds from the app package validator
class Bounds:
    max_artifact_bytes = 2 * 1024 * 1024
    max_entry_count = 100
    max_path_bytes = 256
    max_manifest_bytes = 65536
    max_per_module_bytes = 256 * 1024
    max_total_source_bytes = 1024 * 1024
    max_expansion_ratio = 100.0

def decode_strict_utf8(b: bytes) -> str:
    try:
        s = b.decode("utf-8")
        # Ensure it doesn't contain surrogate pairs or invalid unicode after decoding
        s.encode("utf-8")
        return s
    except Exception as e:
        raise ValueError("Invalid UTF-8") from e

def check_eocd(data: bytes, file_len: int):
    # Find EOCD signature 50 4B 05 06
    min_offset = max(0, file_len - 65535 - 22)
    offset = file_len - 22
    found = -1
    while offset >= min_offset:
        if data[offset:offset+4] == b"\x50\x4b\x05\x06":
            found = offset
            break
        offset -= 1

    if found == -1:
        raise ValueError("EOCD signature not found")

    # Read EOCD fields
    eocd = data[found:]
    if len(eocd) < 22:
        raise ValueError("Invalid EOCD length")

    disk_number, disk_start, num_disk, num_total, central_size, central_offset, comment_len = struct.unpack(
        "<HHHHIIH", eocd[4:22]
    )

    if found + 22 + comment_len != file_len:
        raise ValueError("EOCD comment does not reach end of file")

    if central_offset + central_size != found:
        raise ValueError("Central directory size/offset does not end at EOCD")

    if disk_number != 0 or disk_start != 0 or num_disk != num_total:
        raise ValueError("Multi-disk ZIP archives are not supported")

    if num_total > Bounds.max_entry_count:
        raise ValueError("Entry count exceeds limit")

    if num_total == 0xffff or central_offset == 0xffffffff or central_size == 0xffffffff:
        raise ValueError("ZIP64 is not supported")

    return num_total, central_size, central_offset

def parse_extra_fields(extra_bytes: bytes):
    offset = 0
    while offset + 4 <= len(extra_bytes):
        header_id, data_size = struct.unpack("<HH", extra_bytes[offset:offset+4])
        if offset + 4 + data_size > len(extra_bytes):
            raise ValueError("Malformed extra field data size")
        if header_id == 0x0001:
            raise ValueError("ZIP64 extra field is not supported")
        if header_id not in ALLOWED_EXTRA_IDS:
            raise ValueError(f"Unsupported extra field header: 0x{header_id:04x}")
        offset += 4 + data_size
    if offset != len(extra_bytes):
        raise ValueError("Extra field length mismatch")

def validate_zip(zip_path: str, expected_repo_id: str):
    print(f"Validating {zip_path} against Subspace package-format-v1 rules...")
    with open(zip_path, "rb") as f:
        data = f.read()

    file_len = len(data)
    if file_len < 22:
        raise ValueError("File is too small to be a ZIP archive")

    if file_len > Bounds.max_artifact_bytes:
        raise ValueError("ZIP file size exceeds maximum limit")

    num_entries, central_size, central_offset = check_eocd(data, file_len)

    entries = []
    seen_names = set()
    case_folded_names = set()
    local_ranges = []

    current_cen_offset = central_offset
    for i in range(num_entries):
        if current_cen_offset + 46 > central_offset + central_size:
            raise ValueError("Central directory out of bounds")

        sig = data[current_cen_offset:current_cen_offset+4]
        if sig != b"\x50\x4b\x01\x02":
            raise ValueError(f"Invalid central directory signature at offset {current_cen_offset}")

        version_made, version_needed, flags, method, mod_time, mod_date, crc, comp_size, uncomp_size, name_len, extra_len, comment_len, disk_start, internal_attr, external_attr, local_offset = struct.unpack(
            "<HHHHHHIIIHHHHHII", data[current_cen_offset+4:current_cen_offset+46]
        )

        if disk_start != 0:
            raise ValueError("Multi-disk start disk is non-zero")

        # Check compression method
        if method not in (0, 8):
            raise ValueError(f"Unsupported compression method: {method}")

        if method == 0 and comp_size != uncomp_size:
            raise ValueError("STORED entry compression size mismatch")

        # Unix host OS must be 3
        host_os = (version_made >> 8) & 0xff
        if host_os != 3:
            raise ValueError(f"Invalid host OS: {host_os} (only UNIX is supported)")

        unix_mode = (external_attr >> 16) & 0xffff
        file_type = unix_mode & 0xf000
        is_dir = file_type == 0x4000
        is_reg = file_type == 0x8000

        if not is_dir and not is_reg:
            raise ValueError(f"Invalid UNIX mode: 0o{unix_mode:o} (not dir or reg)")

        if is_reg and (unix_mode & 0x0049) != 0:
            raise ValueError(f"Executable file is prohibited: mode 0o{unix_mode:o}")

        if is_dir:
            if comp_size != 0 or uncomp_size != 0 or crc != 0:
                raise ValueError("Directory entry must have zero size and CRC")

        # Read name
        name_bytes = data[current_cen_offset+46:current_cen_offset+46+name_len]
        extra_bytes = data[current_cen_offset+46+name_len:current_cen_offset+46+name_len+extra_len]

        parse_extra_fields(extra_bytes)

        if len(name_bytes) > Bounds.max_path_bytes:
            raise ValueError("Entry name too long")

        name = decode_strict_utf8(name_bytes)

        if name.startswith("\uFEFF") or "\u0000" in name or "\\" in name:
            raise ValueError("Invalid chars in entry name")

        if "%2f" in name.lower() or "%5c" in name.lower() or PERCENT_REGEX.search(name):
            raise ValueError("Percent encoding in entry name is prohibited")

        if not unicodedata.is_normalized("NFC", name):
            raise ValueError("Entry name is not NFC normalized")

        segments = name.split("/")
        for segment in segments:
            if segment in (".", ".."):
                raise ValueError("Relative path segments are prohibited")

        if name.startswith("/") or "//" in name:
            raise ValueError("Relative path structure is invalid")

        if is_dir and not name.endswith("/"):
            raise ValueError("Directory entry name must end with '/'")

        if is_reg and name.endswith("/"):
            raise ValueError("Regular file entry name must not end with '/'")

        if name in seen_names:
            raise ValueError(f"Duplicate entry name: {name}")
        seen_names.add(name)

        lower_name = name.lower()
        if lower_name in case_folded_names:
            raise ValueError(f"Case folding collision: {name}")
        case_folded_names.add(lower_name)

        if comp_size > 0:
            ratio = uncomp_size / comp_size
            if ratio > Bounds.max_expansion_ratio:
                raise ValueError("Decompression ratio limit exceeded")

        if comp_size > Bounds.max_artifact_bytes:
            raise ValueError("Entry compressed size exceeds limit")

        entries.append({
            "name": name,
            "version_needed": version_needed,
            "method": method,
            "flags": flags,
            "mod_time": mod_time,
            "mod_date": mod_date,
            "crc": crc,
            "comp_size": comp_size,
            "uncomp_size": uncomp_size,
            "local_offset": local_offset,
            "is_dir": is_dir,
            "extra_bytes": extra_bytes,
        })

        current_cen_offset += 46 + name_len + extra_len + comment_len

    if current_cen_offset != central_offset + central_size:
        raise ValueError("Central directory size mismatch")

    # Group entries
    regular_entries = [e for e in entries if not e["is_dir"]]
    directory_entries = [e for e in entries if e["is_dir"]]

    if directory_entries:
        raise ValueError("Directory entries are prohibited; archive must contain only manifest and Lua sources")
    total_source_bytes = 0

    for entry in regular_entries:
        if entry["name"] == "manifest.json":
            if entry["uncomp_size"] > Bounds.max_manifest_bytes:
                raise ValueError("manifest.json size exceeds limit")
        elif MODULE_REGEX.match(entry["name"]):
            if entry["uncomp_size"] > Bounds.max_per_module_bytes:
                raise ValueError(f"Module {entry['name']} size exceeds limit")
            total_source_bytes += entry["uncomp_size"]
        else:
            raise ValueError(f"Unexpected file in ZIP: {entry['name']}")

    if total_source_bytes > Bounds.max_total_source_bytes:
        raise ValueError("Total source code size exceeds limit")

    # Directory entries were rejected above; no implicit archive scaffolding is allowed.

    # Verify local file headers and extract contents
    manifest_bytes = None
    lua_modules = {}

    for entry in entries:
        l_offset = entry["local_offset"]
        if l_offset + 30 > central_offset:
            raise ValueError("Local header offset out of bounds")

        sig = data[l_offset:l_offset+4]
        if sig != b"\x50\x4b\x03\x04":
            raise ValueError(f"Invalid local header signature at {l_offset}")

        version_needed, flags, method, mod_time, mod_date, crc, comp_size, uncomp_size, name_len, extra_len = struct.unpack(
            "<HHHHHIIIHH", data[l_offset+4:l_offset+30]
        )

        if (version_needed != entry["version_needed"] or
            flags != entry["flags"] or
            method != entry["method"] or
            mod_time != entry["mod_time"] or
            mod_date != entry["mod_date"] or
            crc != entry["crc"] or
            comp_size != entry["comp_size"] or
            uncomp_size != entry["uncomp_size"]):
            raise ValueError(f"Local header fields mismatch central header at {l_offset}")

        name_bytes = data[l_offset+30:l_offset+30+name_len]
        if name_bytes != entry["name"].encode("utf-8"):
            raise ValueError(f"Local header name mismatch at {l_offset}")

        extra_bytes = data[l_offset+30+name_len:l_offset+30+name_len+extra_len]
        if extra_bytes != entry["extra_bytes"]:
            raise ValueError(f"Local header extra bytes mismatch at {l_offset}")

        start_range = l_offset
        end_range = l_offset + 30 + name_len + extra_len + comp_size
        if start_range < 0 or end_range > central_offset:
            raise ValueError(f"Local file content exceeds central directory boundary at {l_offset}")

        local_ranges.append((start_range, end_range))

        if not entry["is_dir"]:
            # Extract
            content_bytes = data[l_offset + 30 + name_len + extra_len:end_range]
            if entry["method"] == 0:
                if len(content_bytes) != uncomp_size:
                    raise ValueError("Stored content length mismatch")
                # Verify CRC
                import zlib
                calc_crc = zlib.crc32(content_bytes) & 0xffffffff
                if calc_crc != crc:
                    raise ValueError("Stored content CRC mismatch")
            else:
                # Decompress
                import zlib
                decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                content_bytes = decompressor.decompress(content_bytes)
                if len(content_bytes) != uncomp_size:
                    raise ValueError("Decompressed content length mismatch")
                calc_crc = zlib.crc32(content_bytes) & 0xffffffff
                if calc_crc != crc:
                    raise ValueError("Decompressed content CRC mismatch")

            if entry["name"] == "manifest.json":
                manifest_bytes = content_bytes
            else:
                # Check Lua binary signature
                if len(content_bytes) >= 4 and content_bytes[:4] == b"\x1bLua":
                    raise ValueError(f"Bytecode is prohibited in Lua file: {entry['name']}")
                
                module_text = decode_strict_utf8(content_bytes)
                module_path = entry["name"][len("lua/"):-len(".lua")]
                module_name = module_path.replace("/", ".")
                lua_modules[module_name] = module_text

    # Verify no overlapping local ranges
    local_ranges.sort(key=lambda x: x[0])
    for j in range(1, len(local_ranges)):
        if local_ranges[j][0] < local_ranges[j-1][1]:
            raise ValueError("Overlapping local file ranges")

    if manifest_bytes is None:
        raise ValueError("manifest.json is missing")

    # Strict JSON Parse and validation
    manifest_text = decode_strict_utf8(manifest_bytes)
    # Check for duplicate keys in JSON
    def dict_raise_on_duplicates(ordered_pairs):
        d = {}
        for k, v in ordered_pairs:
            if k in d:
                raise ValueError(f"Duplicate key in JSON manifest: {k}")
            d[k] = v
        return d

    try:
        manifest_map = json.loads(manifest_text, object_pairs_hook=dict_raise_on_duplicates)
    except Exception as e:
        raise ValueError(f"Malformed manifest JSON: {e}")

    allowed_root_keys = {
        "manifestVersion", "repositoryId", "packageVersion", "entryModule", "presentation", "runtime",
        "configuration", "resources", "profileTypes", "choiceResolvers", "workQueues", "capabilities",
    }

    if not isinstance(manifest_map, dict) or set(manifest_map.keys()) != allowed_root_keys:
        if isinstance(manifest_map, dict):
            extra = set(manifest_map.keys()) - allowed_root_keys
            missing = allowed_root_keys - set(manifest_map.keys())
            if extra:
                raise ValueError(f"Unknown fields in manifest: {', '.join(extra)}")
            raise ValueError(f"Malformed manifest: missing required fields {', '.join(missing)}")
        raise ValueError("Manifest root must be an object")

    if manifest_map["manifestVersion"] != 1:
        raise ValueError(f"Unsupported manifestVersion: {manifest_map['manifestVersion']}")

    repo_id_str = manifest_map["repositoryId"]
    if not isinstance(repo_id_str, str) or not REPOSITORY_ID_REGEX.match(repo_id_str):
        raise ValueError("repositoryId must be a non-empty numeric string")

    if repo_id_str != expected_repo_id:
        raise ValueError(f"Repository ID mismatch: manifest={repo_id_str}, expected={expected_repo_id}")

    package_version = manifest_map["packageVersion"]
    if package_version != "1.3.1":
        raise ValueError("Diagnostics packageVersion must be exactly 1.3.1")

    entry_module = manifest_map["entryModule"]
    if not isinstance(entry_module, str) or not entry_module.strip() or not CANONICAL_MODULE_REGEX.match(entry_module):
        raise ValueError("entryModule is invalid")

    presentation = manifest_map["presentation"]
    if not isinstance(presentation, dict) or set(presentation.keys()) != {"label", "summary"}:
        raise ValueError("presentation structure is invalid")

    if not isinstance(presentation["label"], str) or not presentation["label"].strip():
        raise ValueError("presentation label must be non-blank")

    if not isinstance(presentation["summary"], str) or not presentation["summary"].strip():
        raise ValueError("presentation summary must be non-blank")

    runtime = manifest_map["runtime"]
    if not isinstance(runtime, dict) or set(runtime.keys()) != {"luaVersion", "apiVersion"}:
        raise ValueError("runtime structure is invalid")

    if runtime["luaVersion"] != "Lua 5.4":
        raise ValueError(f"Incompatible Lua version: {runtime['luaVersion']}")

    if runtime["apiVersion"] != "subspace-lua-v1":
        raise ValueError(f"Incompatible API version: {runtime['apiVersion']}")
    configuration = manifest_map["configuration"]
    if not isinstance(configuration, dict) or set(configuration.keys()) != {"schemaVersion", "data", "ui"}:
        raise ValueError("configuration structure is invalid")
    if type(configuration["schemaVersion"]) is not int or configuration["schemaVersion"] != 1:
        raise ValueError("configuration schemaVersion must be integer 1")

    data = configuration["data"]
    if not isinstance(data, dict) or set(data.keys()) != {"additionalProperties", "fields"}:
        raise ValueError("configuration data structure is invalid")
    if data["additionalProperties"] is not False or data["fields"] != []:
        raise ValueError("Diagnostics configuration data must be closed and empty")

    ui = configuration["ui"]
    if not isinstance(ui, dict) or set(ui.keys()) != {"fields"} or ui["fields"] != []:
        raise ValueError("Diagnostics configuration UI must be empty")

    resources = manifest_map["resources"]
    if not isinstance(resources, dict) or set(resources.keys()) != {"mounts"}:
        raise ValueError("resources structure is invalid")
    if not isinstance(resources["mounts"], list) or resources["mounts"] != []:
        raise ValueError("Diagnostics resources must declare an empty mounts array")

    capabilities = manifest_map["capabilities"]
    if not isinstance(capabilities, list) or capabilities != []:
        raise ValueError("Diagnostics capabilities must be an empty array")

    profile_types = manifest_map["profileTypes"]
    if not isinstance(profile_types, list) or profile_types != []:
        raise ValueError("Diagnostics profileTypes must be an empty array")

    choice_resolvers = manifest_map["choiceResolvers"]
    if not isinstance(choice_resolvers, list) or choice_resolvers != []:
        raise ValueError("Diagnostics choiceResolvers must be an empty array")

    work_queues = manifest_map["workQueues"]
    if not isinstance(work_queues, list) or work_queues != []:
        raise ValueError("Diagnostics workQueues must be an empty array")

    if entry_module not in lua_modules:
        raise ValueError(f"Entry module '{entry_module}' not found in package files")

    print("Success: Artifact is fully compliant with Subspace package-format-v1 rules!")
    return True

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: verify.py <zip_file> [expected_repository_id]")
        sys.exit(1)
    
    zip_file = sys.argv[1]
    expected_id = sys.argv[2] if len(sys.argv) > 2 else "1305223892"
    
    try:
        validate_zip(zip_file, expected_id)
        sys.exit(0)
    except Exception as e:
        print(f"Validation FAILED: {e}", file=sys.stderr)
        sys.exit(1)
