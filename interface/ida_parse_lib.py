"""IDA batch script that extracts paths leading to IOConnectCall* calls."""

import json
import re
import sys
from pathlib import Path

import ida_auto
import ida_bytes
import ida_funcs
import ida_nalt
import ida_pro
import ida_ua
import idaapi
import idautils
import idc


BASE_DIR = Path(__file__).resolve().parent
IO_CALLS = (
    "_IOConnectCallMethod",
    "_IOConnectCallScalarMethod",
    "_IOConnectCallStructMethod",
)
MODELED_FUNCTIONS = IO_CALLS + (
    "_malloc", "_memcpy", "___memcpy_chk", "_CFDictionaryGetValue",
    "_CFArrayCreate", "_CFArrayCreateCopy", "_CFArrayCreateMutable",
    "_CFArrayCreateMutableCopy", "_IOCFSerialize", "_CFDataGetBytePtr",
    "_CFDataGetLength", "_CFDictionaryCreateCopy", "_CFDictionaryCreate",
    "_CFStringCreateCopy", "_CFStringCreateWithBytes", "_CFNumberCreate",
)


def _path_to_entry(function, target_address):
    flow = idaapi.FlowChart(function)
    target_block = next(
        (block for block in flow if block.start_ea <= target_address < block.end_ea),
        None,
    )
    if target_block is None:
        return []
    queue = [[target_block]]
    while queue:
        path = queue.pop(0)
        if path[-1].start_ea == function.start_ea:
            return list(reversed(path))
        known = {block.start_ea for block in path}
        for predecessor in path[-1].preds():
            if predecessor.start_ea not in known:
                queue.append(path + [predecessor])
    return []


def _extract_code(call_address):
    function = ida_funcs.get_func(call_address)
    if function is None:
        return []
    blocks = _path_to_entry(function, call_address)
    code = []
    for block in blocks:
        address = block.start_ea
        while address < block.end_ea and address < call_address:
            size = ida_ua.create_insn(address)
            if size <= 0:
                break
            data = ida_bytes.get_bytes(address, size)
            if data is None:
                break
            code.append((address, data.hex(), idc.print_insn_mnem(address)))
            address += size
    return code


def _api_info(function_address):
    type_info = idaapi.tinfo_t()
    if not ida_nalt.get_tinfo(type_info, function_address):
        return []
    details = idaapi.func_type_data_t()
    if not type_info.get_func_details(details):
        return []
    return [str(argument.type) for argument in details]


def _safe_filename(value):
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("_") or "function"


def main():
    if len(idc.ARGV) != 5:
        raise ValueError(
            "expected: ida_parse_lib.py <library-name> <client> "
            "<include-filter> <exclude-filter>"
        )
    _, library_name, client_name, include_filter, exclude_filter = idc.ARGV
    ida_auto.auto_wait()

    output_dir = BASE_DIR / "code-snippets" / client_name
    output_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    for symbol in IO_CALLS:
        address = idc.get_name_ea_simple(symbol)
        if address == idc.BADADDR:
            continue
        for reference in idautils.XrefsTo(address):
            function = ida_funcs.get_func(reference.frm)
            if function is None:
                continue
            name = ida_funcs.get_func_name(function.start_ea)
            if include_filter and include_filter not in name:
                continue
            if exclude_filter and exclude_filter in name:
                continue
            code = _extract_code(reference.frm)
            if not code:
                continue
            payload = {
                "sym": symbol,
                "code": code,
                "api_info": _api_info(function.start_ea),
            }
            filename = f"{function.start_ea:x}_{_safe_filename(name)}.json"
            (output_dir / filename).write_text(json.dumps(payload), encoding="utf-8")
            count += 1

    function_map = {}
    for symbol in MODELED_FUNCTIONS:
        address = idc.get_name_ea_simple(symbol)
        if address != idc.BADADDR:
            function_map[symbol] = address
    info_dir = BASE_DIR / "lib-info"
    info_dir.mkdir(exist_ok=True)
    (info_dir / f"{library_name}.json").write_text(
        json.dumps(function_map, indent=2), encoding="utf-8"
    )
    if count == 0:
        raise RuntimeError(f"no IOConnectCall paths found for {client_name}")


try:
    main()
except Exception as error:
    print(f"error: {error}", file=sys.stderr)
    ida_pro.qexit(1)
ida_pro.qexit(0)
