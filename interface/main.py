import argparse
import json
import subprocess
import sys
import time
from collections import namedtuple
from pathlib import Path

from loguru import logger

from kext_parser import gen_conn_expr_kext_def, parse_kext


FuncDef = namedtuple(
    "FuncDef",
    [
        "client", "sel", "sel_v", "isc", "isc_len", "istr", "istr_len",
        "osc", "osc_len", "ostr", "ostr_len", "func_n",
    ],
)


def _input_arg(name, struct, length, scalar, prefix):
    unit = "int64" if scalar else "int8"
    size = "bytesize8" if scalar else "bytesize"
    if length == 0:
        return f"{name} const[0], {name}_len const[0]"
    if struct:
        type_name = prefix + struct
        length_arg = f"{size}[{name}]" if length == 0xFFFFFFFF else f"const[{length}]"
        return f"{name} ptr[in, {type_name}], {name}_len {length_arg}"
    if length == 0xFFFFFFFF:
        bounds = ", 0:16" if scalar else ""
        return f"{name} ptr[in, array[{unit}{bounds}]], {name}_len {size}[{name}]"
    return f"{name} ptr[in, array[{unit}, {length}]], {name}_len const[{length}]"


def _output_arg(name, length, scalar, resource, resource_size):
    size = "bytesize8" if scalar else "bytesize"
    if length == 0:
        return f"{name} const[0], {name}_len const[0]"
    if length == 0xFFFFFFFF:
        bounds = ", 0:16" if scalar else ""
        return (
            f"{name} ptr[out, array[{resource}{bounds}]], "
            f"{name}_len ptr[inout, {size}[{name}, int32]]"
        )
    byte_length = length * 8 if scalar else length
    count = max(1, byte_length // resource_size)
    return (
        f"{name} ptr[out, array[{resource}, 0x{count:x}]], "
        f"{name}_len ptr[inout, const[0x{length:x}, int32]]"
    )


def gen_func_expr(definition, resource, resource_size, resource_version, prefix):
    args = [
        f"conn connlib_{definition.client}",
        f"sel const[{definition.sel}]",
        _input_arg("isc", definition.isc, definition.isc_len, True, prefix),
        _input_arg("istr", definition.istr, definition.istr_len, False, prefix),
        _output_arg("osc", definition.osc_len, True, resource, resource_size),
        _output_arg("ostr", definition.ostr_len, False, resource, resource_size),
    ]
    name = (
        f"syz_IOCM${definition.client}_{definition.func_n}_v{definition.sel_v}_"
        f"{resource_version}"
    )
    used = [prefix + value for value in (definition.isc, definition.istr) if value]
    return f"{name}({', '.join(args)})", used


def _string_candidates(library_path):
    result = subprocess.run(
        ["strings", str(library_path)], check=True, capture_output=True
    )
    blocked = b" :@%/+&\"\\"
    candidates = []
    seen = set()
    for raw in result.stdout.splitlines():
        if not raw or len(raw) > 256:
            continue
        if any(byte < 0x20 or byte > 0x7E for byte in raw):
            continue
        if any(byte in raw for byte in blocked):
            continue
        value = raw.decode("ascii")
        if value not in seen:
            seen.add(value)
            candidates.append(value)
    return candidates


def _append_cf_defs(text, client_name, library_path):
    definitions = {
        "string_number": "string_number {\n\tkey cfstring\n\tvalue cfnumber\n} [packed]\n",
        "string_string": "string_string {\n\tkey cfstring\n\tvalue cfstring\n} [packed]\n",
        "string_data": "string_data {\n\tkey cfstring\n\tvalue cfdata\n} [packed]\n",
        "number_data": "number_data {\n\tkey cfnumber\n\tvalue cfdata\n} [packed]\n",
        "number_string": "number_string {\n\tkey cfnumber\n\tvalue cfstring\n} [packed]\n",
        "number_number": "number_number {\n\tkey cfnumber\n\tvalue cfnumber\n} [packed]\n",
        "data_data": "data_data {\n\tkey cfdata\n\tvalue cfdata\n} [packed]\n",
        "data_string": "data_string {\n\tkey cfdata\n\tvalue cfstring\n} [packed]\n",
        "data_number": "data_number {\n\tkey cfdata\n\tvalue cfnumber\n} [packed]\n",
        "cfstring": (
            'cfstring {\n\tprefix stringnoz["<string>"]\n'
            "\tvalue stringnoz[potential_strs]\n"
            '\tsuffix stringnoz["</string>"]\n} [packed]\n'
        ),
        "cfnumber": (
            'cfnumber {\n\tprefix stringnoz["<integer size="]\n'
            '\tquote0 const[34, int8]\n\tsize stringnoz["32"]\n'
            '\tquote1 const[34, int8]\n\tclose stringnoz[">"]\n'
            '\tnum fmt[hex, int32]\n\tsuffix stringnoz["</integer>"]\n} [packed]\n'
        ),
        "cfdata": (
            'cfdata {\n\tprefix stringnoz["<data>"]\n\tvalue array[int8]\n'
            '\tsuffix stringnoz["</data>"]\n} [packed]\n'
        ),
    }
    for marker, definition in definitions.items():
        if marker in text:
            text += "\n" + definition
    if "potential_strs" in text:
        set_name = f"{client_name}_strs"
        text = text.replace("potential_strs", set_name)
        values = _string_candidates(library_path)
        if values:
            text += f"\n{set_name} = " + ",".join(f'"{value}"' for value in values) + "\n"
    return text


def gen_syzlang(connections, definitions, client_lib, client_name, library_path):
    prefix = client_name + "_"
    lines = [gen_conn_expr_kext_def(connection) for connection in connections]
    lines.append("")

    resources = list(dict.fromkeys(client_lib.resources))
    selector_resources = [
        (name.replace("sel", prefix + "sel"), kind)
        for name, kind in dict.fromkeys(client_lib.sel_resources)
    ]
    lines.extend(f"resource {name}[{kind}]" for name, kind in resources)
    lines.extend(f"resource {name}[{kind}]" for name, kind in selector_resources)
    lines.append("")

    by_selector = {}
    for name, kind in selector_resources:
        by_selector[int(name.split("sel", 1)[1], 16)] = (name, kind)

    used_structures = set()
    emitted_functions = set()
    for definition in definitions:
        choices = []
        selector = definition.sel
        while selector > 0xFFF:
            selector >>= 4
        if selector in by_selector:
            choices.append((0, *by_selector[selector]))
        if resources:
            choices.extend((index + 2, name, kind) for index, (name, kind) in enumerate(resources))
        else:
            choices.append((1, "int8", "int8"))
        for version, resource, kind in choices:
            size = {"int8": 1, "int32": 4, "int64": 8}.get(kind)
            if size is None:
                raise ValueError(f"unsupported resource type: {kind}")
            expression, used = gen_func_expr(definition, resource, size, version, prefix)
            if expression not in emitted_functions:
                emitted_functions.add(expression)
                lines.append(expression)
                used_structures.update(used)

    lines.append("")
    for structure in dict.fromkeys(client_lib.structs):
        rendered = structure.replace("sel", prefix + "sel")
        if any(rendered.startswith(name) for name in used_structures):
            lines.append(rendered.rstrip())
    return _append_cf_defs("\n".join(lines) + "\n", client_name, library_path)


def merge(client_lib, kernel_definitions):
    merged = []
    for kernel in kernel_definitions:
        inferred = client_lib.defs.get(kernel.sel)
        if not inferred:
            inferred = [None]
        for item in inferred:
            merged.append(
                FuncDef(
                    kernel.client,
                    kernel.sel,
                    item.sel_v if item else 0,
                    item.isc if item else "",
                    kernel.isc_len,
                    item.istr if item else "",
                    kernel.istr_len,
                    item.osc if item else "",
                    kernel.osc_len,
                    item.ostr if item else "",
                    kernel.ostr_len,
                    kernel.func_n,
                )
            )
    return merged


def _load_config(path, client_name):
    with path.open(encoding="utf-8") as stream:
        config = json.load(stream)
    if client_name not in config:
        raise ValueError(f"{client_name!r} is not present in {path}")
    target = config[client_name]
    for key in ("library", "heuristic_include", "heuristic_exclude"):
        if key not in target:
            raise ValueError(f"{path}: {client_name} is missing {key!r}")
    library = Path(target["library"]).expanduser()
    if not library.is_absolute():
        library = (path.parent / library).resolve()
    if not library.is_file():
        raise FileNotFoundError(f"library not found: {library}")
    return target, library


def _extract(ida_path, base_dir, client_name, library, target):
    script = base_dir / "ida_parse_lib.py"
    command = [
        str(ida_path), "-A",
        f'-S{script} {library.name} {client_name} '
        f'"{target["heuristic_include"]}" "{target["heuristic_exclude"]}"',
        str(library),
    ]
    subprocess.run(command, cwd=base_dir, check=True)


def parse_args():
    parser = argparse.ArgumentParser(description="Infer a Kext user-client interface")
    parser.add_argument("client", help="IOUserClient class name")
    parser.add_argument("--config", type=Path, default=Path("lib_kext.json"))
    parser.add_argument("--ida", type=Path, help="path to the IDA executable")
    parser.add_argument("--force-extract", action="store_true")
    return parser.parse_args()


def main():
    args = parse_args()
    from lib_infer import infer_client

    start = time.monotonic()
    base_dir = Path(__file__).resolve().parent
    config_path = args.config if args.config.is_absolute() else base_dir / args.config
    target, library = _load_config(config_path, args.client)
    definition_path = base_dir / "defs" / f"{args.client}.defs"
    if not definition_path.is_file():
        raise FileNotFoundError(f"definition not found: {definition_path}")

    snippet_dir = base_dir / "code-snippets" / args.client
    library_info = base_dir / "lib-info" / f"{library.name}.json"
    needs_extract = args.force_extract or not library_info.is_file() or not any(snippet_dir.glob("*"))
    if needs_extract:
        if args.ida is None or not args.ida.is_file():
            raise FileNotFoundError("--ida is required to extract missing analysis data")
        snippet_dir.mkdir(parents=True, exist_ok=True)
        library_info.parent.mkdir(parents=True, exist_ok=True)
        if args.force_extract:
            for old_snippet in snippet_dir.iterdir():
                if old_snippet.is_file():
                    old_snippet.unlink()
        _extract(args.ida, base_dir, args.client, library, target)

    client_lib = infer_client(args.client, library_info, snippet_dir)
    connections, kernel_definitions = parse_kext(definition_path)
    merged = merge(client_lib, kernel_definitions)
    output = gen_syzlang(connections, merged, client_lib, args.client, library)

    output_dir = base_dir / "output"
    output_dir.mkdir(exist_ok=True)
    json_path = output_dir / f"{args.client}.json"
    text_path = output_dir / f"{args.client}_libinfer.txt"
    payload = {**client_lib.__dict__, "f_defs": kernel_definitions}
    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    text_path.write_text(output, encoding="ascii")
    print(f"saved {text_path} and {json_path} in {time.monotonic() - start:.2f}s")


if __name__ == "__main__":
    logger.remove()
    logger.add(sys.stderr, level="WARNING")
    try:
        main()
    except (FileNotFoundError, ValueError, subprocess.CalledProcessError) as error:
        logger.error(error)
        raise SystemExit(1) from error
