from collections import namedtuple


FuncDef = namedtuple(
    "FuncDef",
    [
        "service", "client", "type", "sel", "isc_len", "istr_len",
        "osc_len", "ostr_len", "func_n",
    ],
)
ConnDef = namedtuple("ConnDef", ["service", "client", "type"])


def _parse_length(value):
    if value.lower() in {"-1", "0xffffffff"}:
        return 0xFFFFFFFF
    return int(value, 16)


def parse_kext(def_file):
    """Parse a kernel external-method definition file."""
    connections = []
    functions = []
    seen_connections = set()
    names = {}

    with open(def_file, encoding="utf-8") as stream:
        for line_number, raw_line in enumerate(stream, 1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            fields = line.split()
            if len(fields) == 9:
                service, client, open_type, selector, *lengths, function_name = fields
            elif len(fields) == 8:
                service, client, selector, *lengths, function_name = fields
                open_type = "0"
            elif len(fields) == 7:
                selector, *lengths, function_name, client = fields
                service, open_type = client, "0"
            else:
                raise ValueError(
                    f"{def_file}:{line_number}: expected 7, 8, or 9 fields, "
                    f"got {len(fields)}"
                )
            connection = ConnDef(service, client, int(open_type, 16))
            if connection not in seen_connections:
                seen_connections.add(connection)
                connections.append(connection)

            key = (client, function_name)
            suffix = names.get(key, 0)
            names[key] = suffix + 1
            if suffix:
                function_name = f"{function_name}{suffix}"

            try:
                functions.append(
                    FuncDef(
                        service,
                        client,
                        int(open_type, 16),
                        int(selector, 0),
                        *(_parse_length(value) for value in lengths),
                        function_name,
                    )
                )
            except ValueError as error:
                raise ValueError(f"{def_file}:{line_number}: {error}") from error

    if not functions:
        raise ValueError(f"{def_file}: no interface definitions found")
    return connections, functions


def gen_conn_expr_kext_def(connection):
    return (
        f"resource connlib_{connection.client}[int32]\n"
        f"syz_IOServiceMatch_d${connection.client}_lib("
        f's_name ptr[in, string["{connection.service}"]], '
        f"type const[{connection.type}]) connlib_{connection.client}"
    )
