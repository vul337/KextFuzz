# Kext Interface Inference

This tool combines kernel external-method metadata with data-flow information
recovered from a user-space library and emits a syzkaller interface description.
The included definitions and example use macOS 11.5.2.

## Requirements

- Python 3
- IDA Pro 8.3 with IDAPython
- [Triton](https://github.com/JonathanSalwan/Triton) commit
  `0753a0c097fe637beb25b428ff2f0983f14f96d9`
- The Python packages listed in the repository's `requirements.txt`

Install Triton's Python bindings from the compatible revision:

```sh
git clone https://github.com/JonathanSalwan/Triton.git
cd Triton
git checkout 0753a0c097fe637beb25b428ff2f0983f14f96d9
mkdir build && cd build
cmake ..
make -j4
sudo make install
```

## Usage

Copy `lib_kext.json.example` to `lib_kext.json` and set `library` to the
user-space Mach-O binary that calls the target user client. Then run:

```sh
cd interface
cp lib_kext.json.example lib_kext.json
# Edit lib_kext.json.
python3 main.py IOSurfaceRootUserClient --ida /path/to/ida64
```

`lib_kext.json.ref` is a reference list of known user-client/library mappings.
It uses the earlier field names `lib_p`, `heuristic_in`, and
`heuristic_block`; translate those to `library`, `heuristic_include`, and
`heuristic_exclude` when creating the active configuration.

The generated JSON and syzkaller description are written to `output/`.
IDA-generated code snippets and symbol maps are cached in `code-snippets/` and
`lib-info/`; use `--force-extract` to regenerate them.

`defs/` contains some references for macOS 11.5.2 definitions: service and user
client class names, open types, selectors, input/output sizes, and method names.
Equivalent definitions can be extracted from external-method dispatch tables or
recovered with straightforward manual reverse engineering.

See `examples/IOSurfaceRootUserClient_libinfer.txt` for an inferred syzkaller
template.
