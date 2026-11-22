import json
from pathlib import Path

from loguru import logger
from triton import ARCH, Instruction, TritonContext

from config import (
    c_arg, c_arg_range, c_default_size, c_overnested_1, c_overnested_2,
    c_overnested_3, c_stack, c_stack_space, c_this,
)
from lib_hook import create_link, hook, reset_hook_state
from lib_parser import ClientLib, parse_interface


def read_slice(ctx, path):
    with Path(path).open(encoding="utf-8") as stream:
        payload = json.load(stream)
    for key in ("sym", "code", "api_info"):
        if key not in payload:
            raise ValueError(f"{path}: missing {key!r}")
    for address, opcode, _ in payload["code"]:
        ctx.setConcreteMemoryAreaValue(address, bytes.fromhex(opcode))
    return payload["sym"], payload["code"], payload["api_info"]


def _init_register_arg(ctx, register, index):
    value = c_arg + (index << c_arg_range[0])
    ctx.setConcreteRegisterValue(register, value + (value << 32))
    create_link(ctx, value, c_default_size)


def _init_stack_arg(ctx, index):
    value = c_arg + (index << c_arg_range[0])
    offset = (index - 8) * 8
    address = c_stack + c_stack_space - offset
    ctx.setConcreteMemoryAreaValue(address, value.to_bytes(4, "little") * 2)
    create_link(ctx, value, c_default_size)


def state_init(ctx):
    for offset in range(0, c_stack_space, 4):
        ctx.setConcreteMemoryAreaValue(c_stack + offset, b"\0" * 4)
    stack_top = c_stack + c_stack_space
    ctx.setConcreteRegisterValue(ctx.registers.x29, stack_top)
    ctx.setConcreteRegisterValue(ctx.registers.sp, stack_top)
    ctx.setConcreteRegisterValue(ctx.registers.x0, c_this + (c_this << 32))
    create_link(ctx, c_this, c_default_size)
    for index in range(1, 8):
        _init_register_arg(ctx, getattr(ctx.registers, f"x{index}"), index)
    for index in range(8, 12):
        _init_stack_arg(ctx, index)
    for source, target in (
        (c_overnested_1, c_overnested_2),
        (c_overnested_2, c_overnested_3),
        (c_overnested_3, c_overnested_3),
    ):
        ctx.setConcreteMemoryAreaValue(source, target.to_bytes(4, "little") * 2)


def emulate(ctx, code, custom_func_map, source):
    ignored = {"BLRAAZ", "BLRAA", "PACIBSP", "LDADD", "LDRAA"}
    for pc, opcode, mnemonic in code:
        if mnemonic in ignored:
            logger.debug("{}: skipping unsupported {} at {:#x}", source, mnemonic, pc)
            continue
        instruction = Instruction()
        instruction.setOpcode(bytes.fromhex(opcode))
        instruction.setAddress(pc)
        try:
            ctx.processing(instruction)
        except Exception as error:
            logger.warning(
                "{}: failed to emulate {} at {:#x}: {}", source, mnemonic, pc, error
            )
            continue
        if mnemonic == "BL":
            hook(ctx, custom_func_map)


def infer_client(client_name, library_info, snippet_dir):
    with Path(library_info).open(encoding="utf-8") as stream:
        custom_func_map = json.load(stream)
    snippets = sorted(path for path in Path(snippet_dir).iterdir() if path.is_file())
    if not snippets:
        raise ValueError(f"no code snippets found in {snippet_dir}")

    client = ClientLib()
    for snippet in snippets:
        reset_hook_state()
        ctx = TritonContext()
        ctx.setArchitecture(ARCH.AARCH64)
        state_init(ctx)
        symbol, code, api_info = read_slice(ctx, snippet)
        emulate(ctx, code, custom_func_map, snippet.name)
        parse_interface(ctx, client, symbol, api_info)
    return client
