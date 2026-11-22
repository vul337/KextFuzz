from loguru import logger

from config import *

def create_link(ctx, head, size):
    if(head & 0xf << c_nested_range[0]):
        logger.warning("create_link from nested ptr {}".format(hex(head)))

    # if((head & 0xffffffff) != (head & 0xffffffff) >> 32)
    #     logger.error("create_link from nested ptr {}".format(hex(head)))

    if(head >> 32 != 0):
        logger.error("create_link suppose 32 bit input")

    ori_tag = head
    for level in range(c_nested_max):
        nested_ptr = head + (level << c_nested_range[0])
        nested_ptr += (nested_ptr << 32)
        nested_value = head + ((level + 1) << c_nested_range[0])

        for offset in range(0, size, 4):
            ctx.setConcreteMemoryAreaValue(nested_ptr + offset, nested_value.to_bytes(4, 'little'))

    ctx.setConcreteMemoryAreaValue(nested_ptr, c_overnested_1.to_bytes(4, 'little')) #
    ctx.setConcreteMemoryAreaValue(nested_ptr + 4, c_overnested_1.to_bytes(4, 'little')) #

'''
- hook -
'''
# from emulated import *

def _malloc(ctx, tag, top):
    # logger.info("_malloc size: {}".format(BLOCK_SIZE))
    # HEAP_PTR += BLOCK_SIZE

    # ctx.setConcreteRegisterValue(ctx.registers.x0, HEAP_PTR)

    arg_size = ctx.getConcreteRegisterValue(ctx.registers.x0)
    arg_num = 1
    new_ptr_32 = (c_func | (tag << c_func_range[0])) + top
    new_ptr = (new_ptr_32 << 32) + new_ptr_32

    ctx.setConcreteMemoryAreaValue(new_ptr - 4, c_default_size.to_bytes(4, 'little'))
    ctx.setConcreteMemoryAreaValue(new_ptr - 8, arg_num.to_bytes(4, 'little'))
    ctx.setConcreteMemoryAreaValue(new_ptr - 0x14, arg_size.to_bytes(8, 'little'))

    ctx.setConcreteRegisterValue(ctx.registers.x0, new_ptr)

    create_link(ctx, new_ptr_32, c_default_size)

    logger.info("malloc({}) -> {}".format(hex(arg_size), hex(new_ptr)))

    return top + c_default_size_total # TODO: state

def _memcpy(ctx, tag, top):
    arg_dst = ctx.getConcreteRegisterValue(ctx.registers.x0)
    arg_src = ctx.getConcreteRegisterValue(ctx.registers.x1)
    arg_size = ctx.getConcreteRegisterValue(ctx.registers.x2)

    if (arg_size & c_src_mask) >> c_src_range[0] == 0 and arg_size != 0:
        logger.info("arg_size, memcpy({}, {}, {})".format(hex(arg_dst), hex(arg_src), hex(arg_size)))
        memcpy_size = arg_size
    else:
        logger.info("c_default_size, memcpy({}, {}, {})".format(hex(arg_dst), hex(arg_src), hex(arg_size)))
        memcpy_size = c_default_size

    for i in range(0, memcpy_size, 4):
        ori_v = ctx.getConcreteMemoryAreaValue(arg_src + i, 0x4)
        ctx.setConcreteMemoryAreaValue(arg_dst + i, ori_v)

    return top # TODO: state

def ___memcpy_chk(ctx, tag, top):
    arg_dst = ctx.getConcreteRegisterValue(ctx.registers.x0)
    arg_src = ctx.getConcreteRegisterValue(ctx.registers.x1)
    arg_size = ctx.getConcreteRegisterValue(ctx.registers.x2)

    if (arg_size & c_src_mask) >> c_src_range[0] == 0 and arg_size != 0:
        logger.info("arg_size, memcpy({}, {}, {})".format(hex(arg_dst), hex(arg_src), hex(arg_size)))
        memcpy_size = arg_size
    else:
        logger.info("c_default_size, memcpy({}, {}, {})".format(hex(arg_dst), hex(arg_src), hex(arg_size)))
        memcpy_size = c_default_size

    for i in range(0, memcpy_size, 4):
        ori_v = ctx.getConcreteMemoryAreaValue(arg_src + i, 0x4)
        ctx.setConcreteMemoryAreaValue(arg_dst + i, ori_v)

    return top # TODO: state

def _IOCM(ctx, tag, top):
    sel = ctx.getConcreteRegisterValue(ctx.registers.x1)

    arg_osc = ctx.getConcreteRegisterValue(ctx.registers.x6)
    arg_osc_len = ctx.getConcreteRegisterValue(ctx.registers.x7)

    reg_sp = ctx.getConcreteRegisterValue(ctx.registers.sp)
    _b = ctx.getConcreteMemoryAreaValue(reg_sp, 8)
    arg_ostr = int.from_bytes(_b, byteorder = 'little')
    while(sel > 0xfff):
        sel = sel >> 4

    sel_tag = sel << c_sel_range[0]

    new_ptr_32 = c_output + sel_tag
    logger.debug("sel_tag %x sel %x new_ptr_32 %x"%(sel_tag, sel, new_ptr_32))

    new_ptr = (new_ptr_32 << 32) + new_ptr_32


    if arg_osc != 0:
        ctx.setConcreteMemoryAreaValue(arg_osc, new_ptr.to_bytes(8, 'little'))

    if arg_ostr != 0:
        ctx.setConcreteMemoryAreaValue(arg_ostr, new_ptr.to_bytes(8, 'little'))

    # TODO
    create_link(ctx, new_ptr_32, c_default_size)

    return top

def _IOCM_sc_str(ctx, tag, top):
    sel = ctx.getConcreteRegisterValue(ctx.registers.x1)

    arg_out = ctx.getConcreteRegisterValue(ctx.registers.x4)
    arg_out_len = ctx.getConcreteRegisterValue(ctx.registers.x5)


    while(sel > 0xfff):
        sel = sel >> 4

    sel_tag = sel << c_sel_range[0]

    new_ptr_32 = c_output + sel_tag
    logger.debug("sel_tag %x sel %x new_ptr_32 %x"%(sel_tag, sel, new_ptr_32))

    new_ptr = (new_ptr_32 << 32) + new_ptr_32

    if arg_out != 0:
        ctx.setConcreteMemoryAreaValue(arg_out, new_ptr.to_bytes(8, 'little'))

    # TODO
    create_link(ctx, new_ptr_32, c_default_size)

    return top

def _model_create_ptr(ctx, tag, top):
    arg_0 = ctx.getConcreteRegisterValue(ctx.registers.x0)
    arg_1 = ctx.getConcreteRegisterValue(ctx.registers.x1)
    arg_2 = ctx.getConcreteRegisterValue(ctx.registers.x2)
    arg_3 = ctx.getConcreteRegisterValue(ctx.registers.x3)
    arg_4 = ctx.getConcreteRegisterValue(ctx.registers.x4)
    arg_5 = ctx.getConcreteRegisterValue(ctx.registers.x5)
    arg_6 = ctx.getConcreteRegisterValue(ctx.registers.x6)
    arg_7 = ctx.getConcreteRegisterValue(ctx.registers.x7)

    arg_num = 8

    new_ptr_32 = (c_func | (tag << c_func_range[0])) + top
    new_ptr = (new_ptr_32 << 32) + new_ptr_32

    # logger.debug("new_ptr {} {} {} {}".format(hex(c_func), hex(tag << c_func_range[0]), hex(new_ptr_32), hex(new_ptr)))

    ctx.setConcreteMemoryAreaValue(new_ptr - 4, c_default_size.to_bytes(4, 'little'))
    ctx.setConcreteMemoryAreaValue(new_ptr - 8, arg_num.to_bytes(4, 'little'))

    ctx.setConcreteMemoryAreaValue(new_ptr - 0x10, arg_0.to_bytes(8, 'little'))
    ctx.setConcreteMemoryAreaValue(new_ptr - 0x18, arg_1.to_bytes(8, 'little'))
    ctx.setConcreteMemoryAreaValue(new_ptr - 0x20, arg_2.to_bytes(8, 'little'))
    ctx.setConcreteMemoryAreaValue(new_ptr - 0x28, arg_3.to_bytes(8, 'little'))
    ctx.setConcreteMemoryAreaValue(new_ptr - 0x30, arg_4.to_bytes(8, 'little'))
    ctx.setConcreteMemoryAreaValue(new_ptr - 0x38, arg_5.to_bytes(8, 'little'))
    ctx.setConcreteMemoryAreaValue(new_ptr - 0x40, arg_6.to_bytes(8, 'little'))
    ctx.setConcreteMemoryAreaValue(new_ptr - 0x48, arg_7.to_bytes(8, 'little'))

    ctx.setConcreteRegisterValue(ctx.registers.x0, new_ptr)

    create_link(ctx, new_ptr_32, c_default_size)

    # logger.info("_model_create_ptr({}, {}, {}, {}, ...) -> {}".format(hex(arg_0), hex(arg_1), hex(arg_2), hex(arg_3), hex(new_ptr)))

    return top + c_default_size_total # TODO: state

# TODO: find symbol automaticly
custom_func = { # symbol, emulated_func, tag, top
    '_malloc': [_malloc, 0],
    '_memcpy': [_memcpy, 0],
    '___memcpy_chk': [___memcpy_chk, 0],
    '_IOConnectCallMethod': [_IOCM, 0],
    '_IOConnectCallScalarMethod': [_IOCM_sc_str, 0],
    '_IOConnectCallStructMethod': [_IOCM_sc_str, 0],
    '_CFDictionaryGetValue': [_model_create_ptr, 0],
    '_CFArrayCreate': [_model_create_ptr, 0],
    '_CFArrayCreateCopy': [_model_create_ptr, 0],
    '_CFArrayCreateMutable': [_model_create_ptr, 0],
    '_CFArrayCreateMutableCopy': [_model_create_ptr, 0],
    '_IOCFSerialize': [_model_create_ptr, 0],
    '_CFDataGetBytePtr': [_model_create_ptr, 0],
    '_CFDataGetLength': [_model_create_ptr, 0],
    '_CFDictionaryCreateCopy': [_model_create_ptr, 0],
    '_CFDictionaryCreate': [_model_create_ptr, 0],
    '_CFStringCreateCopy': [_model_create_ptr, 0],
    '_CFStringCreateWithBytes': [_model_create_ptr, 0],
    '_CFNumberCreate': [_model_create_ptr, 0],
}

def get_func_tag(sym: str) -> int:
    tag = -1
    for func, _ in custom_func.items():
        tag += 1
        if func == sym:
            logger.debug("func sym %s tag 0x%x" % (sym, tag))
            return tag

    logger.error("tag for %s not found", sym)
    return -1

# custom_func = [ # symbol, emulated_func, func_ptr, tag, top
# # IOKit framework
#     ['_malloc', _malloc, 0x182B186E0, 0, 0],
#     ['_memcpy', _memcpy, 0x182B18700, 1, 0],
#     ['_CFDictionaryGetValue', _model_create_ptr, 0x187F658D0, 2, 0],
#     ['_CFArrayCreate', _model_create_ptr, 0x182B17010, 3, 0],
#     ['_CFArrayCreateCopy', _model_create_ptr, 0x182B17020, 4, 0],
#     ['_CFArrayCreateMutable', _model_create_ptr, 0x182B17030, 5, 0],
#     ['_CFArrayCreateMutableCopy', _model_create_ptr, 0x182B17040, 6, 0],
#     ['_IOCFSerialize', _model_create_ptr, 0x182A71CFC, 7, 0],
#     ['_CFDataGetBytePtr', _CFDataGetBytePtr, 0x182B17280, 8, 0],
#     ['_CFDataGetLength', _model_create_ptr, 0x187F65830, 9, 0],
#     ['_IOConnectCallMethod', _IOCM, 0x182A73288, 10, 0],
#     ['_CFDictionaryCreateCopy', _model_create_ptr, 0x182B17370, 11, 0],
#     ['_CFDictionaryCreate', _model_create_ptr, 0x182B17360, 12, 0],
#     ['_CFStringCreateCopy', _model_create_ptr, 0x182B178F0, 13, 0],
#     ['_CFStringCreateWithBytes', _model_create_ptr, 0x182B17920, 14, 0],
#     ['_CFNumberCreate', _model_create_ptr, 0x182B174D0, 16, 0],

# usr/lib/libEndpointSecurity.dylib
    # ['_malloc', _malloc, 0x18F65A4B0, 0, 0],
    # ['_memcpy', _memcpy, 0x18F65A4F0, 1, 0],
    # ['_CFDictionaryGetValue', _model_create_ptr, 0x187F658D0, 2, 0],
    # ['_CFArrayCreate', _model_create_ptr, 0x182B17010, 3, 0],
    # ['_IOCFSerialize', _model_create_ptr, 0x182A71CFC, 4, 0],
    # ['_CFDataGetBytePtr', _CFDataGetBytePtr, 0x182B17280, 5, 0],
    # ['
    # ['_IOConnectCallMethod', _IOCM, 0x182A73288, 7, 0],
    # ['_CFDictionaryCreateCopy', _model_create_ptr, 0x182B17370, 8, 0]
# ]

unk_funcs = {}


def reset_hook_state():
    """Reset mutable emulation state before processing a new code snippet."""
    unk_funcs.clear()
    for model in custom_func.values():
        model[1] = 0

def hook(ctx, custom_func_map: dict):
    pc = ctx.getConcreteRegisterValue(ctx.registers.pc)
    for sym, addr in custom_func_map.items():
        if pc == addr:
            if sym not in custom_func:
                break
            func_n = sym
            tag = get_func_tag(func_n)
            logger.debug("get_func_tag(func_n) func_n %s, 0x%x" % (func_n, tag))
            func_sum, heap_ptr = custom_func[func_n]
            custom_func[func_n][1] = func_sum(ctx, tag, heap_ptr)

            logger.info("{} called, top from {} to {}".format(func_n, hex(heap_ptr), hex(custom_func[func_n][1])))
            return

    # function summary not found
    if pc not in unk_funcs.keys():
        tag = 0xff - len(unk_funcs.keys())
        unk_funcs[pc] = tag
        if tag < max(len(custom_func_map.items()), len(custom_func)):
            logger.error("too much function calls in the code snipet (max 0xff)")

    tag = unk_funcs[pc]

    logger.warning("_unknown function called, pc 0x%x, tag: %x" % (pc, tag))
    _model_create_ptr(ctx, tag, 0)

    # ret_addr = ctx.getConcreteMemoryValue(MemoryAccess(ctx.getConcreteRegisterValue(ctx.registers.x30), CPUSIZE.QWORD))
    # ctx.setConcreteRegisterValue(ctx.registers.pc, ret_addr)

# TODO:
# 函数建模：
# |- 函数符号
# |- 参数数量 & 参数类型
# |- 返回参数类型: Array, Dic, String, Number



