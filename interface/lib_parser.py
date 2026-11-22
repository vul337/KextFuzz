from collections import namedtuple

from loguru import logger

from config import *
from lib_hook import *

FUNC_DEF_LIB = namedtuple("func_def", ["sel", "sel_v", "isc", "isc_len", "istr", "istr_len", "osc", "osc_len", "ostr", "ostr_len", "isc_list", "istr_list"])

class ClientLib:
    def __init__(self):
        self.structs = []
        self.resources = []
        self.sel_resources = []
        self.defs = {}


def data_split(ctx, base, length):
    pre_v = 0
    cur_p = 0
    if length == 0:
        return []
    cur_bytes = ctx.getConcreteMemoryAreaValue(base + cur_p, 4)
    cur_v = int.from_bytes(cur_bytes, byteorder = 'little')

    res_list = []
    while cur_p < length:
        cur_off = cur_p

        while cur_p < length:
            next_bytes = ctx.getConcreteMemoryAreaValue(base + cur_p + 4, 4)
            next_v = int.from_bytes(next_bytes, byteorder = 'little')
            cur_p += 4
            if next_v != cur_v:
                cur_size = cur_p - cur_off
                res_list.append((cur_v, cur_off, cur_size))

                cur_v = next_v
                break

            if cur_v == 0 and cur_p - cur_off > 0x24:
                return res_list

    # TODO
    logger.debug("TODO")
    if res_list and res_list[-1][1] + res_list[-1][2] != length:
        res_list.append((cur_v, cur_off, length - cur_off))

    if length and not res_list:
        res_list.append((cur_v, cur_off, length - cur_off))


    return res_list

def get_func_symbol_raw(ctx, func_sym: int) -> str:
    # logger.debug("func {} get symbol".format(hex(func_sym)))

    func_tag = (func_sym & c_func_mask) >> c_func_range[0]

    cusfunc_list = list(custom_func.items())
    if func_tag < len(cusfunc_list):
        str_sym = cusfunc_list[func_tag][0]
    else:
        str_sym = 'unknown_func'

    nested_level = func_sym & c_nested_mask
    if nested_level == 0:
        # logger.warning("treat as ptr only if nested level == 0")
        str_sym = "^" + str_sym

    func_ptr = func_sym - nested_level
    real_ptr = (func_ptr << 32) + func_ptr

    # logger.debug("func parse real_ptr: {}".format(hex(real_ptr)))
    _b = ctx.getConcreteMemoryAreaValue(real_ptr - 8, 4)
    arg_num = int.from_bytes(_b, byteorder = 'little')
    # logger.debug("func parse arg_num: {}".format(hex(arg_num)))

    arg_base = real_ptr - 0x10


    arg_sym = ''
    for arg_i in range(arg_num):
        _b = ctx.getConcreteMemoryAreaValue(arg_base - 8 * arg_i, 4)
        arg_v = int.from_bytes(_b, byteorder = 'little')
        # logger.debug("func parse arg: {}".format(hex(arg_v)))

        if (arg_v & c_src_mask) == c_func:
            arg_sym += get_func_symbol_raw(ctx, arg_v & 0xffffffff) + ','

        # local array
        elif (arg_v & c_src_mask) == c_stack:
            # TODO: may have multiple values stack[0] stack[1]

            _b = ctx.getConcreteMemoryAreaValue(arg_v, 4)
            arg_vv = int.from_bytes(_b, byteorder = 'little')
            # logger.debug("func parse arg on stack: {} {}".format(hex(arg_v), hex(arg_vv)))

            if (arg_vv & c_src_mask) == c_func:
                arg_sym += '&' + get_func_symbol_raw(ctx, arg_vv & 0xffffffff) + ','

        elif (arg_v & c_src_mask) == c_this:
            arg_sym += 'this_n' + ','

        elif (arg_v & c_src_mask) == c_arg:
            arg_idx = (arg_v & c_arg_mask) >> c_arg_range[0]
            arg_sym += 'arg_{}'.format(arg_idx) +','

    return str_sym + '(' + arg_sym + ')'

# TODO
def format_func_sym(sym_raw: str, sel: int, sel_v: int, idx: int) -> str:
    logger.warning("format_func_sym very simple!")


    if 'Dict' in sym_raw:
        des = """{
    prefix stringnoz["<dict>"]
    entry1 array[string_number]
    entry2 array[string_string]
    entry3 array[string_data]
    entry4 array[number_string]
    entry5 array[number_data]
    entry6 array[number_number]
    entry7 array[data_number]
    entry8 array[data_string]
    entry9 array[data_data]
    suffix string["</dict>"]
} [packed]
"""

    elif 'Array' in sym_raw:
        if 'Number' in sym_raw:
            des = """{
	prefix stringnoz["<array>"]
	entry array[cfnumber]
	suffix string["</array>"]
} [packed]
"""

        # default to use cfstring
        elif 'CFDataCreate' in sym_raw:
            des = """{
	prefix stringnoz["<array>"]
	entry array[cfdata]
	suffix string["</array>"]
} [packed]
"""
        else:
            des = """{
	prefix stringnoz["<array>"]
	entry array[cfstring]
	suffix string["</array>"]
} [packed]
"""

    elif 'Number' in sym_raw:
        des = """{
	prefix stringnoz["<integer size="]
	quota0 const[34, int8]
	p2 stringnoz["32"]
	quota1 const[34, int8]
	p5 stringnoz[">"]
	num fmt[hex, int32]
	suffix string["</integer>"]
} [packed]
"""


    elif 'String' in sym_raw:
        des = """{
	prefix stringnoz["<string>"]
	value stringnoz[potential_strs]
	suffix string["</string>"]
} [packed]
"""

    elif 'CFDataCreate' in sym_raw:
        des = """{
	prefix stringnoz["<data>"]
	value array[int8]
	suffix string["</data>"]
} [packed]
"""


    else:
        logger.error("unk cffunction {}".format(sym_raw))
        # suppose to be a dictionary
        des = """{
    unk_prefix stringnoz["<dict>"]
    unk_entry1 array[string_number]
    unk_entry2 array[string_string]
    unk_suffix string["</dict>"]
} [packed]"""

    return des

def format_idatype(ida_type: str) -> tuple[str, int]:
    _d = ida_type.split('*')
    if len(_d) > 2:
        logger.error("ida_type ({}) ptr(ptr) not supported".format(ida_type))

    # format ida type
    base_type = _d[0].replace('const ', '').replace('unsigned ', '').strip()
    syzlang_type = ''

    # map to syzlang types
    if base_type in ('char', '_BYTE'):
        syzlang_type = 'int8'
    elif base_type in ('__int16', ):
        syzlang_type = 'int16'
    elif base_type in ('int', '_DWORD', 'uint32_t'):
        syzlang_type = 'int32'
    elif base_type in ('uint64_t', 'size_t', '_QWORD'):
        syzlang_type = 'int64'
    elif base_type.startswith('_CF'):
        syzlang_type = 'string["<string>TODO</string>"]'
        logger.error("TODO: ida type: {}".format(base_type))
    else:
        logger.warning("unspecified api/ida_type {}".format(ida_type))

    is_ptr = 0
    if ida_type.endswith('*') or base_type == '__int64':
        is_ptr = 1

    return syzlang_type, is_ptr


def symbol_parser(ctx, base: int, symbol: int, size: int, api_info: list) -> tuple[str, str]:
    '''
    parse single symbol
    return: mem, type
    '''

    # ptr: 栈: 从指针到 sp
    # anxxx: resource: 暂且认为是 int / int64，长度为 0x48 的认为是字符串？
    # bxxxx: unknown
    # cxxxx: int / int64
    # f0xxx: func summary 返回值指针，递归解析
    # f1xxx: 回溯指针

    '''
    0. base align
    '''
    align = (base & 0xffffffff) + (1 << c_nested_range[0])
    if symbol == align:
        if size == 4:
            return "align", "const[0, int32]"

    '''
    handle ptr # TODO
    '''
    if symbol & c_nested_mask == 0 and size == 8:
        is_ptr = True
    else:
        is_ptr = False

    '''
    1. resource 类型变量
    '''
    if symbol & c_src_mask == c_this:
        if size != 4 and size != 8:
            logger.error("size(resource) != 4 and != 8")
            if is_ptr:
                return "ptr_unk_key", "ptr[in, array[int8, {}]]".format(size)
            else:
                return "unk_key" , "array[int8, {}]".format(size)

        # TODO
        logger.warning("resource type has no off yet!")
        off = symbol & c_off_mask

        if is_ptr:
            return "ptr_key_global", "ptr[in, key_global{}]".format(hex(off)[2:])
        else:
            return "key_global{}".format(hex(off)[2:]) , "int{}".format(size * 8)

    if symbol & c_src_mask == c_output:
        if size != 4 and size != 8:
            logger.error("size(resource) != 4 and != 8")
            if is_ptr:
                return "ptr_unk_key", "ptr[in, array[int8, {}]]".format(size)
            else:
                return "unk_key" , "array[int8, {}]".format(size)

        # TODO
        logger.warning("resource type has no off yet!")
        off = symbol & c_off_mask

        sel = (symbol & c_sel_mask) >> c_sel_range[0]

        if is_ptr:
            return "ptr_key_sel", "ptr[in, key{}_sel{}]".format(hex(off)[2:], hex(sel)[2:])
        else:
            return "key{}_sel{}".format(hex(off)[2:], hex(sel)[2:]) , "int{}".format(size * 8)

    '''
    2. arg:unknown (char *)
    '''
    if symbol & c_src_mask == c_arg:
        arg_idx = (symbol & c_arg_mask) >> c_arg_range[0]

        # if is_ptr:
        #     return "ptr_arg_{}".format(arg_idx), "ptr[in, array[int8, {}]]".format(size)
        # else:

        # elif mem.startswith('arg'):
        #     logger.debug("arg raw_type {}".format(raw_type) )
        #     arg_idx = int(mem.split('arg_')[-1])
        #     if arg_idx >= len(api_info):
        #         logger.error("arg_idx {} >= len(api_info) {}".format(arg_idx, len(api_info)))
        #     else:
        #         ida_type = api_info[arg_idx]
        #         formated_type = format_idatype(ida_type)
        #         syzlang_type = formated_type if formated_type else mem

        if arg_idx >= len(api_info):
            logger.error("arg_idx {} >= len(api_info) {}".format(arg_idx, len(api_info)))

            if size == c_default_size:
                syzlang_type = "array[int8]"
            else:
                syzlang_type = "array[int8, {}]".format(size)
        else:
            ida_type = api_info[arg_idx]
            formated_type, ptr_arg = format_idatype(ida_type)
            dereferenced = True if (symbol & c_nested_mask) >> c_nested_range[0] != 0 else False

            # is ptr
            if ptr_arg and not dereferenced and size == 8:
                if formated_type:
                    syzlang_type = formated_type
                else:
                    syzlang_type = "array[int8]"
                syzlang_type = "ptr[in, {}]".format(syzlang_type)
            # is not ptr
            else:
                if formated_type:
                    syzlang_type = formated_type
                elif size == c_default_size:
                    syzlang_type = "array[int8]"
                else:
                    syzlang_type = "array[int8, {}]".format(size)

        return "arg_{}".format(arg_idx), syzlang_type

    '''
    3. stack var: intN / Array
    '''
    if symbol & c_src_mask == c_stack:
        if size not in (1, 2, 4, 8):
            logger.error("size(stack var): {} not in (1, 2, 4, 8)".format(size))

        if is_ptr:
            base_type = "array[int8]"
            return "ptr_stack_var", "ptr[in, {}]".format(base_type)
        else:
            if size == c_default_size:
                base_type = "array[int8]".format(size)
            else:
                base_type = "array[int8, {}]".format(size)

            logger.error("none ptr var with c_stack tag {}".format(hex(symbol)))
            return "stack_var", base_type

    '''
    4. func generated (CoreFoundation Type): recursive
    '''
    if symbol & c_src_mask == c_func:
        try:
            sym = get_func_symbol_raw(ctx, symbol)
        except RecursionError:
            logger.error("get_func_symbol_raw raise RecursionError")
            sym = 'unknown_func'

        if 'CF' in sym:
            if is_ptr:
                return "ptr_cfvar", sym
            else:
                return "cfvar", sym
        else:
            if is_ptr and size == 8:
                return "ptr_unkfunc", "ptr[in, array[int8]]"
            else:
                return "unkfunc", "array[int8, {}]".format(size)

    if size == c_default_size:
        return "unk", "array[int8]"
    else:
        return "unk", "array[int8, {}]".format(size)

def gen_describe(mem: str, raw_type: str, idx: int, sel: int, sel_v: int, client_lib, iocm_arg = 'isc'):
    syzlang_type = raw_type

    if mem == 'cfvar':
        self_struct_name = "sel{}_v{}_{}{} ".format(sel, sel_v, iocm_arg, idx)
        struct_des = self_struct_name + format_func_sym(raw_type, sel, sel_v, idx)

        syzlang_type = self_struct_name

        client_lib.structs.append(struct_des)

    elif mem == 'ptr_cfvar':
        self_struct_name = "sel{}_v{}_{}{} ".format(sel, sel_v, iocm_arg, idx)
        struct_des = self_struct_name + format_func_sym(raw_type, sel, sel_v, idx)

        syzlang_type = "ptr[in, {}]".format(self_struct_name)
        client_lib.structs.append(struct_des)

    elif mem.startswith('key') and 'sel' not in mem:
        if (mem, raw_type) not in client_lib.resources:
            client_lib.resources.append((mem, raw_type))

        syzlang_type = mem

    elif mem.startswith('key') and 'sel' in mem:
        if (mem, raw_type) not in client_lib.sel_resources:
            client_lib.sel_resources.append((mem, raw_type))

        syzlang_type = mem

    # elif mem.startswith('arg'):
    #     logger.debug("arg raw_type {}".format(raw_type) )
    #     arg_idx = int(mem.split('arg_')[-1])
    #     if arg_idx >= len(api_info):
    #         logger.error("arg_idx {} >= len(api_info) {}".format(arg_idx, len(api_info)))
    #     else:
    #         ida_type = api_info[arg_idx]
    #         formated_type = format_idatype(ida_type)
    #         syzlang_type = formated_type if formated_type else mem

    # elif mem.startswith('ptr_arg'):
    #     logger.debug("ptr_arg")
    #     arg_idx = int(mem.split('arg_')[-1])
    #     if arg_idx >= len(api_info):
    #         logger.error("arg_idx {} >= len(api_info) {}".format(arg_idx, len(api_info)))
    #     else:
    #         ida_type = api_info[arg_idx]
    #         formated_type = format_idatype(ida_type)
    #         syzlang_base_type = formated_type if formated_type else mem
    #         syzlang_type = "ptr[in, {}]".format(syzlang_base_type)


    field_des = '\t{}_{}\t{}'.format(mem, idx, syzlang_type)
    return field_des

def get_iocall_reg(ctx, iocall_sym: str): # (-> sel, isc_p, isc_len, istr_p, istr_len, osc_p, osc_len_p, ostr_len, ostr_len_p)
    if iocall_sym == "_IOConnectCallMethod":
        sel = ctx.getConcreteRegisterValue(ctx.registers.x1)
        isc_p = ctx.getConcreteRegisterValue(ctx.registers.x2)
        isc_len = ctx.getConcreteRegisterValue(ctx.registers.x3) # in bytes

        istr_p = ctx.getConcreteRegisterValue(ctx.registers.x4)
        istr_len = ctx.getConcreteRegisterValue(ctx.registers.x5)

        logger.debug(hex(istr_p))
        logger.debug(hex(istr_len))

        osc_len_p = ctx.getConcreteRegisterValue(ctx.registers.x7)
        _b = ctx.getConcreteMemoryAreaValue(osc_len_p, 8)
        osc_len = int.from_bytes(_b, byteorder='little')

        ostr_len_p_p = ctx.getConcreteRegisterValue(ctx.registers.sp) + 8
        _b = ctx.getConcreteMemoryAreaValue(ostr_len_p_p, 8)
        ostr_len_p = int.from_bytes(_b, byteorder='little')
        _b = ctx.getConcreteMemoryAreaValue(ostr_len_p, 8)
        ostr_len = int.from_bytes(_b, byteorder='little')
    elif iocall_sym == "_IOConnectCallScalarMethod":
        sel = ctx.getConcreteRegisterValue(ctx.registers.x1)
        isc_p = ctx.getConcreteRegisterValue(ctx.registers.x2)
        isc_len = ctx.getConcreteRegisterValue(ctx.registers.x3) # in bytes

        istr_p = 0
        istr_len = 0

        osc_len_p = ctx.getConcreteRegisterValue(ctx.registers.x5)
        _b = ctx.getConcreteMemoryAreaValue(osc_len_p, 8)
        osc_len = int.from_bytes(_b, byteorder='little')

        ostr_len_p = 0
        ostr_len = 0

    elif iocall_sym == "_IOConnectCallStructMethod":
        sel = ctx.getConcreteRegisterValue(ctx.registers.x1)
        isc_p = 0
        isc_len = 0

        istr_p = ctx.getConcreteRegisterValue(ctx.registers.x2)
        istr_len = ctx.getConcreteRegisterValue(ctx.registers.x3)

        osc_len_p = 0
        osc_len = 0

        ostr_len_p = ctx.getConcreteRegisterValue(ctx.registers.x5)
        _b = ctx.getConcreteMemoryAreaValue(osc_len_p, 8)
        ostr_len = int.from_bytes(_b, byteorder='little')


    return (sel, isc_p, isc_len, istr_p, istr_len, osc_len, ostr_len)


def parse_interface(ctx, client_lib, iocall_sym, api_info):
    # sel = ctx.getConcreteRegisterValue(ctx.registers.x1)
    # isc_p = ctx.getConcreteRegisterValue(ctx.registers.x2)
    # isc_len = ctx.getConcreteRegisterValue(ctx.registers.x3) # in bytes

    # istr_p = ctx.getConcreteRegisterValue(ctx.registers.x4)
    # istr_len = ctx.getConcreteRegisterValue(ctx.registers.x5)

    # osc_len_p = ctx.getConcreteRegisterValue(ctx.registers.x7)
    # _b = ctx.getConcreteMemoryAreaValue(osc_len_p, 8)
    # osc_len = int.from_bytes(_b, byteorder='little')

    # ostr_len_p = ctx.getConcreteRegisterValue(ctx.registers.x7)
    # _b = ctx.getConcreteMemoryAreaValue(ostr_len_p, 8)
    # ostr_len = int.from_bytes(_b, byteorder='little')

    sel, isc_p, isc_len, istr_p, istr_len, osc_len, ostr_len = get_iocall_reg(ctx, iocall_sym)


    # logger.debug("parse_interface")
    if isc_p == 0 and isc_len != 0:
        logger.error("isc_p == 0 and isc_len != 0")

    if istr_p == 0 and istr_len != 0:
        logger.error("istr_p == 0 and istr_len != 0")

    if (sel & c_src_mask) != 0:
        logger.error("unknown sel (variable): {}".format(hex(sel)))
        return

    # if sel in client_lib.sel_version.keys():
    #     sel_v = client_lib.sel_version[sel]
    #     client_lib.sel_version[sel] += 1
    # else:
    #     sel_v = 0
    #     client_lib.sel_version[sel] = 1

    # if sel in client_lib.defs.keys():
    #     sel_v = len(client_lib.defs[sel])
    # else:
    #     sel_v = 0

    # logger.info("parsing client sel {} version {} ...".format(sel, sel_v))

    '''
    # 1. length
    # 2. split
    # 3. parse src type
    # 4. syzkaller format
    '''

    '''
    # raw data
    '''
    # isc - 1. length
    if isc_len & c_src_mask != 0 or isc_len > max_isc_len:
        if isc_p & c_src_mask == c_stack:
            logger.error("isc on stack with unknown length")

        logger.warning("strip part if isc_len is unk")
        isc_len = max_isc_len
        isc_list = data_split(ctx, isc_p, isc_len * 8)[:-1]

        _def_isc_len = 0xffffffff
    else:
        _def_isc_len = isc_len
        isc_list = data_split(ctx, isc_p, isc_len * 8)

    # istr - 1. length
    if istr_len & c_src_mask != 0 or istr_len > max_istr_len:
        if istr_p & c_src_mask == c_stack:
            logger.error("istr on stack with unknown length")

        logger.warning("strip part if istr_len is unk (istr_len: 0x%x)" % istr_len)

        istr_len = max_istr_len
        istr_list = data_split(ctx, istr_p, istr_len)

        _def_istr_len = 0xffffffff
    else:
        istr_list = data_split(ctx, istr_p, istr_len)
        _def_istr_len = istr_len

    # osc
    if osc_len & c_src_mask != 0:
        _def_osc_len = 0xffffffff
    else:
        _def_osc_len = osc_len

    # ostr
    if ostr_len & c_src_mask != 0:
        _def_ostr_len = 0xffffffff
    else:
        _def_ostr_len = ostr_len

    '''
    compare
    '''
    # if def already exist
    if sel in client_lib.defs.keys():
        for sel_def_f in client_lib.defs[sel]:
            if sel == sel_def_f.sel and \
                isc_list == sel_def_f.isc_list and \
                _def_isc_len == sel_def_f.isc_len and \
                istr_list == sel_def_f.istr_list and \
                _def_istr_len == sel_def_f.istr_len and \
                _def_osc_len == sel_def_f.osc_len and \
                _def_ostr_len == sel_def_f.ostr_len:
                return

        sel_v = len(client_lib.defs[sel])
    else:
        sel_v = 0

    logger.debug("+[sel: %d], isc: 0x%x, isc_len: 0x%x, istr: 0x%x, istr_len: 0x%x, osc_len: 0x%x, ostr_len: 0x%x" % (sel, isc_p, isc_len, istr_p, istr_len, osc_len, ostr_len))

    '''
    gen syzlang expr
    '''

    # isc - 2. split
    des = ''
    for i, (_value, _off, _size) in enumerate(isc_list):
        mem, inter_type = symbol_parser(ctx, isc_p, _value, _size, api_info)
        des += gen_describe(mem, inter_type, i, sel, sel_v, client_lib, 'isc')
        des += '\n'
        # print(describe)
        logger.info("isc: describe: {} {} _off: {} _size: {}".format(mem, inter_type, hex(_off), hex(_size)))

    if des != '':
        isc_struct_n = "sel{}_v{}_isc".format(sel, sel_v)
        isc_struct_d = "{} {{\n {}}} [packed]".format(isc_struct_n, des)
        # isc_struct_d = "{{\n {}}}".format(des)
        client_lib.structs.append(isc_struct_d)

        _def_isc = isc_struct_n

    else:
        _def_isc = ''


    # istr - 2. split
    for entry in istr_list:
        logger.debug("istr_list: value: 0x%x, offset: 0x%x, size: 0x%x" % (entry[0], entry[1], entry[2]))

    des = ''
    for i, (_value, _off, _size) in enumerate(istr_list):
        mem, inter_type = symbol_parser(ctx, istr_p, _value, _size, api_info)
        des += gen_describe(mem, inter_type, i, sel, sel_v, client_lib, 'istr')
        des += '\n'
        # print(describe)
        logger.info("istr: describe: {} {} _off: {} _size: {}".format(mem, inter_type, hex(_off), hex(_size)))

    if des != '':
        istr_struct_n = "sel{}_v{}_istr".format(sel, sel_v)
        istr_struct_d = "{} {{\n {}}} [packed]".format(istr_struct_n, des)
        # istr_struct_d = "{{\n {}}}".format(des)

        _def_istr = istr_struct_n
        client_lib.structs.append(istr_struct_d)
    else:
        _def_istr = ''


    # logger.info(client_lib.structs)
    # for struct in client_lib.structs:
    #     logger.info(struct)


    def_f = FUNC_DEF_LIB(*[sel, sel_v, _def_isc, _def_isc_len, _def_istr, _def_istr_len, \
                                '', _def_osc_len, '', _def_ostr_len, isc_list, istr_list])

    # if _def_isc:
    #     isc_struct_n = "sel{}_v{}_isc".format(sel, sel_v)
    #     isc_struct_d = "{} {{\n {}}}".format(isc_struct_n, des)
    #     client_lib.structs.append(isc_struct_d)

    # if _def_istr:
    #     istr_struct_n = "sel{}_v{}_istr".format(sel, sel_v)
    #     istr_struct_d = "{} {{\n {}}}".format(istr_struct_n, des)
    #     client_lib.structs.append(istr_struct_d)

    if sel in client_lib.defs.keys():
        client_lib.defs[sel].append(def_f)
    else:
        client_lib.defs[sel] = [def_f]
