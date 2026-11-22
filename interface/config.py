
c_src_range = (28, 31)    # 0x '0' 0000000 00000000
c_nested_range = (24, 27) # 0x0 '0' 000000 00000000
c_func_range = (16, 23)   # 0x00 '00' 0000 00000000
c_arg_range = (12, 15)    # 0x0000 '0' 000 00000000
c_sel_range = (12, 23)    # 0x00 '000' 000 00000000 # for resource variable
c_off_range = (0, 11)

c_src_mask = 0xf << c_src_range[0]
c_nested_mask = 0xf << c_nested_range[0]
c_func_mask = 0xff << c_func_range[0]
c_arg_mask = 0xf << c_arg_range[0]
c_off_mask = 0xfff << c_off_range[0]
c_sel_mask = 0xfff << c_sel_range[0]

c_this = 0xa << c_src_range[0]
c_arg = 0xb << c_src_range[0]
c_output = 0xd << c_src_range[0]

c_stack_space = 0x200
c_stack = (0xc << c_src_range[0])
c_func = 0xf << c_src_range[0]
c_nested_max = 3

c_overnested_1 = 0x11111111
c_overnested_2 = 0x22222222
c_overnested_3 = 0xaaaaaaaa

c_default_des_size = 0x48 # 0x4 for size; # 0x4 for prev arg num # 0x40 for args
c_default_size_total = 0x300
c_default_size = c_default_size_total - c_default_des_size


max_isc_len = 0x10
max_istr_len = 0x1000
