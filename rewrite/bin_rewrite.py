import sys
import os
import plistlib as pllib
import shutil
import json
from pathlib import Path

from loguru import logger

from edit_entitle import edit_entitle
from edit_pac import edit_pac

def lipo(bin_p: str) -> bytes:
    '''
    lipo arm from fat mach-o
    '''
    FAT_MAGIC = 0xcafebabe.to_bytes(4, byteorder = 'big')
    FAT_MAGIC_64 = 0xcafebabf.to_bytes(4, byteorder = 'big')
    MH_MAGIC_64 = b'\xcf\xfa\xed\xfe'
    CPU_TYPE_ARM64 = b'\x01\x00\x00\x0c'
    CPU_TYPE_ARM64_LE = b'\x0c\x00\x00\x01'

    with open(bin_p, 'rb') as f:
        kext_bytes = f.read()

    magic = kext_bytes[0:4]

    if magic in (FAT_MAGIC, FAT_MAGIC_64):
        logger.info("ori binary type: Fat Mach-O")
        arch_n = int.from_bytes(kext_bytes[4:8], byteorder = 'big')
        arch_size = 32 if magic == FAT_MAGIC_64 else 20
        for i in range(arch_n):
            arch_header = kext_bytes[8+i*arch_size: 8+(i+1)*arch_size]
            cputype = arch_header[0:4]
            if cputype == CPU_TYPE_ARM64:
                field_size = 8 if magic == FAT_MAGIC_64 else 4
                offset = int.from_bytes(arch_header[8:8+field_size], byteorder='big')
                size = int.from_bytes(
                    arch_header[8+field_size:8+field_size*2], byteorder='big'
                )
                return kext_bytes[offset: offset + size]

    
    elif magic == MH_MAGIC_64:
        logger.info("ori binary type: Mach-O")
        cpu_type = kext_bytes[4:8]
        if cpu_type == CPU_TYPE_ARM64_LE:
            return kext_bytes    

    raise ValueError(f"no arm64 Mach-O slice found in {bin_p}")

def rewrite(bin_p: str, sym_pair, entitle = 1, cov = 1):
    kext_bytes = lipo(bin_p)

    if entitle:
        if bin_p.endswith("AppleMobileFileIntegrity"):
            logger.error("Entitlement check in AppleMobileFileIntegrity can not be patched")
        else:
            kext_bytes = edit_entitle(kext_bytes)
        
    if cov:
        kext_bytes = edit_pac(kext_bytes, sym_pair)

    return kext_bytes

def save_bin(kext_bytes: bytes, out_p: str):
    if not kext_bytes:
        raise ValueError("kext_bytes is empty")

    with open(out_p, "wb") as f:
        f.write(kext_bytes)
        f.close()

    st = os.stat(out_p)
    os.chmod(out_p, st.st_mode | 0b111101101)

    logger.info("[+] edited bin saved in {}".format(out_p))

def edit_plist(ori_plist_p: str, new_plist_p: str, helper_bundle):
    with open(ori_plist_p, 'rb') as fp:
        pl = pllib.load(fp)

    pl["OSBundleLibraries"][helper_bundle] = '1.0'
    
    with open(new_plist_p, 'wb') as fp:
        pllib.dump(pl, fp)

    logger.info("add covioctl dependency to %s" % new_plist_p)

def cp_kext_path(input_dir: str, output_dir: str, tgt: str, helper_bundle: str):
    # find info.plist
    ori_tgt = os.path.join(input_dir, tgt)
    plist_dir = os.path.dirname(ori_tgt)
    ori_plist_p = ''
    while plist_dir:
        if os.path.exists(plist_dir + '/Info.plist'):
            ori_plist_p = plist_dir + '/Info.plist'
            break
        plist_dir = os.path.dirname(plist_dir)
    if not ori_plist_p:
        raise FileNotFoundError('Info.plist not found')

    # copy root path
    parkext = tgt.split('/')[0]
    if not parkext.endswith('.kext'):
        raise ValueError("invalid target path (must start with a .kext directory): %s" % tgt)

    ori_kext_p = os.path.join(input_dir, parkext)
    new_kext_p = os.path.join(output_dir, parkext)
    if not os.path.exists(new_kext_p):
        shutil.copytree(ori_kext_p, new_kext_p)
    
    # edit info.plist
    new_plist_p = ori_plist_p.replace(input_dir, output_dir)
    edit_plist(ori_plist_p, new_plist_p, helper_bundle)

    return os.path.join(input_dir, tgt)
        

if __name__ == '__main__':
    logger.remove()
    logger.add(sys.stdout, level = "INFO")

    if len(sys.argv) != 2:
        logger.error('usage: python kext_rewrite.py <config-file-path>')
        logger.error('e.g. python kext_rewrite.py ./config.json')
        raise SystemExit(2)

    config_path = Path(sys.argv[1]).resolve()
    with config_path.open() as f:
        cfg = json.load(f)

    for key in ("input_dir", "output_dir"):
        path = Path(cfg[key]).expanduser()
        if not path.is_absolute():
            path = config_path.parent / path
        cfg[key] = str(path.resolve())

    if (cfg['cov-rewrite'] or cfg['entitle-rewrite']) and not cfg['helper-kext-bundle']:
        raise ValueError('[config]: "helper-kext-bundle" must not be empty')

    if cfg['cov-rewrite'] and not cfg['symbol-pair']:
        raise ValueError('[config]: "symbol-pair" must not be empty for cov-rewrite')

    for pair in cfg['symbol-pair']:
        if len(pair['ori_sym']) != len(pair['hooker_sym']):
            raise ValueError(
                'cfg["symbol-pair"] requires equal-length symbols: {}'.format(pair)
            )

    for tgt in cfg['patch-targets']:
        if not os.path.exists(os.path.join(cfg["input_dir"], tgt)):
            raise FileNotFoundError(
                'target does not exist: {}'.format(os.path.join(cfg["input_dir"], tgt))
            )

        logger.info('[+] edit binary %s' % tgt)
        in_p = cp_kext_path(cfg['input_dir'], cfg['output_dir'], tgt, cfg['helper-kext-bundle'])
        bin_data = rewrite(in_p, sym_pair = cfg['symbol-pair'], cov = cfg['cov-rewrite'], entitle = cfg['entitle-rewrite'])
        out_p = os.path.join(cfg['output_dir'], tgt)
        save_bin(bin_data, out_p)
