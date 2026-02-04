# Author: hluwa <hluwa888@gmail.com>
# HomePage: https://github.com/hluwa
# CreatedTime: 2020/1/7 20:57
import hashlib
import os
import random
import sys
import getopt
import time
import frida
import logging
import traceback

try:
    from shutil import get_terminal_size as get_terminal_size
except:
    try:
        from backports.shutil_get_terminal_size import get_terminal_size as get_terminal_size
    except:
        pass
try:
    import click
except:
    class click:

        @staticmethod
        def secho(message=None, **kwargs):
            print(message)

        @staticmethod
        def style(**kwargs):
            raise Exception("unsupported style")

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(message)s",
                    datefmt='%m-%d/%H:%M:%S')

banner = """
----------------------------------------------------------------------------------------
  ____________ ___________  ___        ______ _______   _______                         
  |  ___| ___ \\_   _|  _  \\/ _ \\       |  _  \\  ___\\ \\ / /  _  \\                        
  | |_  | |_/ / | | | | | / /_\\ \\______| | | | |__  \\ V /| | | |_   _ _ __ ___  _ __    
  |  _| |    /  | | | | | |  _  |______| | | |  __| /   \\| | | | | | | '_ ` _ \\| '_ \\   
  | |   | |\\ \\ _| |_| |/ /| | | |      | |/ /| |___/ /^\\ \\ |/ /| |_| | | | | | | |_) |  
  \\_|   \\_| \\_|\\___/|___/ \\_| |_/      |___/ \\____/\\/   \\/___/  \\__,_|_| |_| |_| .__/   
                                                                               | |      
                                                                               |_|      
                      https://github.com/hluwa/FRIDA-DEXDump                            
----------------------------------------------------------------------------------------\n
"""

md5 = lambda bs: hashlib.md5(bs).hexdigest()


def dex_fix(dex_bytes):
    import struct
    dex_size = len(dex_bytes)

    if dex_bytes[:4] != b"dex\n":
        dex_bytes = b"dex\n035\x00" + dex_bytes[8:]

    if dex_size >= 0x24:
        dex_bytes = dex_bytes[:0x20] + struct.Struct("<I").pack(dex_size) + dex_bytes[0x24:]

    if dex_size >= 0x28:
        dex_bytes = dex_bytes[:0x24] + struct.Struct("<I").pack(0x70) + dex_bytes[0x28:]

    if dex_size >= 0x2C and dex_bytes[0x28:0x2C] not in [b'\x78\x56\x34\x12', b'\x12\x34\x56\x78']:
        dex_bytes = dex_bytes[:0x28] + b'\x78\x56\x34\x12' + dex_bytes[0x2C:]

    return dex_bytes


def show_banner():
    colors = ['bright_red', 'bright_green', 'bright_blue', 'cyan', 'magenta']
    try:
        click.style('color test', fg='bright_red')
    except:
        colors = ['red', 'green', 'blue', 'cyan', 'magenta']
    try:
        columns = get_terminal_size().columns
        if columns >= len(banner.splitlines()[1]):
            for line in banner.splitlines():
                if line:
                    fill = int((columns - len(line)) / 2)
                    line = line[0] * fill + line
                    line += line[-1] * fill
                click.secho(line, fg=random.choice(colors))
    except:
        pass


def get_all_process(device, pkgname):
    return [process for process in device.enumerate_processes() if pkgname in process.name]


def search(api):
    matches = api.scandex()
    for info in matches:
        click.secho("[DEXDump] Found: DexAddr={}, DexSize={}"
                    .format(info['addr'], hex(info['size'])), fg='green')
    return matches


def dump(pkg_name, api, mds=None, output_dir=None):
    if mds is None:
        mds = []
    
    # 출력 경로 결정 (기본값: 현재 작업 디렉토리)
    if output_dir:
        base_path = output_dir
    else:
        base_path = os.getcwd()
    
    save_path = os.path.join(base_path, pkg_name)
    
    matches = api.scandex()
    for info in matches:
        try:
            bs = api.memorydump(info['addr'], info['size'])
            md = md5(bs)
            if md in mds:
                click.secho("[DEXDump]: Skip duplicate dex {}<{}>".format(info['addr'], md), fg="blue")
                continue
            mds.append(md)
            if not os.path.exists(save_path):
                os.makedirs(save_path)
            bs = dex_fix(bs)
            dex_file = os.path.join(save_path, info['addr'] + ".dex")
            with open(dex_file, 'wb') as out:
                out.write(bs)
            click.secho("[DEXDump]: DexSize={}, DexMd5={}, SavePath={}"
                        .format(hex(info['size']), md, dex_file), fg='green')
        except Exception as e:
            click.secho("[Except] - {}: {}".format(e, info), bg='yellow')


def stop_other(pid, processes, is_emulator):
    try:
        for process in processes:
            if process.pid == pid:
                if is_emulator:
                    os.system("adb shell \"su 0 kill -18 {}\"".format(process.pid))
                else:
                    os.system("adb shell \"su -c 'kill -18 {}'\"".format(process.pid))
            else:
                if is_emulator:
                    os.system("adb shell \"su 0 kill -19 {}\"".format(process.pid))
                else:
                    os.system("adb shell \"su -c 'kill -19 {}'\"".format(process.pid))
    except:
        pass


def choose(pid=None, pkg=None, spawn=False, device=None):
    if pid is None and pkg is None:
        target = device.get_frontmost_application()
        return target.pid, target.identifier, False

    for process in device.enumerate_processes():
        if (pid and process.pid == pid) or (pkg and process.name == pkg):
            if not spawn:
                return process.pid, process.name, False
            else:
                pkg = process.name
                break

    if pkg and spawn and device:
        pid = device.spawn(pkg)
        return pid, pkg, True
    raise Exception("Cannot found <{}> process".format(pid))


def show_help():
    help_str = "Usage: frida-dexdump -n <process> -p <pid> -f[enable spawn mode] -s <delay seconds> -d[enable deep search] -o <output dir> -P <prepend script path> -A <append script path>\n\n" \
               "    -n: [Optional] Specify target process name, when spawn mode, it requires an application package name. If not specified, use frontmost application.\n" \
               "    -p: [Optional] Specify pid when multiprocess. If not specified, dump all.\n" \
               "    -f: [Optional] Use spawn mode, default is disable.\n" \
               "    -s: [Optional] When spawn mode, start dump work after sleep few seconds. default is 10s.\n" \
               "    -d: [Optional] Enable deep search maybe detected more dex, but speed will be slower.\n" \
               "    -o: [Optional] Output directory for dumped DEX files. Default is current working directory.\n" \
               "    -P: [Optional] Prepend a Frida script to run before dexdump does.\n" \
               "    -A: [Optional] Append a Frida script to run after dexdump done.\n" \
               "    -E: [Optional] Changes 'su -c cmd' to 'su 0 cmd' for emulators.\n" \
               "    -h: show help.\n"
    print(help_str)


def connect_device(timeout=15):
    try:
        device = frida.get_usb_device(timeout=timeout)
    except:
        device = frida.get_remote_device()
    return device


def entry():
    show_banner()

    process = None
    pid = None
    enable_spawn_mode = False
    delay_second = 10
    enable_deep_search = False
    prepend_script_path = None
    append_script_path = None
    enable_emulator_mode = False
    output_dir = None

    try:
        opts, args = getopt.getopt(sys.argv[1:], "hn:p:fEs:dP:A:o:")

        def arg2int(v):
            try:
                return int(v)
            except:
                return int(v.replace('0x', ''), 16)

        for arg, value in opts:
            if arg == '-n':
                process = value
            elif arg == '-p':
                pid = arg2int(value)
            elif arg == '-f':
                enable_spawn_mode = True
            elif arg == '-s':
                delay_second = arg2int(value)
            elif arg == "-d":
                enable_deep_search = True
            elif arg == "-P":
                prepend_script_path = value
            elif arg == "-A":
                append_script_path = value
            elif arg == '-h':
                show_help()
                exit(0)
            elif arg == '-E':
                enable_emulator_mode = True
            elif arg == '-o':
                output_dir = os.path.abspath(value)

    except getopt.GetoptError:
        show_help()
        exit(2)

    if enable_spawn_mode and pid is not None:
        pid = None

    def forward_frida():
        os.system("adb forward tcp:27042 tcp:27042")
        os.system("adb forward tcp:27043 tcp:27043")

    try:
        device = connect_device()
        if not device:
            raise Exception("Unable to connect.")
    except:
        forward_frida()
        device = connect_device()

    if not device:
        click.secho("[Except] - Unable to connect to device.", bg='red')
        exit()

    pname = None
    spawned = False
    spawned_pid = None
    try:
        spawned_pid, pname, spawned = choose(device=device, pkg=process, pid=pid, spawn=enable_spawn_mode)
    except Exception as e:
        click.secho("[Except] - Unable to inject into process: {} in \n{}".format(e, traceback.format_tb(
            sys.exc_info()[2])[-1]), bg='red')
        exit()

    if spawned:
        try:
            session = device.attach(spawned_pid)

            if prepend_script_path:
                logging.info("[DEXDump]: loading prepend script...")
                prepend_script = session.create_script(open(prepend_script_path, encoding='utf-8').read())
                prepend_script.load()

            logging.info("[DEXDump]: resuming process...")
            device.resume(spawned_pid)

            logging.info("[DEXDump]: sleep {}s".format(delay_second))
            time.sleep(delay_second)

            path = os.path.dirname(__file__)
            script = session.create_script(open(os.path.join(path, "agent.js"), encoding='utf-8').read())
            script.load()

            if enable_deep_search:
                script.exports.switchmode(True)
                logging.info("[DEXDump]: deep search mode is enable, maybe wait long time.")

            dump(pname, script.exports, mds=[], output_dir=output_dir)

            if append_script_path:
                append_script = session.create_script(open(append_script_path, encoding='utf-8').read())
                append_script.load()
                append_script.unload()

            if prepend_script_path:
                prepend_script.unload()
            script.unload()
            session.detach()

        except Exception as e:
            click.secho("[Except] - Unable dump dex: {} in \n{}".format(e, traceback.format_tb(
                sys.exc_info()[2])[-1]), bg='red')
        exit()

    processes = get_all_process(device, pname)
    mds = []
    for proc in processes:

        if pid is not None and proc.pid != pid:
            continue

        logging.info("[DEXDump]: found target [{}] {}".format(proc.pid, proc.name))
        stop_other(proc.pid, processes, enable_emulator_mode)

        try:
            session = device.attach(proc.pid)

            if prepend_script_path:
                prepend_script = session.create_script(open(prepend_script_path, encoding='utf-8').read())
                prepend_script.load()

            path = os.path.dirname(__file__)
            script = session.create_script(open(os.path.join(path, "agent.js"), encoding='utf-8').read())
            script.load()

            if enable_deep_search:
                script.exports.switchmode(True)
                logging.info("[DEXDump]: deep search mode is enable, maybe wait long time.")

            dump(pname, script.exports, mds=mds, output_dir=output_dir)

            if append_script_path:
                append_script = session.create_script(open(append_script_path, encoding='utf-8').read())
                append_script.load()

            if prepend_script_path:
                prepend_script.unload()
            script.unload()
            if append_script_path:
                append_script.unload()

            session.detach()
        except Exception as e:
            click.secho("[Except] - Unable dump dex: {} in \n{}".format(e, traceback.format_tb(
                sys.exc_info()[2])[-1]), bg='red')
            continue
    exit()


if __name__ == "__main__":
    entry()