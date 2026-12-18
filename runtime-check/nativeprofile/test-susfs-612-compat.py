"""Compile the real task-work adapter with controlled kernel boundaries for both KCFI layouts."""
from pathlib import Path
import subprocess

ROOT=Path(__file__).resolve().parent


def main():
    """Require identity/type refusal and exact queue forwarding before packaging the compatibility build."""
    out=ROOT/'build/bakasu-612-20261110/host'
    headers=out/'headers/linux'
    headers.mkdir(parents=True,exist_ok=True)
    for name in ['task_work','version','init','kallsyms','kernel','string','uaccess']:
        (headers/(name+'.h')).write_text('/* Kernel boundary supplied by host-test.c. */\n')
    source=ROOT/'susfs-control/compat-612'
    for prefix in [False,True]:
        label='prefix' if prefix else 'normal'
        binary=out/(label+'.exe')
        args=[str(ROOT/'build/toolchains/zig-windows-x86_64-0.13.0/zig.exe'),'cc','-target','x86-windows-gnu','-std=c11','-O2',
              '-I',str(headers.parent),'-I',str(source),'-I',str(ROOT/'susfs-control/source')]
        if prefix: args+=['-DCONFIG_DYNAMIC_FTRACE_WITH_CALL_OPS=1']
        result=subprocess.run(args+[str(source/'host-test.c'),'-o',str(binary)],capture_output=True)
        (out/(label+'-compile.log')).write_bytes(result.stdout+result.stderr)
        if result.returncode: raise RuntimeError(result.stderr.decode(errors='replace'))
        result=subprocess.run([str(binary)],capture_output=True)
        (out/(label+'-test.log')).write_bytes(result.stdout+result.stderr)
        print(result.stdout.decode(errors='replace').strip())
        if result.returncode: raise RuntimeError(result.stderr.decode(errors='replace'))


if __name__=='__main__': main()
