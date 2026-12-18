#!/usr/bin/env python3
import argparse
import contextlib
import getpass
import core

def main():
    p=argparse.ArgumentParser()
    p.add_argument("command",choices=["init","password","worker","backup"])
    p.add_argument("destination",nargs="?")
    a=p.parse_args()
    if a.command=="init": core.initialize(); return
    if a.command=="password":
        from web import set_password
        password=getpass.getpass("Nova senha (mínimo 12 caracteres): ")
        if password!=getpass.getpass("Repita a senha: "):
            raise SystemExit("Senhas diferentes")
        with core.lock(),contextlib.closing(core.db()) as c: set_password(c,password)
        return
    if a.command=="worker":
        try:
            with core.lock(),contextlib.closing(core.db()) as c: core.tick(c)
        except BlockingIOError: print("Worker ocupado; próximo ciclo.")
        return
    if a.command=="backup":
        if not a.destination: p.error("informe o arquivo de destino")
        import os,sqlite3
        os.umask(0o077)
        with contextlib.closing(core.db()) as original,contextlib.closing(sqlite3.connect(a.destination)) as target:
            original.backup(target)

if __name__=="__main__": main()
