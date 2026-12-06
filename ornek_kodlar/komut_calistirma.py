import subprocess
from flask import request

def ping_sunucu():
    hedef = request.args.get("host", "127.0.0.1")
    cikti = subprocess.check_output(f"ping -c 1 {hedef}", shell=True, text=True)
    return cikti
