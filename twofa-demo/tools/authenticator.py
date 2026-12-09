"""Минимален софтуерен автентикатор за тестване без телефон.

    python tools/authenticator.py "otpauth://totp/...?...secret=BASE32..."
    python tools/authenticator.py JBSWY3DPEHPK3PXP
"""
import sys
import time
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from twofa import totp  # noqa: E402

arg = sys.argv[1]
params = {"period": "30", "digits": "6", "algorithm": "SHA1"}
if arg.startswith("otpauth://"):
    u = urlparse(arg)
    params.update({k: v[0] for k, v in parse_qs(u.query).items()})
    secret = params["secret"]
    print("Профил:", unquote(u.path.lstrip("/")))
else:
    secret = arg
key = totp.b32decode(secret)
period, digits = int(params["period"]), int(params["digits"])
now = time.time()
code = totp.totp(key, now, step=period, digits=digits, algorithm=params["algorithm"].upper())
print(f"Код: {code[:3]} {code[3:]}   (валиден още {period - int(now) % period} s)")
