"""One request to the Praxis host from inside the cluster. Prints "STATUS BODY", or the failure.

praxis_call.py METHOD PATH [--token T] [--user U] [--data JSON] [--cert DIR|none]
"""
import argparse
import json
import ssl
import urllib.error
import urllib.request

p = argparse.ArgumentParser()
p.add_argument("method")
p.add_argument("path")
p.add_argument("--token")
p.add_argument("--user")
p.add_argument("--data")
p.add_argument("--cert", default="/tls")
p.add_argument("--url", default="https://praxis.praxis.svc:8443")
a = p.parse_args()
context = ssl.create_default_context(cafile="/ca/oikos-internal-ca.pem")
if a.cert != "none":
    context.load_cert_chain(a.cert + "/tls.crt", a.cert + "/tls.key")
request = urllib.request.Request(a.url + a.path, method=a.method, data=a.data.encode() if a.data else None)
if a.token:
    request.add_header("Authorization", "Bearer " + a.token)
if a.user:
    request.add_header("X-Praxis-On-Behalf-Of", a.user)
try:
    with urllib.request.urlopen(request, timeout=20, context=context) as response:
        print(response.status, response.read().decode())
except urllib.error.HTTPError as error:
    print(error.code, json.loads(error.read())["error"]["code"])
except (ssl.SSLError, OSError) as error:
    print("refused", getattr(error, "reason", error))
