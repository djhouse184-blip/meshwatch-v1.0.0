import hashlib, hmac, json

def master_key(passphrase):
    return hashlib.pbkdf2_hmac("sha256", passphrase.encode(), b"meshwatch.salt.v1", 120000, 32)

def node_id(name, key):
    return hmac.new(key, ("node:" + name).encode(), hashlib.sha256).hexdigest()[:12]

def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def sign_obj(key, obj):
    body = {k: v for k, v in obj.items() if k != "sig"}
    return hmac.new(key, canon(body).encode(), hashlib.sha256).hexdigest()

def verify_obj(key, obj):
    try:
        return hmac.compare_digest(sign_obj(key, obj), obj.get("sig") or "")
    except Exception:
        return False

def signed(key, obj):
    out = dict(obj)
    out.pop("sig", None)
    out["sig"] = sign_obj(key, out)
    return out