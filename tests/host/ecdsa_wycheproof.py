"""Check firmware ECDSA verification against a pinned local C2SP/Wycheproof tree."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[2]
REVISION = "c0cfeee0654850a5f407628a00381e6e685227cd"
SUITES = {
    ("secp256k1", "der"): "43db761c0a2eae71fb0755d355d5130e28ce64a5b07846cf27e7072082597a81",
    ("secp256k1", "p1363"): "7a339efc7134fb2495cd32afdbd692e0f86427d3c24e9073f6a7d858bb8788d2",
    ("secp256r1", "der"): "182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332",
    ("secp256r1", "p1363"): "c60de693930e386c3a5472d08081623ef8504decc54b38ac01ec6b2a2575c986",
}


def check_suite(repo, probe, curve, encoding, expected_hash):
    suffix = "_p1363" if encoding == "p1363" else ""
    name = f"ecdsa_{curve}_sha256{suffix}_test.json"
    data = subprocess.check_output(["git", "-C", repo, "show", f"{REVISION}:testvectors_v1/{name}"])
    if hashlib.sha256(data).hexdigest() != expected_hash:
        raise ValueError(f"Unexpected fixture hash for {name}")
    suite = json.loads(data)
    records, cases = [], []
    length_checks = 0
    for group in suite["testGroups"]:
        public = group["publicKey"]
        key = bytes.fromhex(public["uncompressed"])
        if group["sha"] != "SHA-256" or public["curve"] != curve or len(key) != 65 or key[0] != 4:
            raise ValueError(f"Unexpected key or digest in {name}")
        compressed = bytes([2 | (key[-1] & 1)]) + key[1:33]
        for case in group["tests"]:
            digest = hashlib.sha256(bytes.fromhex(case["msg"])).digest()
            signature = bytes.fromhex(case["sig"])
            # The fixed-size raw API has no length argument. The probe must
            # reject these records before passing a 64-byte array to it.
            if encoding == "p1363" and len(signature) != 64:
                length_checks += 1
            cases.append(case)
            for point in (key, compressed):
                records.append((point + digest + signature).hex())
    if len(cases) != suite["numberOfTests"] or len({c["tcId"] for c in cases}) != len(cases):
        raise ValueError(f"Incomplete or duplicate cases in {name}")
    output = subprocess.run([probe, "ecdsa-vectors", curve, encoding], check=True,
                            input="\n".join(records) + "\n", text=True, stdout=subprocess.PIPE).stdout.splitlines()
    if len(output) != len(records):
        raise ValueError(f"Incomplete probe output for {name}")
    for i, case in enumerate(cases):
        if output[2 * i:2 * i + 2] != [case["result"]] * 2:
            raise ValueError(f"{name} tcId={case['tcId']} {case['comment']}: expected {case['result']}, "
                             f"got {output[2 * i:2 * i + 2]} (uncompressed, compressed)")
    valid = sum(case["result"] == "valid" for case in cases)
    print(f"{curve} {encoding}: {len(cases)} cases, {valid} valid, {len(cases) - valid} invalid, "
          f"{length_checks} raw length checks, both SEC1 key encodings matched")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=ROOT / "build/wycheproof-source")
    parser.add_argument("--probe", type=Path, default=ROOT / "build/chain-native/Release/chain_probe.exe")
    args = parser.parse_args()
    for (curve, encoding), expected_hash in SUITES.items():
        check_suite(args.repo, args.probe, curve, encoding, expected_hash)
