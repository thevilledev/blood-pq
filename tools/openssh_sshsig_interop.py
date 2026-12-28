#!/usr/bin/env python3
"""Offline bidirectional `ssh-keygen -Y` interoperability test against OpenSSH 10.7.

Proves agreement between OpenSSH 10.7 (`V_10_7_P1`) `ssh-keygen -Y sign/verify`
and blood-pq's `composite` (`ssh-mldsa87-p384`) and `p384` (`ecdsa-sha2-nistp384`)
packages in both directions, using throwaway keys in a temporary directory.

Usage:
    python3 tools/openssh_sshsig_interop.py [--ssh-keygen /path/to/ssh-keygen]
"""

import argparse
import base64
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

SSHSIG_MAGIC = b"SSHSIG"
SSHSIG_VERSION = 1
SSHSIG_HEADER = "-----BEGIN SSH SIGNATURE-----"
SSHSIG_FOOTER = "-----END SSH SIGNATURE-----"

DRIVER_BLOOD = r'''
namespace sshsig_driver

priv fn hex_nibble(b: u8) -> u8 {
    if b >= 0x30 && b <= 0x39 { return b - 0x30 }
    if b >= 0x61 && b <= 0x66 { return b - 0x61 + 10 }
    if b >= 0x41 && b <= 0x46 { return b - 0x41 + 10 }
    0
}

priv fn from_hex(s: str) -> Vec<u8> {
    if s == "-" { return Vec.with_capacity<u8>(0) }
    let n = s.len() / 2
    let out = Vec.with_capacity<u8>(n)
    for i in 0..n {
        let hi = hex_nibble(s.byte(i * 2))
        let lo = hex_nibble(s.byte(i * 2 + 1))
        out.push((hi << 4) | lo)
    }
    out
}

priv fn to_hex(bytes: [u8]) -> str {
    let digits = "0123456789abcdef"
    let out = std.bytes.Bytes.with_capacity(bytes.len() * 2)
    for i in 0..bytes.len() {
        let b = bytes[i].to_u64()
        out.push_byte(digits.byte(b >> 4))
        out.push_byte(digits.byte(b & 0x0f))
    }
    out.to_str() ?? ""
}

priv fn handle_line(line: str) -> str needs { std.sys.Random } {
    let parts = line.split(" ")
    if parts.len() == 0 { return "ERR empty" }
    let cmd = parts[0]

    if cmd == "COMP_VERIFY" && parts.len() == 4 {
        let pk_blob = from_hex(parts[1])
        let msg = from_hex(parts[2])
        let sig_blob = from_hex(parts[3])
        return match (try composite.verify_blob(pk_blob, msg, sig_blob)) {
            .Ok(_) => "OK"
            .Err(e) => "ERR ${std.text.show(e)}"
        }
    }

    if cmd == "COMP_GEN_SIGN" && parts.len() == 2 {
        let msg = from_hex(parts[1])
        return try {
            let sk = composite.generate()?
            defer sk.wipe()
            let pk_blob = sk.public_key().encode()
            let sig_blob = composite.sign(sk, msg)?
            "OK ${to_hex(pk_blob)} ${to_hex(sig_blob)}"
        } catch {
            _ => "ERR gen_sign"
        }
    }

    if cmd == "COMP_LOAD_SIGN" && parts.len() == 4 {
        let pub_inner = from_hex(parts[1])
        let priv_inner = from_hex(parts[2])
        let msg = from_hex(parts[3])
        return try {
            let sk = composite.decode_private_key(pub_inner, priv_inner)?
            defer sk.wipe()
            let sig_blob = composite.sign(sk, msg)?
            "OK ${to_hex(sig_blob)}"
        } catch {
            _ => "ERR load_sign"
        }
    }

    if cmd == "P384_VERIFY" && parts.len() == 4 {
        let pk_blob = from_hex(parts[1])
        let msg = from_hex(parts[2])
        let sig_blob = from_hex(parts[3])
        return match (try p384.decode_ssh_public_key(pk_blob)) {
            .Ok(q) => match (try p384.verify_ssh(q, msg, sig_blob)) {
                .Ok(_) => "OK"
                .Err(e) => "ERR ${std.text.show(e)}"
            }
            .Err(e) => "ERR ${std.text.show(e)}"
        }
    }

    if cmd == "P384_GEN_SIGN" && parts.len() == 2 {
        let msg = from_hex(parts[1])
        return try {
            let sk = p384.generate_private_key()?
            defer sk.wipe()
            let q = p384.public_key(sk)?
            let pk_blob = p384.encode_ssh_public_key(q)?
            let sig_blob = p384.sign_ssh(sk, msg)?
            "OK ${to_hex(pk_blob)} ${to_hex(sig_blob)}"
        } catch {
            _ => "ERR p384_gen_sign"
        }
    }

    "ERR unknown"
}

pub fn main() -> u8 needs { std.sys.Stdio, std.sys.Random } {
    try {
        let input = std.sys.Stdio.read_all_bytes(std.u64.MAX)?.to_str()?
        let out = std.bytes.Bytes.with_capacity(65536)
        for line in input.lines() {
            let trimmed = line.trim()
            if trimmed.len() > 0 {
                out.push_str(handle_line(trimmed))
                out.push_byte(0x0a)
            }
        }
        std.sys.Stdio.write_out(out.view_of())?
        0
    } catch {
        _ => 1
    }
}
'''


def ssh_str(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def read_ssh_str(buf: bytes, pos: int) -> tuple[bytes, int]:
    (n,) = struct.unpack_from(">I", buf, pos)
    pos += 4
    return buf[pos : pos + n], pos + n


def hash_message(hash_alg: str, msg: bytes) -> bytes:
    if hash_alg == "sha512":
        return hashlib.sha512(msg).digest()
    if hash_alg == "sha256":
        return hashlib.sha256(msg).digest()
    raise ValueError(f"unsupported SSHSIG hash_alg: {hash_alg}")


def sshsig_signed_data(namespace: str, reserved: bytes, hash_alg: str, msg: bytes) -> bytes:
    return (
        SSHSIG_MAGIC
        + ssh_str(namespace.encode("utf-8"))
        + ssh_str(reserved)
        + ssh_str(hash_alg.encode("utf-8"))
        + ssh_str(hash_message(hash_alg, msg))
    )


def parse_sshsig_pem(pem_text: str) -> dict:
    lines = [ln.strip() for ln in pem_text.strip().splitlines()]
    assert lines[0] == SSHSIG_HEADER and lines[-1] == SSHSIG_FOOTER
    raw = base64.b64decode("".join(lines[1:-1]))
    assert raw[:6] == SSHSIG_MAGIC
    (ver,) = struct.unpack_from(">I", raw, 6)
    assert ver == SSHSIG_VERSION
    pos = 10
    pubkey, pos = read_ssh_str(raw, pos)
    ns, pos = read_ssh_str(raw, pos)
    reserved, pos = read_ssh_str(raw, pos)
    hash_alg, pos = read_ssh_str(raw, pos)
    sig, pos = read_ssh_str(raw, pos)
    assert pos == len(raw)
    return {
        "pubkey": pubkey,
        "namespace": ns.decode("utf-8"),
        "reserved": reserved,
        "hash_alg": hash_alg.decode("utf-8"),
        "signature": sig,
    }


def format_sshsig_pem(pubkey: bytes, namespace: str, hash_alg: str, signature: bytes) -> str:
    blob = (
        SSHSIG_MAGIC
        + struct.pack(">I", SSHSIG_VERSION)
        + ssh_str(pubkey)
        + ssh_str(namespace.encode("utf-8"))
        + ssh_str(b"")
        + ssh_str(hash_alg.encode("utf-8"))
        + ssh_str(signature)
    )
    b64 = base64.b64encode(blob).decode("ascii")
    wrapped = "\n".join(b64[i : i + 76] for i in range(0, len(b64), 76))
    return f"{SSHSIG_HEADER}\n{wrapped}\n{SSHSIG_FOOTER}\n"


def parse_openssh_composite_private_key(pem_text: str) -> tuple[bytes, bytes]:
    lines = [ln.strip() for ln in pem_text.strip().splitlines()]
    assert lines[0] == "-----BEGIN OPENSSH PRIVATE KEY-----"
    assert lines[-1] == "-----END OPENSSH PRIVATE KEY-----"
    raw = base64.b64decode("".join(lines[1:-1]))
    assert raw[:15] == b"openssh-key-v1\x00"
    pos = 15
    cipher, pos = read_ssh_str(raw, pos)
    kdf, pos = read_ssh_str(raw, pos)
    _kdfopts, pos = read_ssh_str(raw, pos)
    assert cipher == b"none" and kdf == b"none"
    (num_keys,) = struct.unpack_from(">I", raw, pos)
    pos += 4
    assert num_keys == 1
    _pub1, pos = read_ssh_str(raw, pos)
    priv_sec, pos = read_ssh_str(raw, pos)
    c1, c2 = struct.unpack_from(">II", priv_sec, 0)
    assert c1 == c2
    p = 8
    ktype, p = read_ssh_str(priv_sec, p)
    assert ktype == b"ssh-mldsa87-p384"
    pub_inner, p = read_ssh_str(priv_sec, p)
    priv_inner, p = read_ssh_str(priv_sec, p)
    return pub_inner, priv_inner


def build_driver(repo_root: Path, ws_dir: Path) -> Path:
    for pkg in ("mldsa", "p384", "composite"):
        shutil.copytree(repo_root / pkg, ws_dir / pkg)
    shutil.copy2(repo_root / "package.lock", ws_dir / "package.lock")
    (ws_dir / "workspace.blood").write_text(
        'Workspace {\n    members: ["mldsa", "p384", "composite", "driver"]\n    toolchain: "0.0.25"\n}\n'
    )
    drv_src = ws_dir / "driver" / "src"
    drv_src.mkdir(parents=True)
    (ws_dir / "driver" / "package.blood").write_text(
        'Package {\n'
        '    name: "sshsig_driver"\n'
        '    version: "0.1.0"\n'
        '    src: "src"\n'
        '    entry: "sshsig_driver.main"\n'
        '    caps: [.Stdio, .Random, .Fs]\n'
        '    deps: [\n'
        '        Dep { name: "p384", caps: [.Random, .Fs] }\n'
        '        Dep { name: "composite", caps: [.Random, .Fs] }\n'
        '    ]\n'
        '}\n'
    )
    (drv_src / "main.blood").write_text(DRIVER_BLOOD)
    bin_path = ws_dir / "sshsig_driver_bin"
    subprocess.run(
        ["blood", "build", "sshsig_driver.main", "--release", "--frozen", "-o", str(bin_path)],
        cwd=ws_dir,
        check=True,
    )
    return bin_path


def run_driver(bin_path: Path, lines: list[str]) -> list[str]:
    proc = subprocess.run(
        [str(bin_path)],
        input=("\n".join(lines) + "\n").encode("utf-8"),
        capture_output=True,
        check=True,
    )
    return proc.stdout.decode("utf-8").splitlines()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--ssh-keygen",
        default=os.environ.get("OPENSSH_KEYGEN", "/tmp/openssh-10.7p1/ssh-keygen"),
        help="Path to OpenSSH 10.7 ssh-keygen binary",
    )
    args = ap.parse_args()
    ssh_keygen = args.ssh_keygen
    if not os.path.isfile(ssh_keygen) or not os.access(ssh_keygen, os.X_OK):
        print(f"error: OpenSSH 10.7 ssh-keygen not found at {ssh_keygen}", file=sys.stderr)
        return 2

    repo_root = Path(__file__).resolve().parent.parent
    namespace = "blood-pq-interop"
    principal = "tester@localhost"
    msg = b"Offline SSHSIG bidirectional interop payload for blood-pq + OpenSSH 10.7\n"
    bad_msg = b"Tampered payload\n"

    with tempfile.TemporaryDirectory(prefix="blood_pq_sshsig_") as td:
        td_path = Path(td)
        driver = build_driver(repo_root, td_path / "ws")

        msg_file = td_path / "message.bin"
        bad_msg_file = td_path / "bad_message.bin"
        msg_file.write_bytes(msg)
        bad_msg_file.write_bytes(bad_msg)

        # ------------------------------------------------------------------
        # 1. ssh-mldsa87-p384: OpenSSH signs -> blood-pq composite verifies
        # ------------------------------------------------------------------
        comp_key = td_path / "id_comp"
        subprocess.run(
            [ssh_keygen, "-t", "ssh-mldsa87-p384", "-N", "", "-f", str(comp_key), "-q"],
            check=True,
        )
        subprocess.run(
            [ssh_keygen, "-Y", "sign", "-f", str(comp_key), "-n", namespace, str(msg_file)],
            check=True,
            capture_output=True,
        )
        comp_sig_file = Path(str(msg_file) + ".sig")
        parsed = parse_sshsig_pem(comp_sig_file.read_text())
        signed_data = sshsig_signed_data(parsed["namespace"], parsed["reserved"], parsed["hash_alg"], msg)
        bad_signed_data = sshsig_signed_data(parsed["namespace"], parsed["reserved"], parsed["hash_alg"], bad_msg)
        tampered_sig = bytearray(parsed["signature"])
        tampered_sig[-1] ^= 0x01

        outs = run_driver(driver, [
            f"COMP_VERIFY {parsed['pubkey'].hex()} {signed_data.hex()} {parsed['signature'].hex()}",
            f"COMP_VERIFY {parsed['pubkey'].hex()} {bad_signed_data.hex()} {parsed['signature'].hex()}",
            f"COMP_VERIFY {parsed['pubkey'].hex()} {signed_data.hex()} {bytes(tampered_sig).hex()}",
        ])
        assert outs[0] == "OK", f"composite verify of OpenSSH sig failed: {outs[0]}"
        assert outs[1] == "ERR Error.InvalidSignature", f"expected InvalidSignature on bad msg: {outs[1]}"
        assert outs[2] == "ERR Error.InvalidSignature", f"expected InvalidSignature on bad sig: {outs[2]}"
        print("PASS [1/5] ssh-mldsa87-p384: OpenSSH 10.7 ssh-keygen -Y sign -> blood-pq composite.verify_blob")

        # ------------------------------------------------------------------
        # 2. ssh-mldsa87-p384: blood-pq composite signs -> OpenSSH verifies
        # ------------------------------------------------------------------
        sd_blood = sshsig_signed_data(namespace, b"", "sha512", msg)
        out_gen = run_driver(driver, [f"COMP_GEN_SIGN {sd_blood.hex()}"])[0]
        assert out_gen.startswith("OK "), f"COMP_GEN_SIGN failed: {out_gen}"
        _, pk_hex, sig_hex = out_gen.split(" ")
        pk_bytes = bytes.fromhex(pk_hex)
        sig_bytes = bytes.fromhex(sig_hex)

        allowed = td_path / "allowed_comp"
        allowed.write_text(f"{principal} ssh-mldsa87-p384 {base64.b64encode(pk_bytes).decode('ascii')}\n")
        blood_sig_file = td_path / "blood_comp.sig"
        blood_sig_file.write_text(format_sshsig_pem(pk_bytes, namespace, "sha512", sig_bytes))

        v_ok = subprocess.run(
            [ssh_keygen, "-Y", "verify", "-f", str(allowed), "-I", principal, "-n", namespace, "-s", str(blood_sig_file)],
            input=msg,
            capture_output=True,
        )
        assert v_ok.returncode == 0, f"OpenSSH verify failed: {v_ok.stdout.decode()} {v_ok.stderr.decode()}"
        v_bad = subprocess.run(
            [ssh_keygen, "-Y", "verify", "-f", str(allowed), "-I", principal, "-n", namespace, "-s", str(blood_sig_file)],
            input=bad_msg,
            capture_output=True,
        )
        assert v_bad.returncode != 0, "OpenSSH accepted tampered message!"
        print("PASS [2/5] ssh-mldsa87-p384: blood-pq composite.sign -> OpenSSH 10.7 ssh-keygen -Y verify")

        # ------------------------------------------------------------------
        # 3. ssh-mldsa87-p384: blood-pq loads OpenSSH private key & signs -> OpenSSH verifies
        # ------------------------------------------------------------------
        pub_inner, priv_inner = parse_openssh_composite_private_key(comp_key.read_text())
        out_load = run_driver(driver, [f"COMP_LOAD_SIGN {pub_inner.hex()} {priv_inner.hex()} {sd_blood.hex()}"])[0]
        assert out_load.startswith("OK "), f"COMP_LOAD_SIGN failed: {out_load}"
        sig_from_ossl_key = bytes.fromhex(out_load.split(" ")[1])
        ossl_pub_b64 = comp_key.with_suffix(".pub").read_text().split()[1]
        ossl_pub_bytes = base64.b64decode(ossl_pub_b64)
        allowed_ossl = td_path / "allowed_ossl_comp"
        allowed_ossl.write_text(f"{principal} ssh-mldsa87-p384 {ossl_pub_b64}\n")
        loaded_sig_file = td_path / "loaded_comp.sig"
        loaded_sig_file.write_text(format_sshsig_pem(ossl_pub_bytes, namespace, "sha512", sig_from_ossl_key))
        v_loaded = subprocess.run(
            [ssh_keygen, "-Y", "verify", "-f", str(allowed_ossl), "-I", principal, "-n", namespace, "-s", str(loaded_sig_file)],
            input=msg,
            capture_output=True,
        )
        assert v_loaded.returncode == 0, f"OpenSSH verify of loaded key sig failed: {v_loaded.stderr.decode()}"
        print("PASS [3/5] ssh-mldsa87-p384: OpenSSH private key -> composite.decode_private_key + sign -> OpenSSH verify")

        # ------------------------------------------------------------------
        # 4. ecdsa-sha2-nistp384: OpenSSH signs -> blood-pq p384 verifies
        # ------------------------------------------------------------------
        p384_key = td_path / "id_p384"
        subprocess.run(
            [ssh_keygen, "-t", "ecdsa", "-b", "384", "-N", "", "-f", str(p384_key), "-q"],
            check=True,
        )
        comp_sig_file.unlink()
        subprocess.run(
            [ssh_keygen, "-Y", "sign", "-f", str(p384_key), "-n", namespace, str(msg_file)],
            check=True,
            capture_output=True,
        )
        parsed_p384 = parse_sshsig_pem(comp_sig_file.read_text())
        sd_p384 = sshsig_signed_data(parsed_p384["namespace"], parsed_p384["reserved"], parsed_p384["hash_alg"], msg)
        bad_sd_p384 = sshsig_signed_data(parsed_p384["namespace"], parsed_p384["reserved"], parsed_p384["hash_alg"], bad_msg)
        tampered_p384 = bytearray(parsed_p384["signature"])
        tampered_p384[-1] ^= 0x01

        outs_p384 = run_driver(driver, [
            f"P384_VERIFY {parsed_p384['pubkey'].hex()} {sd_p384.hex()} {parsed_p384['signature'].hex()}",
            f"P384_VERIFY {parsed_p384['pubkey'].hex()} {bad_sd_p384.hex()} {parsed_p384['signature'].hex()}",
            f"P384_VERIFY {parsed_p384['pubkey'].hex()} {sd_p384.hex()} {bytes(tampered_p384).hex()}",
        ])
        assert outs_p384[0] == "OK", f"p384 verify of OpenSSH sig failed: {outs_p384[0]}"
        assert outs_p384[1].startswith("ERR "), f"p384 accepted bad msg: {outs_p384[1]}"
        assert outs_p384[2].startswith("ERR "), f"p384 accepted bad sig: {outs_p384[2]}"
        print("PASS [4/5] ecdsa-sha2-nistp384: OpenSSH 10.7 ssh-keygen -Y sign -> blood-pq p384.verify_ssh")

        # ------------------------------------------------------------------
        # 5. ecdsa-sha2-nistp384: blood-pq p384 signs -> OpenSSH verifies
        # ------------------------------------------------------------------
        out_p384_gen = run_driver(driver, [f"P384_GEN_SIGN {sd_blood.hex()}"])[0]
        assert out_p384_gen.startswith("OK "), f"P384_GEN_SIGN failed: {out_p384_gen}"
        _, p384_pk_hex, p384_sig_hex = out_p384_gen.split(" ")
        p384_pk_bytes = bytes.fromhex(p384_pk_hex)
        p384_sig_bytes = bytes.fromhex(p384_sig_hex)

        allowed_p384 = td_path / "allowed_p384"
        allowed_p384.write_text(f"{principal} ecdsa-sha2-nistp384 {base64.b64encode(p384_pk_bytes).decode('ascii')}\n")
        blood_p384_sig = td_path / "blood_p384.sig"
        blood_p384_sig.write_text(format_sshsig_pem(p384_pk_bytes, namespace, "sha512", p384_sig_bytes))

        v_p384_ok = subprocess.run(
            [ssh_keygen, "-Y", "verify", "-f", str(allowed_p384), "-I", principal, "-n", namespace, "-s", str(blood_p384_sig)],
            input=msg,
            capture_output=True,
        )
        assert v_p384_ok.returncode == 0, f"OpenSSH p384 verify failed: {v_p384_ok.stderr.decode()}"
        v_p384_bad = subprocess.run(
            [ssh_keygen, "-Y", "verify", "-f", str(allowed_p384), "-I", principal, "-n", namespace, "-s", str(blood_p384_sig)],
            input=bad_msg,
            capture_output=True,
        )
        assert v_p384_bad.returncode != 0, "OpenSSH accepted tampered p384 message!"
        print("PASS [5/5] ecdsa-sha2-nistp384: blood-pq p384.sign_ssh -> OpenSSH 10.7 ssh-keygen -Y verify")

    print("ALL 5 OpenSSH 10.7 SSHSIG bidirectional interop checks PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
