#!/usr/bin/env python3
"""Fail-closed APK inventory and signing-identity checks for sign-android.sh."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import zipfile
from typing import Any


class SigningError(Exception):
    """A verification or inventory invariant failed."""


class SignerMismatch(SigningError):
    """Two successfully verified APKs have different current signer sets."""


_HEX_256 = re.compile(r"(?:[0-9a-fA-F]{64}|(?:[0-9a-fA-F]{2}:){31}[0-9a-fA-F]{2})\Z")
_SIGNER_DIGEST = re.compile(
    r"Signer #(\d+) certificate SHA-256 digest: ([0-9a-fA-F:]+)\Z"
)
_RANGED_SIGNER_DIGEST = re.compile(
    r"Signer \(minSdkVersion=(\d+)(?: \(dev release=true\))?, "
    r"maxSdkVersion=(\d+)\) certificate SHA-256 digest: ([0-9a-fA-F:]+)\Z"
)
_SOURCE_STAMP_DIGEST = "Source Stamp Signer certificate SHA-256 digest:"
_V1_VERIFICATION = re.compile(r"Verified using v1 scheme \(JAR signing\): (true|false)\Z")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as source:
            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as exc:
        raise SigningError(f"cannot read file: {path}") from exc
    return digest.hexdigest()


def normalize_digest(value: str) -> str:
    if not _HEX_256.fullmatch(value):
        raise SigningError("certificate SHA-256 digest is malformed")
    normalized = value.replace(":", "").lower()
    if len(normalized) != 64:
        raise SigningError("certificate SHA-256 digest is malformed")
    return normalized


def _has_signature_metadata_candidates(names: list[str]) -> bool:
    """Detect candidates conservatively; this never authorizes an exclusion."""
    return any(
        name.casefold().startswith("meta-inf/")
        and name.casefold().endswith((".sf", ".rsa", ".dsa", ".ec"))
        for name in names
    )


def _jar_signature_names(signer: Any, *, used: bool) -> tuple[str, str]:
    fields = {"signatureFileName", "signatureBlockFileName"}
    if used:
        fields.add("certificateSha256")
    if not isinstance(signer, dict) or set(signer) != fields:
        raise SigningError("JAR metadata helper returned an invalid signer record")
    signature_file = signer["signatureFileName"]
    signature_block = signer["signatureBlockFileName"]
    if (
        not isinstance(signature_file, str)
        or not re.fullmatch(r"META-INF/[^/\\\x00-\x1f\x7f]+\.SF", signature_file)
        or not isinstance(signature_block, str)
        or not re.fullmatch(r"META-INF/[^/\\\x00-\x1f\x7f]+\.(?:RSA|DSA|EC)", signature_block)
        or signature_file.rsplit(".", 1)[0] != signature_block.rsplit(".", 1)[0]
    ):
        raise SigningError("JAR metadata helper returned invalid exact signature member names")
    return signature_file, signature_block


def _signature_metadata_members(
    names: list[str], metadata: Any, expected_signers: list[str]
) -> set[int]:
    """Exclude only exact members proved to belong to verifier-used v1 signers."""
    fields = {
        "schema", "verified", "v1Verified", "minSdkVersion", "maxSdkVersion",
        "manifestFileName", "signers", "ignoredSigners",
    }
    if (
        not isinstance(metadata, dict)
        or set(metadata) != fields
        or type(metadata["schema"]) is not int
        or metadata["schema"] != 1
        or metadata["verified"] is not True
        or metadata["v1Verified"] is not True
        or type(metadata["minSdkVersion"]) is not int
        or metadata["minSdkVersion"] != 23
        or type(metadata["maxSdkVersion"]) is not int
        or metadata["maxSdkVersion"] != 23
        or metadata["manifestFileName"] != "META-INF/MANIFEST.MF"
    ):
        raise SigningError("JAR metadata helper returned an invalid API-23 verification result")
    signers, ignored_signers = metadata["signers"], metadata["ignoredSigners"]
    if (
        not isinstance(signers, list)
        or not 1 <= len(signers) <= 1024
        or not isinstance(ignored_signers, list)
        or len(ignored_signers) > 1024
    ):
        raise SigningError("JAR metadata helper returned invalid signer lists")
    if len(set(names)) != len(names):
        raise SigningError("APK contains duplicate ZIP member names")
    member_indexes = {name: index for index, name in enumerate(names)}
    used_names = {"META-INF/MANIFEST.MF"}
    certificates: list[str] = []
    for signer in signers:
        signature_file, signature_block = _jar_signature_names(signer, used=True)
        if used_names.intersection((signature_file, signature_block)):
            raise SigningError("JAR metadata helper returned repeated used signature members")
        used_names.update((signature_file, signature_block))
        digest = signer["certificateSha256"]
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise SigningError("JAR metadata helper returned an invalid signer certificate digest")
        certificates.append(digest)
    if len(set(certificates)) != len(certificates) or sorted(certificates) != expected_signers:
        raise SigningError("JAR metadata used signer certificates differ from API-23 verification")
    ignored_names: set[str] = set()
    for signer in ignored_signers:
        signature_file, signature_block = _jar_signature_names(signer, used=False)
        if ignored_names.intersection((signature_file, signature_block)):
            raise SigningError("JAR metadata helper returned ambiguous ignored signature members")
        ignored_names.update((signature_file, signature_block))
    if used_names & ignored_names:
        raise SigningError("JAR metadata helper classified a signature member as both used and ignored")
    if not (used_names | ignored_names) <= member_indexes.keys():
        raise SigningError("JAR metadata helper named a missing exact ZIP member")
    # Ignored, unpaired, unproved and case-variant members remain substantive.
    return {member_indexes[name] for name in used_names}


def payload_inventory(apk: Path, *, aligned_intermediate: bool = False) -> list[dict[str, Any]]:
    try:
        with zipfile.ZipFile(apk, "r") as archive:
            members = archive.infolist()
            if len({member.filename for member in members}) != len(members):
                raise SigningError("APK contains duplicate ZIP member names")
            names = [member.filename for member in members]
            excluded: set[int] = set()
            if _has_signature_metadata_candidates(names):
                if not aligned_intermediate:
                    _verified_apk_transcript(apk)
                v1_transcript = _verified_apk_transcript(
                    apk, min_sdk_version=23, max_sdk_version=23
                )
                _require_authenticated_v1_envelope(v1_transcript)
                excluded = _signature_metadata_members(
                    names, _verified_jar_metadata(apk), v1_transcript["currentSignerSha256"]
                )
            inventory: list[dict[str, Any]] = []
            for index, member in enumerate(members):
                if index in excluded:
                    continue
                digest = hashlib.sha256()
                with archive.open(member, "r") as contents:
                    for chunk in iter(lambda: contents.read(1024 * 1024), b""):
                        digest.update(chunk)
                inventory.append(
                    {"name": member.filename, "size": member.file_size, "sha256": digest.hexdigest()}
                )
            return sorted(inventory, key=lambda item: (item["name"], item["size"], item["sha256"]))
    except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError, ValueError) as exc:
        raise SigningError(f"cannot inventory APK payload: {apk}") from exc


def _read_json(path: Path, description: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise SigningError(f"cannot read {description}") from exc


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix=f".{path.name}.", delete=False
        ) as staged:
            json.dump(value, staged, ensure_ascii=False, indent=2)
            staged.write("\n")
            staged_path = Path(staged.name)
        os.chmod(staged_path, 0o600)
        os.replace(staged_path, path)
    except OSError as exc:
        try:
            staged_path.unlink(missing_ok=True)
        except (OSError, UnboundLocalError):
            pass
        raise SigningError(f"cannot write file: {path}") from exc


def parse_current_signers(
    output: str,
    *,
    min_sdk_version: int | None = None,
    max_sdk_version: int | None = None,
) -> list[str]:
    _validate_sdk_bounds(min_sdk_version, max_sdk_version)
    signer_ids: list[int] = []
    indexed_digests: list[str] = []
    ranged_digests: dict[tuple[int, int], list[str]] = {}
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith(_SOURCE_STAMP_DIGEST):
            continue
        if "certificate SHA-256 digest:" not in stripped:
            continue
        indexed_match = _SIGNER_DIGEST.fullmatch(stripped)
        ranged_match = _RANGED_SIGNER_DIGEST.fullmatch(stripped)
        if indexed_match:
            signer_id = int(indexed_match.group(1))
            if signer_id < 1:
                raise SigningError("apksigner returned an invalid signer index")
            signer_ids.append(signer_id)
            indexed_digests.append(normalize_digest(indexed_match.group(2)))
            continue
        if ranged_match:
            range_min, range_max = int(ranged_match.group(1)), int(ranged_match.group(2))
            if range_min < 1 or range_max < range_min:
                raise SigningError("apksigner returned an invalid signer SDK range")
            ranged_digests.setdefault((range_min, range_max), []).append(
                normalize_digest(ranged_match.group(3))
            )
            continue
        raise SigningError("apksigner returned a malformed current signer digest")

    if indexed_digests and ranged_digests:
        raise SigningError("apksigner returned ambiguous indexed and SDK-ranged signer records")
    if indexed_digests:
        if signer_ids != list(range(1, len(signer_ids) + 1)):
            raise SigningError("apksigner returned missing, repeated or unordered signer indexes")
        digests = indexed_digests
    elif ranged_digests:
        if (min_sdk_version is None) != (max_sdk_version is None):
            raise SigningError("both SDK bounds are required for SDK-ranged signer selection")
        if min_sdk_version is None and max_sdk_version is None:
            ranges = list(ranged_digests)
            for index, left in enumerate(ranges):
                for right in ranges[index + 1:]:
                    if (
                        max(left[0], right[0]) <= min(left[1], right[1])
                        and set(ranged_digests[left]) != set(ranged_digests[right])
                    ):
                        raise SigningError("apksigner SDK-ranged signer records overlap with different identities")
            highest_sdk = max(range_max for _, range_max in ranged_digests)
            current_ranges = [
                sdk_range for sdk_range in ranged_digests
                if sdk_range[0] <= highest_sdk <= sdk_range[1]
            ]
            identities = {tuple(sorted(ranged_digests[sdk_range])) for sdk_range in current_ranges}
            if len(identities) != 1:
                raise SigningError("apksigner SDK-ranged signer records have ambiguous highest-SDK identity")
            digests = list(next(iter(identities)))
        else:
            requested_min = min_sdk_version if min_sdk_version is not None else max_sdk_version
            requested_max = max_sdk_version if max_sdk_version is not None else min_sdk_version
            assert requested_min is not None and requested_max is not None
            covering = [
                sdk_range for sdk_range in ranged_digests
                if sdk_range[0] <= requested_min and sdk_range[1] >= requested_max
            ]
            if len(covering) != 1:
                raise SigningError("apksigner SDK-ranged signer records do not uniquely cover requested SDK bounds")
            digests = ranged_digests[covering[0]]
    else:
        raise SigningError("apksigner returned no current signer certificates")

    if len(set(digests)) != len(digests):
        raise SigningError("apksigner returned duplicate current signer certificates")
    return sorted(digests)


def _run(command: list[str], *, description: str) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(command, check=False, capture_output=True, text=True, encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise SigningError(f"could not run {description}") from exc
    if result.returncode != 0:
        raise SigningError(f"{description} failed")
    return result


def _verified_jar_metadata(apk: Path) -> Any:
    """Run the source helper only against the anchored build-tools 35.0.0 JAR."""
    roots = [
        Path(value) for name in ("ANDROID_SDK_ROOT", "ANDROID_HOME")
        if (value := os.environ.get(name))
    ]
    if not roots:
        raise SigningError("ANDROID_SDK_ROOT or ANDROID_HOME is required for JAR metadata verification")
    try:
        sdk_root = roots[0].resolve(strict=True)
        if any(root.resolve(strict=True) != sdk_root for root in roots[1:]):
            raise SigningError("Android SDK root environment variables disagree")
        jar = sdk_root / "build-tools" / "35.0.0" / "lib" / "apksigner.jar"
        if not jar.is_file() or jar.resolve(strict=True) != jar:
            raise SigningError("pinned build-tools 35.0.0 apksigner.jar is missing or aliases another path")
        helper = Path(__file__).resolve().with_name("VerifiedJarMetadata.java")
        if not helper.is_file():
            raise SigningError("VerifiedJarMetadata.java source helper is missing")
    except OSError as exc:
        raise SigningError("cannot resolve pinned JAR metadata verifier inputs") from exc
    result = _run(
        ["java", "-cp", str(jar), str(helper), str(apk.resolve())],
        description="verified JAR metadata inspection",
    )
    if result.stderr.strip() or len(result.stdout) > 1024 * 1024:
        raise SigningError("JAR metadata helper returned unexpected output")

    def closed_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        value: dict[str, Any] = {}
        for key, item in pairs:
            if key in value:
                raise SigningError("JAR metadata helper returned duplicate JSON fields")
            value[key] = item
        return value

    def invalid_constant(value: str) -> Any:
        raise SigningError("JAR metadata helper returned a non-JSON numeric constant")

    try:
        return json.loads(
            result.stdout, object_pairs_hook=closed_object, parse_constant=invalid_constant
        )
    except (ValueError, RecursionError) as exc:
        raise SigningError("JAR metadata helper returned malformed JSON") from exc


def _verified_apk_transcript(
    apk: Path, *, min_sdk_version: int | None = None, max_sdk_version: int | None = None
) -> dict[str, Any]:
    command = ["apksigner", "verify", "--verbose", "--print-certs"]
    if min_sdk_version is not None:
        command.extend(["--min-sdk-version", str(min_sdk_version)])
    if max_sdk_version is not None:
        command.extend(["--max-sdk-version", str(max_sdk_version)])
    command.append(str(apk))
    result = _run(command, description="apksigner verification")
    transcript = result.stdout + "\n" + result.stderr
    signers = parse_current_signers(
        transcript,
        min_sdk_version=min_sdk_version,
        max_sdk_version=max_sdk_version,
    )
    v1_results: list[bool] = []
    for line in transcript.splitlines():
        if "Verified using v1 scheme (JAR signing):" not in line:
            continue
        match = _V1_VERIFICATION.fullmatch(line.strip())
        if not match:
            raise SigningError("apksigner returned malformed v1 verification status")
        v1_results.append(match.group(1) == "true")
    if len(v1_results) > 1:
        raise SigningError("apksigner returned duplicate v1 verification status")
    return {"currentSignerSha256": signers, "v1Verified": v1_results[0] if v1_results else False}


def _require_authenticated_v1_envelope(transcript: dict[str, Any]) -> None:
    if transcript.get("v1Verified") is not True or not transcript.get("currentSignerSha256"):
        raise SigningError("APK signature-looking metadata is not authenticated by a verified v1 signature")


def _verified_signers(
    apk: Path, *, min_sdk_version: int | None = None, max_sdk_version: int | None = None
) -> list[str]:
    return _verified_apk_transcript(
        apk, min_sdk_version=min_sdk_version, max_sdk_version=max_sdk_version
    )["currentSignerSha256"]


def _validate_sdk_bounds(min_sdk_version: int | None, max_sdk_version: int | None) -> None:
    if (min_sdk_version is None) != (max_sdk_version is None):
        raise SigningError("both SDK bounds are required for SDK-ranged signer selection")
    for value in (min_sdk_version, max_sdk_version):
        if value is not None and value < 1:
            raise SigningError("apksigner SDK bounds must be positive integers")
    if min_sdk_version is not None and max_sdk_version is not None and min_sdk_version > max_sdk_version:
        raise SigningError("apksigner minimum SDK exceeds maximum SDK")


def compare_current_signers(
    left_apk: Path,
    right_apk: Path,
    *,
    min_sdk_version: int | None = None,
    max_sdk_version: int | None = None,
) -> tuple[list[str], list[str]]:
    _validate_sdk_bounds(min_sdk_version, max_sdk_version)
    left = _verified_signers(left_apk, min_sdk_version=min_sdk_version, max_sdk_version=max_sdk_version)
    right = _verified_signers(right_apk, min_sdk_version=min_sdk_version, max_sdk_version=max_sdk_version)
    if left != right:
        raise SignerMismatch("current signer sets differ (exact digest-set/cardinality comparison)")
    return left, right


def _keystore_certificate(keystore: Path, alias: str, password_env: str) -> str:
    if not password_env or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", password_env):
        raise SigningError("keystore password environment-variable name is invalid")
    password = os.environ.get(password_env)
    if not password:
        raise SigningError("keystore password environment variable is missing")

    certificate_dir = os.environ.get("RUNNER_TEMP")
    if not certificate_dir:
        raise SigningError("RUNNER_TEMP is required for temporary certificate export")
    descriptor, filename = tempfile.mkstemp(
        prefix="android-sign-cert-", suffix=".der", dir=certificate_dir
    )
    os.close(descriptor)
    certificate = Path(filename)
    try:
        certificate.unlink()
        _run(
            [
                "keytool",
                "-exportcert",
                "-keystore",
                str(keystore),
                "-alias",
                alias,
                "-storepass:env",
                password_env,
                "-file",
                str(certificate),
            ],
            description="keytool certificate export",
        )
        if not certificate.is_file() or certificate.stat().st_size == 0:
            raise SigningError("keytool exported an empty certificate")
        return sha256_file(certificate)
    except OSError as exc:
        raise SigningError("could not read exported keystore certificate") from exc
    finally:
        certificate.unlink(missing_ok=True)


def verify_identity(
    apk: Path,
    keystore: Path,
    alias: str,
    password_env: str,
    reference_apk: Path | None = None,
    reference_sha256: str | None = None,
) -> dict[str, Any]:
    keystore_digest = _keystore_certificate(keystore, alias, password_env)
    current_signers = _verified_signers(apk)
    if current_signers != [keystore_digest]:
        raise SignerMismatch(
            "verified APK current signer set does not equal the selected keystore certificate"
        )

    reference_identity: dict[str, Any] | None = None
    if (reference_apk is None) != (reference_sha256 is None):
        raise SigningError("reference APK path and authenticated SHA-256 pin must be supplied together")
    if reference_apk is not None and reference_sha256 is not None:
        expected_hash = normalize_digest(reference_sha256)
        actual_hash = sha256_file(reference_apk)
        if actual_hash != expected_hash:
            raise SigningError("reference APK does not match its authenticated SHA-256 pin")
        reference_signers = _verified_signers(reference_apk)
        if reference_signers != current_signers:
            raise SignerMismatch("reference APK current signer set does not equal the selected keystore certificate")
        reference_identity = {"sha256": actual_hash, "currentSignerSha256": reference_signers}

    return {
        "keystoreCertificateSha256": keystore_digest,
        "currentSignerSha256": current_signers,
        "referenceApk": reference_identity,
    }


def _validate_destination(path: Path, label: str) -> None:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    except OSError as exc:
        raise SigningError(f"cannot inspect {label} path: {path}") from exc
    if stat.S_ISDIR(mode) and label == "output APK":
        raise SigningError("output APK path is an existing directory")
    if not stat.S_ISREG(mode):
        raise SigningError(f"{label} path must be nonexistent or an ordinary file")


def _validate_distinct_paths(args: argparse.Namespace) -> None:
    _validate_destination(args.output, "output APK")
    if args.receipt is not None:
        _validate_destination(args.receipt, "receipt")
    named: list[tuple[str, Path]] = [("input APK", args.input), ("output APK", args.output)]
    if args.receipt is not None:
        named.append(("receipt", args.receipt))
    if args.keystore is not None:
        named.append(("keystore", args.keystore))
    if args.reference_apk is not None:
        named.append(("reference APK", args.reference_apk))
    resolved: dict[Path, str] = {}
    for label, path in named:
        canonical = path.resolve(strict=False)
        if canonical in resolved:
            raise SigningError(f"{label} path aliases {resolved[canonical]}")
        resolved[canonical] = label


def command_inventory(args: argparse.Namespace) -> None:
    _write_json(args.output, payload_inventory(args.apk))


def command_verify(args: argparse.Namespace) -> None:
    result = verify_identity(
        args.apk,
        args.keystore,
        args.alias,
        args.store_password_env,
        args.reference_apk,
        args.reference_sha256,
    )
    _write_json(args.output, result)


def command_compare_inventory(args: argparse.Namespace) -> None:
    expected = _read_json(args.before, "input payload inventory")
    actual = payload_inventory(args.after, aligned_intermediate=args.aligned_intermediate)
    if expected != actual:
        raise SigningError("APK substantive payload inventory changed during alignment or signing")
    _write_json(args.output, actual)


def _validate_inventory(value: Any, description: str) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise SigningError(f"{description} is not a member inventory")
    normalized: list[dict[str, Any]] = []
    for entry in value:
        if not isinstance(entry, dict) or set(entry) != {"name", "size", "sha256"}:
            raise SigningError(f"{description} contains an invalid member record")
        name, size, digest = entry["name"], entry["size"], entry["sha256"]
        if not isinstance(name, str) or not name or "\x00" in name:
            raise SigningError(f"{description} contains an invalid member name")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise SigningError(f"{description} contains an invalid member size")
        if not isinstance(digest, str):
            raise SigningError(f"{description} contains an invalid member digest")
        normalized.append({"name": name, "size": size, "sha256": normalize_digest(digest)})
    if len({entry["name"] for entry in normalized}) != len(normalized):
        raise SigningError(f"{description} contains duplicate member names")
    if normalized != sorted(normalized, key=lambda item: (item["name"], item["size"], item["sha256"])):
        raise SigningError(f"{description} is not canonically ordered")
    return normalized


def command_receipt(args: argparse.Namespace) -> None:
    before = _validate_inventory(_read_json(args.input_inventory, "input payload inventory"), "input payload inventory")
    after = _validate_inventory(_read_json(args.output_inventory, "output payload inventory"), "output payload inventory")
    if before != after:
        raise SigningError("cannot issue receipt for changed APK payload")
    verification = _read_json(args.verification, "signing verification evidence")
    if not isinstance(verification, dict):
        raise SigningError("signing verification evidence is malformed")
    current = verification.get("currentSignerSha256")
    keystore = verification.get("keystoreCertificateSha256")
    if not isinstance(keystore, str):
        raise SigningError("selected keystore certificate digest is missing")
    keystore = normalize_digest(keystore)
    if not isinstance(current, list) or not current or any(not isinstance(value, str) for value in current):
        raise SigningError("verified current signer set is missing or malformed")
    current = [normalize_digest(value) for value in current]
    if len(set(current)) != len(current) or current != sorted(current):
        raise SigningError("verified current signer set contains duplicates or is not canonical")
    if current != [keystore]:
        raise SigningError("signing verification evidence does not establish exact signer equality")

    reference = verification.get("referenceApk")
    if reference is not None:
        if not isinstance(reference, dict) or set(reference) != {"sha256", "currentSignerSha256"}:
            raise SigningError("reference APK verification evidence is malformed")
        reference_sha256 = reference.get("sha256")
        reference_signers = reference.get("currentSignerSha256")
        if (
            not isinstance(reference_sha256, str)
            or not isinstance(reference_signers, list)
            or not reference_signers
            or any(not isinstance(value, str) for value in reference_signers)
        ):
            raise SigningError("reference APK verification evidence is malformed")
        reference_sha256 = normalize_digest(reference_sha256)
        reference_signers = [normalize_digest(value) for value in reference_signers]
        if len(set(reference_signers)) != len(reference_signers) or reference_signers != sorted(reference_signers):
            raise SigningError("reference APK signer set contains duplicates or is not canonical")
        if reference_signers != current:
            raise SigningError("reference APK current signer set does not equal the signed APK")
        reference = {"sha256": reference_sha256, "currentSignerSha256": reference_signers}

    receipt = {
        "inputSha256": sha256_file(args.input),
        "outputSha256": sha256_file(args.output),
        "keystoreCertificateSha256": keystore,
        "currentSignerSha256": current,
        "referenceApk": reference,
        "inputPayloadInventory": before,
        "outputPayloadInventory": after,
    }
    if set(receipt) != {
        "inputSha256", "outputSha256", "keystoreCertificateSha256", "currentSignerSha256",
        "referenceApk", "inputPayloadInventory", "outputPayloadInventory",
    }:
        raise SigningError("internal signing receipt has an invalid field set")
    _write_json(args.receipt, receipt)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    inventory = commands.add_parser("inventory", help="write substantive ZIP-member inventory")
    inventory.add_argument("--apk", type=Path, required=True)
    inventory.add_argument("--output", type=Path, required=True)
    inventory.set_defaults(run=command_inventory)

    compare = commands.add_parser("compare-inventory", help="require exact ordered payload inventory equality")
    compare.add_argument("--before", type=Path, required=True)
    compare.add_argument("--after", type=Path, required=True)
    compare.add_argument("--output", type=Path, required=True)
    compare.add_argument(
        "--aligned-intermediate",
        action="store_true",
        help="authenticate only the v1 envelope for the post-zipalign pre-resign APK",
    )
    compare.set_defaults(run=command_compare_inventory)

    receipt = commands.add_parser("receipt", help="write local input/output signing evidence")
    receipt.add_argument("--input", type=Path, required=True)
    receipt.add_argument("--output", type=Path, required=True)
    receipt.add_argument("--input-inventory", type=Path, required=True)
    receipt.add_argument("--output-inventory", type=Path, required=True)
    receipt.add_argument("--verification", type=Path, required=True)
    receipt.add_argument("--receipt", type=Path, required=True)
    receipt.set_defaults(run=command_receipt)

    verify = commands.add_parser("verify", help="verify current APK signers against the keystore certificate")
    verify.add_argument("--apk", type=Path, required=True)
    verify.add_argument("--keystore", type=Path, required=True)
    verify.add_argument("--alias", required=True)
    verify.add_argument("--store-password-env", required=True)
    verify.add_argument("--reference-apk", type=Path)
    verify.add_argument("--reference-sha256")
    verify.add_argument("--output", type=Path, required=True)
    verify.set_defaults(run=command_verify)

    validate = commands.add_parser("validate-paths", help="reject aliased input, output and evidence paths")
    validate.add_argument("--input", type=Path, required=True)
    validate.add_argument("--output", type=Path, required=True)
    validate.add_argument("--receipt", type=Path)
    validate.add_argument("--keystore", type=Path)
    validate.add_argument("--reference-apk", type=Path)
    validate.set_defaults(run=_validate_distinct_paths)

    compare = commands.add_parser(
        "compare-current", help="verify both APKs and require equal current signer digest sets"
    )
    compare.add_argument("--left-apk", type=Path, required=True)
    compare.add_argument("--right-apk", type=Path, required=True)
    compare.add_argument("--min-sdk-version", type=int)
    compare.add_argument("--max-sdk-version", type=int)
    compare.set_defaults(run=command_compare_current)
    return parser


def command_compare_current(args: argparse.Namespace) -> None:
    left, _ = compare_current_signers(
        args.left_apk,
        args.right_apk,
        min_sdk_version=args.min_sdk_version,
        max_sdk_version=args.max_sdk_version,
    )
    print(json.dumps({"currentSignerSha256": left}, separators=(",", ":")))


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        args.run(args)
    except SignerMismatch as exc:
        print(f"Android signer mismatch: {exc}", file=sys.stderr)
        return 3
    except SigningError as exc:
        print(f"Android signing verification failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
