"""Domain I v3.0 (MEV-101 / SAB-MEV-01): engagement_airgap.bloom exporter & Gate G0 custody pre-filter.

Enforces the Hard Custody & Anti-Contamination Invariant (Domain I v3.0 §1, ADR-0013):
client audit scopes (`engagement_airgap`) are strictly separated from proprietary long-tail
MEV search. Phylax Stage 1 and Noesis export a deterministic, portable SHA-256 Bloom filter
(`engagement_airgap.bloom`, `0600` permissions) indexing normalized SHA-256 digests of:

* EVM contract addresses (`0x...` lowercased)
* Bytecode hashes (`keccak256` / `sha256` normalized 32-byte hex)
* Repository remotes (normalized `host/path` canonical URL)
* Deployer entities / EOA addresses

Gate G0 (`check_mev_g0_custody`) evaluates every MEV candidate before Basanos, Logos, Chora,
or `aristoteles-mev-runner` executes, failing CLOSED with `CUSTODY_BLOCKED_AUDIT_SCOPE`
whenever any identifier matches the filter OR when the bloom file is missing, unreadable,
corrupt, truncated, or fails exact SHA-256 registry digest verification.
"""
import hashlib
import hmac
import json
import math
import os
import pathlib
import re
import struct
import tempfile
import urllib.parse

BLOOM_SCHEMA = "oikos.engagement_airgap.bloom.v1"
BLOOM_VERSION = 1
BLOOM_MAGIC = b"OIKOSAIRGAPBLM1\n"  # 16 bytes
HEADER_LEN_FMT = ">I"
HEADER_LEN_SIZE = struct.calcsize(HEADER_LEN_FMT)
TRAILER_DIGEST_SIZE = 32  # SHA-256 over magic + header_len + header_json + bitset

DEFAULT_BLOOM_BITS = 65536  # 8 KiB compact bit-array
DEFAULT_BLOOM_HASHES = 10
DEFAULT_FP_RATE = 1e-6
MIN_BLOOM_BITS = 64
MAX_BLOOM_BITS = 1 << 26  # 8 MiB ceiling against malformed headers
MIN_BLOOM_HASHES = 1
MAX_BLOOM_HASHES = 64
BLOOM_FILE_MODE = 0o600

DEFAULT_AIRGAP_BLOOM_PATH = "/var/lib/oikos/custody/engagement_airgap.bloom"

CUSTODY_BLOCKED_AUDIT_SCOPE = "CUSTODY_BLOCKED_AUDIT_SCOPE"
CUSTODY_ALLOWED = "CUSTODY_ALLOWED"

KIND_CONTRACT_ADDRESS = "contract_address"
KIND_BYTECODE_HASH = "bytecode_hash"
KIND_REPO_REMOTE = "repo_remote"
KIND_DEPLOYER = "deployer"
VALID_KINDS = frozenset({
    KIND_CONTRACT_ADDRESS,
    KIND_BYTECODE_HASH,
    KIND_REPO_REMOTE,
    KIND_DEPLOYER,
})

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SCP_REMOTE_RE = re.compile(r"^[^/@\s]+@([^:/\s]+):(.+)$")
_DEFAULT_PORTS = {
    "http": 80,
    "https": 443,
    "ssh": 22,
    "git": 9418,
}


class AirgapBloomError(ValueError):
    """Raised when an engagement_airgap.bloom artifact is missing, corrupt, or fails verification."""


def normalize_contract_address(value):
    """Normalize an EVM contract address to lowercased `0x<40-hex>`."""
    if not isinstance(value, str):
        raise ValueError(f"contract address must be a string, got {type(value).__name__}")
    raw = value.strip().lower()
    if raw.startswith("0x"):
        raw = raw[2:]
    if not _HEX40_RE.match(raw):
        raise ValueError(f"invalid EVM address: {value!r}")
    return f"0x{raw}"


def normalize_bytecode_hash(value):
    """Normalize a 32-byte bytecode hash (`keccak256`/`sha256`/`0x`/bare hex) to `0x<64-hex>`."""
    if not isinstance(value, str):
        raise ValueError(f"bytecode hash must be a string, got {type(value).__name__}")
    raw = value.strip().lower()
    for prefix in ("keccak256:", "sha256:"):
        if raw.startswith(prefix):
            raw = raw[len(prefix):].strip()
            break
    if raw.startswith("0x"):
        raw = raw[2:]
    if not _HEX64_RE.match(raw):
        raise ValueError(f"invalid 32-byte bytecode hash: {value!r}")
    return f"0x{raw}"


def normalize_repo_remote(value):
    """Normalize a Git repository remote URL to canonical lowercase `host[:port]/path`."""
    if not isinstance(value, str):
        raise ValueError(f"repo remote must be a string, got {type(value).__name__}")
    raw = value.strip()
    if not raw:
        raise ValueError("repo remote must not be empty")

    host = ""
    port = None
    path = ""

    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError(f"invalid port in repo remote: {value!r}") from exc
        if port is not None and _DEFAULT_PORTS.get(scheme) == port:
            port = None
        path = parsed.path or ""
    else:
        scp_match = _SCP_REMOTE_RE.match(raw)
        if scp_match:
            host = scp_match.group(1).lower()
            path = scp_match.group(2)
        elif "/" in raw:
            first, rest = raw.split("/", 1)
            if "@" in first:
                first = first.rsplit("@", 1)[1]
            if "." not in first and ":" not in first:
                raise ValueError(f"invalid repo remote without host: {value!r}")
            if ":" in first:
                host_part, port_part = first.rsplit(":", 1)
                if not port_part.isdigit():
                    raise ValueError(f"invalid port in repo remote: {value!r}")
                host = host_part.lower()
                p_num = int(port_part)
                port = None if p_num in (22, 80, 443) else p_num
            else:
                host = first.lower()
            path = rest
        else:
            raise ValueError(f"unrecognized repo remote format: {value!r}")

    # Strip query/fragment if present in non-URL forms and normalize path segments.
    path = path.split("?", 1)[0].split("#", 1)[0]
    segments = [seg for seg in path.strip().strip("/").split("/") if seg]
    if not host or not segments:
        raise ValueError(f"repo remote missing host or path: {value!r}")

    norm_path = "/".join(segments).lower()
    if norm_path.endswith(".git"):
        norm_path = norm_path[:-4]
    norm_path = norm_path.rstrip("/")
    if not norm_path:
        raise ValueError(f"repo remote path empty after normalization: {value!r}")

    authority = f"{host}:{port}" if port is not None else host
    return f"{authority}/{norm_path}"


def _is_evm_address(value):
    if not isinstance(value, str):
        return False
    raw = value.strip().lower()
    if raw.startswith("0x"):
        raw = raw[2:]
    return bool(_HEX40_RE.match(raw))


def normalize_deployer(value):
    """Normalize a deployer EOA/contract address (`0x...`) or named deployer entity."""
    if not isinstance(value, str):
        raise ValueError(f"deployer must be a string, got {type(value).__name__}")
    raw = value.strip()
    if not raw:
        raise ValueError("deployer must not be empty")
    if _is_evm_address(raw):
        return normalize_contract_address(raw)
    collapsed = re.sub(r"\s+", " ", raw).lower()
    return collapsed


def normalize_entry(kind, value):
    """Normalize an entry value according to its custody index kind."""
    if kind == KIND_CONTRACT_ADDRESS:
        return normalize_contract_address(value)
    if kind == KIND_BYTECODE_HASH:
        return normalize_bytecode_hash(value)
    if kind == KIND_REPO_REMOTE:
        return normalize_repo_remote(value)
    if kind == KIND_DEPLOYER:
        return normalize_deployer(value)
    raise ValueError(f"unsupported airgap entry kind: {kind!r}")


def canonical_entry_digest(kind, value):
    """Return the domain-separated SHA-256 hex digest of a normalized air-gap entry."""
    norm = normalize_entry(kind, value)
    payload = f"{kind}:{norm}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def compute_registry_sha256(digests):
    """Compute the deterministic SHA-256 digest of a set/iterable of canonical item digests.

    An empty registry hashes `b""` to `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`,
    matching Domain I v3.0 §6 `targets.ranked-v1.json`.
    """
    unique_sorted = sorted(set(digests))
    body = "\n".join(unique_sorted).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


def _bit_positions(digest_hex, m, k):
    """Derive `k` deterministic, cross-language portable bit indices in `[0, m)` from a SHA-256 digest."""
    digest_bytes = bytes.fromhex(digest_hex)
    positions = []
    for idx in range(k):
        slot_hash = hashlib.sha256(digest_bytes + struct.pack(">I", idx)).digest()
        bit_index = int.from_bytes(slot_hash[:8], "big") % m
        positions.append(bit_index)
    return positions


def _choose_bloom_parameters(item_count, *, m=None, k=None, fp_rate=DEFAULT_FP_RATE):
    """Compute or validate `(m, k)` for the compact Bloom bit-array."""
    if fp_rate <= 0.0 or fp_rate >= 1.0:
        raise ValueError(f"fp_rate must be in (0, 1), got {fp_rate!r}")

    if m is None:
        if item_count <= 0:
            bits = DEFAULT_BLOOM_BITS
        else:
            ln2 = math.log(2.0)
            optimal_bits = math.ceil(-item_count * math.log(fp_rate) / (ln2 * ln2))
            bits = max(DEFAULT_BLOOM_BITS, optimal_bits)
            # Round up to full byte boundary.
            bits = ((bits + 7) // 8) * 8
    else:
        if not isinstance(m, int) or isinstance(m, bool):
            raise ValueError(f"m must be an integer, got {type(m).__name__}")
        bits = m

    if bits < MIN_BLOOM_BITS or bits > MAX_BLOOM_BITS or bits % 8 != 0:
        raise ValueError(f"m must be a multiple of 8 in [{MIN_BLOOM_BITS}, {MAX_BLOOM_BITS}], got {bits}")

    if k is None:
        if item_count <= 0:
            hashes = DEFAULT_BLOOM_HASHES
        else:
            optimal_k = round((bits / item_count) * math.log(2.0))
            hashes = max(7, min(20, optimal_k))
    else:
        if not isinstance(k, int) or isinstance(k, bool):
            raise ValueError(f"k must be an integer, got {type(k).__name__}")
        hashes = k

    if hashes < MIN_BLOOM_HASHES or hashes > MAX_BLOOM_HASHES:
        raise ValueError(f"k must be in [{MIN_BLOOM_HASHES}, {MAX_BLOOM_HASHES}], got {hashes}")

    return bits, hashes


def _as_list(raw):
    if raw is None:
        return []
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, (list, tuple, set, frozenset)):
        return list(raw)
    raise ValueError(f"expected string or iterable of strings, got {type(raw).__name__}")


def _extract_candidate_identifiers(candidate):
    """Extract normalized `(field_name, kind, raw_values)` groups from a Gate G0 candidate dict."""
    if not isinstance(candidate, dict):
        raise ValueError(f"candidate must be a dict, got {type(candidate).__name__}")

    extracted = []
    field_specs = (
        ("contract_address", KIND_CONTRACT_ADDRESS, ("contract_address", "contract_addresses", "address", "addresses")),
        ("bytecode_hash", KIND_BYTECODE_HASH, ("bytecode_hash", "bytecode_hashes", "code_hash", "code_hashes")),
        ("repo_remote", KIND_REPO_REMOTE, ("repo_remote", "repo_remotes", "repository", "repositories")),
        ("deployer", KIND_DEPLOYER, ("deployer", "deployers", "deployer_address", "deployer_entity")),
    )
    for canonical_field, kind, aliases in field_specs:
        values = []
        for alias in aliases:
            if alias in candidate and candidate[alias] is not None:
                values.extend(_as_list(candidate[alias]))
        if values:
            extracted.append((canonical_field, kind, values))
    return extracted


class AirgapBloomFilter:
    """Deterministic, portable SHA-256 Bloom filter for `engagement_airgap` custody enforcement."""

    def __init__(
        self,
        *,
        m,
        k,
        bitset,
        item_count,
        airgap_registry_sha256,
        bitset_sha256=None,
        schema=BLOOM_SCHEMA,
        version=BLOOM_VERSION,
    ):
        if schema != BLOOM_SCHEMA:
            raise AirgapBloomError(f"unsupported bloom schema: {schema!r}")
        if version != BLOOM_VERSION:
            raise AirgapBloomError(f"unsupported bloom version: {version!r}")
        if not isinstance(m, int) or isinstance(m, bool) or m < MIN_BLOOM_BITS or m > MAX_BLOOM_BITS or m % 8 != 0:
            raise AirgapBloomError(f"invalid bloom bit size m={m!r}")
        if not isinstance(k, int) or isinstance(k, bool) or k < MIN_BLOOM_HASHES or k > MAX_BLOOM_HASHES:
            raise AirgapBloomError(f"invalid bloom hash count k={k!r}")
        if not isinstance(item_count, int) or isinstance(item_count, bool) or item_count < 0:
            raise AirgapBloomError(f"invalid bloom item_count={item_count!r}")
        if not isinstance(airgap_registry_sha256, str) or not _HEX64_RE.match(airgap_registry_sha256):
            raise AirgapBloomError(f"invalid airgap_registry_sha256={airgap_registry_sha256!r}")

        raw_bits = bytes(bitset)
        expected_bytes = m // 8
        if len(raw_bits) != expected_bytes:
            raise AirgapBloomError(
                f"bitset length mismatch: got {len(raw_bits)} bytes, expected {expected_bytes}"
            )
        computed_bitset_sha256 = hashlib.sha256(raw_bits).hexdigest()
        if bitset_sha256 is not None:
            if not isinstance(bitset_sha256, str) or not hmac.compare_digest(
                bitset_sha256, computed_bitset_sha256
            ):
                raise AirgapBloomError("bitset_sha256 verification failed")

        self.schema = schema
        self.version = version
        self.m = m
        self.k = k
        self.bitset = raw_bits
        self.item_count = item_count
        self.airgap_registry_sha256 = airgap_registry_sha256
        self.bitset_sha256 = computed_bitset_sha256

    @classmethod
    def from_entries(
        cls,
        *,
        contract_addresses=(),
        bytecode_hashes=(),
        repo_remotes=(),
        deployers=(),
        records=None,
        m=None,
        k=None,
        fp_rate=DEFAULT_FP_RATE,
    ):
        """Build a deterministic `AirgapBloomFilter` from normalized audit scope identifiers."""
        digests = set()

        for addr in _as_list(contract_addresses):
            digests.add(canonical_entry_digest(KIND_CONTRACT_ADDRESS, addr))
        for bhash in _as_list(bytecode_hashes):
            digests.add(canonical_entry_digest(KIND_BYTECODE_HASH, bhash))
        for remote in _as_list(repo_remotes):
            digests.add(canonical_entry_digest(KIND_REPO_REMOTE, remote))
        for dep in _as_list(deployers):
            digests.add(canonical_entry_digest(KIND_DEPLOYER, dep))

        if records is not None:
            for rec in records:
                if not isinstance(rec, dict):
                    raise ValueError(f"audit scope record must be a dict, got {type(rec).__name__}")
                custody_class = rec.get("custody_class")
                if custody_class is not None:
                    norm_class = str(custody_class).strip().lower()
                    if norm_class and norm_class != "engagement_airgap":
                        continue
                for _, kind, values in _extract_candidate_identifiers(rec):
                    for val in values:
                        digests.add(canonical_entry_digest(kind, val))

        sorted_digests = sorted(digests)
        registry_sha256 = compute_registry_sha256(sorted_digests)
        bits, hashes = _choose_bloom_parameters(len(sorted_digests), m=m, k=k, fp_rate=fp_rate)
        buf = bytearray(bits // 8)

        for digest_hex in sorted_digests:
            for bit_index in _bit_positions(digest_hex, bits, hashes):
                buf[bit_index >> 3] |= 1 << (bit_index & 7)

        return cls(
            m=bits,
            k=hashes,
            bitset=bytes(buf),
            item_count=len(sorted_digests),
            airgap_registry_sha256=registry_sha256,
        )

    def header(self):
        """Return the canonical JSON-serializable header dictionary."""
        return {
            "schema": self.schema,
            "version": self.version,
            "hash_algorithm": "sha256",
            "m": self.m,
            "k": self.k,
            "item_count": self.item_count,
            "airgap_registry_sha256": self.airgap_registry_sha256,
            "bitset_sha256": self.bitset_sha256,
        }

    def verify_integrity(self, *, expected_registry_sha256=None):
        """Verify internal bitset digest and optional expected `airgap_registry_sha256`."""
        computed = hashlib.sha256(self.bitset).hexdigest()
        if not hmac.compare_digest(computed, self.bitset_sha256):
            raise AirgapBloomError("in-memory bitset_sha256 integrity mismatch")
        if len(self.bitset) != self.m // 8:
            raise AirgapBloomError("in-memory bitset length mismatch")
        if expected_registry_sha256 is not None:
            expected = str(expected_registry_sha256).strip().lower()
            if expected.startswith("sha256:"):
                expected = expected[7:]
            if not _HEX64_RE.match(expected) or not hmac.compare_digest(
                self.airgap_registry_sha256, expected
            ):
                raise AirgapBloomError(
                    "airgap_registry_sha256 does not match expected digest"
                )

    def contains_digest(self, digest_hex):
        """Return True iff every bit position for a 64-hex SHA-256 digest is set."""
        if not isinstance(digest_hex, str) or not _HEX64_RE.match(digest_hex):
            raise ValueError(f"invalid SHA-256 hex digest: {digest_hex!r}")
        for bit_index in _bit_positions(digest_hex, self.m, self.k):
            if not (self.bitset[bit_index >> 3] & (1 << (bit_index & 7))):
                return False
        return True

    def contains_contract_address(self, address):
        """Check whether an EVM contract address matches `contract_address` or `deployer` scope."""
        norm = normalize_contract_address(address)
        return (
            self.contains_digest(canonical_entry_digest(KIND_CONTRACT_ADDRESS, norm))
            or self.contains_digest(canonical_entry_digest(KIND_DEPLOYER, norm))
        )

    def contains_bytecode_hash(self, bytecode_hash):
        """Check whether a normalized bytecode hash matches `bytecode_hash` scope."""
        return self.contains_digest(canonical_entry_digest(KIND_BYTECODE_HASH, bytecode_hash))

    def contains_repo_remote(self, repo_remote):
        """Check whether a normalized repository remote URL matches `repo_remote` scope."""
        return self.contains_digest(canonical_entry_digest(KIND_REPO_REMOTE, repo_remote))

    def contains_deployer(self, deployer):
        """Check whether a deployer EOA or entity matches `deployer` (or `contract_address` for EOAs)."""
        norm = normalize_deployer(deployer)
        if self.contains_digest(canonical_entry_digest(KIND_DEPLOYER, norm)):
            return True
        if _is_evm_address(norm):
            return self.contains_digest(canonical_entry_digest(KIND_CONTRACT_ADDRESS, norm))
        return False

    def to_bytes(self):
        """Serialize to deterministic binary envelope: magic + uint32 header_len + JSON header + bitset + SHA-256 trailer."""
        self.verify_integrity()
        header_bytes = json.dumps(self.header(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        len_bytes = struct.pack(HEADER_LEN_FMT, len(header_bytes))
        body = BLOOM_MAGIC + len_bytes + header_bytes + self.bitset
        trailer = hashlib.sha256(body).digest()
        return body + trailer

    @classmethod
    def from_bytes(cls, raw, *, expected_registry_sha256=None):
        """Parse and strictly verify a serialized `engagement_airgap.bloom` binary envelope."""
        if not isinstance(raw, (bytes, bytearray, memoryview)):
            raise AirgapBloomError("bloom payload must be bytes")
        data = bytes(raw)
        min_len = len(BLOOM_MAGIC) + HEADER_LEN_SIZE + TRAILER_DIGEST_SIZE
        if len(data) < min_len:
            raise AirgapBloomError("bloom payload truncated below minimum header/trailer length")
        if not data.startswith(BLOOM_MAGIC):
            raise AirgapBloomError("invalid engagement_airgap.bloom magic header")

        body = data[:-TRAILER_DIGEST_SIZE]
        trailer = data[-TRAILER_DIGEST_SIZE:]
        expected_trailer = hashlib.sha256(body).digest()
        if not hmac.compare_digest(trailer, expected_trailer):
            raise AirgapBloomError("engagement_airgap.bloom trailer SHA-256 mismatch (corrupted or tampered)")

        offset = len(BLOOM_MAGIC)
        (header_len,) = struct.unpack(HEADER_LEN_FMT, body[offset:offset + HEADER_LEN_SIZE])
        offset += HEADER_LEN_SIZE
        if header_len == 0 or offset + header_len > len(body):
            raise AirgapBloomError("invalid engagement_airgap.bloom header length")

        header_raw = body[offset:offset + header_len]
        bitset = body[offset + header_len:]
        try:
            header = json.loads(header_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise AirgapBloomError(f"malformed JSON header in bloom file: {exc}") from exc

        if not isinstance(header, dict):
            raise AirgapBloomError("bloom header must be a JSON object")
        if header.get("hash_algorithm") != "sha256":
            raise AirgapBloomError(f"unsupported hash_algorithm: {header.get('hash_algorithm')!r}")

        bloom = cls(
            m=header.get("m"),
            k=header.get("k"),
            bitset=bitset,
            item_count=header.get("item_count"),
            airgap_registry_sha256=header.get("airgap_registry_sha256"),
            bitset_sha256=header.get("bitset_sha256"),
            schema=header.get("schema"),
            version=header.get("version"),
        )
        bloom.verify_integrity(expected_registry_sha256=expected_registry_sha256)
        return bloom


def export_airgap_bloom(
    path,
    *,
    contract_addresses=(),
    bytecode_hashes=(),
    repo_remotes=(),
    deployers=(),
    records=None,
    m=None,
    k=None,
    fp_rate=DEFAULT_FP_RATE,
):
    """Build and atomically write `engagement_airgap.bloom` with strict `0600` permissions."""
    bloom = AirgapBloomFilter.from_entries(
        contract_addresses=contract_addresses,
        bytecode_hashes=bytecode_hashes,
        repo_remotes=repo_remotes,
        deployers=deployers,
        records=records,
        m=m,
        k=k,
        fp_rate=fp_rate,
    )
    payload = bloom.to_bytes()
    target = pathlib.Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(prefix=".engagement_airgap.", suffix=".tmp", dir=str(target.parent))
    try:
        os.fchmod(fd, BLOOM_FILE_MODE)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, target)
        os.chmod(target, BLOOM_FILE_MODE)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise

    meta = bloom.header()
    meta["path"] = str(target)
    meta["size_bytes"] = len(payload)
    meta["mode"] = oct(BLOOM_FILE_MODE)
    return meta


def load_airgap_bloom(path, *, expected_registry_sha256=None):
    """Load and verify `engagement_airgap.bloom` from disk; raise `AirgapBloomError` on any error."""
    target = pathlib.Path(path)
    try:
        raw = target.read_bytes()
    except OSError as exc:
        raise AirgapBloomError(f"unable to read airgap bloom at {target}: {exc}") from exc
    return AirgapBloomFilter.from_bytes(raw, expected_registry_sha256=expected_registry_sha256)


def _blocked_result(*, reason, fail_closed, matched_fields=(), registry_sha256=None):
    return {
        "allowed": False,
        "decision": CUSTODY_BLOCKED_AUDIT_SCOPE,
        "code": CUSTODY_BLOCKED_AUDIT_SCOPE,
        "fail_closed": bool(fail_closed),
        "reason": reason,
        "matched_fields": sorted(set(matched_fields)),
        "airgap_registry_sha256": registry_sha256,
        "airgap_indicator": 0,
    }


def check_mev_g0_custody(
    candidate,
    *,
    bloom=None,
    bloom_path=DEFAULT_AIRGAP_BLOOM_PATH,
    expected_registry_sha256=None,
):
    """Fail-closed Gate G0 custody sieve for MEV candidate targets (`SAB-MEV-01`).

    Returns a zero-content decision dict (ADR-0014: omits raw addresses/hashes/URLs) with
    `code == CUSTODY_BLOCKED_AUDIT_SCOPE` (`allowed=False`, `airgap_indicator=0`) whenever:
      * the bloom file is missing, unreadable, truncated, corrupted, or fails digest check;
      * the candidate is empty or contains malformed identifiers; or
      * ANY candidate contract address, bytecode hash, repo remote, or deployer matches
        `engagement_airgap.bloom`.
    """
    active_bloom = bloom
    if active_bloom is None:
        try:
            active_bloom = load_airgap_bloom(
                bloom_path,
                expected_registry_sha256=expected_registry_sha256,
            )
        except Exception as exc:
            return _blocked_result(
                reason=f"airgap_bloom_unavailable: {type(exc).__name__}",
                fail_closed=True,
                registry_sha256=None,
            )
    else:
        if not isinstance(active_bloom, AirgapBloomFilter):
            return _blocked_result(
                reason="invalid_bloom_instance",
                fail_closed=True,
                registry_sha256=None,
            )
        try:
            active_bloom.verify_integrity(expected_registry_sha256=expected_registry_sha256)
        except Exception as exc:
            return _blocked_result(
                reason=f"airgap_bloom_integrity_failed: {type(exc).__name__}",
                fail_closed=True,
                registry_sha256=None,
            )

    try:
        groups = _extract_candidate_identifiers(candidate)
    except ValueError as exc:
        return _blocked_result(
            reason=f"invalid_candidate_structure: {type(exc).__name__}",
            fail_closed=True,
            registry_sha256=active_bloom.airgap_registry_sha256,
        )

    if not groups:
        return _blocked_result(
            reason="candidate_missing_custody_identifiers",
            fail_closed=True,
            registry_sha256=active_bloom.airgap_registry_sha256,
        )

    matched_fields = []
    for field_name, kind, values in groups:
        for val in values:
            try:
                if kind == KIND_CONTRACT_ADDRESS:
                    hit = active_bloom.contains_contract_address(val)
                elif kind == KIND_BYTECODE_HASH:
                    hit = active_bloom.contains_bytecode_hash(val)
                elif kind == KIND_REPO_REMOTE:
                    hit = active_bloom.contains_repo_remote(val)
                elif kind == KIND_DEPLOYER:
                    hit = active_bloom.contains_deployer(val)
                else:
                    hit = True
            except ValueError:
                return _blocked_result(
                    reason=f"invalid_candidate_field:{field_name}",
                    fail_closed=True,
                    registry_sha256=active_bloom.airgap_registry_sha256,
                )
            if hit:
                matched_fields.append(field_name)

    if matched_fields:
        return _blocked_result(
            reason="matched_engagement_airgap_bloom",
            fail_closed=False,
            matched_fields=matched_fields,
            registry_sha256=active_bloom.airgap_registry_sha256,
        )

    return {
        "allowed": True,
        "decision": CUSTODY_ALLOWED,
        "code": CUSTODY_ALLOWED,
        "fail_closed": False,
        "reason": "airgap_clear",
        "matched_fields": [],
        "airgap_registry_sha256": active_bloom.airgap_registry_sha256,
        "airgap_indicator": 1,
    }
