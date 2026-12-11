from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from apps.api.web3_trust.credentials import (
    generate_ed25519_keypair,
    issue_delegated_credential,
    load_private_key_from_pem,
)
from apps.api.web3_trust.hashing import compute_credential_hashes

DEFAULT_KEYS_DIR = _REPO_ROOT / "apps" / "data" / "demo" / "web3_keys"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Issue a local demo Ed25519-signed credential for MANTLE Web3 Assurance Mode."
    )
    parser.add_argument("--credential-id", default="cred_demo_researcher_01")
    parser.add_argument("--issuer-id", default="mantle-local-authority")
    parser.add_argument("--issuer-key-id", default="issuer-ed25519-demo-v1")
    parser.add_argument("--agent-id", default="researcher")
    parser.add_argument("--mcp-server-id", default="local-vendor-protected")
    parser.add_argument("--tools", nargs="+", default=["read_vendor_document"])
    parser.add_argument("--operations", nargs="+", default=["READ_DOCUMENT"])
    parser.add_argument("--ttl-seconds", type=int, default=3600)
    parser.add_argument("--policy-version", default="1.0.0")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_KEYS_DIR)
    parser.add_argument(
        "--rotate-key",
        action="store_true",
        help="Generate a fresh Ed25519 issuer keypair even if one already exists locally.",
    )
    args = parser.parse_args()

    out_dir: Path = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    priv_path = out_dir / "issuer_private.pem"
    issuers_path = out_dir / "trusted_issuers.json"
    cred_path = out_dir / "demo_credential.json"

    if args.rotate_key or not priv_path.exists() or not issuers_path.exists():
        keypair = generate_ed25519_keypair(
            issuer_id=args.issuer_id,
            issuer_key_id=args.issuer_key_id,
        )
        priv_path.write_text(keypair.private_key_pem(), encoding="utf-8")
        issuers_doc = {"issuers": [keypair.to_trusted_issuer().model_dump()]}
        issuers_path.write_text(json.dumps(issuers_doc, indent=2) + "\n", encoding="utf-8")
        private_key = keypair.private_key
    else:
        private_key = load_private_key_from_pem(priv_path)

    credential = issue_delegated_credential(
        credential_id=args.credential_id,
        issuer_id=args.issuer_id,
        issuer_key_id=args.issuer_key_id,
        private_key=private_key,
        subject_agent_id=args.agent_id,
        mcp_server_id=args.mcp_server_id,
        allowed_tools=args.tools,
        allowed_operations=args.operations,
        ttl_seconds=args.ttl_seconds,
        policy_version=args.policy_version,
    )
    cred_path.write_text(
        json.dumps(credential.model_dump(), indent=2) + "\n",
        encoding="utf-8",
    )

    hashes = compute_credential_hashes(
        credential_id=credential.credential_id,
        issuer_id=credential.issuer_id,
        issuer_key_id=credential.issuer_key_id,
        subject_agent_id=credential.subject_agent_id,
        mcp_server_id=credential.mcp_server_id,
        allowed_tools=credential.allowed_tools,
        allowed_operations=credential.allowed_operations,
        issued_at=credential.issued_at,
        expires_at=credential.expires_at,
        policy_version=credential.policy_version,
        format_version=credential.format_version,
    )

    # Print ONLY public metadata and hashes (never print private signing material).
    safe_summary = {
        "status": "ISSUED_LOCAL_DEMO_CREDENTIAL",
        "credential_file": str(cred_path),
        "trusted_issuers_file": str(issuers_path),
        "private_key_stored_outside_git": str(priv_path),
        "credential_id": credential.credential_id,
        "issuer_id": credential.issuer_id,
        "issuer_key_id": credential.issuer_key_id,
        "subject_agent_id": credential.subject_agent_id,
        "mcp_server_id": credential.mcp_server_id,
        "allowed_tools": list(credential.allowed_tools),
        "allowed_operations": list(credential.allowed_operations),
        "policy_version": credential.policy_version,
        "issued_at": credential.issued_at,
        "expires_at": credential.expires_at,
        "hashes": hashes,
        "next_register_command": (
            f'$env:MANTLE_CREDENTIAL_FILE="{cred_path}"; '
            "npx --prefix apps/chain hardhat run scripts/register_credential.ts --network localhost"
        ),
    }
    print(json.dumps(safe_summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
