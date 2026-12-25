"""Read and validate the same immutable Redis reference in both deployment templates."""

from pathlib import Path
import re

pattern = r"^[ \t]*image:[ \t]+((?:docker\.io/library/redis|ghcr\.io/aivanov2-godaddy/mikrotik-openvpn-redis)@sha256:[0-9a-f]{64})(?:[ \t]+#.*)?[ \t]*$"
references = [re.findall(pattern, Path(name).read_text(encoding="utf-8"), re.MULTILINE)
              for name in ("compose.yaml", "routeros/apps.yaml", ".github/workflows/ci.yml",
                           ".github/workflows/publish-arm64.yml")]
if any(values != references[0] or len(values) != 1 for values in references):
    raise SystemExit("Deployment templates and CI services must share one immutable Redis reference")
print(references[0][0])
