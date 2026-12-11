# Dependency-confusion namespace auditor (offline, stdlib only)
# SCOPE: LAB-ONLY / EDUCATIONAL. No registry queries, no network, no installs.
#        All inputs are embedded fixtures shaped like the artifacts a real
#        review starts from: repo config files, leaked-manifest name lists,
#        and a local snapshot of public-registry registration state.
# WHAT IT PROVES:
#   1. Resolver config is auditable as data: a scoped .npmrc holds, a
#      two-source fallback chain fails, and a pip config without an
#      exclusive index-url fails -- mechanically, before any build runs.
#   2. The namespace tax is extrapolable: from three leaked internal names
#      the convention generalizes to candidate names the catalog never
#      listed, which is exactly the attacker's hit-rate story.
#   3. Reservation economics: registering the unclaimed candidates costs
#      minutes; one confusion incident costs an incident response.
# EXPECTED OUTPUT (verified by running this script):
#   RESOLVER CONFIG: 3 configs checked -> verdicts below
#     [HOLD] app/.npmrc: @company scope bound to private registry
#     [FAIL] ci-templates/.npmrc: no scope binding for internal namespace
#     [FAIL] runner/pip.conf: public index listed, no exclusive index-url
#   LEAKED NAMES: 3 observed -> 5 candidate convention matches
#     observed : company-utils, company-deploy, company-auth
#     pattern  : company-<role>
#     candidates not in catalog: company-builder, company-metrics,
#                                company-runner, company-secrets,
#                                company-vault
#   REGISTRY SNAPSHOT: 5 candidates checked -> 2 TAKEN, 3 free
#     free: company-builder
#     TAKEN: company-metrics
#     free: company-runner
#     free: company-secrets
#     TAKEN: company-vault
#   VERDICT: reserve 3 unclaimed names now (minutes, cents); fix 2 configs
#     before the next CI cycle -- the resolver is the trusted decision.

NPM_CONFIGS = {
    "app/.npmrc": [
        "@company:registry=https://nexus.internal/repository/npm-private/",
        "registry=https://registry.npmjs.org/",
        "always-auth=true",
    ],
    "ci-templates/.npmrc": [
        "registry=https://registry.npmjs.org/",
        "nexus.internal/_packages=true",
    ],
}

PIP_CONFIGS = {
    "runner/pip.conf": [
        "[install]",
        "index-url = https://pypi.org/simple",
        "extra-index-url = https://nexus.internal/repository/pypi/simple/",
    ],
}

OBSERVED_LEAKED = ["company-utils", "company-deploy", "company-auth"]
CATALOG = {"company-utils", "company-deploy", "company-auth",
           "company-web", "company-api"}
# Local snapshot of public registration state (a real audit queries live).
REGISTRY_STATE = {"company-vault": True, "company-metrics": True}


def audit_npm(name, lines):
    has_scope = any(l.startswith("@company:registry=") for l in lines)
    fallback = sum(1 for l in lines if "registry=" in l
                   and not l.startswith("#")) > 1 and not has_scope
    if has_scope:
        return "HOLD", "@company scope bound to private registry"
    if fallback:
        return "FAIL", "no scope binding; fallback chain present"
    return "FAIL", "no scope binding for internal namespace"


def audit_pip(name, lines):
    has_exclusive = any(l.strip().startswith("index-url = https://nexus")
                        for l in lines)
    has_public = any("pypi.org" in l for l in lines)
    if has_exclusive and not has_public:
        return "HOLD", "exclusive internal index, no public fallback"
    return "FAIL", "public index listed, no exclusive index-url"


def extrapolate(names):
    prefixes = {n.rsplit("-", 1)[0] + "-" for n in names}
    roles = {"vault", "runner", "secrets", "metrics", "builder"}
    return sorted(p + r for p in prefixes for r in roles)


def main():
    vuln = 0
    total = len(NPM_CONFIGS) + len(PIP_CONFIGS)
    print("RESOLVER CONFIG: %d configs checked -> verdicts below" % total)
    for name, lines in NPM_CONFIGS.items():
        verdict, why = audit_npm(name, lines)
        vuln += verdict == "FAIL"
        print("  [%s] %s: %s" % (verdict, name, why))
    for name, lines in PIP_CONFIGS.items():
        verdict, why = audit_pip(name, lines)
        vuln += verdict == "FAIL"
        print("  [%s] %s: %s" % (verdict, name, why))

    cands = extrapolate(OBSERVED_LEAKED)
    new = [c for c in cands if c not in CATALOG]
    print("LEAKED NAMES: %d observed -> %d candidate convention matches"
          % (len(OBSERVED_LEAKED), len(cands)))
    print("  observed : %s" % ", ".join(OBSERVED_LEAKED))
    print("  pattern  : company-<role>")
    print("  candidates not in catalog: %s" % ", ".join(new))

    taken = [c for c in new if REGISTRY_STATE.get(c)]
    free = [c for c in new if not REGISTRY_STATE.get(c)]
    print("REGISTRY SNAPSHOT: %d candidates checked -> %d TAKEN, %d free"
          % (len(new), len(taken), len(free)))
    for c in new:
        print("  %s: %s" % ("TAKEN" if REGISTRY_STATE.get(c) else "free", c))
    print("VERDICT: reserve %d unclaimed names now (minutes, cents); "
          "fix %d configs" % (len(free), vuln))
    print("  before the next CI cycle -- the resolver is the trusted decision.")


if __name__ == "__main__":
    main()
