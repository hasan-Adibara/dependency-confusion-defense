# Dependency confusion defense: your resolver trusts a stranger's version numbers

Nine characters in a `.npmrc` file. That is the difference between a build system and a supply-chain breach in progress. Dependency confusion is the most under-priced risk in most build infrastructure, and the reason is that the attack requires no vulnerability at all -- it exploits a resolver default. If your build resolves package names against both an internal feed and a public registry, and any internal name is guessable or leakable, you are one attacker registration away from arbitrary code execution inside CI with your credentials attached. Alex Birsan's 2021 disclosures against major technology companies proved the mechanics at scale and paid out substantial bounties; the attack has not gone away, it has just migrated to whichever ecosystem's resolver defaults are weakest this year. Defense starts with one asymmetry, not with buying a scanner.

I call that asymmetry the namespace tax. Every internal package name that exists only in your private feed is an unpaid debt to the public registries: the namespace is yours by convention but unclaimed by registration, and the attack is simply the registry foreclosing on it. The tax is remarkable in one specific way -- it is cheaper to pay than to audit. Registering a name on npm or PyPI costs nothing and takes a minute; detecting, triaging, and rebuilding after a confusion incident costs an incident response. Any risk ledger where the prevention costs less than one hour of the response has already been mispriced, and that is the framing I bring into every build-infrastructure review.

## The attack, precisely

Package managers prefer the higher version number from the public registry unless explicitly told otherwise. The recipe: your build references an internal package that does not exist publicly; an attacker registers that exact name in the public registry with a high version number (9.9.9-something, or a version far above any sane internal scheme); your CI, resolving publicward, downloads the attacker's package and executes its install scripts. Prerequisites are mundane. The internal name must be guessable or leakable, and it reliably is -- build scripts, Dockerfiles, `requirements.txt` and `package.json` files committed to public repos, npm scope configurations, conference talks and blog posts naming internal tooling. Everything downstream of resolution -- payload, exfiltration to an attacker-controlled endpoint, persistence -- is ordinary malware engineering. What makes the class devastating is placement, not sophistication: install scripts run inside your build infrastructure, with your registry credentials, cloud credentials, and deployment rights attached. Think about what that means: the resolver is an untrusted network decision embedded in a trusted execution context, and almost nobody has audited their resolver configuration with that framing.

## Finding your own exposure

The reconnaissance is exactly what an attacker does, so it doubles as a self-assessment, and I run it for clients as a service. Enumerate internal package names from every public artifact: org repositories including archived ones, Dockerfiles (`pip install company-internal-tool` is right there in plain text), CI workflow files, accidentally committed manifests, and published documentation. For each name, check npm, PyPI, NuGet, crates.io, the Go module proxy, and RubyGems for existence and registration date. A hit on an internal name your builds resolve publicward is the finding. A pre-registered name matching your convention that you do not own is also a finding -- registration by a researcher is common and benign, registration by anyone else is reconnaissance of you specifically. The resolver configuration check is the other half, and it is concrete:

```
    # .npmrc -- scoped registry binding, the version that holds
    @company:registry=https://nexus.internal/repository/npm-private/
    registry=https://registry.npmjs.org/
    always-auth=true

    # the version that fails: both registries listed as equivalent sources
    # (any fallback chain lets the public registry answer for internal names)

    # pip -- exclusive internal index, no publicward fallback
    [install]
    index-url = https://nexus.internal/repository/pypi/simple/

    # NuGet -- package source mapping (nuget.config), shipped for this class
    <packageSourceMappings>
      <packageSource key="internal">
        <package pattern="Company.*" />
      </packageSource>
      <packageSource key="nuget.org">
        <package pattern="*" />
      </packageSource>
    </packageSourceMappings>
```

Measure the leak surface too: every name visible in a public repo is a name an attacker can target, and most organizations find their own convention trivially extrapolable from a handful of examples. The name-check itself is a five-line loop:

```
    for p in $(cat internal-names.txt); do
      curl -s https://registry.npmjs.org/$p | \
        jq -r 'if .error then "free: "+$p else "TAKEN: "+$p end'
      curl -s https://pypi.org/pypi/$p/json | \
        jq -r 'if .info.name then "TAKEN: "+$p else "free: "+$p end'
    done
```

## The operator's decision path

Fork one: fix resolution config or reserve names first. The tempting option is the resolution config, because it is the "real" control and the name reservations feel like a band-aid. Wrong turn in one specific way: resolution config changes must propagate through every repo, template, and developer laptop, which takes months; name reservation takes minutes and forecloses the attack for those names immediately, independent of configuration. Do both, but reservation ships first -- it is the only control that works while the config work is still in review.

Fork two, during an authorized assessment: register the canary name or just report the gap. The tempting option is registering the client's unclaimed internal name in the public registry to prove resolution pulls it. That is the classic wrong turn: the registration is externally visible, permanent-ish, and if the client's resolver *is* misconfigured, you have just executed the attack against your own client's CI -- with their cloud credentials attached to whatever install script you wrote. The right version, in a controlled drill with written sign-off: register the canary, make its install script a harmless marker file write, run one build, then delete the public package the same day. Anything beyond that single controlled pull is testing your client's blast radius with their production identity, and no finding is worth it.

Fork three: enumerate names from public repos or ask the client for the internal catalog. The tempting option is asking -- the catalog is accurate and instant. Wrong for an external-style review: the catalog is the managed estate, and the leaked names in public repos, Slack archives, and conference decks are what an attacker actually sees. Enumerate from the attacker's sources first, then diff against the catalog; the names in the diff are the tax already accrued. Which of those leaked names would your own catalog never have listed? In my experience, most of them.

## The arithmetic of namespaces and versions

Some numbers to size the problem. Name collision probability: internal conventions like `company-utils`, `company-deploy` are structurally guessable -- from three leaked examples, an attacker can extrapolate the pattern and have a hit rate on new names that my engagements put well above 50%. Version precedence math: semver comparison makes 9.9.9 beat any 1.x or 2.x internal scheme, and a single digit of version is the entire attack; nothing cryptographic is involved. Timing: registering a package on npm takes under a minute, and from registration to a victim build pulling it is one CI cycle -- typically 10-30 minutes on a busy pipeline. Detection window math: a resolver pulling publicward for an internal name generates exactly one registry request; at the proxy, blocking that request is a one-line rule, which is why the proxy-layer control is both the cheapest and the earliest detection point in the chain. And scale: an org with 150 internal npm packages owes roughly 150 registrations per registry they might ever touch -- npm, PyPI, NuGet, RubyGems -- a few hundred name reservations, an afternoon of scripting, forever closing the class for those names.

## Which defenses actually hold

Pinning versions alone does not hold -- the attacker's version is higher, which is the entire mechanism. Namespace reservation holds: register every internal name in every public registry you might someday use, which costs cents and forecloses the attack permanently for those names. Scope enforcement holds: configure the ecosystem so internal names can only resolve from the internal feed -- npm `@company` scopes bound to the private registry in `.npmrc`, Python configured so the internal index is exclusively authoritative rather than a fallback chain, NuGet package source mapping, which Microsoft shipped specifically for this class after 2021. Client-side verification holds: checksum pinning (`pip install --require-hashes`, npm lockfile integrity fields) makes substituted packages fail loudly.

What does not hold: trusting the internal feed's existence, assuming VPN isolation of build networks matters, and assuming your developers' laptops are not also resolving publicward. They are. The attacker's install script runs just as happily on a workstation as on a runner.

## The install script is the payload delivery

Understanding why resolution matters requires understanding what executes on install. npm runs `preinstall`, `install`, and `postinstall` lifecycle scripts; Python executes `setup.py` during some install paths; and every one of these runs arbitrary code before any of your dependency-auditing logic sees the package. The design point that follows: the industry response includes registries restricting install scripts (npm's provenance and script restrictions, PyPI's trusted-publishing evolution), but your build's behavior is governed by your configuration, not registry policy. Read it as defense-in-depth with named layers: namespace protection stops the name substitution, resolution config stops the publicward lookup, hash pinning stops substitution even if both fail, and script restriction shrinks the blast radius if everything else fails. Each layer addresses the failure of the previous one, which is the definition of the term.

## What each defense costs, and what the attack costs

Cost accounting runs both directions here. Defender costs, ascending: name reservation (minutes, cents), proxy-level blocking rules (hours), scoped resolver config propagated through templates (days to weeks), hash pinning (ongoing maintenance -- every dependency bump requires hash regeneration, which is why teams quietly disable it). Attacker costs: registration is free, reconnaissance is cheap, and the payload is commodity -- the entire attack economics hinge on one thing, your resolver's fallback behavior. Detection exposure is asymmetric too: for the attacker, the only loud step is the victim build's outbound request to the public registry for an internal-pattern name -- which is precisely the signal the defender's proxy rule watches, making this one of the rare attack classes where the first packet is the detection. For the defender, the loud step is the *drill*: a canary registration is externally visible, so schedule it, announce it internally, and clean up, or your own canary becomes someone else's recon data point.

## Beyond the confusion class

The same resolver-trust mechanics produce adjacent attacks worth designing against: typosquatting (near-identical names exploiting fat-fingered installs), takeover of abandoned but still-depended-upon packages, and build-isolation attacks where the resolver itself is the target. Flag your build dependencies -- the packages your CI uses, not just the ones your application uses -- because a compromised build dependency runs with more privilege than any application dependency ever will. The 2024 xz backdoor demonstrated the long-game variant: patient social engineering of maintainer trust in a low-visibility component. Resolver hygiene does not stop that class, but maintainership mapping and provenance attestation (Sigstore-style signing now supported across npm and PyPI) give you the observability to notice anomalies.

## Failure modes of the defense

Each defense layer fails with a characteristic signature. Scoped `.npmrc` that works in repos but not in CI: the CI image or a global config layer overrides the repo-level file, and the tell is builds resolving packages the local developer cannot reproduce -- wrong recovery: conclude the config is fine because the repo file says so; right recovery: run `npm config get @company:registry` *inside the actual build container*. Hash pinning that silently degrades: a team regenerates hashes only for direct dependencies, and transitive packages stay unpinned -- the tell is a lockfile whose integrity entries cover half the tree. The namespace watch that never fires usually has the wrong regex (matching `company-` but not the actual prefix convention used in practice). And the nastiest one: the internal proxy that mirrors public packages *and* accepts uploads -- a poisoned internal name now serves the malicious version from your own feed, and the resolver did nothing wrong. Check proxy write permissions with the same seriousness as resolver config, because a writable internal feed converts the namespace tax into an internal monopoly.

## Defender telemetry and the drill

| Signal | Telemetry source | Meaning | Noise |
|---|---|---|---|
| Internal-only name requested from public registry | proxy/registry access logs (Nexus, Artifactory request logs) | confusion attempt or misconfiguration | low |
| Newly registered external name matching internal convention | scheduled registry name watch | recon or squatting | low |
| Install-script execution for a first-seen package | EDR/auditd on runners, npm `--ignore-scripts` deltas | payload delivery in motion | medium |
| Integrity check failure in CI | npm/pip hash mismatch errors | substitution blocked -- investigate source | near zero |

Two habits convert this table into a program. First, block or alert on any public-registry request for an internal-pattern name at the proxy, which turns the attack's first network packet into a detection. Second, rehearse: register a high-version canary package matching your naming convention in a controlled exercise, and verify that the resolution config rejects it and the alert fires -- the drill tests the whole chain in ten minutes. One confession from the field: on one assessment I found the client had the correct `.npmrc` scope configuration in their application repos, but their shared CI templates -- the ones every pipeline copied -- predated the scope enforcement and still carried a two-source fallback. The hardened configuration existed, was documented, and was not inherited by the builds that mattered most. Resolution policy, like every other security control, is only real where the code actually runs, and the template layer is where drift hides.

## Closing

Dependency confusion is not a vulnerability in your code; it is a default in your tooling that you have never been asked to consent to. Close the namespace, pin the resolution, hash the installs -- in that order, this week, not next audit cycle.

---

**Hasan Adibara** -- Pentest Team Lead (MTN Irancell), Red Team Operations, Web & Network Penetration Testing. PTES / OWASP / MITRE ATT&CK.
