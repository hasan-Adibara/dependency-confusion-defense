# Dependency Confusion Defense

Notes on dependency confusion: how namespace-squatting against internal package names works, how to find your own exposure before someone else monetizes it, and which of the proposed defenses actually hold. I keep this current because the attack has not gone away; it has just moved to whichever ecosystem's resolver defaults are weakest this year.

## The

attack, precisely The attack relies on one asymmetry: package managers prefer the higher-version package from the public registry unless told otherwise. If your build references an internal package that does not exist publicly, an attacker registers that name publicly with a high version number; your CI, resolving against both your internal feed and the public registry, downloads the attacker's package and executes its install scripts. The prerequisites are mundane: the internal name must be guessable or leakable (build scripts, Dockerfiles, requirement files, and conference talks are all reliable sources), and the resolver must be allowed to look publicward. Everything else - the payload, the exfiltration, the persistence - is ordinary malware engineering. What makes it devastating is that it executes inside your build infrastructure with your credentials attached.

## Finding your own

exposure The reconnaissance is exactly what an attacker does, so it doubles as a self-assessment. Enumerate internal package names from every public artifact: GitHub org repos, Dockerfiles (`pip install company-internal-tool`), CI workflow files, package manifests accidentally committed, npm scope configurations, and talks or blog posts naming internal tooling. For each name, check the public registries (npm, PyPI, NuGet, crates.io, the Go module proxy, RubyGems) for existence and registration date. A hit on an internal name that your builds would resolve publicward is the finding; a pre-registered name you do not own that matches your convention is a finding too, because it tells you the convention leaked. Everything is read-only here. Publishing a canary squat package can be legitimate as an authorized test, but only with explicit written sign-off, because it touches the public ecosystem and can affect people who are not your client.

##

Defenses that hold Registry pinning is the core control: every package manager must resolve only from your internal feed, with the public registry proxied through it under an allowlist policy rather than consulted directly. npm: configure `registry` per project, use scopes for internal packages, and consider `@scope` ownership on the public registry so the names cannot be taken. pip: internal index via `--index- url`, and `--require-hashes` with a committed, reviewed requirements file so version substitution fails outright. Go modules: `GONOSUMDB`/`GOPRIVATE` and a module proxy that does not fall through. Beyond resolution, commit and verify lockfiles and review lockfile diffs like code, because a lockfile diff is where a substituted dependency becomes visible. Finally, detection: alert on any first-seen package name in CI installs - newness in your dependency graph is the strongest signal this attack produces.

## What the proposed defenses miss

Publishing placeholder packages under your internal names helps but is fragile: it protects only the exact names you guessed, and it trains teams to believe the problem is solved. Relying on `private: true` in package.json is meaningless for resolution. And excluding the public registry entirely breaks legitimate pulls of open-source dependencies, which is why the proxy-with-allowlist design wins: internal names never leave, public names flow through a single audited path, and the diff between the two is a policy file you can review.

## Reporting angle

Frame the finding as build-infrastructure code execution, not as a naming hygiene issue: show the resolver path, the credential scope of the build environment, and what a compromised build could reach (artifact signing keys, deployment credentials, source code). Severity follows the build environment's blast radius, which is usually higher than anyone assumed before you drew it.

Scope and authorization. Exposure assessment is read-only against public registries and your own build configuration. Active canary publication or any registry interaction requires explicit written authorization and careful scope review.