# HPDR — High-Performance Dependency Resolver

Weighted MaxSAT solver that recommends the best version for each dependency: the highest version satisfying all hard constraints while maximising freshness and avoiding deprecated/unsafe packages.

---

## Module Map

```
solver/
├── driver.py              Types + AbstractSolverDriver ABC
├── driver_glucose.py      GlucoseDriver — DEFAULT: greedy sequential-assumption SAT (Glucose42)
├── driver_pysat.py        VarAllocator + PySATDriver (exact RC2 MaxSAT — pluggable alternative)
├── kernel.py              HPDRKernel — thin delegating wrapper
├── problem.py             SolverProblem, CandidateVersion, PackageConstraint
├── universe.py            SolvablePool — builds SolverProblem from registry
├── version_matchers.py    npm semver + PEP 440 range matching — raw constraint → bool
├── range_widening.py      Raises a declared range to admit a version outside it, in the style it was written in and as far as CapReach says
├── npm_range.py           npm range grammar (Lark) + node-semver's rewrite rules → comparator sets
├── pep508.py              Which declared PyPI requirements apply to a project (extras + environment markers)
├── encoder.py             ConstraintEncoder — produces EncodedProblem (WCNF)
├── weights.py             Constraint weight constants + semver_rank_weight()
└── dependencies_solver.py       Public API: solve_direct(), solve_transitive()
```

---

## Inputs

### `solve_direct(deps, registry, engine_context)`

| Argument | Type | Description |
|---|---|---|
| `deps` | `Sequence[DepLike]` | Direct dependency descriptors from the scan pass |
| `registry` | `RegistryReader` (`solver/ports.py`) | Registry with warm in-memory cache (no extra HTTP) |
| `engine_context` | `dict[str, str]` | Project runtime versions, e.g. `{"python": "3.11.9"}` — currently `{}` (L2 inactive until Phase 6) |

`DepLike` is a structural Protocol of read-only properties: `canonical_name`, `version`, `version_constraint`, `constraint_info`, `all_constraints`.

### `solve_transitive(transitive_records, registry, engine_context)`

Same registry/engine_context contract. Input is `ScanRecord`-compatible objects exposing `package_name`, `installed_version`, `version_constraint`, `constraint_info`, `cve`, `version_age_days`.

Only **flagged** records are solved: those with ≥1 CVE or `version_age_days < 7`.

---

## Pipeline

```
deps / transitive_records
        │
        ▼
  SolvablePool.build()          universe.py
    – deduplicates by canonical_name (highest ConstraintType priority wins)
    – fetches candidates from warm registry cache
    – filters yanked, unpublished, prerelease (unless allowed), and deprecated releases when
      allow_deprecated=False (only `ossiq add` choosing a live package passes that)
    – sorts candidates descending (newest first)
    – stamps has_cve=True on versions any of the package's CVEs affects (cves_by_package;
      judged by version_matchers.cve_affects_version, ranges included)
        │
        ▼ SolverProblem
  ConstraintEncoder.encode()    encoder.py
    – allocates SAT variables via VarAllocator (1-based bijection)
    – emits hard + soft WCNF clauses (see Constraint Levels below)
        │
        ▼ EncodedProblem
  HPDRKernel.solve()            kernel.py → driver_glucose.py (default)
    – Glucose42 on hard clauses; per-package preferred version (highest net
      soft weight) greedily committed as assumptions; 10 s timeout → ConflictSet
    – exact RC2 Weighted MaxSAT (driver_pysat.py) remains a pluggable driver
    – positive vars in model → selected (package, version) pairs
        │
        ▼ SolverResult | ConflictSet
  dict[canonical_name, version] — or {} on ConflictSet (logged DEBUG)
```

---

## Constraint Levels

Hard clauses must be satisfied. Soft weights express preferences: the default GlucoseDriver
**approximates** the optimum by committing each package's highest-net-soft-weight version
greedily; the pluggable RC2 driver **minimises** total violated soft cost exactly.

| Level | Kind | Weight | Trigger |
|---|---|---|---|
| L1 | Hard | — | Version outside declared `version_constraint` (PEP 440 or npm semver) |
| L2 | Soft-Hard | `W_ENGINE = 100_000` | Engine mismatch (`python`/`node` requirement vs `engine_context`) |
| L3 | Soft | `max(80_000 − rank × 5_000, 1_000)` | Semver-rank preference — rank 0 = latest eligible semver |
| L4 | Soft | `W_DEPRECATED = 10_000` | Deprecated flag — penalty on selection. A deprecated release still wins over a clean one that ranks two or more places below it (2 × 5 000 = 10 000), and the penalty is the same for every candidate when all are deprecated. A caller that must never get a deprecated release passes `allow_deprecated=False`, which removes them before this level applies |
| L5 | Hard | — | CVE-affected version |
| L6 | Soft-Hard | `W_VERY_FRESH = 100_000` | Published < 7 days ago — both direct and transitive passes |
| L7 | — | *(reserved)* | Health score — not implemented |

Soft clause semantics (defined in `weights.py`, applied in `encoder.py`):
- `soft([+var], W)` — penalty W if this version is **not** selected (encourages selection; L3)
- `soft([-var], W)` — penalty W if this version **is** selected (discourages selection; L2, L4, L6)

**L3 — Semver-rank preference (not age-based)**  
Candidates are sorted newest-semver-first by `SolvablePool.build()`. The rank of each eligible
candidate in this sorted list determines its L3 weight: `semver_rank_weight(rank) = max(80_000 − rank × 5_000, 1_000)`.
Rank 0 (highest semver in the constraint) always has the highest preference. The step size (5 000)
is intentionally smaller than `W_DEPRECATED` (10 000), so a deprecated rank-0 version loses to a
clean rank-1 version. Engine mismatch (100 000) overrides any rank gap.

This design handles parallel major-version streams correctly: a freshly-released 7.x patch can
never beat an older 8.x release when both are eligible — semver order dominates calendar age.

**L6 — Very fresh penalty (< 7 days)**  
Applied in both `solve_direct` and `solve_transitive` (both use `penalize_fresh_days=VERY_FRESH_THRESHOLD_DAYS=7`).
A candidate published fewer than 7 days ago receives a 100 000 soft penalty. If an alternative with
the same or adjacent semver rank is ≥ 7 days old, it wins. If no older alternative exists, the fresh
version is still selected (soft penalty, not a hard ban).

Structural clauses per package (encoder):
- **AMO** (At-Most-One): pairwise `[-vi, -vj]` over eligible candidates — exactly one version selected
- **ALO** (At-Least-One): `[v1, v2, …]` over eligible candidates — solver must pick something; omitted when no eligible candidate exists (deliberate UNSAT → `ConflictSet`)

### Version constraint dispatch (encoder.py)

`version_satisfies_constraint(version, constraint, registry)` (in `version_matchers.py`) dispatches directly to PyPI (PEP 440) or npm (semver) based on the `ProjectPackagesRegistry` passed in — no exception-based fallback. npm ranges go through `npm_range.py` — a Lark grammar for the syntax plus node-semver's own rewrite rules, held to node-semver's verdicts by `tests/solver/node_semver_conformance.json`, so a partial version (`"14"`) is the X-range `14.x` exactly as npm reads it. Unparseable constraints pass through (`True`) — unknown format is never a hard block — and so does a blank one: PyPI publishes an unconstrained requirement as an empty specifier.

### Which requirements apply (pep508.py)

A PyPI release declares requirements gated on extras (`oauthlib<4; extra == "socialaccount"`) and on environment markers (`tomli; python_version < "3.11"`). Whether one applies depends on the project, so `RequirementScope` (`domain/`) carries the extras the project enables per package and its Python floor, and `applicable_requirements()` keeps a requirement when its marker holds in at least one environment the project can be installed into — the same stance uv's universal resolution takes. The registry (`package_version_requires`), the candidate `requires` built in `universe.py`, and the enrichment of lockfile edges all read requirements through it; the scan sets the scope once, from the lockfile's `extra = [...]` edges and `requires-python`.

---

## Outputs

| Scenario | Return value |
|---|---|
| Solution found | `dict[str, str]` — `{canonical_name: recommended_version}` |
| Hard constraint unsatisfiable (`ConflictSet`) | `{}` — DEBUG-logged; scan always completes |
| No input / no flagged records | `{}` |

`SolverResult.selected` is a list of `(package_name, version)` tuples emitted only for variables that were **true** in the solver model and present in `var_map`.

`SolverProblem.fingerprint()` returns a SHA-256 over canonical JSON — reserved as a cache key for future memoisation (Phase 6).

---

## Key Implementation Decisions

**Why a Weighted MaxSAT formulation — and why the default driver isn't exact MaxSAT?**  
The problem is naturally a Partial MaxSAT instance: some constraints are inviolable (declared ranges, CVEs) while others express preferences with quantified importance (age, engine, deprecation). The encoding is shared; the driver is pluggable. The **default `GlucoseDriver`** commits each package's highest-net-soft-weight version as a SAT assumption greedily (Glucose42, 10 s timeout) — it captures the dominant per-package preference without MaxSAT's NP-hard optimisation cost. **`PySATDriver`** (RC2 from `python-sat==1.9.dev2`) remains available for exact optimisation. Reference: [RC2 in the pysat handbook](https://pysathq.github.io/docs/html/api/examples/rc2.html).

**Why a Protocol (`DepLike`) instead of importing `DependencyDescriptor`?**  
`service/` already imports `unit_of_work/`; importing back would create a cycle. The Protocol is duck-typed and zero-cost at runtime. A future refactor moving `DependencyDescriptor` to `domain/` would let us drop the Protocol (noted as TODO in `universe.py:28`).

**Why is `engine_context={}` in Phase 4/5?**  
L2 clauses only fire when both a candidate's `runtime_requirements` and `engine_context` are non-empty. Passing `{}` makes them structurally inactive without any conditional logic. Population from project metadata (`.python-version`, `.nvmrc`, `sys.version_info`) is deferred to Phase 6.

**Why deduplicate by highest `ConstraintType` priority?**  
The same package can appear as both a direct and transitive dependency with different constraint strengths. `OVERRIDE > ADDITIVE > PINNED > NARROWED > DECLARED` — the strongest constraint wins so the solver sees the binding restriction.

**Why candidates sorted descending (newest first)?**  
L3 assigns rank-based weights where rank 0 (index 0 in the sorted list) = highest semver = highest preference. Descending sort is therefore required for the L3 rank calculation to be meaningful, and also ensures `var_map` iteration and debug output are intuitively readable.

**On `ConflictSet` — silent `{}`?**  
Returning `{}` lets the scan pipeline always complete and show `Latest` even when the solver conflicts. Phase 6 will surface a user-facing warning identifying the conflicting package(s). Currently only DEBUG-logged.
