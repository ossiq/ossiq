<script setup lang="ts">
import { constraintCircleClasses } from '@/explorer/nodeStyle'
</script>

<template>
  <section class="mb-6">
    <div class="border border-slate-200 border-b-[3px] border-b-slate-300 bg-white p-6">
      <h2 class="text-[10px] font-bold uppercase tracking-widest text-slate-400 mb-4">Legend</h2>

      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-6">
        <!-- Major Drift -->
        <div class="flex items-start gap-3">
          <span class="block w-3 h-3 mt-1 rounded-full bg-red-500 shrink-0"></span>
          <div>
            <div class="text-sm font-bold text-slate-900">Drift Status: MAJOR</div>
            <p class="text-xs text-slate-500 leading-relaxed">
              One or more major versions behind, implying accumulated breaking changes and higher remediation effort.
            </p>
          </div>
        </div>

        <!-- Minor Drift -->
        <div class="flex items-start gap-3">
          <span class="block w-3 h-3 mt-1 rounded-full bg-amber-500 shrink-0"></span>
          <div>
            <div class="text-sm font-bold text-slate-900">Drift Status: MINOR</div>
            <p class="text-xs text-slate-500 leading-relaxed">
              Behind on non-breaking feature releases; remediation is typically low-risk.
            </p>
          </div>
        </div>

        <!-- Patch Drift -->
        <div class="flex items-start gap-3">
          <span class="block w-3 h-3 mt-1 rounded-full bg-blue-500 shrink-0"></span>
          <div>
            <div class="text-sm font-bold text-slate-900">Drift Status: PATCH</div>
            <p class="text-xs text-slate-500 leading-relaxed">
              Missing bugfixes or security patches; remediation effort is usually minimal.
            </p>
          </div>
        </div>

        <!-- Latest -->
        <div class="flex items-start gap-3">
          <span class="block w-3 h-3 mt-1 rounded-full bg-emerald-500 shrink-0"></span>
          <div>
            <div class="text-sm font-bold text-slate-900">Drift Status: LATEST</div>
            <p class="text-xs text-slate-500 leading-relaxed">
              Aligned with the latest release; no remediation required.
            </p>
          </div>
        </div>

        <!-- Release Distance -->
        <div class="flex items-start gap-3">
          <span class="material-symbols-rounded text-lg text-slate-400 shrink-0">stacks</span>
          <div>
            <div class="text-sm font-bold text-slate-900">Release Distance</div>
            <p class="text-xs text-slate-500 leading-relaxed">
              The number of releases between the installed version and the latest available version.
            </p>
          </div>
        </div>

        <!-- Time Lag -->
        <div class="flex items-start gap-3">
          <span class="material-symbols-rounded text-lg text-slate-400 shrink-0">change_history</span>
          <div>
            <div class="text-sm font-bold text-slate-900">Time Lag</div>
            <p class="text-xs text-slate-500 leading-relaxed">
              Time elapsed between installed and latest release.
              <span class="text-emerald-500">Green</span>: &lt;365 days,
              <span class="text-amber-500">Orange</span>: &gt;365 days,
              <span class="text-red-500">Red</span>: &gt;730 days.
            </p>
          </div>
        </div>

        <!-- Triage -->
        <div class="flex items-start gap-3">
          <span class="block w-3 h-3 mt-1 rounded-full bg-red-700 shrink-0"></span>
          <div>
            <div class="text-sm font-bold text-slate-900">Action: EVICT / PATCH / REFACTOR</div>
            <p class="text-xs text-slate-500 leading-relaxed">
              The recommended move, from exploit probability crossed with the maintenance-state model.
              <span class="text-red-700 font-bold">Evict</span>: exploited and upstream is not maintained, so no
              fix is coming. <span class="text-amber-500 font-bold">Patch</span>: exploited, but maintainers are
              active. <span class="text-amber-400 font-bold">Refactor</span>: no exploit pressure, but the upstream
              is abandoned or deprecated. No badge means retain.
            </p>
          </div>
        </div>

        <!-- What's Next -->
        <div class="flex items-start gap-3">
          <span class="material-symbols-rounded text-lg text-slate-400 shrink-0">arrow_forward</span>
          <div>
            <div class="text-sm font-bold text-slate-900">What's Next</div>
            <p class="text-xs text-slate-500 leading-relaxed">
              The single next step for a package.
              <span class="text-red-700 font-bold">Check for the Fix</span>: a CVE with ≥10% exploit probability.
              <span class="text-red-700 font-bold">Review provenance</span>: the installed release breaks the
              supply-chain policy in your config file, or that policy ruled out every newer release.
              <span class="text-red-700 font-bold">Find alternative</span>: already current but the upstream is
              abandoned or deprecated. <span class="text-amber-600 font-bold">Consider alternative</span>: the
              upstream is winding down. <span class="font-bold">Check Release Notes</span>: a major version behind.
              <span class="font-bold">Update Immediately</span>: a minor or patch behind, with a newer version
              inside the declared range. <span class="text-slate-400 font-bold">Wait for cooldown</span>: a newer
              version exists, but every version you could move to is younger than the cooldown period — there is
              nothing safe to take yet. <span class="text-amber-600 font-bold">Constrained. Check newer
              version</span>: a minor or patch behind, but the declared range admits no bump — widening it is the
              real next step. <span class="text-slate-400 font-bold">Withheld by strategy</span>: a bump is
              available, but the update strategy this scan ran under admitted no reason to take it. <span class="text-slate-400 font-bold">Held</span>: a newer
              version exists, and <code>.ossiq.yaml</code> keeps the package where it is.
              By default the table hides packages with nothing to do — tick
              <span class="font-bold">Show all packages</span> to see them.
            </p>
          </div>
        </div>

        <!-- Build and Source provenance -->
        <div class="flex items-start gap-3">
          <span class="material-symbols-rounded text-lg text-slate-400 shrink-0">verified_user</span>
          <div>
            <div class="text-sm font-bold text-slate-900">Build and Source</div>
            <p class="text-xs text-slate-500 leading-relaxed">
              <span class="font-bold">Build</span> is how the installed release was published, from the registry's
              own record. <span class="text-green-700 font-bold">trusted</span>: a signed build attestation, published
              through the registry's trusted-publisher flow. <span class="text-green-700 font-bold">attested</span>: a
              signed attestation, but published with a token. <span class="font-bold">none</span>: no attestation.
              <span class="font-bold">Source</span> is how well the package's source repository protects its
              default branch, as it is now:
              <span class="text-green-700 font-bold">reviewed</span> (history protected, approved pull requests
              required), <span class="text-green-700 font-bold">protected</span> (force-pushes and deletion blocked)
              or <span class="font-bold">vcs</span> (neither). A dash means it could not be read, which is not the
              same as none. A <span class="text-red-700 font-bold">✗</span> means the policy in your config file
              rules the package out; hover for the reason.
            </p>
          </div>
        </div>

        <!-- Version ladder -->
        <div class="flex items-start gap-3">
          <span class="material-symbols-rounded text-lg text-slate-400 shrink-0">stairs</span>
          <div>
            <div class="text-sm font-bold text-slate-900">Version Ladder</div>
            <p class="text-xs text-slate-500 leading-relaxed">
              How far a package can actually move from where it is. Under <span class="font-bold">Latest</span>,
              <span class="font-mono text-[11px]">in range</span> is the newest version the declared constraint
              already admits — reachable with no manifest edit — and
              <span class="font-mono text-[11px]">in major</span> is the newest sharing the installed major
              version. Either line appears only when it sits below the registry's latest, which is precisely when
              something is holding the package back. A
              <span class="px-1 py-0.5 text-[8px] font-bold uppercase tracking-wide bg-amber-100 text-amber-700 border border-amber-300 rounded">widen</span>
              badge on the recommendation means it lies outside the declared range: applying it means widening
              the range first, so <span class="font-mono text-[11px]">ossiq upgrade</span> will not write it on its
              own. Select a package for the full ladder.
            </p>
          </div>
        </div>

        <!-- EPSS -->
        <div class="flex items-start gap-3">
          <span class="material-symbols-rounded text-lg text-slate-400 shrink-0">speed</span>
          <div>
            <div class="text-sm font-bold text-slate-900">EPSS</div>
            <p class="text-xs text-slate-500 leading-relaxed">
              FIRST's probability that a package's worst known CVE is exploited in the next 30 days — lower is better.
              <span class="text-red-700">Red</span>: ≥10%,
              <span class="text-amber-600">Amber</span>: ≥0.5%,
              <span class="text-green-600">Green</span>: below that. Shown as
              <span class="text-slate-400">—</span> when no CVE carries a score — which means unknown, not safe.
            </p>
          </div>
        </div>

        <!-- Transitive CVE -->
        <div class="flex items-start gap-3">
          <span class="text-orange-500 font-black text-lg shrink-0 leading-none mt-0.5">*</span>
          <div>
            <div class="text-sm font-bold text-slate-900">Transitive CVE</div>
            <p class="text-xs text-slate-500 leading-relaxed">
              One or more transitive (indirect) dependencies of this package have known CVEs.
            </p>
          </div>
        </div>

        <!-- Constrained: NARROWED -->
        <div class="flex items-start gap-3">
          <span class="block w-5 h-5 mt-0.5 rounded-full shrink-0" :class="constraintCircleClasses('NARROWED')"></span>
          <div>
            <div class="text-sm font-bold text-slate-900">Constrained: NARROWED</div>
            <p class="text-xs text-slate-500 leading-relaxed">
              Version range explicitly bounded (e.g. <code class="font-mono">&gt;=x &lt;y</code>,
              <code class="font-mono">~=x</code>, <code class="font-mono">==x.*</code>); resolver has less flexibility.
            </p>
          </div>
        </div>

        <!-- Constrained: PINNED -->
        <div class="flex items-start gap-3">
          <span class="block w-5 h-5 mt-0.5 rounded-full shrink-0" :class="constraintCircleClasses('PINNED')"></span>
          <div>
            <div class="text-sm font-bold text-slate-900">Constrained: PINNED</div>
            <p class="text-xs text-slate-500 leading-relaxed">
              Exact version required (<code class="font-mono">==x.y.z</code> or bare <code class="font-mono">x.y.z</code>);
              no resolution flexibility.
            </p>
          </div>
        </div>

        <!-- Constrained: ADDITIVE -->
        <div class="flex items-start gap-3">
          <span class="block w-5 h-5 mt-0.5 rounded-full shrink-0" :class="constraintCircleClasses('ADDITIVE')"></span>
          <div>
            <div class="text-sm font-bold text-slate-900">Constrained: ADDITIVE</div>
            <p class="text-xs text-slate-500 leading-relaxed">
              Version range narrowed by an external setting (uv
              <code class="font-mono">constraint-dependencies</code>) without adding a direct dependency.
            </p>
          </div>
        </div>

        <!-- Constrained: OVERRIDE -->
        <div class="flex items-start gap-3">
          <span class="block w-5 h-5 mt-0.5 rounded-full shrink-0" :class="constraintCircleClasses('OVERRIDE')"></span>
          <div>
            <div class="text-sm font-bold text-slate-900">Constrained: OVERRIDE</div>
            <p class="text-xs text-slate-500 leading-relaxed">
              Version forcibly replaced by an override directive (npm <code class="font-mono">overrides</code>,
              uv <code class="font-mono">override-dependencies</code>), bypassing normal resolution constraints.
              An override OSS IQ wrote itself is not drawn this way: it moves with the next
              <code class="font-mono">ossiq upgrade</code>.
            </p>
          </div>
        </div>
      </div>
    </div>
  </section>
</template>
