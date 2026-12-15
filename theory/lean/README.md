# A1349 auction model in Lean 4

A Lean 4 model of the A1349 auction model, `theory/s4/main.tex` §«Аукционная модель A1349» (lines 1249–1618), plus the formulas the thesis gives for the implementation (lines 1814–2560). Every claim is either proved or refuted by a concrete counterexample. Mathlib v4.36.0, over `ℝ`; no `sorry`, only the standard axioms.

```
cp -al ~/dev/git/math/.lake/packages .lake/packages   # or: lake exe cache get
lake build
```

`A1349/Model.lean` holds the definitions: `m_κ`, `cost`, `φ`, the implementation's `φImpl`, eq. (single-unit-payment), the action/reward of one decision slot, and `BellmanSol`, a bounded Bellman solution for an arbitrary transition kernel. `A1349/Claims.lean` holds the claims.

| Claim (line in s4 `main.tex`) | Verdict | Theorem |
|---|---|---|
| `x^t ∈ {0..⌈Lσ⌉−1}^K` (1322) | holds | `m_bounds`, `xNext_bound` |
| E cheaper ⟺ `⌈lσ⌉/l < γ`; choice depends on `l` (1417–1427) | holds | `E_cheaper_iff`, `choice_depends_on_l` |
| single-unit payment follows from `p = W₋ᵢ − W + φᵢ` (1460–1529) | holds under the cluster-local reduction | `single_unit_payment_derivation` |
| uniform amortisation `< p`, gap `O((m−1)(1−δ)p)` (1476–1493) | holds for `m ≥ 2`; equality at `m = 1`; gap `≤ (m−1)(1−δ)p/2` | `amortised_lt`, `amortised_one`, `amortised_gap_le` |
| `B^{t+m} ≥ 0` after amortisation (1305) | holds | `budget_nonneg_amortised` |
| `\|W\| ≤ φ_max N_max/(1−δ)` (1401) | **false**: `N_max` bounds arrivals, not the backlog | `bellman_bound_false`; correct: `bellman_bound_corrected` (`0 ≤ W ≤ K φ_max/(1−δ)`) |
| IR, `j` = second by `φ` (1497, 1572–1576) | **false** when ranked by `φ`; holds iff the winner maximises `φ + δ^m W̄` | `ir_fails_under_phi_ranking`, `ir_iff` |
| overbidding raises the payment (1566) | **false**: the winner's payment has no own-value term; truthful is dominant anyway | `payment_indep_of_report`, `truthful_dominant` |
| budget exclusion breaks monotonicity in `v_i` (1597) | **false** in the single-slot model (public budgets) | `allocation_monotone` |
| budgets stop weight inflation (1891–1897) | **false**: budget ∝ `w`; a runner-up with `φ ≤ 0` and equal `m` makes the winner pay `0` | `impl_overbid_only_helps`, `hog_pays_nothing` |
| Prop. 1, `ã` budget-feasible optimum (1578–1594) | tautological; `ã` can itself break a budget | `prop1_allocation_breaks_budget` |
| E value discount ≡ model's `c_E⌈lσ⌉` (2200–2204) | **false for routing**: with `γ = σ`, code picks E iff `φ_P < 0`, model never strictly prefers E | `impl_prefers_E_iff`, `impl_vs_model`, `impl_and_model_disagree_265k` |
| `φ_P ≥ φ_E` for average weight (2417) | only for `l_q = 0` (bursts < 10 ms) | `avg_weight_prefers_P_iff` |
| long tasks drift to E via `m_E` (`events/final` 806–808) | only if `γ > σ`; default `γ = σ` bounds the gap in `[0, c_E)` | `E_better_for_long_of_σ_lt_γ`, `gap_bounded_of_calibrated` |
| choice depends on small `v_i` (`events/final` 761) | `v` cancels | `phi_gap` |
| `encode(φ)` order-reversing, fits `u64` (1939–1957) | holds | `encodePhi_strictAnti`, `encodePhi_u64` |
| cross-multiplied spill test (2392–2399) | holds | `spill_crossmul` |
| STARVED floor, `W̄ ≥ 0` (2253, 2329) | holds | `starve_floor`, `ewma_bounds` |
