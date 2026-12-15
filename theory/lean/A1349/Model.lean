module

public import Mathlib

/-!
# A1349 auction model

Formalisation of the auction model of `theory/s4/main.tex`,
§«Аукционная модель A1349» (lines 1249–1618), and of the formulas the same
thesis gives for the implementation, §«Реализация аукционной модели A1349»
(lines 1814–2560).  Everything is over `ℝ`, as in the thesis.
-/

@[expose] public section

namespace A1349

/-- Core type `κ ∈ {P, E}`. -/
inductive Core
  | P
  | E
  deriving DecidableEq, Repr

/-- Platform constants (table `tab:notation_platform`):
`σ = η_P/η_E > 1`, per-quantum costs `c_P > c_E > 0`. -/
structure Platform where
  σ : ℝ
  cP : ℝ
  cE : ℝ
  one_lt_σ : 1 < σ
  cE_pos : 0 < cE
  cE_lt_cP : cE < cP

/-- Task type `θ_i = (v_i, l_i)`. -/
structure Task where
  v : ℝ
  l : ℕ

namespace Platform

variable (pl : Platform)

lemma σ_pos : 0 < pl.σ := lt_trans one_pos pl.one_lt_σ

lemma cP_pos : 0 < pl.cP := lt_trans pl.cE_pos pl.cE_lt_cP

/-- `γ = c_P / c_E`. -/
noncomputable def γ : ℝ := pl.cP / pl.cE

/-- `c_κ`. -/
def c : Core → ℝ
  | .P => pl.cP
  | .E => pl.cE

/-- Contract length `m_P(l) = l`, `m_E(l) = ⌈lσ⌉`. -/
noncomputable def m : Core → ℕ → ℕ
  | .P, l => l
  | .E, l => ⌈(l : ℝ) * pl.σ⌉₊

/-- `cost(i, κ) = c_κ · m_κ(l_i)`. -/
noncomputable def cost (κ : Core) (l : ℕ) : ℝ := pl.c κ * pl.m κ l

/-- Effective value, eq. `(phi)`: `φ_κ(θ) = v − c_κ · m_κ(l)`. -/
noncomputable def φ (θ : Task) (κ : Core) : ℝ := θ.v - pl.cost κ θ.l

/-- `φ` as the thesis says the code computes it (lines 2175–2188):
`v_i := w_i`, length in P-quanta `l_q`, value on E discounted by `η_E/η_P = 1/σ`:
`φ_P = w − c_P·l_q`, `φ_E = w·η_E/η_P − c_E·l_q`. -/
noncomputable def φImpl (w : ℝ) (lq : ℕ) : Core → ℝ
  | .P => w - pl.cP * lq
  | .E => w / pl.σ - pl.cE * lq

/-- The loader's default calibration `c_E = c_P · η_E/η_P`, i.e. `γ = σ` (line 2519). -/
def AutoCalibrated : Prop := pl.cP = pl.cE * pl.σ

end Platform

/-! ## Single-slot VCG payment -/

/-- eq. `(single-unit-payment)`:
`p_{i*} = φ_κ(θ_j) + (δ^{m_κ(l_j)} − δ^{m_κ(l_{i*})}) · W̄_κ`. -/
noncomputable def payment (δ W φj : ℝ) (mj mi : ℕ) : ℝ := φj + (δ ^ mj - δ ^ mi) * W

/-- The general VCG rule `p_i = W_{-i}(s) − W(s) + φ_κ(θ_i)`. -/
def vcg (Wfull Wminus φi : ℝ) : ℝ := Wminus - Wfull + φi

/-- Discounted continuation score a slot allocation is worth in the reduced model:
`φ_κ(θ) + δ^{m_κ(l)} · W̄_κ`. -/
noncomputable def score (δ W φ : ℝ) (m : ℕ) : ℝ := φ + δ ^ m * W

/-! ## The MDP: one decision slot -/

/-- The part of the state `s^t = (x^t, b^t, Θ^t, N^t)` the action constraint and
the reward read: free cores of each type `K_P^t, K_E^t` and the pending types `Θ^t`. -/
structure Slot where
  freeP : ℕ
  freeE : ℕ
  pending : List Task

/-- Action `a^t`: for each pending task, `none` or the core type it is assigned
(`a_{i,P} + a_{i,E} ≤ 1`). -/
abbrev Action := List (Option Core)

/-- `Σ_i a_{i,P} ≤ K_P^t`, `Σ_i a_{i,E} ≤ K_E^t`. -/
def Action.Feasible (s : Slot) (a : Action) : Prop :=
  a.length = s.pending.length ∧ a.count (some .P) ≤ s.freeP ∧ a.count (some .E) ≤ s.freeE

/-- One-step reward `Σ_i (a_{i,P} φ_P(θ_i) + a_{i,E} φ_E(θ_i))`. -/
noncomputable def reward (pl : Platform) : List Task → Action → ℝ
  | θ :: ts, some κ :: a => pl.φ θ κ + reward pl ts a
  | _ :: ts, none :: a => reward pl ts a
  | _, _ => 0

/-- `W` is a bounded solution of the Bellman equation
`W(s) = max_a [r(s,a) + δ · E[W(s')]]` for some transition kernel.  The state
type `S` is left abstract: contracts `x`, budgets `b`, arrivals with law `F` and
their bound `N_max` all live inside `S` and the expectation `Ex`, of which only
monotonicity and `E[c] = c` are used. -/
structure BellmanSol (S : Type*) (feas : S → Action → Prop) (r : S → Action → ℝ)
    (δ : ℝ) (W : S → ℝ) : Type _ where
  Ex : (S → ℝ) → S → Action → ℝ
  mono : ∀ f g : S → ℝ, (∀ x, f x ≤ g x) → ∀ s a, Ex f s a ≤ Ex g s a
  const : ∀ (c : ℝ) s a, Ex (fun _ => c) s a = c
  bellman : ∀ s, IsGreatest {y | ∃ a, feas s a ∧ y = r s a + δ * Ex W s a} (W s)
  bounded : ∃ M, ∀ s, |W s| ≤ M

end A1349

end
