module

public import A1349.Model

/-!
# The thesis's claims about A1349, checked

Each claim is cited by its line in `theory/s4/main.tex` (or
`events/final/main.tex` for the defense slides).  A claim that holds gets a
theorem; a claim that fails gets a concrete counterexample, plus the corrected
statement where there is one.
-/

@[expose] public section

namespace A1349

open Finset

/-! ## Helpers -/

lemma ceil_eq_of {x : ℝ} {n : ℕ} (hn : n ≠ 0) (h1 : ((n : ℝ) - 1) < x) (h2 : x ≤ n) :
    ⌈x⌉₊ = n := by
  rw [Nat.ceil_eq_iff hn]
  refine ⟨?_, h2⟩
  have : ((n - 1 : ℕ) : ℝ) = (n : ℝ) - 1 := by
    rw [Nat.cast_sub (Nat.one_le_iff_ne_zero.mpr hn)]; simp
  rw [this]; exact h1

/-! ## C1. Residual contract lengths stay in `{0, …, ⌈Lσ⌉ − 1}` (line 1322) -/

theorem m_bounds (pl : Platform) (κ : Core) {l L : ℕ} (h1 : 1 ≤ l) (hL : l ≤ L) :
    1 ≤ pl.m κ l ∧ pl.m κ l ≤ ⌈(L : ℝ) * pl.σ⌉₊ := by
  have hσ := pl.one_lt_σ
  cases κ with
  | P =>
    refine ⟨h1, ?_⟩
    have hLσ : (L : ℝ) ≤ L * pl.σ := by
      nlinarith [(Nat.cast_nonneg L : (0 : ℝ) ≤ L)]
    have : (L : ℝ) ≤ (⌈(L : ℝ) * pl.σ⌉₊ : ℝ) := hLσ.trans (Nat.le_ceil _)
    exact le_trans hL (by exact_mod_cast this)
  | E =>
    refine ⟨?_, ?_⟩
    · show 1 ≤ ⌈(l : ℝ) * pl.σ⌉₊
      rw [Nat.one_le_ceil_iff]
      have : (1 : ℝ) ≤ l := by exact_mod_cast h1
      nlinarith
    · show ⌈(l : ℝ) * pl.σ⌉₊ ≤ ⌈(L : ℝ) * pl.σ⌉₊
      apply Nat.ceil_mono
      have : (l : ℝ) ≤ L := by exact_mod_cast hL
      nlinarith [pl.σ_pos]

/-- Transition of one core's residual length:
`x' = m_κ(l) − 1` if the core is assigned, else `max(x − 1, 0)`. -/
def xNext (assigned : Option ℕ) (x : ℕ) : ℕ :=
  match assigned with
  | some m => m - 1
  | none => x - 1

theorem xNext_bound (pl : Platform) {L x : ℕ} (hx : x ≤ ⌈(L : ℝ) * pl.σ⌉₊ - 1)
    (a : Option (Core × ℕ)) (ha : ∀ κ l, a = some (κ, l) → 1 ≤ l ∧ l ≤ L) :
    xNext (a.map fun p => pl.m p.1 p.2) x ≤ ⌈(L : ℝ) * pl.σ⌉₊ - 1 := by
  cases a with
  | none => simp [xNext]; omega
  | some p =>
    obtain ⟨κ, l⟩ := p
    obtain ⟨h1, h2⟩ := ha κ l rfl
    have := (m_bounds pl κ h1 h2).2
    simp [xNext]; omega

/-! ## C2. E is cheaper iff `⌈lσ⌉/l < γ`, and the choice depends on `l` (lines 1417–1427) -/

theorem E_cheaper_iff (pl : Platform) {l : ℕ} (hl : 0 < l) :
    pl.cost .E l < pl.cost .P l ↔ (pl.m .E l : ℝ) / l < pl.γ := by
  have hl' : (0 : ℝ) < l := by exact_mod_cast hl
  simp only [Platform.cost, Platform.c, Platform.m, Platform.γ]
  rw [div_lt_div_iff₀ hl' pl.cE_pos]
  constructor <;> intro h <;> linarith

/-- σ = 1.28 (the 265K, 1024/800), γ = 1.6: a 1-quantum task is cheaper on P,
a 4-quantum task is cheaper on E. -/
noncomputable def pl128 : Platform where
  σ := 32 / 25
  cP := 8 / 5
  cE := 1
  one_lt_σ := by norm_num
  cE_pos := by norm_num
  cE_lt_cP := by norm_num

theorem choice_depends_on_l :
    pl128.cost .P 1 < pl128.cost .E 1 ∧ pl128.cost .E 4 < pl128.cost .P 4 := by
  have h1 : ⌈((1 : ℕ) : ℝ) * (32 / 25 : ℝ)⌉₊ = 2 := ceil_eq_of (by norm_num) (by norm_num) (by norm_num)
  have h4 : ⌈((4 : ℕ) : ℝ) * (32 / 25 : ℝ)⌉₊ = 6 := ceil_eq_of (by norm_num) (by norm_num) (by norm_num)
  simp only [Platform.cost, Platform.c, Platform.m, pl128] at *
  rw [h1, h4]; norm_num

/-- `v` cancels: which core is better never depends on the value `v_i`
(against the slide's «при малом v_i», `events/final/main.tex:761`). -/
theorem phi_gap (pl : Platform) (θ : Task) :
    pl.φ θ .P - pl.φ θ .E = pl.cost .E θ.l - pl.cost .P θ.l := by
  simp only [Platform.φ]; ring

/-- If `γ ≤ σ` the model never prefers E: `φ_P ≥ φ_E` for every task. -/
theorem P_weakly_better_of_γ_le_σ (pl : Platform) (h : pl.cP ≤ pl.cE * pl.σ) (θ : Task) :
    pl.φ θ .E ≤ pl.φ θ .P := by
  have hc : (θ.l : ℝ) * pl.σ ≤ ⌈(θ.l : ℝ) * pl.σ⌉₊ := Nat.le_ceil _
  have hl : (0 : ℝ) ≤ θ.l := Nat.cast_nonneg _
  simp only [Platform.φ, Platform.cost, Platform.c, Platform.m]
  nlinarith [pl.cE_pos]

/-- With the default calibration `γ = σ` the gap is `c_E(⌈lσ⌉ − lσ) ∈ [0, c_E)`:
it does not grow with `l`, so long tasks do not drift to E
(against `events/final/main.tex:806–808`). -/
theorem gap_bounded_of_calibrated (pl : Platform) (h : pl.AutoCalibrated) (θ : Task) :
    0 ≤ pl.φ θ .P - pl.φ θ .E ∧ pl.φ θ .P - pl.φ θ .E < pl.cE := by
  have hc1 : (θ.l : ℝ) * pl.σ ≤ ⌈(θ.l : ℝ) * pl.σ⌉₊ := Nat.le_ceil _
  have hc2 : (⌈(θ.l : ℝ) * pl.σ⌉₊ : ℝ) < θ.l * pl.σ + 1 :=
    Nat.ceil_lt_add_one (by nlinarith [pl.σ_pos, (Nat.cast_nonneg θ.l : (0 : ℝ) ≤ θ.l)])
  unfold Platform.AutoCalibrated at h
  simp only [Platform.φ, Platform.cost, Platform.c, Platform.m]
  constructor <;> nlinarith [pl.cE_pos]

/-- Long tasks do move to E, but only when `γ > σ`. -/
theorem E_better_for_long_of_σ_lt_γ (pl : Platform) (h : pl.cE * pl.σ < pl.cP) :
    ∃ l : ℕ, ∀ v, pl.φ ⟨v, l⟩ .P < pl.φ ⟨v, l⟩ .E := by
  obtain ⟨l, hl⟩ := exists_nat_gt (pl.cE / (pl.cP - pl.cE * pl.σ))
  refine ⟨l, fun v => ?_⟩
  have hpos : 0 < pl.cP - pl.cE * pl.σ := by linarith
  have hl' : pl.cE < l * (pl.cP - pl.cE * pl.σ) := by
    rwa [div_lt_iff₀ hpos] at hl
  have hc2 : (⌈(l : ℝ) * pl.σ⌉₊ : ℝ) < l * pl.σ + 1 :=
    Nat.ceil_lt_add_one (by nlinarith [pl.σ_pos, (Nat.cast_nonneg l : (0 : ℝ) ≤ l)])
  simp only [Platform.φ, Platform.cost, Platform.c, Platform.m]
  nlinarith [pl.cE_pos]

/-! ## C3. The single-slot payment follows from the VCG rule (lines 1460–1529) -/

theorem vcg_marginal_form (Wfull Wminus φi : ℝ) :
    vcg Wfull Wminus φi = Wminus - (Wfull - φi) := by
  unfold vcg; ring

theorem single_unit_payment_derivation (δ W φi φj : ℝ) (mi mj : ℕ) :
    vcg (score δ W φi mi) (score δ W φj mj) φi = payment δ W φj mj mi := by
  unfold vcg score payment; ring

/-! ## C4. Uniform amortisation of the payment (lines 1476–1493, 1305) -/

lemma sum_range_cast_id (m : ℕ) : ∑ k ∈ range m, (k : ℝ) = m * (m - 1) / 2 := by
  induction m with
  | zero => simp
  | succ n ih => rw [sum_range_succ, ih]; push_cast; ring

/-- Discounted value of `m` equal instalments `p/m`. -/
theorem amortised_value (δ p : ℝ) (m : ℕ) (hδ : δ ≠ 1) :
    ∑ k ∈ range m, δ ^ k * (p / m) = p / m * (1 - δ ^ m) / (1 - δ) := by
  rw [← sum_mul, geom_sum_eq hδ]
  have : δ - 1 ≠ 0 := sub_ne_zero.mpr hδ
  have : 1 - δ ≠ 0 := fun h => this (by linarith)
  field_simp
  ring

lemma amortised_gap (δ p : ℝ) (m : ℕ) (hm : 0 < m) :
    p - ∑ k ∈ range m, δ ^ k * (p / m) = ∑ k ∈ range m, (1 - δ ^ k) * (p / m) := by
  have hm' : (m : ℝ) ≠ 0 := by exact_mod_cast hm.ne'
  simp only [sub_mul, one_mul, sum_sub_distrib, sum_const, card_range, nsmul_eq_mul]
  field_simp

/-- `m = 1`: no discount at all (the thesis states `<` unconditionally). -/
theorem amortised_one (δ p : ℝ) : ∑ k ∈ range 1, δ ^ k * (p / (1 : ℕ)) = p := by simp

/-- Strictly below `p` once `m ≥ 2` and `p > 0`. -/
theorem amortised_lt (δ p : ℝ) (m : ℕ) (hδ0 : 0 ≤ δ) (hδ1 : δ < 1) (hp : 0 < p) (hm : 2 ≤ m) :
    ∑ k ∈ range m, δ ^ k * (p / m) < p := by
  have hm0 : 0 < m := by omega
  have hmR : (0 : ℝ) < m := by exact_mod_cast hm0
  have : 0 < ∑ k ∈ range m, (1 - δ ^ k) * (p / m) := by
    apply sum_pos'
    · intro k _
      exact mul_nonneg (sub_nonneg.mpr (pow_le_one₀ hδ0 hδ1.le)) (div_nonneg hp.le hmR.le)
    · exact ⟨1, mem_range.mpr (by omega), by
        simp only [pow_one]; exact mul_pos (by linarith) (div_pos hp hmR)⟩
  linarith [amortised_gap δ p m hm0]

/-- The discount the agent gets is at most `(m − 1)(1 − δ)p/2`, which makes the
thesis's `O((m − 1)(1 − δ) p)` precise with constant `1/2`. -/
theorem amortised_gap_le (δ p : ℝ) (m : ℕ) (hδ0 : 0 ≤ δ) (hp : 0 ≤ p) (hm : 0 < m) :
    p - ∑ k ∈ range m, δ ^ k * (p / m) ≤ (m - 1) * (1 - δ) * p / 2 := by
  have hmR : (0 : ℝ) < m := by exact_mod_cast hm
  rw [amortised_gap δ p m hm]
  calc ∑ k ∈ range m, (1 - δ ^ k) * (p / m)
      ≤ ∑ k ∈ range m, ((k : ℝ) * (1 - δ)) * (p / m) := by
        apply sum_le_sum
        intro k _
        apply mul_le_mul_of_nonneg_right _ (div_nonneg hp hmR.le)
        have := one_add_mul_le_pow (show (-2 : ℝ) ≤ δ - 1 by linarith) k
        simp only [add_sub_cancel] at this
        linarith
    _ = (∑ k ∈ range m, (k : ℝ)) * ((1 - δ) * (p / m)) := by
        rw [sum_mul]; congr 1; ext k; ring
    _ = (m - 1) * (1 - δ) * p / 2 := by
        rw [sum_range_cast_id]; field_simp

/-- Budget stays non-negative through the contract (line 1305): if `p ≤ B`,
`B − k·p/m ≥ 0` for every `k ≤ m`. -/
theorem budget_nonneg_amortised (B p : ℝ) (m k : ℕ) (hp : 0 ≤ p) (hpB : p ≤ B) (hm : 0 < m)
    (hk : k ≤ m) : 0 ≤ B - k * (p / m) := by
  have hmR : (0 : ℝ) < m := by exact_mod_cast hm
  have hkR : (k : ℝ) ≤ m := by exact_mod_cast hk
  have : k * (p / m) ≤ p := by
    rw [mul_div_assoc', div_le_iff₀ hmR]; nlinarith
  linarith

/-! ## C7. Individual rationality (lines 1572–1576, 1495–1499) -/

/-- In the reduced single-slot model the winner's utility `φ_i − p` is non-negative
exactly when it also has the larger continuation score `φ + δ^m W̄`. -/
theorem ir_iff (δ W φi φj : ℝ) (mi mj : ℕ) :
    0 ≤ φi - payment δ W φj mj mi ↔ score δ W φj mj ≤ score δ W φi mi := by
  unfold payment score; constructor <;> intro h <;> linarith

/-- A platform with `c_P = 1` (σ = 2, γ = σ). -/
noncomputable def pl2 : Platform where
  σ := 2
  cP := 1
  cE := 1 / 2
  one_lt_σ := by norm_num
  cE_pos := by norm_num
  cE_lt_cP := by norm_num

/-- The thesis takes `j` as «вторая по эффективной ценности» (line 1497) and the code
serves the DSQ head by `φ`.  Ranked by `φ` alone the winner can pay more than it is
worth.  `δ = 0.98` (the default), `W̄_P = 100` (a free P core earning about 2 per
quantum), winner `θ_i = (14, 4)` with `φ_P = 10`, runner-up `θ_j = (10, 1)` with
`φ_P = 9`: `p = 9 + (0.98 − 0.98⁴)·100 ≈ 14.76 > 10`. -/
theorem ir_fails_under_phi_ranking :
    pl2.φ ⟨10, 1⟩ .P < pl2.φ ⟨14, 4⟩ .P ∧
      pl2.φ ⟨14, 4⟩ .P <
        payment (49 / 50) 100 (pl2.φ ⟨10, 1⟩ .P) (pl2.m .P 1) (pl2.m .P 4) := by
  simp only [Platform.φ, Platform.cost, Platform.c, Platform.m, pl2, payment]
  norm_num

/-! ## C8, C9. Incentives and budget exclusion (lines 1555–1570, 1596–1603)

One slot of type `κ`, the reduced model.  Bidder `i` reports `rep`, its cost term is
`C = c_κ m_κ(l_i)`, so its reported effective value is `rep − C`.  It wins if its
score beats the best competing score and, with a public budget `B`, if the payment
eq. (single-unit-payment) fits the budget (Proposition 1 exclusion).  The payment
does not contain `rep`. -/

/-- Allocation to `i` for report `rep`. -/
def Wins (δ W C φj B : ℝ) (mi mj : ℕ) (rep : ℝ) : Prop :=
  score δ W φj mj < score δ W (rep - C) mi ∧ payment δ W φj mj mi ≤ B

/-- Utility of `i` with true value `v` when it reports `rep`. -/
noncomputable def utility (δ W C φj B v : ℝ) (mi mj : ℕ) (rep : ℝ) : ℝ := by
  classical
  exact if Wins δ W C φj B mi mj rep then (v - C) - payment δ W φj mj mi else 0

/-- «Завышенный v_i … одновременно увеличивает VCG-платёж» (line 1566): no.  Once `i`
wins, what it pays is the same for every report. -/
theorem payment_indep_of_report (δ W C φj B : ℝ) (mi mj : ℕ) (rep rep' : ℝ)
    (_ : Wins δ W C φj B mi mj rep) (_ : Wins δ W C φj B mi mj rep') :
    payment δ W φj mj mi = payment δ W φj mj mi := rfl

/-- Truthful reporting is still dominant, budget exclusion included: the incentive
comes from the payment being a critical value, not from it growing with the bid. -/
theorem truthful_dominant (δ W C φj B v : ℝ) (mi mj : ℕ) (rep : ℝ) :
    utility δ W C φj B v mi mj rep ≤ utility δ W C φj B v mi mj v := by
  unfold utility Wins
  have key : (v - C) - payment δ W φj mj mi = score δ W (v - C) mi - score δ W φj mj := by
    unfold payment score; ring
  split_ifs with h1 h2 h2
  · exact le_rfl
  · rw [key]
    have : ¬ score δ W φj mj < score δ W (v - C) mi := fun h => h2 ⟨h, h1.2⟩
    linarith [not_lt.mp this]
  · rw [key]; linarith [h2.1]
  · exact le_rfl

/-- «Исключение задачи при p_i* > B_i^t нарушает монотонность распределения по v_i»
(line 1597): not in the single-slot model the thesis derives its payment in.  With a
public budget the allocation stays monotone in the report. -/
theorem allocation_monotone (δ W C φj B : ℝ) (mi mj : ℕ) {rep rep' : ℝ} (h : rep ≤ rep')
    (hw : Wins δ W C φj B mi mj rep) : Wins δ W C φj B mi mj rep' := by
  unfold Wins score at *
  exact ⟨by linarith [hw.1], hw.2⟩

/-! ## C8b. «достаточно для предотвращения монополизации» (lines 1891–1897)

In the implementation `v_i := w_i`, `B^max = w_i · BUDGET_MUL` and the refill is
proportional to `w_i` (lines 2229–2250). -/

/-- Raising the weight never hurts in the implementation: a higher `φ` still beats
the same runner-up, the charge stays the same, and the budget cap grows with `w`. -/
theorem impl_overbid_only_helps (pl : Platform) (δ W φj mul : ℝ) (mi mj lq : ℕ)
    (hmul : 0 ≤ mul) {w w' : ℝ} (hw : w ≤ w')
    (h : φj < pl.φImpl w lq .P ∧ payment δ W φj mj mi ≤ w * mul) :
    φj < pl.φImpl w' lq .P ∧ payment δ W φj mj mi ≤ w' * mul := by
  simp only [Platform.φImpl] at *
  exact ⟨by linarith [h.1], h.2.trans (mul_le_mul_of_nonneg_right hw hmul)⟩

/-- With equal contract lengths (every hog is capped at `m = 31`) the payment is just
the runner-up's `φ`; if that is `≤ 0` the winner pays nothing and its budget never
drains, however high it set its weight. -/
theorem payment_equal_m (δ W φj : ℝ) (m : ℕ) : payment δ W φj m m = φj := by
  simp [payment]

theorem hog_pays_nothing (δ W φj : ℝ) (m : ℕ) (h : φj ≤ 0) : payment δ W φj m m ≤ 0 := by
  rw [payment_equal_m]; exact h

/-! ## C10. Proposition 1, budget feasibility (lines 1578–1594)

`ã` maximises welfare over the tasks with `p_i^*(s, a) ≤ B_i^t`, the payments
taken from the unconstrained allocation `a*`, where every loser pays `0`.  Once
the winner is excluded, the payments change and `ã` can break a budget itself.
One slot, equal contract lengths (so eq. (single-unit-payment) is a second price),
`φ = (10, 8, 6)`, `B = (5, 5, 100)`. -/

def φ3 : Fin 3 → ℝ := ![10, 8, 6]
def B3 : Fin 3 → ℝ := ![5, 5, 100]

theorem prop1_allocation_breaks_budget (δ W : ℝ) (m : ℕ) :
    -- `a*` serves task 0, which would pay `φ_1 = 8 > B_0`: excluded
    (φ3 1 < φ3 0 ∧ B3 0 < payment δ W (φ3 1) m m) ∧
    -- tasks 1, 2 lose under `a*`, pay `0 ≤ B`: both pass the filter; `ã` serves task 1
    (φ3 2 < φ3 1) ∧
    -- task 1 now pays `6` (task 0 excluded) or `10` (task 0 still bidding): both `> B_1`
    (B3 1 < payment δ W (φ3 2) m m ∧ B3 1 < payment δ W (φ3 0) m m) := by
  simp only [payment_equal_m, φ3, B3]
  norm_num

/-! ## C11, C12. Routing in the implementation (lines 2185–2208, 2416–2418) -/

theorem φImpl_E_of_calibrated (pl : Platform) (h : pl.AutoCalibrated) (w : ℝ) (lq : ℕ) :
    pl.φImpl w lq .E = pl.φImpl w lq .P / pl.σ := by
  unfold Platform.AutoCalibrated at h
  have := pl.σ_pos.ne'
  simp only [Platform.φImpl, h]
  field_simp

/-- Under `γ = σ` the code's argmax is a sign test: it picks E exactly when `φ_P < 0`. -/
theorem impl_prefers_E_iff (pl : Platform) (h : pl.AutoCalibrated) (w : ℝ) (lq : ℕ) :
    pl.φImpl w lq .P < pl.φImpl w lq .E ↔ pl.φImpl w lq .P < 0 := by
  rw [φImpl_E_of_calibrated pl h, lt_div_iff₀ pl.σ_pos]
  have := pl.one_lt_σ
  constructor <;> intro h' <;> nlinarith

/-- «эквивалентно теоретическому штрафу c_E⌈l_iσ⌉» (line 2203): not for routing.
Every task with `φ_P < 0` goes to E in the code while the model (same `v = w`, `l`)
weakly prefers P. -/
theorem impl_vs_model (pl : Platform) (h : pl.AutoCalibrated) (w : ℝ) (l : ℕ)
    (hneg : pl.φImpl w l .P < 0) :
    pl.φImpl w l .P < pl.φImpl w l .E ∧ pl.φ ⟨w, l⟩ .E ≤ pl.φ ⟨w, l⟩ .P :=
  ⟨(impl_prefers_E_iff pl h w l).mpr hneg, P_weakly_better_of_γ_le_σ pl h.le _⟩

/-- Core Ultra 7 265K: `η_P = 1024`, `η_E = 800`, `c_P = 1024`, auto `c_E = 800`. -/
noncomputable def pl265 : Platform where
  σ := 32 / 25
  cP := 1024
  cE := 800
  one_lt_σ := by norm_num
  cE_pos := by norm_num
  cE_lt_cP := by norm_num

theorem pl265_calibrated : pl265.AutoCalibrated := by
  simp [Platform.AutoCalibrated, pl265]; norm_num

/-- A nice-0 task (`w = 100`) one quantum long: the code routes it to E, the model
strictly prefers P. -/
theorem impl_and_model_disagree_265k :
    pl265.φImpl 100 1 .P < pl265.φImpl 100 1 .E ∧ pl265.φ ⟨100, 1⟩ .E < pl265.φ ⟨100, 1⟩ .P := by
  have h1 : ⌈((1 : ℕ) : ℝ) * (32 / 25 : ℝ)⌉₊ = 2 := ceil_eq_of (by norm_num) (by norm_num) (by norm_num)
  simp only [Platform.φImpl, Platform.φ, Platform.cost, Platform.c, Platform.m, pl265] at *
  rw [h1]; norm_num

/-- «для задач со среднестатистическим весом выполняется φ_P ≥ φ_E» (line 2417): for
any weight below `c_P` (nice 0 is `w = 100`, or `200` with the code's
`PHI_VALUE_SHIFT`; `c_P = 1024`), this holds only for `l_q = 0`, i.e. bursts under
half a quantum (10 ms). -/
theorem avg_weight_prefers_P_iff (pl : Platform) (h : pl.AutoCalibrated) {w : ℝ}
    (hw0 : 0 ≤ w) (hw : w < pl.cP) (lq : ℕ) :
    pl.φImpl w lq .E ≤ pl.φImpl w lq .P ↔ lq = 0 := by
  rw [← not_lt, impl_prefers_E_iff pl h, not_lt]
  simp only [Platform.φImpl]
  constructor
  · intro h'
    by_contra hne
    have : (1 : ℝ) ≤ lq := by exact_mod_cast Nat.one_le_iff_ne_zero.mpr hne
    nlinarith [pl.cP_pos]
  · rintro rfl; simpa using hw0

/-! ## C6. Bound on the Bellman value (lines 1398–1403)

The thesis: `|W(s^t)| ≤ φ_max · N_max / (1 − δ)`.  `N_max` bounds arrivals per
quantum, not the backlog `|N^t|`, and up to `K` tasks are served per quantum. -/

section Bellman

variable {S : Type*} {feas : S → Action → Prop} {r : S → Action → ℝ} {δ : ℝ} {W : S → ℝ}

/-- Any bounded solution is non-negative when doing nothing is allowed. -/
theorem BellmanSol.nonneg (sol : BellmanSol S feas r δ W) (hδ0 : 0 ≤ δ) (hδ1 : δ < 1)
    (noop : ∀ s, ∃ a, feas s a ∧ r s a = 0) (s : S) : 0 ≤ W s := by
  obtain ⟨M, hM⟩ := sol.bounded
  have key : ∀ n : ℕ, ∀ s, -(δ ^ n * M) ≤ W s := by
    intro n
    induction n with
    | zero => intro s; simpa using (abs_le.mp (hM s)).1
    | succ n ih =>
      intro s
      obtain ⟨a, ha, hr⟩ := noop s
      have h1 : r s a + δ * sol.Ex W s a ≤ W s := (sol.bellman s).2 ⟨a, ha, rfl⟩
      have h2 : -(δ ^ n * M) ≤ sol.Ex W s a := by
        have := sol.mono (fun _ => -(δ ^ n * M)) W ih s a
        rwa [sol.const] at this
      have h3 : δ * (-(δ ^ n * M)) ≤ δ * sol.Ex W s a := mul_le_mul_of_nonneg_left h2 hδ0
      rw [hr] at h1
      calc -(δ ^ (n + 1) * M) = δ * (-(δ ^ n * M)) := by ring
        _ ≤ W s := by linarith
  have ht : Filter.Tendsto (fun n : ℕ => -(δ ^ n * M)) Filter.atTop (nhds 0) := by
    simpa using ((tendsto_pow_atTop_nhds_zero_of_lt_one hδ0 hδ1).mul_const M).neg
  exact le_of_tendsto' ht (fun n => key n s)

/-- Any bounded solution is at most `R/(1 − δ)` when every one-step reward is `≤ R`. -/
theorem BellmanSol.le (sol : BellmanSol S feas r δ W) (hδ0 : 0 ≤ δ) (hδ1 : δ < 1) (R : ℝ)
    (hR : ∀ s a, feas s a → r s a ≤ R) (s : S) : W s ≤ R / (1 - δ) := by
  obtain ⟨M, hM⟩ := sol.bounded
  have h1δ : (1 : ℝ) - δ ≠ 0 := (sub_pos.mpr hδ1).ne'
  set c := R / (1 - δ) with hc
  have hc' : R + δ * c = c := by rw [hc]; field_simp; ring
  have key : ∀ n : ℕ, ∀ s, W s ≤ c + δ ^ n * (M + |c|) := by
    intro n
    induction n with
    | zero =>
      intro s
      have := (abs_le.mp (hM s)).2
      have := neg_abs_le c
      simp only [pow_zero, one_mul]; linarith
    | succ n ih =>
      intro s
      obtain ⟨a, ha, he⟩ := (sol.bellman s).1
      have h2 : sol.Ex W s a ≤ c + δ ^ n * (M + |c|) := by
        have := sol.mono W (fun _ => c + δ ^ n * (M + |c|)) ih s a
        rwa [sol.const] at this
      have h3 := mul_le_mul_of_nonneg_left h2 hδ0
      have h4 := hR s a ha
      rw [he]
      calc r s a + δ * sol.Ex W s a ≤ R + δ * (c + δ ^ n * (M + |c|)) := by linarith
        _ = c + δ ^ (n + 1) * (M + |c|) := by linear_combination hc'
  have ht : Filter.Tendsto (fun n : ℕ => c + δ ^ n * (M + |c|)) Filter.atTop (nhds c) := by
    simpa using ((tendsto_pow_atTop_nhds_zero_of_lt_one hδ0 hδ1).mul_const (M + |c|)).const_add c
  exact ge_of_tendsto' ht (fun n => key n s)

end Bellman

lemma reward_none (pl : Platform) : ∀ ts : List Task, reward pl ts (List.replicate ts.length none) = 0
  | [] => by simp [reward]
  | _ :: ts => by simp [List.replicate_succ, reward, reward_none pl ts]

lemma reward_le (pl : Platform) {φmax : ℝ} (hφ0 : 0 ≤ φmax) :
    ∀ (ts : List Task) (a : Action), (∀ θ ∈ ts, ∀ κ, pl.φ θ κ ≤ φmax) →
      reward pl ts a ≤ φmax * (a.count (some .P) + a.count (some .E) : ℕ)
  | [], a, _ => by
    cases a with
    | nil => simp [reward]
    | cons _ _ => simp [reward]; positivity
  | θ :: ts, [], _ => by simp [reward]
  | θ :: ts, none :: a, h => by
    have := reward_le pl hφ0 ts a (fun θ' h' => h θ' (List.mem_cons_of_mem _ h'))
    simpa [reward] using this
  | θ :: ts, some κ :: a, h => by
    have ih := reward_le pl hφ0 ts a (fun θ' h' => h θ' (List.mem_cons_of_mem _ h'))
    have hθ := h θ List.mem_cons_self κ
    cases κ <;> simp [reward] <;> push_cast at ih ⊢ <;> nlinarith

/-- `φ_max = V̄ + max{c_P L, c_E ⌈Lσ⌉}` (line 1395). -/
noncomputable def phiMax (pl : Platform) (Vbar : ℝ) (L : ℕ) : ℝ :=
  Vbar + max (pl.cP * L) (pl.cE * ⌈(L : ℝ) * pl.σ⌉₊)

/-- What does hold: `0 ≤ W ≤ K · φ_max / (1 − δ)`, `K = K_P + K_E`, for every
transition kernel. -/
theorem bellman_bound_corrected (pl : Platform) {S : Type*} (slot : S → Slot) {δ : ℝ}
    {W : S → ℝ}
    (sol : BellmanSol S (fun s a => a.Feasible (slot s)) (fun s a => reward pl (slot s).pending a) δ W)
    (hδ0 : 0 ≤ δ) (hδ1 : δ < 1) (K : ℕ) (hK : ∀ s, (slot s).freeP + (slot s).freeE ≤ K)
    {φmax : ℝ} (hφ0 : 0 ≤ φmax) (hφ : ∀ s, ∀ θ ∈ (slot s).pending, ∀ κ, pl.φ θ κ ≤ φmax)
    (s : S) : 0 ≤ W s ∧ W s ≤ K * φmax / (1 - δ) := by
  constructor
  · refine sol.nonneg hδ0 hδ1 (fun s => ⟨List.replicate (slot s).pending.length none, ?_, ?_⟩) s
    · refine ⟨by simp, by simp [List.count_replicate], by simp [List.count_replicate]⟩
    · exact reward_none pl _
  · refine sol.le hδ0 hδ1 _ (fun s a ha => ?_) s
    have h1 := reward_le pl hφ0 (slot s).pending a (hφ s)
    have h2 : (a.count (some .P) + a.count (some .E) : ℕ) ≤ K := by
      have := hK s; have := ha.2.1; have := ha.2.2; omega
    have h3 : ((a.count (some .P) + a.count (some .E) : ℕ) : ℝ) ≤ K := by exact_mod_cast h2
    calc reward pl (slot s).pending a ≤ φmax * (a.count (some .P) + a.count (some .E) : ℕ) := h1
      _ ≤ φmax * K := mul_le_mul_of_nonneg_left h3 hφ0
      _ = K * φmax := by ring

/-- `σ = 3/2`, `c_P = 1`, `c_E = 1/2`. -/
noncomputable def plB : Platform where
  σ := 3 / 2
  cP := 1
  cE := 1 / 2
  one_lt_σ := by norm_num
  cE_pos := by norm_num
  cE_lt_cP := by norm_num

/-- The thesis's bound fails.  `K_P = K_E = 1`, `L = 1`, `V̄ = 100` (so `φ_max = 101`),
`N_max = 1`, `δ = 1/4`.  In the state with both cores free and two pending tasks
`θ = (100, 1)` (two arrivals one quantum apart while the cores were busy), for every
transition kernel and every bounded solution of the Bellman equation,
`W(s₀) ≥ φ_P(θ) + φ_E(θ) = 198 > φ_max · N_max / (1 − δ) ≈ 134.7`. -/
theorem bellman_bound_false {S : Type*} (slot : S → Slot) {W : S → ℝ}
    (sol : BellmanSol S (fun s a => a.Feasible (slot s)) (fun s a => reward plB (slot s).pending a)
      (1 / 4) W)
    (s₀ : S) (hs₀ : slot s₀ = ⟨1, 1, [⟨100, 1⟩, ⟨100, 1⟩]⟩) :
    phiMax plB 100 1 * 1 / (1 - 1 / 4) < W s₀ := by
  have hc : ⌈((1 : ℕ) : ℝ) * (3 / 2 : ℝ)⌉₊ = 2 := ceil_eq_of (by norm_num) (by norm_num) (by norm_num)
  have hW0 : ∀ s, 0 ≤ W s := fun s =>
    sol.nonneg (by norm_num) (by norm_num)
      (fun s => ⟨List.replicate (slot s).pending.length none,
        ⟨by simp, by simp [List.count_replicate], by simp [List.count_replicate]⟩,
        reward_none plB _⟩) s
  let a : Action := [some .P, some .E]
  have ha : a.Feasible (slot s₀) := by
    rw [hs₀]; unfold Action.Feasible; exact ⟨rfl, by decide, by decide⟩
  have h1 : reward plB (slot s₀).pending a + 1 / 4 * sol.Ex W s₀ a ≤ W s₀ :=
    (sol.bellman s₀).2 ⟨a, ha, rfl⟩
  have h2 : 0 ≤ sol.Ex W s₀ a := by
    have := sol.mono (fun _ => 0) W hW0 s₀ a
    rwa [sol.const] at this
  have h3 : reward plB (slot s₀).pending a = 198 := by
    rw [hs₀]
    simp only [a, reward, Platform.φ, Platform.cost, Platform.c, Platform.m, plB]
    rw [hc]; norm_num
  have h4 : phiMax plB 100 1 = 101 := by
    simp only [phiMax, plB]; rw [hc]; norm_num
  rw [h4]
  linarith

/-! ## C5. Implementation arithmetic (lines 1939–1957, 2229–2256, 2315–2332, 2386–2399) -/

/-- `PHI_BIAS = 2^62`. -/
def PHI_BIAS : ℤ := 2 ^ 62

/-- `encode(φ) = PHI_BIAS − φ` if `φ ≥ 0`, `PHI_BIAS + |φ|` otherwise. -/
def encodePhi (φ : ℤ) : ℤ := if 0 ≤ φ then PHI_BIAS - φ else PHI_BIAS + -φ

theorem encodePhi_eq (φ : ℤ) : encodePhi φ = PHI_BIAS - φ := by
  unfold encodePhi; split_ifs <;> ring

/-- Larger `φ` gives a strictly smaller key, so the ascending DSQ serves the largest `φ` first. -/
theorem encodePhi_strictAnti : StrictAnti encodePhi := fun a b h => by
  simp only [encodePhi_eq]; omega

/-- The key is a valid `u64` for every `|φ| ≤ 2^62`. -/
theorem encodePhi_u64 (φ : ℤ) (h : |φ| ≤ 2 ^ 62) : 0 ≤ encodePhi φ ∧ encodePhi φ < 2 ^ 64 := by
  have := abs_le.mp h
  rw [encodePhi_eq, PHI_BIAS]
  norm_num at this ⊢
  omega

/-- Spill test: the cross-multiplied form is the normalised-depth comparison. -/
theorem spill_crossmul (qP qE kP kE : ℕ) (hP : 0 < kP) (hE : 0 < kE) :
    qE * kP < qP * kE ↔ (qE : ℝ) / kE < (qP : ℝ) / kP := by
  rw [div_lt_div_iff₀ (by exact_mod_cast hE) (by exact_mod_cast hP)]
  constructor <;> intro h <;> exact_mod_cast h

/-- STARVED floor: `10·B < B^max ↔ B < B^max/10`. -/
theorem starve_floor (B Bmax : ℝ) : 10 * B < Bmax ↔ B < Bmax / 10 := by
  rw [lt_div_iff₀ (by norm_num : (0 : ℝ) < 10)]; constructor <;> intro h <;> linarith

/-- `W̄ ← (15·W̄ + W_real)/16` with `W_real ≥ 0` keeps `0 ≤ W̄ ≤ M` for samples `≤ M`. -/
theorem ewma_bounds {w x M : ℝ} (hw : 0 ≤ w ∧ w ≤ M) (hx : 0 ≤ x ∧ x ≤ M) :
    0 ≤ (15 * w + x) / 16 ∧ (15 * w + x) / 16 ≤ M := by
  constructor <;> linarith [hw.1, hw.2, hx.1, hx.2]

end A1349

end
