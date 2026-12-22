module

public import A1349.Claims

/-!
# A1349 v2, layer 1: one dispatch round

A tier `κ` has one free core, continuation value `W̄ ≥ 0` and discount `δ ∈ [0, 1]`.
The bidders are the tasks queued in the tier.  Besides them there is always the
free-core bidder: leaving the core free is worth `W̄` (`φ = 0`, `m = 0`).

* Score `s_i = e_i + δ^{m_i} W̄`, where `e_i` is the bid.
* Bidder `i` wins if its score is strictly above the best rival score `R_i`,
  the free-core bidder included.
* Price `p_i = R_i − δ^{m_i} W̄`, the critical value: the least bid that still wins.

In v2 the bid is capped by the budget net of the contract's resource cost,
`e_i = min(φ_i, B_i − c_κ m_i)`, and the winner is charged `p_i + c_κ m_i`.
-/

@[expose] public section

namespace A1349.V2

open Finset

/-- A bid: `e` (what is ranked) and the contract length `m` (observed, not reported). -/
structure Bid where
  e : ℝ
  m : ℕ

section Auction

variable (δ W : ℝ) {ι : Type*} [DecidableEq ι]

/-- `s = e + δ^m W̄`. -/
noncomputable def Bid.score (b : Bid) : ℝ := b.e + δ ^ b.m * W

/-- Best score `i` has to beat: the free-core bidder `W̄` and every other bidder in `S`. -/
noncomputable def rival (S : Finset ι) (b : ι → Bid) (i : ι) : ℝ :=
  (S.erase i).fold max W (fun j => (b j).score δ W)

/-- `i` wins the slot. -/
def Wins (S : Finset ι) (b : ι → Bid) (i : ι) : Prop :=
  i ∈ S ∧ rival δ W S b i < (b i).score δ W

/-- Critical-value price `R_i − δ^{m_i} W̄`. -/
noncomputable def price (S : Finset ι) (b : ι → Bid) (i : ι) : ℝ :=
  rival δ W S b i - δ ^ (b i).m * W

variable {δ W}

theorem rival_ge_free (S : Finset ι) (b : ι → Bid) (i : ι) : W ≤ rival δ W S b i :=
  (Finset.le_fold_max _).mpr (Or.inl le_rfl)

theorem rival_ge_other {S : Finset ι} (b : ι → Bid) {i j : ι} (hj : j ∈ S) (hji : j ≠ i) :
    (b j).score δ W ≤ rival δ W S b i :=
  (Finset.le_fold_max _).mpr (Or.inr ⟨j, Finset.mem_erase.mpr ⟨hji, hj⟩, le_rfl⟩)

/-- The rival score does not depend on `i`'s own bid. -/
theorem rival_congr {S : Finset ι} {b b' : ι → Bid} {i : ι} (h : ∀ j, j ≠ i → b j = b' j) :
    rival δ W S b i = rival δ W S b' i := by
  unfold rival
  exact Finset.fold_congr (fun j hj => by rw [h j (Finset.ne_of_mem_erase hj)])

/-- At most one bidder wins. -/
theorem wins_unique {S : Finset ι} {b : ι → Bid} {i j : ι} (hi : Wins δ W S b i)
    (hj : Wins δ W S b j) : i = j := by
  by_contra hne
  have h1 := rival_ge_other (δ := δ) (W := W) b hj.1 (Ne.symm hne)
  have h2 := rival_ge_other (δ := δ) (W := W) b hi.1 hne
  linarith [hi.2, hj.2]

/-- `i` wins iff its bid exceeds its price: the price is the critical value. -/
theorem wins_iff_price_lt {S : Finset ι} {b : ι → Bid} {i : ι} :
    Wins δ W S b i ↔ i ∈ S ∧ price δ W S b i < (b i).e := by
  unfold Wins price Bid.score
  constructor <;> rintro ⟨h1, h2⟩ <;> exact ⟨h1, by linarith⟩

/-- The winner's score is the largest, and above the free-core bidder's. -/
theorem wins_efficient {S : Finset ι} {b : ι → Bid} {i : ι} (h : Wins δ W S b i) :
    W < (b i).score δ W ∧ ∀ j ∈ S, (b j).score δ W ≤ (b i).score δ W := by
  refine ⟨lt_of_le_of_lt (rival_ge_free S b i) h.2, fun j hj => ?_⟩
  by_cases hji : j = i
  · rw [hji]
  · exact (rival_ge_other b hj hji).trans h.2.le

/-- The price is at least what the free core is worth over the contract, `(1 − δ^m) W̄`. -/
theorem price_ge_free (S : Finset ι) (b : ι → Bid) (i : ι) :
    (1 - δ ^ (b i).m) * W ≤ price δ W S b i := by
  have := rival_ge_free (δ := δ) (W := W) S b i
  unfold price; linarith

theorem price_nonneg (hδ0 : 0 ≤ δ) (hδ1 : δ ≤ 1) (hW : 0 ≤ W) (S : Finset ι) (b : ι → Bid)
    (i : ι) : 0 ≤ price δ W S b i :=
  le_trans (mul_nonneg (sub_nonneg.mpr (pow_le_one₀ hδ0 hδ1)) hW) (price_ge_free S b i)

/-- When the best rival is a queued task `j`, the price is the thesis's
eq. (single-unit-payment) with `j` as the runner-up. -/
theorem price_eq_thesis {S : Finset ι} {b : ι → Bid} {i j : ι}
    (h : rival δ W S b i = (b j).score δ W) :
    price δ W S b i = payment δ W (b j).e (b j).m (b i).m := by
  unfold price payment; rw [h]; unfold Bid.score; ring

/-- A lone bidder pays the thesis's «оплата одинокого победителя» `(1 − δ^m) W̄`. -/
theorem price_lone (b : ι → Bid) (i : ι) :
    price δ W {i} b i = (1 - δ ^ (b i).m) * W := by
  unfold price rival; simp; ring

end Auction

/-! ## v2: budget-capped bids, cost-inclusive charge -/

/-- A queued task as the v2 mechanism sees it: effective value `φ = v − c_κ m`
(reported through `v`), contract length `m` and resource cost `cm = c_κ m`
(observed), remaining budget `B` (public). -/
structure Bidder where
  φ : ℝ
  m : ℕ
  cm : ℝ
  B : ℝ

/-- `e = min(φ, B − c_κ m)`. -/
noncomputable def Bidder.bid (x : Bidder) : Bid := ⟨min x.φ (x.B - x.cm), x.m⟩

section V2

variable {δ W : ℝ} {ι : Type*} [DecidableEq ι]

/-- `charge = p + c_κ m`. -/
noncomputable def charge (δ W : ℝ) (S : Finset ι) (x : ι → Bidder) (i : ι) : ℝ :=
  price δ W S (fun j => (x j).bid) i + (x i).cm

/-- The winner can always pay: no exile, no retry. -/
theorem v2_budget_feasible {S : Finset ι} {x : ι → Bidder} {i : ι}
    (h : Wins δ W S (fun j => (x j).bid) i) : charge δ W S x i < (x i).B := by
  have : price δ W S (fun j => (x j).bid) i < min (x i).φ ((x i).B - (x i).cm) :=
    (wins_iff_price_lt.mp h).2
  unfold charge
  linarith [min_le_right (x i).φ ((x i).B - (x i).cm)]

/-- Individually rational: with `v = φ + c_κ m`, utility `v − charge = φ − p > 0`. -/
theorem v2_ir {S : Finset ι} {x : ι → Bidder} {i : ι} (h : Wins δ W S (fun j => (x j).bid) i) :
    0 < ((x i).φ + (x i).cm) - charge δ W S x i := by
  have : price δ W S (fun j => (x j).bid) i < min (x i).φ ((x i).B - (x i).cm) :=
    (wins_iff_price_lt.mp h).2
  unfold charge
  linarith [min_le_left (x i).φ ((x i).B - (x i).cm)]

/-- The charge never falls below the resource cost of the contract, whatever `W̄` is. -/
theorem v2_charge_ge_cost (hδ0 : 0 ≤ δ) (hδ1 : δ ≤ 1) (hW : 0 ≤ W) (S : Finset ι)
    (x : ι → Bidder) (i : ι) : (x i).cm ≤ charge δ W S x i := by
  unfold charge; linarith [price_nonneg hδ0 hδ1 hW S (fun j => (x j).bid) i]

/-- `i` reports `r` in place of its true `φ`; everything else is unchanged. -/
noncomputable def report (x : ι → Bidder) (i : ι) (r : ℝ) : ι → Bidder :=
  Function.update x i { x i with φ := r }

lemma report_self (x : ι → Bidder) (i : ι) : report x i (x i).φ = x := by
  unfold report; simp

lemma rival_report (S : Finset ι) (x : ι → Bidder) (i : ι) (r : ℝ) :
    rival δ W S (fun j => (report x i r j).bid) i = rival δ W S (fun j => (x j).bid) i :=
  rival_congr (fun j hj => by simp [report, Function.update_of_ne hj])

lemma price_report (S : Finset ι) (x : ι → Bidder) (i : ι) (r : ℝ) :
    price δ W S (fun j => (report x i r j).bid) i = price δ W S (fun j => (x j).bid) i := by
  unfold price; rw [rival_report]; simp [report, Bidder.bid]

/-- Utility of `i` with true effective value `(x i).φ` when it reports `r`. -/
noncomputable def utility (δ W : ℝ) (S : Finset ι) (x : ι → Bidder) (i : ι) (r : ℝ) : ℝ := by
  classical
  exact if Wins δ W S (fun j => (report x i r j).bid) i
    then ((x i).φ + (x i).cm) - charge δ W S (report x i r) i else 0

/-- Truthful reporting is a dominant strategy in v2, budgets included. -/
theorem v2_truthful (S : Finset ι) (x : ι → Bidder) (i : ι) (r : ℝ) :
    utility δ W S x i r ≤ utility δ W S x i (x i).φ := by
  have hp := price_report (δ := δ) (W := W) S x i r
  have hpt := price_report (δ := δ) (W := W) S x i (x i).φ
  have hc : ∀ r', charge δ W S (report x i r') i
      = price δ W S (fun j => (x j).bid) i + (x i).cm := fun r' => by
    unfold charge; rw [price_report]; simp [report]
  set p := price δ W S (fun j => (x j).bid) i
  unfold utility
  rw [hc, hc]
  simp only [wins_iff_price_lt, hp, hpt]
  simp only [report, Function.update_self, Bidder.bid]
  split_ifs with h1 h2 h2
  · exact le_rfl
  · -- `r` wins, the truth does not: the truth loses either on value or on budget
    have hr := lt_min_iff.mp h1.2
    have : ¬ (p < (x i).φ) := fun hφ => h2 ⟨h1.1, lt_min hφ hr.2⟩
    linarith [not_lt.mp this]
  · have := lt_min_iff.mp h2.2
    linarith [this.1]
  · exact le_rfl

/-- Monotone: raising the report never loses the slot. -/
theorem v2_monotone (S : Finset ι) (x : ι → Bidder) (i : ι) {r r' : ℝ} (h : r ≤ r')
    (hw : Wins δ W S (fun j => (report x i r j).bid) i) :
    Wins δ W S (fun j => (report x i r' j).bid) i := by
  rw [wins_iff_price_lt, price_report] at hw ⊢
  simp only [report, Function.update_self, Bidder.bid] at hw ⊢
  exact ⟨hw.1, lt_of_lt_of_le hw.2 (min_le_min_right _ h)⟩

end V2

/-! ## One-slice contracts: the real `W̄` cancels

The `W̄` of the code is a moving average of realised `φ`.  The model's `W̄` is the value
of a free core, all future work included, and is `1/(1 − δ)` times larger on a busy core
(`busy_core_value`), so nothing measured with the average says that the model's `W̄` is
negligible.  With contracts as long as the burst it is not.

The scheduler reruns the auction at every slice, so a win commits the core for one slice,
and so does leaving it idle: every bid, the idle one included, has `m = 1`.  Then `W̄`
drops out of who wins and of the price, whatever its value.  Like the thesis's own
single-slot payment, this takes `W̄` as one number that does not depend on who ran. -/

section OneSlice

variable {ι : Type*} [DecidableEq ι]

/-- A core that earns `φ` in every quantum: `W̄ = φ + δ W̄` gives `W̄ = φ/(1 − δ)`. -/
theorem busy_core_value {δ W φ : ℝ} (hδ : δ < 1) (h : W = φ + δ * W) : W = φ / (1 - δ) := by
  rw [eq_div_iff (by linarith)]; linarith

lemma fold_max_add_right (s : Finset ι) (a c : ℝ) (f : ι → ℝ) :
    s.fold max (a + c) (fun j => f j + c) = s.fold max a f + c := by
  induction s using Finset.induction_on with
  | empty => simp
  | insert x s hx ih => rw [Finset.fold_insert hx, Finset.fold_insert hx, ih, max_add_add_right]

/-- Best rival score when idling, too, is a one-slice choice: `⟨0, 1⟩`. -/
noncomputable def rivalSlice (δ W : ℝ) (S : Finset ι) (b : ι → Bid) (i : ι) : ℝ :=
  (S.erase i).fold max ((⟨0, 1⟩ : Bid).score δ W) (fun j => (b j).score δ W)

theorem rivalSlice_eq (δ W : ℝ) (S : Finset ι) (b : ι → Bid) (i : ι) (hm : ∀ j, (b j).m = 1) :
    rivalSlice δ W S b i = rival δ 0 S b i + δ * W := by
  unfold rivalSlice rival Bid.score
  simp only [hm, pow_one, mul_zero, add_zero]
  exact fold_max_add_right _ _ _ _

/-- Same winner as with `W̄ = 0`, for every `W̄`. -/
theorem slice_wins_iff (δ W : ℝ) (S : Finset ι) (b : ι → Bid) (i : ι) (hm : ∀ j, (b j).m = 1) :
    (i ∈ S ∧ rivalSlice δ W S b i < (b i).score δ W) ↔ Wins δ 0 S b i := by
  rw [rivalSlice_eq δ W S b i hm]
  unfold Wins Bid.score
  simp only [hm, pow_one, mul_zero, add_zero, add_lt_add_iff_right]

/-- Same price as with `W̄ = 0`, for every `W̄`. -/
theorem slice_price_eq (δ W : ℝ) (S : Finset ι) (b : ι → Bid) (i : ι) (hm : ∀ j, (b j).m = 1) :
    rivalSlice δ W S b i - δ ^ (b i).m * W = price δ 0 S b i := by
  rw [rivalSlice_eq δ W S b i hm]
  unfold price
  simp only [hm, pow_one, mul_zero, sub_zero, add_sub_cancel_right]

/-- With contracts as long as the burst the real `W̄` does matter.  `δ = 0.98`, a core
earning 200 per quantum (`W̄ = 10000`): a 1-quantum runner-up adds more than 4000 to the
price of a 31-quantum winner. -/
theorem full_contract_wbar_matters :
    (200 : ℝ) / (1 - 49 / 50) = 10000 ∧
      ∀ φj : ℝ, φj + 4000 < payment (49 / 50) 10000 φj 1 31 := by
  refine ⟨by norm_num, fun φj => ?_⟩
  unfold payment; norm_num

/-- Negative bids never set a price or a winner, so the scheduler may order them freely
(it ranks them by `φ`, which keeps the weight in play once budgets are drained). -/
theorem filler_order_free (δ : ℝ) (S : Finset ι) (b b' : ι → Bid) (i : ι) (hbi : b i = b' i)
    (h : ∀ j, (b j).e = (b' j).e ∨ ((b j).e < 0 ∧ (b' j).e < 0)) :
    price δ 0 S b i = price δ 0 S b' i ∧ (Wins δ 0 S b i ↔ Wins δ 0 S b' i) := by
  have key : ∀ s : Finset ι, s.fold max 0 (fun j => (b j).score δ 0)
      = s.fold max 0 (fun j => (b' j).score δ 0) := by
    intro s
    induction s using Finset.induction_on with
    | empty => rfl
    | insert x s hx ih =>
      have h0 : 0 ≤ s.fold max 0 (fun j => (b' j).score δ 0) :=
        (Finset.le_fold_max _).mpr (Or.inl le_rfl)
      rw [Finset.fold_insert hx, Finset.fold_insert hx, ih]
      simp only [Bid.score, mul_zero, add_zero] at h0 ⊢
      rcases h x with he | ⟨h1, h2⟩
      · rw [he]
      · rw [max_eq_right (h1.le.trans h0), max_eq_right (h2.le.trans h0)]
  have hr : rival δ 0 S b i = rival δ 0 S b' i := key _
  exact ⟨by unfold price; rw [hr, hbi], by unfold Wins; rw [hr, hbi]⟩

end OneSlice

/-! ## The v1 exile-and-retry loop can be gamed

`auction_try_round` exiles a winner that cannot pay and reruns the auction on
the same queue (`DISPATCH_AUCTION_TRIES`).  The runner-up's bid sets the
leader's price, so the runner-up can push the leader over its budget and take
the slot itself. -/

section ExileRetry

variable {ι : Type*} [DecidableEq ι]

open Classical in
/-- v1: the strict winner pays `p ≤ B` and is served, or is exiled and the auction reruns. -/
noncomputable def exileRetry (δ W : ℝ) (B : ι → ℝ) (b : ι → Bid) : ℕ → Finset ι → Option ι
  | 0, _ => none
  | n + 1, S =>
    if h : ∃ i, Wins δ W S b i then
      if price δ W S b h.choose ≤ B h.choose then some h.choose
      else exileRetry δ W B b n (S.erase h.choose)
    else none

theorem exileRetry_pay {δ W : ℝ} {B : ι → ℝ} {b : ι → Bid} {n : ℕ} {S : Finset ι} {i : ι}
    (hw : Wins δ W S b i) (hp : price δ W S b i ≤ B i) :
    exileRetry δ W B b (n + 1) S = some i := by
  have h : ∃ i, Wins δ W S b i := ⟨i, hw⟩
  have hc : h.choose = i := wins_unique h.choose_spec hw
  simp only [exileRetry, dite_eq_left h, hc, ite_eq_left hp]

theorem exileRetry_exile {δ W : ℝ} {B : ι → ℝ} {b : ι → Bid} {n : ℕ} {S : Finset ι} {i : ι}
    (hw : Wins δ W S b i) (hp : B i < price δ W S b i) :
    exileRetry δ W B b (n + 1) S = exileRetry δ W B b n (S.erase i) := by
  have h : ∃ i, Wins δ W S b i := ⟨i, hw⟩
  have hc : h.choose = i := wins_unique h.choose_spec hw
  simp only [exileRetry, dite_eq_left h, hc, ite_eq_right (not_le.mpr hp)]

end ExileRetry

/-- Three tasks, `W̄ = 0` (so the score is the bid, as in the code's φ order), all
`m = 1`.  Leader `0`: `φ = 10`, budget `7`.  Task `1`: true `φ = 6`.  Task `2`: `φ = 5`. -/
noncomputable def bTruth : Fin 3 → Bid := ![⟨10, 1⟩, ⟨6, 1⟩, ⟨5, 1⟩]
noncomputable def bLie : Fin 3 → Bid := ![⟨10, 1⟩, ⟨8, 1⟩, ⟨5, 1⟩]
noncomputable def B3' : Fin 3 → ℝ := ![7, 100, 100]

private lemma univ3_erase0 : (Finset.univ : Finset (Fin 3)).erase 0 = {1, 2} := by decide
private lemma s12_erase1 : ({1, 2} : Finset (Fin 3)).erase 1 = {2} := by decide

/-- Truthful, task `1` loses: the leader pays `6 ≤ 7`.  Reporting `8`, task `1` pushes
the leader's price to `8 > 7`, the leader is exiled, and task `1` wins at `5 < 6`. -/
theorem exileRetry_manipulable :
    exileRetry (1 / 2) 0 B3' bTruth 3 Finset.univ = some 0 ∧
      exileRetry (1 / 2) 0 B3' bLie 3 Finset.univ = some 1 ∧
      price (1 / 2) 0 ({1, 2} : Finset (Fin 3)) bLie 1 < (bTruth 1).e := by
  have r0t : rival (1 / 2 : ℝ) 0 Finset.univ bTruth 0 = 6 := by
    rw [rival, univ3_erase0, Finset.fold_insert (by decide), Finset.fold_singleton]
    norm_num [Bid.score, bTruth]
  have r0l : rival (1 / 2 : ℝ) 0 Finset.univ bLie 0 = 8 := by
    rw [rival, univ3_erase0, Finset.fold_insert (by decide), Finset.fold_singleton]
    norm_num [Bid.score, bLie]
  have r1l : rival (1 / 2 : ℝ) 0 ({1, 2} : Finset (Fin 3)) bLie 1 = 5 := by
    rw [rival, s12_erase1, Finset.fold_singleton]
    norm_num [Bid.score, bLie]
  have w0t : Wins (1 / 2 : ℝ) 0 Finset.univ bTruth 0 :=
    ⟨Finset.mem_univ _, by rw [r0t]; norm_num [Bid.score, bTruth]⟩
  have w0l : Wins (1 / 2 : ℝ) 0 Finset.univ bLie 0 :=
    ⟨Finset.mem_univ _, by rw [r0l]; norm_num [Bid.score, bLie]⟩
  have w1l : Wins (1 / 2 : ℝ) 0 ({1, 2} : Finset (Fin 3)) bLie 1 :=
    ⟨by decide, by rw [r1l]; norm_num [Bid.score, bLie]⟩
  have p1l : price (1 / 2 : ℝ) 0 ({1, 2} : Finset (Fin 3)) bLie 1 = 5 := by
    rw [price, r1l]; norm_num
  refine ⟨exileRetry_pay w0t (by rw [price, r0t]; norm_num [B3']), ?_, ?_⟩
  · rw [exileRetry_exile w0l (by rw [price, r0l]; norm_num [B3', bLie]), univ3_erase0]
    exact exileRetry_pay w1l (by rw [p1l]; norm_num [B3'])
  · rw [p1l]; norm_num [bTruth]

/-! ## Routing between tiers

With both a P and an E core free (cluster-local reduction), serving the task on
`κ` leaves the other core free: the welfare is `φ_κ + δ^{m_κ} W̄_κ + W̄_{κ'}`.
The difference is the route index `φ_κ − (1 − δ^{m_κ}) W̄_κ`, and `v` cancels. -/

section Routing

variable (pl : Platform) (δ : ℝ) (Wb : Core → ℝ)

/-- `φ_κ − (1 − δ^{m_κ}) W̄_κ`: what serving on `κ` adds over leaving `κ` free. -/
noncomputable def routeIdx (θ : Task) (κ : Core) : ℝ :=
  pl.φ θ κ - (1 - δ ^ pl.m κ θ.l) * Wb κ

theorem route_welfare (θ : Task) :
    (pl.φ θ .P + δ ^ pl.m .P θ.l * Wb .P + Wb .E) - (pl.φ θ .E + δ ^ pl.m .E θ.l * Wb .E + Wb .P)
      = routeIdx pl δ Wb θ .P - routeIdx pl δ Wb θ .E := by
  unfold routeIdx; ring

/-- The routing decision depends on the length only, never on `v`. -/
theorem route_indep_v (v v' : ℝ) (l : ℕ) :
    routeIdx pl δ Wb ⟨v, l⟩ .P - routeIdx pl δ Wb ⟨v, l⟩ .E
      = routeIdx pl δ Wb ⟨v', l⟩ .P - routeIdx pl δ Wb ⟨v', l⟩ .E := by
  unfold routeIdx Platform.φ; ring

/-- The cut-off length `l* = ⌈c_E / (c_P − c_E σ)⌉`. -/
noncomputable def lstar : ℕ := ⌈pl.cE / (pl.cP - pl.cE * pl.σ)⌉₊

/-- With `γ > σ`, every task at least `l*` quanta long is strictly better on E. -/
theorem E_better_above_lstar (h : pl.cE * pl.σ < pl.cP) {l : ℕ} (hl : lstar pl ≤ l) (v : ℝ) :
    pl.φ ⟨v, l⟩ .P < pl.φ ⟨v, l⟩ .E := by
  have hpos : 0 < pl.cP - pl.cE * pl.σ := by linarith
  have hx : pl.cE / (pl.cP - pl.cE * pl.σ) ≤ l := (Nat.ceil_le.mp hl)
  have hl' : pl.cE ≤ l * (pl.cP - pl.cE * pl.σ) := by rwa [div_le_iff₀ hpos] at hx
  have hc2 : (⌈(l : ℝ) * pl.σ⌉₊ : ℝ) < l * pl.σ + 1 :=
    Nat.ceil_lt_add_one (by nlinarith [pl.σ_pos, (Nat.cast_nonneg l : (0 : ℝ) ≤ l)])
  simp only [Platform.φ, Platform.cost, Platform.c, Platform.m]
  nlinarith [pl.cE_pos]

/-- Below `l*`, routing to P instead of the argmax loses less than one E quantum's cost. -/
theorem P_regret_below_lstar (h : pl.cE * pl.σ < pl.cP) {l : ℕ} (hl : l < lstar pl) (v : ℝ) :
    pl.φ ⟨v, l⟩ .E - pl.φ ⟨v, l⟩ .P < pl.cE := by
  have hpos : 0 < pl.cP - pl.cE * pl.σ := by linarith
  have hx : (l : ℝ) < pl.cE / (pl.cP - pl.cE * pl.σ) := Nat.lt_ceil.mp hl
  have hl' : l * (pl.cP - pl.cE * pl.σ) < pl.cE := by rwa [lt_div_iff₀ hpos] at hx
  have hc1 : (l : ℝ) * pl.σ ≤ ⌈(l : ℝ) * pl.σ⌉₊ := Nat.le_ceil _
  simp only [Platform.φ, Platform.cost, Platform.c, Platform.m]
  nlinarith [pl.cE_pos]

/-- The loader's E cost for a cut-off of `L` quanta, `c_E = L c_P/(1 + Lσ)` (that is
`γ = σ + 1/L`), gives `l* = L` exactly. -/
theorem lstar_of_cost {L : ℕ} (h : pl.cE = L * pl.cP / (1 + L * pl.σ)) :
    lstar pl = L ∧ pl.cE * pl.σ < pl.cP := by
  have hL : (0 : ℝ) < 1 + L * pl.σ := by
    have := mul_nonneg (Nat.cast_nonneg L : (0 : ℝ) ≤ L) pl.σ_pos.le
    linarith
  have hd : pl.cP - pl.cE * pl.σ = pl.cP / (1 + L * pl.σ) := by
    rw [h]; field_simp; ring
  have hpos : 0 < pl.cP / (1 + L * pl.σ) := div_pos pl.cP_pos hL
  refine ⟨?_, by linarith⟩
  have : pl.cE / (pl.cP - pl.cE * pl.σ) = L := by
    rw [hd, h]
    have := pl.cP_pos.ne'
    field_simp
  unfold lstar
  rw [this, Nat.ceil_natCast]

end Routing

/-- σ = 1.28, γ = 1.4. -/
noncomputable def pl14 : Platform where
  σ := 32 / 25
  cP := 7 / 5
  cE := 1
  one_lt_σ := by norm_num
  cE_pos := by norm_num
  cE_lt_cP := by norm_num

/-- Below `l*` the `φ` argmax is not monotone in the length: 3 quanta go to E,
4 quanta back to P (`l* = 9` here). -/
theorem phi_route_not_monotone :
    pl14.φ ⟨0, 3⟩ .P < pl14.φ ⟨0, 3⟩ .E ∧ pl14.φ ⟨0, 4⟩ .E < pl14.φ ⟨0, 4⟩ .P ∧
      lstar pl14 = 9 := by
  have h3 : ⌈((3 : ℕ) : ℝ) * (32 / 25 : ℝ)⌉₊ = 4 := ceil_eq_of (by norm_num) (by norm_num) (by norm_num)
  have h4 : ⌈((4 : ℕ) : ℝ) * (32 / 25 : ℝ)⌉₊ = 6 := ceil_eq_of (by norm_num) (by norm_num) (by norm_num)
  have hl : ⌈(1 : ℝ) / (7 / 5 - 1 * (32 / 25))⌉₊ = 9 := ceil_eq_of (by norm_num) (by norm_num) (by norm_num)
  simp only [Platform.φ, Platform.cost, Platform.c, Platform.m, lstar, pl14] at *
  rw [h3, h4, hl]; norm_num

end A1349.V2

end
